package com.athena.server.metrics

import com.athena.server.services.PcMonitor
import com.athena.server.services.PcPowerState
import com.athena.server.services.PcSnapshot
import com.athena.server.services.PiMonitor
import com.athena.server.services.PiSnapshot
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.slf4j.LoggerFactory
import java.time.Clock
import java.time.ZoneOffset
import kotlin.time.Duration.Companion.milliseconds

/** A reading older than this says nothing about now: its poller is stuck. */
internal const val STALE_MS = 2 * 60_000L

/**
 * Reads the PC and the Pi every 10 seconds and writes one row per quarter hour, to spare the SD card. The running
 * quarter lives in memory ([unwritten]) until it ends or the server stops ([flush]).
 *
 * While the clock isn't synced nothing is sampled or written: a reading filed under the wrong time can't be told from
 * a real one later.
 */
class MetricsSampler(
    private val repo: MetricsRepository,
    private val pc: PcMonitor,
    private val pi: PiMonitor,
    private val clock: Clock,
    private val storage: StorageHealth,
) {
    private val lock = Mutex()
    private var current: Accumulator? = null
    private var lastSlot = -1L
    private val finished = ArrayDeque<MetricBucket>()
    private var saveFailedAt: Long? = null

    /** What readers see: one value, so a quarter is never seen as both running and finished. */
    @Volatile private var view = View(null, emptyList())

    /** What was measured in the running quarter hour since the server started, or null before the first reading. */
    fun running(): MetricBucket? = view.running

    /** Everything that isn't in the database yet: the running quarter, and finished ones that couldn't be saved. */
    fun unwritten(): List<MetricBucket> = view.let { it.finished + listOfNotNull(it.running) }

    fun start(scope: CoroutineScope): Job = scope.launchLoop(
        "The history sampler",
        // On the 10 second marks, so a full quarter always has 90 samples.
        pause = { (SAMPLE_MS - Math.floorMod(clock.millis(), SAMPLE_MS)).milliseconds },
        work = ::sample,
    )

    internal suspend fun sample(): Unit = lock.withLock {
        val piNow = pi.current()
        if (piNow?.clockSynced != true) return
        val now = clock.millis()
        val start = now - Math.floorMod(now, QUARTER_MS)
        if (current != null && current?.start != start) endQuarter()

        val slot = now / SAMPLE_MS
        val pcNow = pc.current().takeIf { pc.configured && fresh(it.checkedAt, now) }
        val piReading = piNow.takeIf { fresh(it.checkedAt, now) }
        if (slot != lastSlot && (pcNow != null || piReading != null)) {
            (current ?: Accumulator(start).also { current = it }).add(pcNow, piReading)
            lastSlot = slot
        }
        val failedAt = saveFailedAt
        if (failedAt == null || now - failedAt !in 0 until RETRY_MS) save(now)
        publish()
    }

    /** Writes the running quarter now. For shutdown: the next start adds to the same row. */
    suspend fun flush(): Unit = lock.withLock {
        if (pi.current()?.clockSynced != true) return
        endQuarter()
        save(clock.millis())
        publish()
    }

    /**
     * Deletes rows older than two years. Run hourly. Never while the clock is unsynced, and only a few days' worth at
     * a time, so a clock that is wrong for a while can't wipe the history.
     */
    suspend fun purge(): Int {
        if (pi.current()?.clockSynced != true) return 0
        val cutoff = clock.instant().atOffset(ZoneOffset.UTC).minusYears(KEEP_YEARS).toInstant().toEpochMilli()
        return repo.deleteBefore(cutoff, PURGE_LIMIT)
    }

    private fun endQuarter() {
        current?.let { finished += it.bucket() }
        current = null
        while (finished.size > MAX_UNSAVED) finished.removeFirst()
    }

    private suspend fun save(now: Long) {
        try {
            while (finished.isNotEmpty()) {
                // Writing the row and forgetting it here belong together: a cancellation in between would add the
                // same samples twice.
                withContext(NonCancellable) {
                    repo.merge(finished.first())
                    finished.removeFirst()
                }
                storage.saved(WRITER)
            }
            saveFailedAt = null
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            if (saveFailedAt == null) log.warn("Could not save the history: {}", e.javaClass.simpleName)
            saveFailedAt = now
            storage.failed(WRITER)
        }
    }

    private fun publish() {
        view = View(current?.bucket(), finished.toList())
    }

    private fun fresh(checkedAt: Long, now: Long) = checkedAt > 0 && now - checkedAt < STALE_MS

    private class View(val running: MetricBucket?, val finished: List<MetricBucket>)

    /** Sums of one quarter. Readings no real sensor gives (a broken or hostile source) count as missing. */
    private class Accumulator(val start: Long) {
        private var samples = 0
        private var pcKnown = 0
        private var pcAwake = 0
        private val pcW = Sum(WATTS)
        private val piW = Sum(WATTS)
        private val piCpuC = Sum(CELSIUS)
        private val pcCpuC = Sum(CELSIUS)
        private val pcGpuC = Sum(CELSIUS)

        fun add(pc: PcSnapshot?, pi: PiSnapshot?) {
            samples++
            if (pc != null) {
                pcKnown++
                pcW.add(pc.watts)
                if (pc.state == PcPowerState.AWAKE) {
                    pcAwake++
                    pcCpuC.add(pc.cpuTempC)
                    pcGpuC.add(pc.gpuTempC)
                }
            }
            if (pi != null) {
                piW.add(pi.watts)
                piCpuC.add(pi.cpuTempC)
            }
        }

        fun bucket() = MetricBucket(
            start, samples, pcW.stat(), piW.stat(), piCpuC.stat(), pcCpuC.stat(), pcGpuC.stat(),
            awakeRatio = if (pcKnown == 0) 0.0 else pcAwake.toDouble() / pcKnown,
        )
    }

    private class Sum(private val plausible: ClosedFloatingPointRange<Double>) {
        private var sum = 0.0
        private var count = 0
        private var max = 0.0

        fun add(value: Double?) {
            if (value == null || value !in plausible) return
            max = if (count == 0) value else maxOf(max, value)
            sum += value
            count++
        }

        fun stat(): Stat? = if (count == 0) null else Stat(sum / count, max)
    }

    private companion object {
        val log = LoggerFactory.getLogger(MetricsSampler::class.java)
        const val WRITER = "history"
        const val RETRY_MS = 60_000L

        /** One day of finished quarters that couldn't be saved. */
        const val MAX_UNSAVED = 96
        const val KEEP_YEARS = 2L
        const val PURGE_LIMIT = 1_000
        val WATTS = 0.0..3_000.0
        val CELSIUS = -50.0..150.0
    }
}
