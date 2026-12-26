package com.athena.server.metrics

import com.athena.server.connectors.HostProtection
import com.athena.server.services.BackupStatus
import com.athena.server.services.ConnectorStatusSource
import com.athena.server.services.KillSwitchStatus
import com.athena.server.services.PcMonitor
import com.athena.server.services.PiMonitor
import com.athena.server.services.PiholeMonitor
import com.athena.server.services.ServiceMonitor
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import org.slf4j.LoggerFactory
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeoutException
import kotlin.time.Duration

/** Everything that is read from the connectors, for Watchdog and `/metrics`. */
class Monitors(
    val pc: PcMonitor,
    val pi: PiMonitor,
    val pihole: PiholeMonitor,
    val services: ServiceMonitor,
    val connectors: ConnectorStatusSource,
    val backup: BackupStatus,
    val killSwitch: KillSwitchStatus,
    val host: HostProtection? = null,
)

/**
 * Which writers could not save to the database at their last try. Kept in memory, so Watchdog can report a dead or
 * full SD card without needing the database.
 */
class StorageHealth {
    private val failing = ConcurrentHashMap.newKeySet<String>()

    val ok: Boolean get() = failing.isEmpty()

    fun failed(writer: String) {
        failing += writer
    }

    fun saved(writer: String) {
        failing -= writer
    }
}

private val log = LoggerFactory.getLogger("com.athena.server.Background")

/**
 * Runs [work] again and again with [pause] in between. Whatever one round throws, the next one still runs; only
 * cancelling the scope ends it. A streak of failures is logged once (the log is on the SD card too).
 */
internal fun CoroutineScope.launchLoop(name: String, pause: () -> Duration, work: suspend () -> Unit): Job = launch {
    var failing = false
    while (isActive) {
        try {
            work()
            if (failing) log.info("{} works again", name)
            failing = false
        } catch (e: Throwable) {
            // Ends the loop if the loop itself was cancelled. A cancellation that came from inside the work is a
            // failure like any other.
            ensureActive()
            if (!failing) log.warn("{} failed: {}", name, e.javaClass.simpleName)
            failing = true
        }
        delay(pause())
    }
}

/**
 * Timeouts that also hold for work that can't be cancelled, such as a read from a dying SD card. The caller moves on
 * and the work is left to end by itself; the same work is not started again until it has.
 */
internal class Bounded(private val scope: CoroutineScope) {
    /** The name of each piece of work that hasn't ended, with a token of its run. */
    private val running = ConcurrentHashMap<String, Any>()

    /** Throws [TimeoutException] when [block] takes too long or an earlier run of [name] never came back. */
    suspend fun <T> run(name: String, timeout: Duration, block: suspend () -> T): T {
        val run = Any()
        if (running.putIfAbsent(name, run) != null) throw TimeoutException("$name is still running")
        val work = scope.async {
            // Given back before the result is, or a caller that is quick to call again would be refused.
            runCatching { block() }.also { running.remove(name, run) }
        }
        // For work that was cancelled before it began.
        work.invokeOnCompletion { running.remove(name, run) }
        val result = withTimeoutOrNull(timeout) { work.await() }
        if (result == null) {
            work.cancel()
            throw TimeoutException("$name took too long")
        }
        return result.getOrElse { throw if (it is CancellationException) IllegalStateException("$name was cancelled") else it }
    }
}
