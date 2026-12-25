package com.athena.server.metrics

import com.athena.server.repository.Database
import com.athena.server.testing.MutableClock
import kotlinx.coroutines.runBlocking
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

class MetricsSamplerTest {
    private val quarter = 1_798_000_200_000L // on a quarter-hour mark
    private val clock = MutableClock(quarter)
    private val db = Database.inMemory()
    private val repo = MetricsRepository(db)
    private val pc = FakePc(clock)
    private val pi = FakePi(clock)
    private val storage = StorageHealth()
    private var sampler = newSampler()

    private fun newSampler() = MetricsSampler(repo, pc, pi, clock, storage)

    @AfterTest
    fun close() = db.close()

    private suspend fun runFor(time: Duration) = repeat((time / 10.seconds).toInt()) {
        sampler.sample()
        clock.advance(10.seconds)
    }

    private suspend fun rows() = repo.page(0, Long.MAX_VALUE, 100_000)

    @Test
    fun `the test starts on a quarter hour`() = assertEquals(0, quarter % QUARTER_MS)

    @Test
    fun `one row per quarter, written when it ends`() = runBlocking<Unit> {
        pc.awake(100.0, cpuTempC = 50.0)
        runFor(10.minutes)
        pc.awake(400.0, cpuTempC = 80.0)
        runFor(5.minutes)
        assertEquals(emptyList(), rows())

        sampler.sample()
        val row = rows().single()
        assertEquals(quarter, row.start)
        assertEquals(90, row.samples)
        assertEquals(QUARTER_MS, row.measuredMs)
        assertEquals(200.0, row.pcW!!.avg, 0.001)
        assertEquals(400.0, row.pcW.max)
        assertEquals(60.0, row.pcCpuC!!.avg, 0.001)
        assertEquals(6.0, row.piW!!.avg, 0.001)
        assertEquals(1.0, row.awakeRatio)
        assertNull(row.pcGpuC)
    }

    @Test
    fun `unknown watts are missing, asleep watts count`() = runBlocking<Unit> {
        pc.awake(200.0)
        runFor(5.minutes)
        pc.awake(null) // awake, but LibreHardwareMonitor is down
        runFor(5.minutes)
        pc.asleep(2.0)
        runFor(5.minutes)
        val row = sampler.running()!!
        assertEquals(101.0, row.pcW!!.avg, 0.001)
        assertEquals(2.0 / 3, row.awakeRatio, 0.001)
    }

    @Test
    fun `a PC that is awake but never measured has no watts and is still known to be awake`() = runBlocking<Unit> {
        pc.awake(null)
        runFor(1.minutes)
        val row = sampler.running()!!
        assertNull(row.pcW)
        assertTrue(row.pcKnown)

        sampler = newSampler()
        pc.configured = false
        runFor(1.minutes)
        assertFalse(sampler.running()!!.pcKnown)
    }

    @Test
    fun `a restart in the middle of a quarter adds to the same row`() = runBlocking<Unit> {
        pc.awake(100.0, cpuTempC = 40.0)
        runFor(5.minutes)
        sampler.flush()
        assertEquals(30, rows().single().samples)

        sampler = newSampler()
        pc.awake(400.0, cpuTempC = 70.0)
        runFor(10.minutes)
        sampler.sample()

        val row = rows().single()
        assertEquals(90, row.samples)
        assertEquals(300.0, row.pcW!!.avg, 0.001)
        assertEquals(400.0, row.pcW.max)
        assertEquals(60.0, row.pcCpuC!!.avg, 0.001)
        assertEquals(1.0, row.awakeRatio, 0.001)
    }

    @Test
    fun `flushing twice and sampling on doesn't count anything twice`() = runBlocking<Unit> {
        pc.awake(100.0)
        runFor(5.minutes)
        sampler.flush()
        sampler.flush()
        runFor(10.minutes)
        sampler.sample()
        assertEquals(90, rows().single().samples)
    }

    @Test
    fun `two samples in the same 10 seconds count once`() = runBlocking<Unit> {
        sampler.sample()
        clock.advance(9.seconds)
        sampler.sample()
        assertEquals(1, sampler.running()!!.samples)
        clock.advance(1.seconds)
        sampler.sample()
        assertEquals(2, sampler.running()!!.samples)
    }

    @Test
    fun `nothing is sampled or written while the clock isn't synced`() = runBlocking<Unit> {
        pi.set { copy(clockSynced = false) }
        runFor(20.minutes)
        sampler.flush()
        assertNull(sampler.running())
        pi.reading = null
        runFor(20.minutes)
        assertNull(sampler.running())
        assertEquals(emptyList(), rows())
    }

    @Test
    fun `a finished quarter waits for the clock to be right again`() = runBlocking<Unit> {
        runFor(15.minutes)
        pi.set { copy(clockSynced = false) }
        runFor(5.minutes)
        assertEquals(emptyList(), rows())
        pi.set { copy(clockSynced = true) }
        sampler.sample()
        assertEquals(quarter, rows().single().start)
    }

    @Test
    fun `readings from a stuck poller and readings no sensor gives are left out`() = runBlocking<Unit> {
        pc.awake(1e12, cpuTempC = 5_000.0)
        runFor(1.minutes)
        assertNull(sampler.running()!!.pcW)
        assertNull(sampler.running()!!.pcCpuC)

        sampler = newSampler()
        pc.asleep()
        pc.stale = true
        runFor(1.minutes)
        assertFalse(sampler.running()!!.pcKnown)
        assertNotNull(sampler.running()!!.piW)
    }

    @Test
    fun `quarters that can't be saved are kept, reported and saved later`() = runBlocking<Unit> {
        db.breakTable("metric_buckets")
        runFor(31.minutes)
        assertFalse(storage.ok)
        assertEquals(3, sampler.unwritten().size)

        db.repair("metric_buckets")
        runFor(1.minutes)
        assertTrue(storage.ok)
        assertEquals(listOf(90, 90), rows().map { it.samples })
        assertEquals(1, sampler.unwritten().size)
    }

    @Test
    fun `the purge keeps two years and never trusts an unsynced clock`() = runBlocking<Unit> {
        val now = clock.millis()
        fun bucket(at: Long) = MetricBucket(at, 90, null, Stat(6.0, 6.0), null, null, null, 0.0)
        val old = now - 740.days.inWholeMilliseconds
        repo.merge(bucket(old))
        repo.merge(bucket(now - 700.days.inWholeMilliseconds))

        pi.set { copy(clockSynced = false) }
        assertEquals(0, sampler.purge())
        pi.set { copy(clockSynced = true) }
        assertEquals(1, sampler.purge())
        assertEquals(now - 700.days.inWholeMilliseconds, rows().single().start)
    }

    @Test
    fun `one purge with a wrong clock can't wipe the history`() = runBlocking<Unit> {
        repeat(1_200) { repo.merge(MetricBucket(quarter + it * QUARTER_MS, 90, null, Stat(6.0, 6.0), null, null, null, 0.0)) }
        clock.advance(5_000.days)
        assertEquals(1_000, sampler.purge())
        assertEquals(200, rows().size)
    }
}
