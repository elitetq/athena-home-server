package com.athena.server.metrics

import com.athena.server.plugins.ApiException
import com.athena.server.plugins.ApiJson
import com.athena.server.repository.Database
import com.athena.server.repository.SettingsRepository
import com.athena.server.testing.MutableClock
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.runBlocking
import java.time.LocalDate
import java.time.LocalDateTime
import java.time.ZoneId
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

class HistoryServiceTest {
    private val zone = ZoneId.of("America/Edmonton")
    private val clock = MutableClock()
    private val db = Database.inMemory()
    private val repo = MetricsRepository(db)
    private val pc = FakePc(clock)
    private val pi = FakePi(clock)
    private val sampler = MetricsSampler(repo, pc, pi, clock, StorageHealth())
    private val settings = SettingsService(SettingsRepository(db, clock))
    private val history = HistoryService(repo, sampler, settings, clock, zone)

    @AfterTest
    fun close() = db.close()

    private fun day(text: String): Long = LocalDate.parse(text).atStartOfDay(zone).toInstant().toEpochMilli()
    private fun time(text: String): Long = LocalDateTime.parse(text).atZone(zone).toInstant().toEpochMilli()

    /** Fills [from, to) with full quarters. */
    private suspend fun fill(from: Long, to: Long, pcW: Double? = null, piW: Double? = 6.0, awake: Double = if (pcW == null) 0.0 else 1.0) {
        for (at in from until to step QUARTER_MS) {
            repo.merge(MetricBucket(at, 90, pcW?.let { Stat(it, it) }, piW?.let { Stat(it, it) }, Stat(50.0, 55.0), null, null, awake))
        }
    }

    private fun range(from: Long, to: Long) = HistoryRange.of(from, to)

    @Test
    fun `columns hold null for missing readings and end where the data ends`() = runBlocking<Unit> {
        val start = day("2026-12-01")
        fill(start, start + QUARTER_MS, pcW = 142.34)
        fill(start + 2 * QUARTER_MS, start + 3 * QUARTER_MS, piW = null)
        val series = history.series(range(start - 24.hours.inWholeMilliseconds, start + 24.hours.inWholeMilliseconds))
        assertEquals(start, series.start)
        val json = ApiJson.encodeToString(HistorySeries.serializer(), series)
        assertContains(json, "\"stepMs\":900000,\"pcW\":[142.3,null,null],\"piW\":[6.0,null,null],\"pcAwake\":[1.0,null,null],\"pcCpuC\":[null,null,null]")
        assertContains(json, "\"piCpuC\":[50.0,null,50.0]")
    }

    @Test
    fun `an empty range gives empty columns`() = runBlocking<Unit> {
        val series = history.series(range(1_000_000_000_000, 1_000_100_000_000))
        assertEquals(0, series.pcW.values.size)
        assertEquals(0, history.summary(range(1_000_000_000_000, 1_000_100_000_000)).total.kwh.toInt())
    }

    @Test
    fun `the running quarter is joined with what was saved before a restart`() = runBlocking<Unit> {
        val start = day("2026-12-01")
        repo.merge(MetricBucket(start, 30, Stat(100.0, 100.0), null, null, null, null, 1.0))
        clock.set(start + 5.minutes.inWholeMilliseconds)
        pc.awake(400.0)
        repeat(60) {
            sampler.sample()
            clock.advance(10.seconds)
        }
        val series = history.series(range(start, start + QUARTER_MS))
        assertEquals(listOf(300f), series.pcW.values.toList())
        assertEquals(0.075, history.summary(range(start, start + QUARTER_MS)).pc.kwh, 0.0001)
    }

    @Test
    fun `every row comes back when there are more than one page of them`() = runBlocking<Unit> {
        val start = day("2026-11-01")
        val n = HistoryService.PAGE * 2 + 7
        fill(start, start + n * QUARTER_MS)
        val series = history.series(range(start, start + n * QUARTER_MS))
        assertEquals(n, series.piW.values.size)
        assertTrue(series.piW.values.none { it.isNaN() })
        assertEquals(n + 1, history.csv(range(start, start + n * QUARTER_MS)).toList().joinToString("").trimEnd().lines().size)
    }

    @Test
    fun `the summary adds up energy, cost, peaks and awake time`() = runBlocking<Unit> {
        val start = day("2026-12-01")
        clock.set(day("2026-12-20"))
        settings.update(null, null, 0.2)
        fill(start, start + 2.hours.inWholeMilliseconds, pcW = 300.0, piW = 10.0)
        fill(start + 2.hours.inWholeMilliseconds, start + 4.hours.inWholeMilliseconds, pcW = 0.0, piW = 10.0, awake = 0.0)
        val at = start + 4.hours.inWholeMilliseconds
        repo.merge(MetricBucket(at, 90, null, Stat(10.0, 12.0), Stat(60.0, 81.0), Stat(70.0, 90.0), null, 1.0))
        val s = history.summary(range(start, day("2026-12-02")))
        assertEquals(0.6, s.pc.kwh, 0.0001)
        assertEquals(0.12, s.pc.cost, 0.0001)
        assertEquals(150.0, s.pc.averageW)
        assertEquals(300.0, s.pc.peakW)
        assertEquals(start, s.pc.peakAt)
        assertEquals(4.0, s.pc.hours, "the hour with unknown watts isn't measured")
        assertEquals(0.0425, s.pi.kwh, 0.0001)
        assertEquals(12.0, s.pi.peakW)
        assertEquals(0.6425, s.total.kwh, 0.0001)
        assertEquals(310.0, s.total.peakW)
        assertEquals(2.25, s.pcAwakeHours)
        assertEquals(Temperature(70.0, 90.0, at), s.pcCpu)
        assertEquals(81.0, s.piCpu!!.peakC)
        assertNull(s.pcGpu)
        assertNull(s.previous)
    }

    @Test
    fun `the change compares with an equal, well measured period before`() = runBlocking<Unit> {
        clock.set(day("2026-12-20"))
        fill(day("2026-12-03"), day("2026-12-05"), piW = 10.0)
        fill(day("2026-12-05"), day("2026-12-07"), piW = 15.0)
        val s = history.summary(range(day("2026-12-05"), day("2026-12-07")))
        assertEquals(50.0, s.previous!!.changePercent)
        assertEquals(day("2026-12-03"), s.previous.from)
        assertEquals(day("2026-12-05"), s.previous.to)
        assertNull(history.summary(range(day("2026-12-04"), day("2026-12-07"))).previous, "only one of the 3 days before was measured")
    }

    @Test
    fun `a day that isn't over is compared with the same part of the day before`() = runBlocking<Unit> {
        clock.set(time("2026-12-05T06:00"))
        fill(day("2026-12-04"), day("2026-12-05"), piW = 10.0)
        fill(day("2026-12-05"), clock.millis(), piW = 10.0)
        val s = history.summary(range(day("2026-12-05"), day("2026-12-06")))
        assertEquals(0.0, s.previous!!.changePercent)
        assertEquals(time("2026-12-04T06:00"), s.previous.to)
    }

    @Test
    fun `the days the clocks change have 23 and 25 hours`() = runBlocking<Unit> {
        // 2025, because it can't change any more: Alberta stopped changing its clocks during 2026, and an older JDK
        // doesn't know that yet. 9 March: 2:00 becomes 3:00. 2 November: 2:00 becomes 1:00.
        for ((date, next, hours) in listOf(Triple("2025-03-09", "2025-03-10", 23), Triple("2025-11-02", "2025-11-03", 25))) {
            val start = day(date)
            assertEquals(hours.hours.inWholeMilliseconds, day(next) - start)
            clock.set(day(next) + 3.hours.inWholeMilliseconds)
            fill(LocalDate.parse(date).minusDays(30).atStartOfDay(zone).toInstant().toEpochMilli(), start, piW = 10.0)
            fill(start, day(next), piW = 100.0)

            val s = history.summary(range(start, day(next)))
            assertEquals(hours / 10.0, s.total.kwh, 0.0001)
            val unusual = s.unusualDays.single()
            assertEquals(date, unusual.date)
            assertEquals(hours.toDouble(), unusual.hours)
            assertEquals(hours / 10.0, unusual.kwh, 0.0001)
            assertEquals(0.24, unusual.usualKwh, 0.0001)
            // The day before had 24 hours, and all of it is compared.
            assertEquals(0.24, s.previous!!.kwh, 0.0001)
        }
    }

    @Test
    fun `an unusual day needs enough days before it and a real difference`() = runBlocking<Unit> {
        clock.set(day("2026-12-20"))
        fill(day("2026-12-01"), day("2026-12-07"), piW = 10.0)
        fill(day("2026-12-07"), day("2026-12-08"), piW = 100.0) // only 6 days before it
        fill(day("2026-12-08"), day("2026-12-12"), piW = 10.0)
        fill(day("2026-12-12"), day("2026-12-13"), piW = 11.0)
        val s = history.summary(range(day("2026-12-01"), day("2026-12-13")))
        assertEquals(emptyList(), s.unusualDays)

        // The same small rise stands out once the days before are all alike, but not by enough to mention.
        val steady = history.summary(range(day("2026-12-12"), day("2026-12-13")))
        assertEquals(emptyList(), steady.unusualDays)
    }

    @Test
    fun `days that were mostly not measured don't count as usual`() = runBlocking<Unit> {
        clock.set(day("2026-12-20"))
        for (d in 1..9) fill(day("2026-12-0$d"), day("2026-12-0$d") + 1.hours.inWholeMilliseconds, piW = 10.0)
        fill(day("2026-12-10"), day("2026-12-11"), piW = 100.0)
        assertEquals(emptyList(), history.summary(range(day("2026-12-10"), day("2026-12-11"))).unusualDays)
    }

    @Test
    fun `csv tells the repeated hour apart and leaves missing cells empty`() = runBlocking<Unit> {
        val first = time("2025-11-02T01:00") // the first of the two
        fill(first, first + QUARTER_MS, pcW = 1234.5)
        fill(first + 4 * QUARTER_MS, first + 5 * QUARTER_MS)
        val lines = history.csv(range(first, first + 5 * QUARTER_MS)).toList().joinToString("").trimEnd().split("\r\n")
        assertEquals("2025-11-02 01:00,2025-11-02T07:00Z,15,1234.5,1234.5,6,6,100,,,,,50,55", lines[1])
        assertEquals("2025-11-02 01:00,2025-11-02T08:00Z,15,,,6,6,,,,,,50,55", lines[2])
        assertEquals(lines[0].split(',').size, lines[1].split(',').size)
    }

    @Test
    fun `csv text can't become a formula`() {
        assertEquals("plain", HistoryService.csvText("plain"))
        for (bad in listOf("=1+1", "+1", "-1", "@SUM(A1)", "\t=1", "  =1", "|calc", "\uFF1D1")) {
            assertEquals('\'', HistoryService.csvText(bad).trimStart('"').first(), bad)
        }
        assertEquals("\"'=HYPERLINK(\"\"http://x\"\",\"\"y\"\")\"", HistoryService.csvText("=HYPERLINK(\"http://x\",\"y\")"))
        assertEquals("\"a\nb\"", HistoryService.csvText("a\nb"))
        assertEquals("", HistoryService.csvNumber(Double.NaN))
        assertEquals("-3.5", HistoryService.csvNumber(-3.5))
        assertEquals("12000000", HistoryService.csvNumber(1.2e7))
    }

    @Test
    fun `ranges are bounded and widened to whole quarters`() {
        val r = HistoryRange.of(QUARTER_MS + 1, 2 * QUARTER_MS + 1)
        assertEquals(QUARTER_MS, r.from)
        assertEquals(3 * QUARTER_MS, r.to)
        HistoryRange.of(0, 731 * 86_400_000L)
        for ((from, to) in listOf(5L to 5L, 6L to 5L, -1L to 5L, 0L to 733 * 86_400_000L, 0L to Long.MAX_VALUE, Long.MIN_VALUE to Long.MAX_VALUE)) {
            assertEquals(400, assertFailsWith<ApiException> { HistoryRange.of(from, to) }.status.value)
        }
    }

    @Test
    fun `too many requests at once are turned away`() = runBlocking<Unit> {
        suspend fun nest(depth: Int): Unit = history.limited { if (depth > 1) nest(depth - 1) }
        nest(HistoryService.MAX_REQUESTS)
        assertEquals(503, assertFailsWith<ApiException> { nest(HistoryService.MAX_REQUESTS + 1) }.status.value)
        nest(HistoryService.MAX_REQUESTS) // every permit came back
    }

    @Test
    fun `today so far starts at local midnight`() = runBlocking<Unit> {
        clock.set(time("2026-12-05T02:00"))
        assertNull(history.todayKwh())
        fill(time("2026-12-04T20:00"), time("2026-12-05T02:00"), piW = 10.0)
        assertEquals(0.02, history.todayKwh())
    }

    @Test
    fun `history works on a day with no data at all before it`() = runBlocking<Unit> {
        clock.set(time("2026-12-05T12:07"))
        pc.awake(100.0)
        sampler.sample()
        val s = history.summary(range(day("2026-12-05"), day("2026-12-06")))
        assertNotNull(s.pc.peakAt)
        assertEquals(100.0, s.pc.averageW)
    }
}
