package com.athena.server.metrics

import com.athena.server.plugins.Errors
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.builtins.nullable
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import java.time.Clock
import java.time.Instant
import java.time.LocalDate
import java.time.LocalTime
import java.time.ZoneId
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.time.temporal.ChronoUnit
import kotlin.math.abs
import kotlin.math.sqrt

/** A checked range of history, [from] up to but not including [to], on quarter-hour marks. */
class HistoryRange private constructor(val from: Long, val to: Long) {
    companion object {
        /** Two years with a leap day, and one day more. */
        private const val MAX_MS = 732 * 86_400_000L

        /** The year 2100. Keeps the sums below far from overflowing. */
        private const val LATEST = 4_102_444_800_000L

        /** Throws 400 unless this is a range of at most two years and a day. Widened to whole quarter hours. */
        fun of(from: Long, to: Long): HistoryRange {
            if (from !in 0..LATEST || to !in 0..LATEST) throw Errors.badRequest("from and to must be times in milliseconds.")
            if (from >= to) throw Errors.badRequest("from must be before to.")
            if (to - from > MAX_MS) throw Errors.badRequest("The range can be at most two years.")
            return HistoryRange(from - from % QUARTER_MS, (to + QUARTER_MS - 1) / QUARTER_MS * QUARTER_MS)
        }
    }
}

/** One column of readings. NaN is a missing reading and is sent as null. */
@Serializable(with = ReadingsSerializer::class)
class Readings(val values: FloatArray)

internal object ReadingsSerializer : KSerializer<Readings> {
    private val list = ListSerializer(Float.serializer().nullable)
    override val descriptor: SerialDescriptor = list.descriptor

    override fun serialize(encoder: Encoder, value: Readings) {
        // A view, so two years of readings aren't copied into boxed numbers first.
        val view = object : AbstractList<Float?>() {
            override val size get() = value.values.size
            override fun get(index: Int): Float? = value.values[index].takeUnless { it.isNaN() }
        }
        list.serialize(encoder, view)
    }

    override fun deserialize(decoder: Decoder): Readings =
        Readings(list.deserialize(decoder).map { it ?: Float.NaN }.toFloatArray())
}

/**
 * Quarter-hour readings in columns. Element i covers `start + i * stepMs`. The columns run from the first to the last
 * quarter of the range that has data, so an empty stretch at either end is left out.
 */
@Serializable
data class HistorySeries(
    val start: Long,
    val stepMs: Long,
    val pcW: Readings,
    val piW: Readings,
    /** Share of the quarter the PC was awake, 0 to 1. */
    val pcAwake: Readings,
    val pcCpuC: Readings,
    val pcGpuC: Readings,
    val piCpuC: Readings,
)

@Serializable
data class DeviceEnergy(
    val kwh: Double,
    val cost: Double,
    val averageW: Double?,
    val peakW: Double?,
    val peakAt: Long?,
    /** Hours this was really measured. Less than the range means readings are missing. */
    val hours: Double,
)

@Serializable
data class Temperature(val averageC: Double, val peakC: Double, val peakAt: Long)

@Serializable
data class PreviousPeriod(val from: Long, val to: Long, val pcKwh: Double, val piKwh: Double, val kwh: Double, val changePercent: Double)

@Serializable
data class UnusualDay(
    val date: String,
    val start: Long,
    /** 23 or 25 on the days the clocks change. */
    val hours: Double,
    val kwh: Double,
    val cost: Double,
    /** The average of the 30 days before. */
    val usualKwh: Double,
)

@Serializable
data class HistorySummary(
    val from: Long,
    val to: Long,
    val timezone: String,
    val pricePerKwh: Double,
    val pc: DeviceEnergy,
    val pi: DeviceEnergy,
    /** Both together. Its peak is the highest quarter-hour average: the devices' own peaks may not coincide. */
    val total: DeviceEnergy,
    /** Null when the PC was never read. */
    val pcAwakeHours: Double?,
    val pcCpu: Temperature?,
    val pcGpu: Temperature?,
    val piCpu: Temperature?,
    /** The equally long period before. Null when it has too little data to compare with. */
    val previous: PreviousPeriod?,
    /** Days that used far more energy than the 30 days before them. */
    val unusualDays: List<UnusualDay>,
)

/**
 * The stored history and its analysis. Two years are 70,000 rows, read on the one database thread, so rows are read in
 * pages and only one page at a time: a sign-in never waits behind a whole export. At most a few requests run at once.
 */
class HistoryService(
    private val repo: MetricsRepository,
    private val sampler: MetricsSampler,
    private val settings: SettingsService,
    private val clock: Clock,
    private val zone: ZoneId,
) {
    private val pages = Semaphore(1)
    private val requests = Semaphore(MAX_REQUESTS)
    private val exports = Semaphore(MAX_EXPORTS)

    /** Runs a history request, or answers 503 when several are already running. */
    suspend fun <T> limited(block: suspend () -> T): T = limited(requests, block)

    /** The same for exports, which take as long as the client takes to read them. */
    suspend fun <T> limitedExport(block: suspend () -> T): T = limited(exports, block)

    suspend fun series(range: HistoryRange): HistorySeries {
        val unwritten = sampler.unwritten().filter { it.start >= range.from && it.start < range.to }
        val stored = repo.span(range.from, range.to)
        val first = listOfNotNull(stored?.first, unwritten.minOfOrNull { it.start }).minOrNull()
        val last = listOfNotNull(stored?.last, unwritten.maxOfOrNull { it.start }).maxOrNull()
        val size = if (first == null || last == null) 0 else ((last - first) / QUARTER_MS).toInt() + 1
        val start = first ?: range.from
        val columns = Array(6) { FloatArray(size) { Float.NaN } }
        if (size > 0) {
            buckets(start, start + size * QUARTER_MS).collect { page ->
                for (b in page) {
                    val i = ((b.start - start) / QUARTER_MS).toInt()
                    columns[0].put(i, b.pcW?.avg, 10)
                    columns[1].put(i, b.piW?.avg, 10)
                    columns[2].put(i, b.awakeRatio.takeIf { _ -> b.pcKnown }, 100)
                    columns[3].put(i, b.pcCpuC?.avg, 10)
                    columns[4].put(i, b.pcGpuC?.avg, 10)
                    columns[5].put(i, b.piCpuC?.avg, 10)
                }
            }
        }
        val (pcW, piW, awake, pcCpu, pcGpu) = columns.map(::Readings)
        return HistorySeries(start, QUARTER_MS, pcW, piW, awake, pcCpu, pcGpu, Readings(columns[5]))
    }

    suspend fun summary(range: HistoryRange): HistorySummary {
        val price = settings.current().pricePerKwh
        // A range that is still running is compared with the same part of the period before.
        val end = minOf(range.to, clock.millis())
        val previousRange = previous(range, end)
        val days = if (end <= range.from) emptyList() else daysAround(range.from, end)

        val now = Totals()
        val before = Totals()
        var day = 0
        val first = minOf(previousRange.first, days.firstOrNull()?.start ?: range.from)
        val last = maxOf(range.to, days.lastOrNull()?.end ?: range.to)
        buckets(first, last).collect { page ->
            for (b in page) {
                if (b.start >= range.from && b.start < range.to) now.add(b)
                if (b.start in previousRange) before.add(b)
                while (day < days.size && b.start >= days[day].end) day++
                days.getOrNull(day)?.takeIf { b.start >= it.start }?.totals?.add(b)
            }
        }
        return HistorySummary(
            from = range.from,
            to = range.to,
            timezone = zone.id,
            pricePerKwh = price,
            pc = now.pc.energy(price),
            pi = now.pi.energy(price),
            total = now.both.energy(price),
            pcAwakeHours = (now.awakeMs / HOUR_MS).takeIf { now.pcKnown }?.rounded(2),
            pcCpu = now.pcCpu.temperature(),
            pcGpu = now.pcGpu.temperature(),
            piCpu = now.piCpu.temperature(),
            previous = compare(previousRange, now, before),
            unusualDays = unusual(days, range.from, price),
        )
    }

    /** Energy of both devices since midnight, for "Today so far" on the dashboard. Null when nothing was measured. */
    suspend fun todayKwh(): Double? {
        val now = clock.millis()
        val today = Totals()
        buckets(startOf(localDate(now)), now + 1).collect { page -> page.forEach(today::add) }
        return today.both.kwh.takeIf { today.both.ms > 0 }?.rounded(3)
    }

    /**
     * The history as CSV, in pieces. Every cell is a number or a time made here, and text goes through [csvText], so
     * nothing in the file can run as a formula when it is opened in a spreadsheet.
     */
    fun csv(range: HistoryRange): Flow<String> = flow {
        emit(CSV_HEADER.joinToString(",", postfix = "\r\n", transform = ::csvText))
        buckets(range.from, range.to).map { page -> page.joinToString("", transform = ::csvRow) }.collect(::emit)
    }

    /** Pages of quarters in [from, to), oldest first, with the ones that are only in memory merged in. */
    private fun buckets(from: Long, to: Long): Flow<List<MetricBucket>> = flow {
        // Read before the rows: if a quarter is saved in between, it is merged with itself, which changes no average.
        val waiting = ArrayDeque(
            sampler.unwritten().filter { it.start >= from && it.start < to }
                .groupBy { it.start }.toSortedMap().values.map { it.reduce(MetricBucket::merge) },
        )
        var at = from
        while (true) {
            val rows = pages.withPermit { repo.page(at, to, PAGE) }
            val out = ArrayList<MetricBucket>(rows.size + 1)
            for (row in rows) {
                while (waiting.isNotEmpty() && waiting.first().start < row.start) out += waiting.removeFirst()
                out += if (waiting.isNotEmpty() && waiting.first().start == row.start) row.merge(waiting.removeFirst()) else row
            }
            val more = rows.size == PAGE
            if (!more) out += waiting
            if (out.isNotEmpty()) emit(out)
            if (!more) return@flow
            at = rows.last().start + 1
        }
    }

    /** The period before [range], cut to match [end] when the range is still running. */
    private fun previous(range: HistoryRange, end: Long): LongRange {
        val from = Instant.ofEpochMilli(range.from).atZone(zone)
        val to = Instant.ofEpochMilli(range.to).atZone(zone)
        val wholeDays = from.toLocalDate().atStartOfDay(zone) == from && to.toLocalDate().atStartOfDay(zone) == to
        val start = if (wholeDays) {
            // Whole days move by days, not hours, so the day the clocks change is compared with a whole day too.
            val days = ChronoUnit.DAYS.between(from.toLocalDate(), to.toLocalDate())
            from.toLocalDate().minusDays(days).atStartOfDay(zone).toInstant().toEpochMilli()
        } else {
            range.from - (range.to - range.from)
        }
        val stop = if (end >= range.to) range.from else minOf(range.from, start + maxOf(0, end - range.from))
        return start until stop
    }

    private fun compare(range: LongRange, now: Totals, before: Totals): PreviousPeriod? {
        val was = before.both.kwh
        if (was <= 0 || before.both.ms < now.both.ms * MIN_COVERAGE) return null
        return PreviousPeriod(
            from = range.first,
            to = range.last + 1,
            pcKwh = before.pc.kwh.rounded(4),
            piKwh = before.pi.kwh.rounded(4),
            kwh = was.rounded(4),
            changePercent = ((now.both.kwh - was) / was * 100).rounded(1),
        )
    }

    private class Day(val date: LocalDate, val start: Long, val end: Long) {
        val totals = Totals()
    }

    /** Every local day that touches [from, end), and the 30 days before the first one. */
    private fun daysAround(from: Long, end: Long): List<Day> {
        val last = localDate(end - 1)
        return generateSequence(localDate(from).minusDays(BASELINE_DAYS.toLong())) { it.plusDays(1) }
            .takeWhile { it <= last }
            .map { Day(it, startOf(it), startOf(it.plusDays(1))) }
            .toList()
    }

    /**
     * Days over two standard deviations above the 30 days before them. A day needs a week of earlier days that were
     * mostly measured, and must stand out by [MIN_EXCESS_KWH] too: when every day is nearly the same, two deviations
     * are next to nothing.
     */
    private fun unusual(days: List<Day>, from: Long, price: Double): List<UnusualDay> = days.indices.mapNotNull { i ->
        val day = days[i]
        if (i < BASELINE_DAYS || day.end <= from) return@mapNotNull null
        val usual = days.subList(i - BASELINE_DAYS, i)
            .filter { it.totals.both.ms >= (it.end - it.start) / 2 }
            .map { it.totals.both.kwh }
        if (usual.size < MIN_BASELINE_DAYS) return@mapNotNull null
        val mean = usual.average()
        val deviation = sqrt(usual.sumOf { (it - mean) * (it - mean) } / (usual.size - 1))
        val kwh = day.totals.both.kwh
        if (kwh - mean <= maxOf(2 * deviation, MIN_EXCESS_KWH)) return@mapNotNull null
        UnusualDay(
            date = day.date.toString(),
            start = day.start,
            hours = (day.end - day.start) / HOUR_MS,
            kwh = kwh.rounded(4),
            cost = (kwh * price).rounded(4),
            usualKwh = mean.rounded(4),
        )
    }

    private fun localDate(ms: Long): LocalDate = Instant.ofEpochMilli(ms).atZone(zone).toLocalDate()
    private fun startOf(day: LocalDate): Long = day.atStartOfDay(zone).toInstant().toEpochMilli()

    private suspend fun <T> limited(permits: Semaphore, block: suspend () -> T): T {
        if (!permits.tryAcquire()) throw Errors.busy()
        try {
            return block()
        } finally {
            permits.release()
        }
    }

    private fun FloatArray.put(i: Int, value: Double?, scale: Int) {
        if (value != null) this[i] = Math.round(value * scale) / scale.toFloat()
    }

    private fun csvRow(b: MetricBucket): String {
        val at = Instant.ofEpochMilli(b.start)
        val cells = listOf(
            csvText(LOCAL_TIME.format(at.atZone(zone))),
            csvText(UTC_TIME.format(at.atZone(ZoneOffset.UTC))),
            csvNumber(b.measuredMs / 60_000.0),
            csvNumber(b.pcW?.avg), csvNumber(b.pcW?.max),
            csvNumber(b.piW?.avg), csvNumber(b.piW?.max),
            csvNumber(b.awakeRatio.takeIf { b.pcKnown }?.times(100)),
            csvNumber(b.pcCpuC?.avg), csvNumber(b.pcCpuC?.max),
            csvNumber(b.pcGpuC?.avg), csvNumber(b.pcGpuC?.max),
            csvNumber(b.piCpuC?.avg), csvNumber(b.piCpuC?.max),
        )
        return cells.joinToString(",", postfix = "\r\n")
    }

    /** Energy of one device or of both: the average draw of each quarter times the time it was measured. */
    private class Energy {
        var kwh = 0.0
        var ms = 0L
        private var peak = -1.0
        private var peakAt = 0L

        fun add(b: MetricBucket, watts: Double?, max: Double?) {
            if (watts == null) return
            kwh += watts * b.measuredMs / HOUR_MS / 1000
            ms += b.measuredMs
            if (max != null && max > peak) {
                peak = max
                peakAt = b.start
            }
        }

        fun energy(price: Double) = DeviceEnergy(
            kwh = kwh.rounded(4),
            cost = (kwh * price).rounded(4),
            averageW = if (ms == 0L) null else (kwh * 1000 / (ms / HOUR_MS)).rounded(1),
            peakW = peak.takeIf { ms > 0 }?.rounded(1),
            peakAt = peakAt.takeIf { ms > 0 },
            hours = (ms / HOUR_MS).rounded(2),
        )
    }

    private class Heat {
        private var sum = 0.0
        private var weight = 0.0
        private var peak = 0.0
        private var peakAt = 0L

        fun add(b: MetricBucket, stat: Stat?, ms: Double) {
            if (stat == null || ms <= 0) return
            if (weight == 0.0 || stat.max > peak) {
                peak = stat.max
                peakAt = b.start
            }
            sum += stat.avg * ms
            weight += ms
        }

        fun temperature() = if (weight == 0.0) null else Temperature((sum / weight).rounded(1), peak.rounded(1), peakAt)
    }

    private class Totals {
        val pc = Energy()
        val pi = Energy()
        val both = Energy()
        val pcCpu = Heat()
        val pcGpu = Heat()
        val piCpu = Heat()
        var awakeMs = 0.0
        var pcKnown = false

        fun add(b: MetricBucket) {
            pc.add(b, b.pcW?.avg, b.pcW?.max)
            pi.add(b, b.piW?.avg, b.piW?.max)
            val sum = if (b.pcW == null && b.piW == null) null else (b.pcW?.avg ?: 0.0) + (b.piW?.avg ?: 0.0)
            both.add(b, sum, sum)
            pcCpu.add(b, b.pcCpuC, b.awakeMs)
            pcGpu.add(b, b.pcGpuC, b.awakeMs)
            piCpu.add(b, b.piCpuC, b.measuredMs.toDouble())
            awakeMs += b.awakeMs
            pcKnown = pcKnown || b.pcKnown
        }
    }

    internal companion object {
        const val PAGE = 2_000
        const val MAX_REQUESTS = 4
        const val MAX_EXPORTS = 2
        const val HOUR_MS = 3_600_000.0
        const val BASELINE_DAYS = 30
        const val MIN_BASELINE_DAYS = 7
        const val MIN_EXCESS_KWH = 0.1

        /** The period before must have been measured for at least this share of the time, or the change means nothing. */
        const val MIN_COVERAGE = 0.8

        private val LOCAL_TIME = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm")
        private val UTC_TIME = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm'Z'")

        private val CSV_HEADER = listOf(
            "Start (local)", "Start (UTC)", "Minutes measured", "PC average W", "PC peak W", "Pi average W", "Pi peak W",
            "PC awake %", "PC CPU average C", "PC CPU peak C", "PC GPU average C", "PC GPU peak C", "Pi CPU average C", "Pi CPU peak C",
        )

        /** Quotes [text] when needed, and puts a `'` before anything a spreadsheet would run as a formula. */
        fun csvText(text: String): String {
            val safe = if (text.trimStart().firstOrNull() in FORMULA_STARTS || text.firstOrNull() in FORMULA_STARTS) "'$text" else text
            return if (safe.any { it in "\",\r\n" }) "\"${safe.replace("\"", "\"\"")}\"" else safe
        }

        private val FORMULA_STARTS = setOf('=', '+', '-', '@', '\t', '\r', '\n', '|', '\uFF1D', '\uFF0B', '\uFF0D', '\uFF20')

        /** Empty for a missing reading. Never in exponent form, and a plain negative number is not a formula. */
        fun csvNumber(value: Double?): String = when {
            value == null || !value.isFinite() -> ""
            else -> value.rounded(2).let { if (it == 0.0) "0" else it.toBigDecimal().stripTrailingZeros().toPlainString() }
        }
    }
}

internal fun Double.rounded(digits: Int): Double {
    val scale = POWERS[digits]
    return if (abs(this) < 1e12) Math.round(this * scale) / scale else this
}

private val POWERS = doubleArrayOf(1.0, 10.0, 100.0, 1_000.0, 10_000.0)
