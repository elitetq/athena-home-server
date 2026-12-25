package com.athena.server.metrics

import com.athena.server.repository.Database
import com.athena.server.repository.doubleOrNull
import com.athena.server.repository.query
import com.athena.server.repository.queryOne
import com.athena.server.repository.update
import java.sql.ResultSet

const val QUARTER_MS = 15 * 60_000L
const val SAMPLE_MS = 10_000L

/** The average and the highest of the readings in one quarter hour. */
data class Stat(val avg: Double, val max: Double)

/** One quarter hour of history. A null [Stat] means there was no reading (unknown, never 0). */
data class MetricBucket(
    val start: Long,
    val samples: Int,
    val pcW: Stat?,
    val piW: Stat?,
    val piCpuC: Stat?,
    val pcCpuC: Stat?,
    val pcGpuC: Stat?,
    /** Share of the time the PC was awake, 0 to 1. See [pcKnown]. */
    val awakeRatio: Double,
) {
    /** False when the PC wasn't read at all. An asleep PC always has watts, so no watts and no awake time says so. */
    val pcKnown: Boolean get() = pcW != null || awakeRatio > 0

    /** How much of the quarter was really measured. Energy counts only this time, so an outage adds nothing. */
    val measuredMs: Long get() = minOf(QUARTER_MS, samples * SAMPLE_MS)

    /** PC temperatures are only read while it is awake. */
    val awakeMs: Double get() = measuredMs * awakeRatio

    /**
     * Joins two parts of the same quarter (before and after a restart), each weighted by its samples. How many samples
     * had each reading isn't stored, so a sensor that was missing for part of a quarter is weighted as if it wasn't.
     */
    fun merge(other: MetricBucket): MetricBucket {
        require(start == other.start) { "Not the same quarter hour" }
        val a = samples.toDouble()
        val b = other.samples.toDouble()
        val awakeA = a * awakeRatio
        val awakeB = b * other.awakeRatio
        return MetricBucket(
            start = start,
            samples = samples + other.samples,
            pcW = join(pcW, a, other.pcW, b),
            piW = join(piW, a, other.piW, b),
            piCpuC = join(piCpuC, a, other.piCpuC, b),
            pcCpuC = join(pcCpuC, awakeA, other.pcCpuC, awakeB),
            pcGpuC = join(pcGpuC, awakeA, other.pcGpuC, awakeB),
            awakeRatio = when {
                !pcKnown -> other.awakeRatio
                !other.pcKnown -> awakeRatio
                else -> ((awakeA + awakeB) / (a + b)).coerceIn(0.0, 1.0)
            },
        )
    }

    private fun join(x: Stat?, wx: Double, y: Stat?, wy: Double): Stat? = when {
        x == null -> y
        y == null -> x
        wx + wy <= 0 -> Stat((x.avg + y.avg) / 2, maxOf(x.max, y.max))
        else -> Stat((x.avg * wx + y.avg * wy) / (wx + wy), maxOf(x.max, y.max))
    }
}

/** The `metric_buckets` table: one row per quarter hour. */
class MetricsRepository(private val db: Database) {
    /** Adds [bucket] to the row already there for the same quarter, or creates it. */
    suspend fun merge(bucket: MetricBucket) {
        db.tx { c ->
            val stored = c.queryOne("SELECT * FROM metric_buckets WHERE bucket_start = ?", bucket.start, map = ::bucket)
            val b = stored?.merge(bucket) ?: bucket
            c.update(
                "INSERT OR REPLACE INTO metric_buckets(bucket_start, samples, pc_w_avg, pc_w_max, pi_w_avg, pi_w_max, pi_temp_avg, " +
                    "pi_temp_max, pc_cpu_temp_avg, pc_cpu_temp_max, pc_gpu_temp_avg, pc_gpu_temp_max, pc_awake_ratio) " +
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                b.start, b.samples, b.pcW?.avg, b.pcW?.max, b.piW?.avg, b.piW?.max, b.piCpuC?.avg, b.piCpuC?.max,
                b.pcCpuC?.avg, b.pcCpuC?.max, b.pcGpuC?.avg, b.pcGpuC?.max, b.awakeRatio,
            )
        }
    }

    /** At most [limit] rows that start in [from, to), oldest first. */
    suspend fun page(from: Long, to: Long, limit: Int): List<MetricBucket> = db.read { c ->
        c.query(
            "SELECT * FROM metric_buckets WHERE bucket_start >= ? AND bucket_start < ? ORDER BY bucket_start LIMIT ?",
            from, to, limit, map = ::bucket,
        )
    }

    /** The first and last quarter with data in [from, to), or null if there is none. */
    suspend fun span(from: Long, to: Long): LongRange? = db.read { c ->
        c.queryOne(
            "SELECT min(bucket_start) AS first, max(bucket_start) AS last, count(*) AS n FROM metric_buckets " +
                "WHERE bucket_start >= ? AND bucket_start < ?",
            from, to,
        ) { rs -> if (rs.getLong("n") == 0L) null else rs.getLong("first")..rs.getLong("last") }
    }

    /** Deletes the oldest rows that start before [cutoff], at most [limit] of them. Returns how many. */
    suspend fun deleteBefore(cutoff: Long, limit: Int): Int = db.read { c ->
        c.update(
            "DELETE FROM metric_buckets WHERE bucket_start IN " +
                "(SELECT bucket_start FROM metric_buckets WHERE bucket_start < ? ORDER BY bucket_start LIMIT ?)",
            cutoff, limit,
        )
    }

    private fun bucket(rs: ResultSet): MetricBucket {
        fun stat(name: String): Stat? {
            val avg = rs.doubleOrNull("${name}_avg") ?: return null
            return Stat(avg, rs.doubleOrNull("${name}_max") ?: avg)
        }
        return MetricBucket(
            start = rs.getLong("bucket_start"),
            samples = rs.getInt("samples"),
            pcW = stat("pc_w"),
            piW = stat("pi_w"),
            piCpuC = stat("pi_temp"),
            pcCpuC = stat("pc_cpu_temp"),
            pcGpuC = stat("pc_gpu_temp"),
            awakeRatio = rs.getDouble("pc_awake_ratio"),
        )
    }
}
