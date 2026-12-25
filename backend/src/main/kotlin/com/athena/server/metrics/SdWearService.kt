package com.athena.server.metrics

import com.athena.server.plugins.Errors
import com.athena.server.repository.Database
import com.athena.server.repository.SettingKeys
import com.athena.server.repository.SettingsRepository
import com.athena.server.repository.longOrNull
import com.athena.server.repository.queryOne
import com.athena.server.repository.update
import com.athena.server.services.PiMonitor
import com.athena.server.services.SdRaw
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import org.slf4j.LoggerFactory
import java.time.Clock
import kotlin.time.Duration.Companion.minutes

enum class EnduranceUnit(val gigabytes: Double) { GB(1.0), TB(1_000.0) }

/** The write endurance the card's maker promises, as the owner typed it. */
data class Endurance(val rated: Double, val unit: EnduranceUnit) {
    val bytes: Double get() = rated * unit.gigabytes * 1e9
}

data class SdStatus(
    /** Written since tracking started or was last reset. Null before the first reading. */
    val writtenBytes: Long?,
    /** Every byte ever counted, whatever was reset. */
    val lifetimeBytes: Long?,
    val endurance: Endurance,
    /** Share of the rated endurance, 0 to 100, or more on a card that outlived its rating. */
    val percentUsed: Double?,
    val leftBytes: Long?,
    /** At the average rate since tracking started. Null in the first days, and while the clock is wrong. */
    val daysLeft: Long?,
    /** Card errors since the Pi started. */
    val errors: Int?,
    val writable: Boolean?,
    /** Until when a reset can be undone (epoch ms), or null. */
    val undoUntil: Long?,
)

/**
 * How worn the SD card is. The kernel only counts writes since boot, so this adds them up across reboots: the same boot
 * id means the counter went on, a new one means it started again at 0.
 *
 * The total is kept in memory and saved a few times a day and at shutdown, because each save wears the card too. A
 * restart of Athena loses nothing (the counter is still there); a power cut loses at most the writes since the last save.
 */
class SdWearService(
    private val db: Database,
    private val settings: SettingsRepository,
    private val pi: PiMonitor,
    private val clock: Clock,
    private val storage: StorageHealth,
) {
    private data class Wear(
        val total: Long,
        /** [total] at the last reset. Wear is counted from here. */
        val base: Long,
        val lastSectors: Long,
        val bootId: String,
        val undoBase: Long? = null,
        val undoUntil: Long? = null,
    )

    /** Where the write rate is measured from. Belongs to one [base], so undoing a reset also brings its anchor back. */
    @Serializable
    private data class Anchor(val base: Long, val at: Long, val total: Long)

    private val lock = Mutex()
    private var loaded = false
    private var savedAt: Long? = null
    @Volatile private var wear: Wear? = null

    fun start(scope: CoroutineScope): Job = scope.launchLoop("The SD card wear counter", { 1.minutes }, ::observe)

    /** Takes in the latest reading. Saves it when the last save was hours ago. */
    internal suspend fun observe(): Unit = lock.withLock {
        val first = count() ?: return
        val last = savedAt
        if (first || last == null || clock.millis() - last !in 0 until SAVE_EVERY_MS) save()
        anchorIfNeeded()
    }

    /** Saves the total now. For shutdown: the counter restarts at 0 if the Pi reboots. */
    suspend fun flush(): Unit = lock.withLock {
        if (count() != null) save()
    }

    suspend fun status(): SdStatus {
        load()
        val sd = pi.current()?.sd
        val endurance = endurance()
        val w = wear
        val written = w?.let { maxOf(0, it.total - it.base) }
        return SdStatus(
            writtenBytes = written,
            lifetimeBytes = w?.total,
            endurance = endurance,
            percentUsed = written?.let { (it / endurance.bytes * 100).rounded(1) },
            leftBytes = written?.let { maxOf(0.0, endurance.bytes - it).toLong() },
            daysLeft = w?.let { daysLeft(it, endurance) },
            errors = sd?.errors,
            writable = sd?.writable,
            undoUntil = w?.undoUntil?.takeIf { undoable(w) },
        )
    }

    suspend fun endurance(): Endurance {
        val unit = EnduranceUnit.entries.firstOrNull { it.name == settings.get(SettingKeys.SD_UNIT) } ?: DEFAULT.unit
        val gigabytes = settings.get(SettingKeys.SD_RATED_GB)?.toDoubleOrNull()?.takeIf { it in RATED_GB }
            ?: return DEFAULT
        return Endurance((gigabytes / unit.gigabytes).rounded(4), unit)
    }

    suspend fun setEndurance(rated: Double, unit: EnduranceUnit): Endurance {
        val gigabytes = rated * unit.gigabytes
        if (gigabytes !in RATED_GB) throw Errors.badRequest("The rated endurance must be between 1 GB and 1000 TB.")
        settings.putAll(mapOf(SettingKeys.SD_RATED_GB to gigabytes.rounded(1).toString(), SettingKeys.SD_UNIT to unit.name))
        return endurance()
    }

    /** Starts counting from 0 for a new card. Can be undone for 5 minutes. */
    suspend fun reset(): Unit = lock.withLock {
        val w = current()
        // A second press would forget where the first one started from, and with it the way back.
        if (undoable(w)) throw Errors.conflict("Tracking was just reset. Undo that first, or wait a few minutes.", "already_reset")
        val now = clock.millis()
        // The anchor first: without its reset it is never looked at, while a reset without one loses the estimate.
        if (clockSynced()) putAnchor(Anchor(w.total, now, w.total), alsoKeep = w.base)
        write(w.copy(base = w.total, undoBase = w.base, undoUntil = now + UNDO_MS))
    }

    /** Takes the last reset back, within 5 minutes of it. */
    suspend fun undoReset(): Unit = lock.withLock {
        val w = current()
        val base = w.undoBase
        if (base == null || !undoable(w)) throw Errors.conflict("The reset can't be undone any more.", "undo_expired")
        write(w.copy(base = base, undoBase = null, undoUntil = null))
    }

    /** Adds the writes since the last reading. Null when there is no reading, true for the very first one. */
    private suspend fun count(): Boolean? {
        loadLocked()
        val raw = pi.current()?.sd?.takeIf { it.sectorsWritten >= 0 && it.bootId.isNotEmpty() } ?: return null
        val before = wear
        wear = before?.plus(raw) ?: Wear(total = 0, base = 0, lastSectors = raw.sectorsWritten, bootId = raw.bootId)
        return before == null
    }

    private fun Wear.plus(raw: SdRaw): Wear {
        val goesOn = raw.bootId == bootId && raw.sectorsWritten >= lastSectors
        val sectors = if (goesOn) raw.sectorsWritten - lastSectors else raw.sectorsWritten
        // The caps keep a nonsense reading from overflowing the total.
        val added = minOf(sectors, MAX_SECTORS) * SECTOR_BYTES
        return copy(total = minOf(total + added, Long.MAX_VALUE / 2), lastSectors = raw.sectorsWritten, bootId = raw.bootId)
    }

    private suspend fun current(): Wear {
        count()
        return wear ?: throw Errors.unavailable("The SD card can't be read right now.")
    }

    /** The 5 minutes are checked from both ends, so setting the clock back doesn't stretch them. */
    private fun undoable(w: Wear): Boolean = w.undoBase != null && (w.undoUntil ?: 0) - clock.millis() in 1..UNDO_MS

    private suspend fun load() {
        if (!loaded) lock.withLock { loadLocked() }
    }

    private suspend fun loadLocked() {
        if (loaded) return
        wear = db.read { c ->
            c.queryOne("SELECT * FROM sd_wear WHERE id = 1") { rs ->
                Wear(
                    total = rs.getLong("total_written_bytes"),
                    base = rs.getLong("base_bytes"),
                    lastSectors = rs.getLong("last_raw_sectors"),
                    bootId = rs.getString("last_boot_id"),
                    undoBase = rs.longOrNull("undo_base_bytes"),
                    undoUntil = rs.longOrNull("undo_until"),
                ) to rs.getLong("updated_at")
            }
        }?.let { (stored, at) ->
            savedAt = at
            stored
        }
        loaded = true
    }

    /** A failed save is only noted: the total is still in memory and the next round tries again. */
    private suspend fun save() {
        val w = wear ?: return
        try {
            write(w)
            storage.saved(WRITER)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            log.debug("Could not save the SD card wear: {}", e.javaClass.simpleName)
            storage.failed(WRITER)
        }
    }

    private suspend fun write(w: Wear) {
        val now = clock.millis()
        // The row and the copy in memory change together: if a cancelled request left them apart, the next save would
        // silently undo a reset.
        withContext(NonCancellable) {
            db.read { c ->
                c.update(
                    "INSERT OR REPLACE INTO sd_wear(id, total_written_bytes, base_bytes, last_raw_sectors, last_boot_id, " +
                        "undo_base_bytes, undo_until, updated_at) VALUES (1, ?, ?, ?, ?, ?, ?, ?)",
                    w.total, w.base, w.lastSectors, w.bootId, w.undoBase, w.undoUntil, now,
                )
            }
            wear = w
            savedAt = now
        }
    }

    private suspend fun daysLeft(w: Wear, endurance: Endurance): Long? {
        if (!clockSynced()) return null
        val anchor = anchors().lastOrNull { it.base == w.base } ?: return null
        val days = (clock.millis() - anchor.at) / DAY_MS
        val written = w.total - anchor.total
        if (days < MIN_DAYS || written <= 0) return null
        val left = maxOf(0.0, endurance.bytes - (w.total - w.base))
        return (left / (written / days)).toLong().coerceAtMost(MAX_DAYS_LEFT)
    }

    private suspend fun anchorIfNeeded() {
        val w = wear ?: return
        if (clockSynced() && anchors().none { it.base == w.base }) putAnchor(Anchor(w.base, clock.millis(), w.total), alsoKeep = w.undoBase)
    }

    private suspend fun putAnchor(anchor: Anchor, alsoKeep: Long?) {
        val kept = anchors().filter { it.base == alsoKeep && it.base != anchor.base }.takeLast(1)
        settings.put(ANCHORS_KEY, Json.encodeToString(kept + anchor))
    }

    private suspend fun anchors(): List<Anchor> = try {
        settings.get(ANCHORS_KEY)?.let { Json.decodeFromString<List<Anchor>>(it) }.orEmpty()
    } catch (e: SerializationException) {
        emptyList()
    }

    private fun clockSynced() = pi.current()?.clockSynced == true

    companion object {
        /** What the page starts with. The owner sets the real rating of the card. */
        val DEFAULT = Endurance(15.0, EnduranceUnit.TB)
        const val UNDO_MS = 5 * 60_000L

        private val log = LoggerFactory.getLogger(SdWearService::class.java)
        private const val WRITER = "sd wear"
        private const val ANCHORS_KEY = "sd.rate_anchors"
        private const val SECTOR_BYTES = 512L
        private const val MAX_SECTORS = Long.MAX_VALUE / 4 / SECTOR_BYTES
        private const val SAVE_EVERY_MS = 6 * 3_600_000L
        private const val DAY_MS = 86_400_000.0

        /** The first days after a new card are not typical (everything is copied onto it). */
        private const val MIN_DAYS = 3.0
        private const val MAX_DAYS_LEFT = 36_500L
        private val RATED_GB = 1.0..1_000_000.0
    }
}
