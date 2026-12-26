package com.athena.server.repository

import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.sql.Connection
import java.time.Clock
import java.util.concurrent.ConcurrentHashMap

/** Every setting key in one place. Values are stored as text. */
object SettingKeys {
    const val SITE_NAME = "site.name"
    const val THEME = "site.theme"
    const val LOCKDOWN = "lockdown.on"
    /** How often it was turned on, by any process. */
    const val LOCKDOWN_TIMES = "lockdown.times"
    const val KILL_SWITCH = "killswitch.on"
    const val KILL_SWITCH_TIMES = "killswitch.times"
    const val PRICE_PER_KWH = "energy.price_per_kwh"
    const val SD_RATED_GB = "sd.rated_gb"
    const val SD_UNIT = "sd.unit"
    const val CRYPTO_KEM = "crypto.kem"
    const val CRYPTO_SIGNATURE = "crypto.signature"
    const val KEY_CHECK = "crypto.key_check"
}

/**
 * Key-value settings with a write-through cache, so hot reads (Lockdown is checked on every action) never touch the
 * SD card. Only this class writes the settings table, but `athena-admin` does so from its own process: [refresh] picks
 * that up.
 */
class SettingsRepository(private val db: Database, private val clock: Clock) {
    private val cache = ConcurrentHashMap<String, String>()

    /** Held while the table and the cache change together, so a refresh can't put an old value back. */
    private val changing = Mutex()
    @Volatile private var loaded = false

    suspend fun get(key: String): String? {
        ensureLoaded()
        return cache[key]
    }

    suspend fun getOr(key: String, default: String): String = get(key) ?: default

    suspend fun put(key: String, value: String) = putAll(mapOf(key to value))

    /** Writes several settings in one transaction. */
    suspend fun putAll(values: Map<String, String>) {
        if (values.isEmpty()) return
        // Not cancellable: a caller that goes away between the two steps would leave the cache with the old value.
        withContext(NonCancellable) {
            changing.withLock {
                db.tx { c -> values.forEach { (k, v) -> upsert(c, k, v) } }
                cache.putAll(values)
            }
        }
    }

    /** Writes [value] unless there is one already, also from another process, and returns what is stored now. */
    suspend fun putIfMissing(key: String, value: String): String = withContext(NonCancellable) {
        changing.withLock {
            val stored = db.tx { c ->
                c.update("INSERT INTO settings(key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO NOTHING", key, value, clock.millis())
                select(c, key)!!
            }
            stored.also { cache[key] = it }
        }
    }

    /** Reads [key] past the cache, which only knows this process's own writes. */
    suspend fun stored(key: String): String? = db.read { c -> select(c, key) }

    /** Writes [value] and raises the number stored as [counter], both or neither. Returns the value from before. */
    suspend fun putCounting(key: String, value: String, counter: String): String? = withContext(NonCancellable) {
        changing.withLock {
            val before = db.tx { c ->
                c.update(
                    "INSERT INTO settings(key, value, updated_at) VALUES (?, '1', ?) " +
                        "ON CONFLICT(key) DO UPDATE SET value = CAST(value AS INTEGER) + 1, updated_at = excluded.updated_at",
                    counter, clock.millis(),
                )
                select(c, key).also { upsert(c, key, value) }
            }
            before.also { cache[key] = value }
        }
    }

    /** Writes [value] only if the setting [unless] still is [asOf] in the database. False if another process changed it. */
    suspend fun putUnlessChanged(key: String, value: String, unless: String, asOf: String?): Boolean = withContext(NonCancellable) {
        changing.withLock {
            val written = db.tx { c ->
                c.update(
                    "INSERT INTO settings(key, value, updated_at) SELECT ?, ?, ? WHERE (SELECT value FROM settings WHERE key = ?) IS ? " +
                        "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
                    key, value, clock.millis(), unless, asOf,
                )
            } > 0
            if (written) cache[key] = value
            written
        }
    }

    /** Reads every setting from the database again, for changes made by another process. Settings are never deleted. */
    suspend fun refresh() = changing.withLock { load() }

    private fun select(c: Connection, key: String): String? = c.queryOne("SELECT value FROM settings WHERE key = ?", key) { it.getString(1) }

    private fun upsert(c: Connection, key: String, value: String) = c.update(
        "INSERT INTO settings(key, value, updated_at) VALUES (?, ?, ?) " +
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
        key, value, clock.millis(),
    )

    private suspend fun ensureLoaded() {
        if (!loaded) changing.withLock { if (!loaded) load() }
    }

    private suspend fun load() {
        cache.putAll(db.read { c -> c.query("SELECT key, value FROM settings") { it.getString("key") to it.getString("value") } })
        loaded = true
    }
}
