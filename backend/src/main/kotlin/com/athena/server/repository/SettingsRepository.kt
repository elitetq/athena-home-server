package com.athena.server.repository

import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.time.Clock
import java.util.concurrent.ConcurrentHashMap

/** Every setting key in one place. Values are stored as text. */
object SettingKeys {
    const val SITE_NAME = "site.name"
    const val THEME = "site.theme"
    const val LOCKDOWN = "lockdown.on"
    const val KILL_SWITCH = "killswitch.on"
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
        val now = clock.millis()
        // Not cancellable: a caller that goes away between the two steps would leave the cache with the old value.
        withContext(NonCancellable) {
            changing.withLock {
                db.tx { c ->
                    values.forEach { (k, v) ->
                        c.update(
                            "INSERT INTO settings(key, value, updated_at) VALUES (?, ?, ?) " +
                                "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
                            k, v, now,
                        )
                    }
                }
                cache.putAll(values)
            }
        }
    }

    /** Writes [value] unless there is one already, also from another process, and returns what is stored now. */
    suspend fun putIfMissing(key: String, value: String): String = withContext(NonCancellable) {
        changing.withLock {
            val stored = db.tx { c ->
                c.update("INSERT INTO settings(key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO NOTHING", key, value, clock.millis())
                c.queryOne("SELECT value FROM settings WHERE key = ?", key) { it.getString(1) }!!
            }
            stored.also { cache[key] = it }
        }
    }

    /** Reads every setting from the database again, for changes made by another process. Settings are never deleted. */
    suspend fun refresh() = changing.withLock { load() }

    private suspend fun ensureLoaded() {
        if (!loaded) changing.withLock { if (!loaded) load() }
    }

    private suspend fun load() {
        cache.putAll(db.read { c -> c.query("SELECT key, value FROM settings") { it.getString("key") to it.getString("value") } })
        loaded = true
    }
}
