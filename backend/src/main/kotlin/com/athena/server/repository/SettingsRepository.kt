package com.athena.server.repository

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
}

/**
 * Key-value settings with a write-through cache, so hot reads (Lockdown is checked on every action) never touch the
 * SD card. Only this class writes the settings table.
 */
class SettingsRepository(private val db: Database, private val clock: Clock) {
    private val cache = ConcurrentHashMap<String, String>()
    @Volatile private var loaded = false

    suspend fun get(key: String): String? {
        ensureLoaded()
        return cache[key]
    }

    suspend fun getOr(key: String, default: String): String = get(key) ?: default

    suspend fun put(key: String, value: String) {
        db.read { c ->
            c.update(
                "INSERT INTO settings(key, value, updated_at) VALUES (?, ?, ?) " +
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
                key, value, clock.millis(),
            )
        }
        cache[key] = value
    }

    /** Writes several settings in one transaction. */
    suspend fun putAll(values: Map<String, String>) {
        if (values.isEmpty()) return
        val now = clock.millis()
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

    private suspend fun ensureLoaded() {
        if (loaded) return
        val rows = db.read { c -> c.query("SELECT key, value FROM settings") { it.getString("key") to it.getString("value") } }
        rows.forEach { (k, v) -> cache.putIfAbsent(k, v) }
        loaded = true
    }
}
