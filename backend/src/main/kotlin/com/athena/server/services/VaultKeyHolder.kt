package com.athena.server.services

import java.util.concurrent.ConcurrentHashMap

/**
 * Holds unwrapped vault keys in memory only. A key is put here when someone turns Lockdown off with the master
 * password, and wiped (overwritten with zeros) when Lockdown turns on, on the kill switch and when the server stops.
 * It is never written anywhere.
 */
class VaultKeyHolder {
    private val keys = ConcurrentHashMap<Long, ByteArray>()

    fun put(userId: Long, key: ByteArray) {
        require(key.size == 32)
        keys.put(userId, key.copyOf())?.fill(0)
    }

    /** A copy of the key, or null while the vault is locked. The caller should zero the copy when done. */
    fun get(userId: Long): ByteArray? = keys[userId]?.copyOf()

    fun isUnlocked(userId: Long): Boolean = keys.containsKey(userId)

    fun wipeAll() {
        keys.keys.toList().forEach { id -> keys.remove(id)?.fill(0) }
    }
}
