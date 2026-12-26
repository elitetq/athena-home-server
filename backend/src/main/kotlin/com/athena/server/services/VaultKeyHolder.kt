package com.athena.server.services


/**
 * Holds unwrapped vault keys in memory only. A key is put here when someone turns Lockdown off with the master
 * password, and wiped (overwritten with zeros) when Lockdown turns on, on the kill switch and when the server stops.
 * It is never written anywhere.
 *
 * Every function holds the same lock: a copy taken while the key is being wiped would be partly zeros, and a note
 * encrypted with that is lost and readable by anyone.
 */
class VaultKeyHolder {
    private val keys = HashMap<Long, ByteArray>()

    @Synchronized
    fun put(userId: Long, key: ByteArray) {
        require(key.size == 32)
        keys.put(userId, key.copyOf())?.fill(0)
    }

    /** A copy of the key, or null while the vault is locked. The caller should zero the copy when done. */
    @Synchronized
    fun get(userId: Long): ByteArray? = keys[userId]?.copyOf()

    @Synchronized
    fun isUnlocked(userId: Long): Boolean = keys.containsKey(userId)

    @Synchronized
    fun wipeAll() {
        keys.values.forEach { it.fill(0) }
        keys.clear()
    }
}
