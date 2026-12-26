package com.athena.server.crypto

import com.athena.server.config.Argon2Params
import com.athena.server.services.VaultKeyHolder
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

class VaultKeyTest {
    @Test
    fun `a key read while it is being wiped is whole or missing, never zeros`(): Unit = runBlocking {
        val holder = VaultKeyHolder()
        val key = ByteArray(32) { 7 }
        val done = AtomicBoolean()
        val damaged = AtomicInteger()
        val readers = List(3) {
            launch(Dispatchers.Default) {
                while (!done.get()) holder.get(1)?.let { if (!it.contentEquals(key)) damaged.incrementAndGet() }
            }
        }
        launch(Dispatchers.Default) {
            repeat(200_000) {
                holder.put(1, key)
                holder.wipeAll()
            }
            done.set(true)
        }.join()
        readers.forEach { it.join() }
        assertEquals(0, damaged.get())
        assertNull(holder.get(1))
    }

    @Test
    fun `a wrap made with weaker settings is recognised`(): Unit = runBlocking {
        Argon2Runner(4, 30.seconds).use { runner ->
            val pepper = Rand.bytes(32)
            val floor = Argon2Params.FLOOR
            val old = MasterKey(runner, floor, pepper)
            val today = MasterKey(runner, floor.copy(iterations = floor.iterations + 1), pepper)
            val created = old.create(1, MASTER, null)
            assertTrue(today.needsRewrap(created.encoded))
            assertFalse(old.needsRewrap(created.encoded))
            assertEquals(floor, MasterKey.paramsOf(created.encoded))
            val again = today.rewrap(1, created.vaultKey, MASTER, null)
            assertFalse(today.needsRewrap(again))
            assertContentEquals(created.vaultKey, today.unlock(1, MASTER, again, null))
            assertFalse(today.needsRewrap("nonsense"))
        }
    }

    private companion object {
        const val MASTER = "a much longer master password"
    }
}
