package com.athena.server.services

import com.athena.server.models.Actor
import com.athena.server.plugins.ApiException
import com.athena.server.repository.Database
import com.athena.server.repository.SettingsRepository
import com.athena.server.testing.MutableClock
import com.athena.server.testing.RecordingAudit
import com.athena.server.testing.RecordingNotifier
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class LockdownServiceTest {
    private val clock = MutableClock()
    private val db = Database.inMemory()
    private val audit = RecordingAudit()
    private var wiped = 0

    /** One process: the server or athena-admin, each with its own settings cache. */
    private fun process() = LockdownService(SettingsRepository(db, clock), audit, RecordingNotifier())

    private suspend fun rename(from: String, to: String) =
        db.read { c -> c.createStatement().use { it.execute("ALTER TABLE $from RENAME TO $to") } }

    @Test
    fun `a Lockdown that can't be saved still wipes the memory, counts as on, and is saved later`(): Unit = runBlocking {
        val server = process()
        server.turnOffVerified(Actor.SYSTEM)
        server.onLock { wiped++ }
        rename("settings", "settings_gone")

        assertFailsWith<ApiException> { server.turnOn(Actor.SYSTEM, "button") }
        assertEquals(1, wiped)
        assertTrue(server.isOn())

        rename("settings_gone", "settings")
        server.sync()
        assertTrue(process().isOn(), "saved, so a restart keeps it")
    }

    @Test
    fun `a Lockdown turned on by athena-admin reaches the running server`(): Unit = runBlocking {
        val server = process()
        server.turnOffVerified(Actor.SYSTEM)
        server.onLock { wiped++ }
        assertFalse(server.isOn())

        process().turnOn(Actor.SYSTEM, "athena-admin")
        server.sync()
        assertTrue(server.isOn())
        assertEquals(1, wiped)
        server.sync()
        assertEquals(1, wiped, "only once")
    }
}
