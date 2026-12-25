package com.athena.server.metrics

import com.athena.server.plugins.ApiException
import com.athena.server.repository.Database
import com.athena.server.repository.SettingsRepository
import com.athena.server.repository.queryOne
import com.athena.server.testing.MutableClock
import kotlinx.coroutines.runBlocking
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

class SdWearServiceTest {
    private val clock = MutableClock()
    private val db = Database.inMemory()
    private val pi = FakePi(clock)
    private val storage = StorageHealth()
    private var sd = newService()

    private fun newService() = SdWearService(db, SettingsRepository(db, clock), pi, clock, storage)
    private suspend fun written() = sd.status().writtenBytes
    private suspend fun saved() = db.read { c -> c.queryOne("SELECT total_written_bytes FROM sd_wear") { it.getLong(1) } }

    private val gb = 1_000_000_000 / 512L * 512 // a whole number of sectors
    private fun sectors(bytes: Long) = bytes / 512

    @AfterTest
    fun close() = db.close()

    @Test
    fun `counting starts at the first reading and goes on across reboots`() = runBlocking<Unit> {
        assertNull(written())
        pi.sectors(5_000)
        sd.observe()
        assertEquals(0, written())
        pi.sectors(5_100)
        sd.observe()
        assertEquals(100 * 512, written())

        pi.sectors(40, bootId = "boot-2") // the counter started again
        sd.observe()
        assertEquals(140 * 512, written())
        pi.sectors(9_000, bootId = "boot-3") // it started again and is already higher than before
        sd.observe()
        assertEquals(9_140 * 512, written())
    }

    @Test
    fun `a restart of Athena loses nothing although the last save was hours ago`() = runBlocking<Unit> {
        pi.sectors(1_000)
        sd.observe()
        clock.advance(2.hours)
        pi.sectors(3_000)
        sd.observe()
        assertEquals(0, saved(), "not saved yet, to spare the card")
        sd = newService()
        assertEquals(0, written())
        sd.observe()
        assertEquals(2_000 * 512, written())
        assertEquals(0, saved(), "a restart is no reason to write either")
        clock.advance(5.hours)
        sd.observe()
        assertEquals(2_000 * 512, saved())
    }

    @Test
    fun `shutdown saves the total, so a reboot loses nothing`() = runBlocking<Unit> {
        pi.sectors(1_000)
        sd.observe()
        pi.sectors(3_000)
        sd.flush()
        sd = newService()
        pi.sectors(10, bootId = "boot-2")
        sd.observe()
        assertEquals(2_010 * 512, written())
    }

    @Test
    fun `nonsense readings change nothing`() = runBlocking<Unit> {
        pi.sectors(1_000)
        sd.observe()
        pi.sectors(-5)
        sd.observe()
        pi.set { copy(sd = null) }
        sd.observe()
        assertEquals(0, written())
        pi.sectors(Long.MAX_VALUE, bootId = "boot-2")
        sd.observe()
        pi.sectors(Long.MAX_VALUE, bootId = "boot-3")
        sd.observe()
        assertTrue(written()!! > 0, "no overflow")
    }

    @Test
    fun `percent used follows the rated endurance`() = runBlocking<Unit> {
        pi.sectors(0)
        sd.observe()
        pi.sectors(sectors(2_700 * gb))
        sd.observe()
        assertEquals(Endurance(15.0, EnduranceUnit.TB), sd.status().endurance)
        assertEquals(18.0, sd.status().percentUsed)
        assertEquals(12_300.0, sd.status().leftBytes!! / 1e9, 0.01)

        assertEquals(Endurance(2_000.0, EnduranceUnit.GB), sd.setEndurance(2_000.0, EnduranceUnit.GB))
        assertEquals(135.0, sd.status().percentUsed)
        assertEquals(0, sd.status().leftBytes)
        for ((rated, unit) in listOf(0.0 to EnduranceUnit.TB, -1.0 to EnduranceUnit.GB, 1_001.0 to EnduranceUnit.TB, Double.NaN to EnduranceUnit.TB, Double.POSITIVE_INFINITY to EnduranceUnit.GB)) {
            assertFailsWith<ApiException> { sd.setEndurance(rated, unit) }
        }
        assertEquals(Endurance(2_000.0, EnduranceUnit.GB), sd.endurance())
    }

    @Test
    fun `reset counts from 0 and undo works for 5 minutes only`() = runBlocking<Unit> {
        pi.sectors(0)
        sd.observe()
        pi.sectors(1_000)
        sd.reset() // takes in the latest reading first
        assertEquals(0, written())
        assertEquals(clock.millis() + SdWearService.UNDO_MS, sd.status().undoUntil)

        pi.sectors(1_010)
        sd = newService() // the reset survives a restart, and so does the undo
        clock.advance(4.minutes + 59.seconds)
        sd.undoReset()
        assertEquals(1_010 * 512, written())
        assertNull(sd.status().undoUntil)
        assertEquals("undo_expired", assertFailsWith<ApiException> { sd.undoReset() }.code)

        sd.reset()
        clock.advance(5.minutes)
        assertNull(sd.status().undoUntil)
        assertFailsWith<ApiException> { sd.undoReset() }
        assertEquals(0, written())
    }

    @Test
    fun `a second reset doesn't destroy the way back`() = runBlocking<Unit> {
        pi.sectors(0)
        sd.observe()
        pi.sectors(1_000)
        sd.reset()
        assertEquals("already_reset", assertFailsWith<ApiException> { sd.reset() }.code)
        sd.undoReset()
        assertEquals(1_000 * 512, written())
    }

    @Test
    fun `setting the clock back doesn't make undo last longer`() = runBlocking<Unit> {
        pi.sectors(0)
        sd.observe()
        sd.reset()
        clock.advance((-10).minutes)
        assertFailsWith<ApiException> { sd.undoReset() }
    }

    @Test
    fun `reset needs a card that can be read`() = runBlocking<Unit> {
        pi.set { copy(sd = null) }
        assertEquals(503, assertFailsWith<ApiException> { sd.reset() }.status.value)
    }

    @Test
    fun `days left come from the average since tracking started, and come back with undo`() = runBlocking<Unit> {
        pi.sectors(0)
        sd.observe()
        sd.setEndurance(1.0, EnduranceUnit.TB)
        clock.advance(2.days)
        pi.sectors(sectors(20 * gb))
        sd.observe()
        assertNull(sd.status().daysLeft, "two days say little")

        clock.advance(8.days)
        pi.sectors(sectors(100 * gb))
        sd.observe()
        assertEquals(90, sd.status().daysLeft) // 900 GB at 10 GB a day

        sd.reset()
        assertNull(sd.status().daysLeft)
        sd.undoReset()
        assertEquals(90, sd.status().daysLeft)
        pi.set { copy(clockSynced = false) }
        assertNull(sd.status().daysLeft)
    }

    @Test
    fun `a failed save is reported and tried again`() = runBlocking<Unit> {
        pi.sectors(0)
        sd.observe()
        clock.advance(7.hours)
        pi.sectors(500)
        db.breakTable("sd_wear")
        sd.observe()
        assertFalse(storage.ok)
        assertEquals(500 * 512, written())
        db.repair("sd_wear")
        sd.observe()
        assertTrue(storage.ok)
        assertEquals(500 * 512, saved())
    }

    @Test
    fun `an unreadable table is never replaced by a new one`() = runBlocking<Unit> {
        pi.sectors(0)
        sd.observe()
        pi.sectors(500)
        sd.flush()
        db.breakTable("sd_wear")
        sd = newService()
        assertFailsWith<java.sql.SQLException> { sd.observe() }
        db.repair("sd_wear")
        sd.observe()
        assertEquals(500 * 512, written())
    }
}
