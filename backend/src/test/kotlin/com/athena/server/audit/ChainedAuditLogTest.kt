package com.athena.server.audit

import com.athena.server.crypto.KeyRing
import com.athena.server.crypto.Rand
import com.athena.server.crypto.SigningKeyStore
import com.athena.server.models.Actor
import com.athena.server.models.Ingress
import com.athena.server.repository.Database
import com.athena.server.repository.query
import com.athena.server.services.AuditType
import com.athena.server.testing.MutableClock
import com.athena.server.testing.RecordingNotifier
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.runTest
import java.nio.file.Files
import kotlin.io.path.ExperimentalPathApi
import kotlin.io.path.deleteRecursively
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

class ChainedAuditLogTest {
    private val clock = MutableClock()
    private val db = Database.inMemory()
    private val notifier = RecordingNotifier()
    private val audit = ChainedAuditLog(db, clock, notifier)
    private val reader = AuditReader(db)
    private val verifier = AuditVerifier(db, SigningKeyStore(db, clock, KeyRing(Rand.bytes(32)).box))

    @AfterTest
    fun close() = db.close()

    private fun from(ip: String, userId: Long? = null) = Actor(userId, null, ip, Ingress.TUNNEL)
    private suspend fun entries() = reader.page(null, 100).entries.reversed()
    private suspend fun fail(ip: String, step: String = "password", userId: Long? = null) =
        audit.record(AuditType.SIGN_IN_FAILED, from(ip, userId), mapOf("step" to step))

    @Test
    fun `entries form a chain that verifies`() = runBlocking {
        repeat(3) { audit.record(AuditType.PC_WAKE, Actor(1, "s", "192.168.1.5", Ingress.PRIVATE), mapOf("n" to "$it")) }
        audit.record(AuditType.SERVER_STARTED, Actor.SYSTEM)
        val report = verifier.verify()
        assertEquals(emptyList(), report.problems)
        assertEquals(4, report.entries)
        assertEquals(listOf(1L, 2L, 3L, 4L), entries().map { it.id })
        assertEquals(AuditAnchor.parse("${report.head}")!!.sequence, 4)
    }

    @Test
    fun `text is cut and cleaned before it is stored`() = runBlocking {
        val nasty = "a\r\nFAKE LINE\u001b[31m\u202egnp.exe\u2028\ud83d"
        audit.record(
            AuditType.PASSKEY_ADDED, Actor(1, "s\n1", "10.0.0.1", null),
            mapOf("label" to nasty, "long" to "x".repeat(500), "emoji" to "x".repeat(199) + "\ud83d\ude00", "key\n${"k".repeat(300)}" to "v"),
        )
        val entry = entries().single()
        assertEquals("aFAKE LINE[31mgnp.exe", entry.detail["label"])
        assertEquals(200, entry.detail["long"]!!.length)
        assertEquals("x".repeat(199), entry.detail["emoji"], "a character is never cut in half")
        assertEquals("s1", entry.sessionId)
        assertTrue(entry.detail.keys.all { it.length <= 200 && '\n' !in it })
        assertTrue(verifier.verify().ok)
    }

    @Test
    fun `an entry with too many details keeps only the first ones`() = runBlocking {
        audit.record(AuditType.SETTINGS_CHANGED, Actor.SYSTEM, (1..100).associate { "k%03d".format(it) to "v" })
        assertEquals(16, entries().single().detail.size)
    }

    @Test
    fun `null, empty and shifted fields all hash differently`() {
        val base = AuditRow(1, 2, "T", null, null, null, null, "{}")
        val rows = listOf(
            base,
            AuditRow(1, 2, "T", 0, null, null, null, "{}"),
            AuditRow(1, 2, "T", null, "", null, null, "{}"),
            AuditRow(1, 2, "T", null, null, "", null, "{}"),
            AuditRow(1, 2, "T", null, "ab", null, null, "{}"),
            AuditRow(1, 2, "T", null, null, "ab", null, "{}"),
            AuditRow(1, 2, "T", null, "a", "b", null, "{}"),
            AuditRow(1, 2, "TX", null, null, null, null, "{}"),
            AuditRow(1, 2, "T", null, null, null, "X", "{}"),
            AuditRow(2, 1, "T", null, null, null, null, "{}"),
        )
        assertEquals(rows.size, rows.map { AuditChain.hash(ByteArray(32), it).toList() }.toSet().size)
    }

    @Test
    fun `repeated failures from one address become one entry a minute with a count`() = runBlocking {
        fail("203.0.113.7")
        repeat(5) { clock.advance(5.seconds); fail("203.0.113.7") }
        assertEquals(1, entries().size, "the first one is written at once")

        clock.advance(40.seconds)
        audit.flush()
        assertEquals(listOf(null, "5"), entries().map { it.detail["count"] })

        // The next minute has already begun with that entry.
        fail("203.0.113.7", step = "totp")
        assertEquals(2, entries().size)
        clock.advance(1.minutes)
        fail("203.0.113.7", step = "password")
        val last = entries().last()
        assertEquals("2", last.detail["count"])
        assertEquals("totp, password", last.detail["step"])

        // A quiet address is forgotten, and its next failure is written at once again.
        repeat(2) { clock.advance(2.minutes); audit.flush() }
        fail("203.0.113.7")
        assertEquals(4, entries().size)
        assertTrue(verifier.verify().ok)
    }

    @Test
    fun `other addresses are counted apart and IPv6 by its 64 bit network`() = runBlocking {
        fail("203.0.113.7")
        fail("203.0.113.8")
        fail("2001:db8:0:0:0:0:0:1")
        fail("2001:db8:0:0:ffff:0:0:2")
        fail("2001:db8:0:1:0:0:0:1")
        assertEquals(4, entries().size)
        audit.flush(all = true)
        assertEquals("2001:db8:0:0:ffff:0:0:2", entries().last().ip)
    }

    @Test
    fun `counted failures are written before whatever that address does next, and at shutdown`() = runBlocking {
        repeat(4) { fail("203.0.113.7") }
        audit.record(AuditType.SIGN_IN, from("203.0.113.7", 1))
        assertEquals(listOf("SIGN_IN_FAILED", "SIGN_IN_FAILED", "SIGN_IN"), entries().map { it.type })
        assertEquals("3", entries()[1].detail["count"])

        repeat(2) { fail("203.0.113.7") }
        audit.flush(all = true)
        assertEquals("2", entries().last().detail["count"])
        audit.flush(all = true)
        assertEquals(4, entries().size)
    }

    @Test
    fun `the background loop writes the count when the minute is over`() = runTest {
        repeat(3) { fail("203.0.113.7") }
        clock.advance(1.minutes)
        val job = audit.start(backgroundScope)
        for (i in 1..2000) {
            if (entries().size == 2) break
            delay(15.seconds) // Virtual time. The database has its own thread, so also give it a real moment.
            Thread.sleep(2)
        }
        assertEquals("2", entries().last().detail["count"])
        job.cancel()
    }

    @Test
    fun `a flood from many addresses stays bounded`() = runBlocking {
        for (i in 0 until 1000) fail("198.18.${i / 250}.${i % 250 + 1}")
        assertEquals(257, countEntries(), "256 addresses and one shared entry")
        audit.flush(all = true)
        val shared = entries().last()
        assertEquals("743", shared.detail["count"])
        assertEquals("many addresses", shared.detail["from"])
        assertNull(shared.ip)
        assertTrue(verifier.verify().ok)
    }

    private suspend fun countEntries() = db.read { c -> c.query("SELECT COUNT(*) FROM audit_log") { it.getInt(1) } }.single()

    @Test
    fun `a failing database is loud but never breaks the action, and nothing is lost`() = runBlocking {
        audit.record(AuditType.LOCKDOWN_ON, Actor.SYSTEM)
        db.read { c -> c.createStatement().use { it.execute("ALTER TABLE audit_log RENAME TO gone") } }
        repeat(3) { audit.record(AuditType.PC_WAKE, Actor.SYSTEM, mapOf("n" to "$it")) }
        assertEquals(1, notifier.sent.size, "one phone alert, then a cooldown")
        clock.advance(16.minutes)
        audit.flush()
        assertEquals(2, notifier.sent.size)

        db.read { c -> c.createStatement().use { it.execute("ALTER TABLE gone RENAME TO audit_log") } }
        audit.flush()
        assertEquals(listOf(null, "0", "1", "2"), entries().map { it.detail["n"] })
        assertTrue(verifier.verify().ok)
    }

    @Test
    fun `during a long outage the oldest entries make room and the log says how many`() = runBlocking {
        db.read { c -> c.createStatement().use { it.execute("ALTER TABLE audit_log RENAME TO gone") } }
        repeat(260) { audit.record(AuditType.PC_WAKE, Actor.SYSTEM, mapOf("n" to "$it")) }
        db.read { c -> c.createStatement().use { it.execute("ALTER TABLE gone RENAME TO audit_log") } }
        audit.flush()
        assertEquals(256, countEntries())
        val first = db.read { c -> c.query("SELECT detail FROM audit_log WHERE id = 1") { it.getString(1) } }.single()
        assertEquals("""{"lostBefore":"4","n":"4"}""", first)
    }

    @Test
    fun `a closed database doesn't throw into the action either`() = runBlocking {
        db.close()
        audit.record(AuditType.SERVER_STOPPED, Actor.SYSTEM)
        assertEquals(1, notifier.sent.size)
    }

    @Test
    fun `a client that hangs up doesn't get out of the log`() = runBlocking {
        val job = launch(Dispatchers.Default) {
            coroutineScope {
                cancel(CancellationException("the client is gone"))
                audit.record(AuditType.REMOTE_LAUNCH, Actor.SYSTEM)
            }
        }
        job.join()
        assertEquals("REMOTE_LAUNCH", entries().single().type)
    }

    @OptIn(ExperimentalPathApi::class)
    @Test
    fun `the server and the command line can write at the same time`() = runBlocking {
        val dir = Files.createTempDirectory("athena-audit")
        try {
            val path = dir.resolve("athena.db")
            Database.open(path, create = true).use { one ->
                Database.open(path, create = false).use { two ->
                    val logs = listOf(ChainedAuditLog(one, clock, notifier), ChainedAuditLog(two, clock, notifier))
                    logs.map { log ->
                        launch(Dispatchers.Default) { repeat(50) { log.record(AuditType.PC_WAKE, Actor.SYSTEM) } }
                    }.joinAll()
                    val report = AuditVerifier(one, SigningKeyStore(one, clock, KeyRing(Rand.bytes(32)).box)).verify()
                    assertEquals(emptyList(), report.problems)
                    assertEquals(100, report.entries)
                    assertTrue(notifier.sent.isEmpty())
                }
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `pages follow the entry number and don't shift when new entries arrive`() = runBlocking {
        repeat(5) { audit.record(AuditType.PC_WAKE, Actor.SYSTEM) }
        val first = reader.page(null, 2)
        assertEquals(listOf(5L, 4L), first.entries.map { it.id })
        audit.record(AuditType.PC_WAKE, Actor.SYSTEM)
        val second = reader.page(first.nextBefore, 2)
        assertEquals(listOf(3L, 2L), second.entries.map { it.id })
        val third = reader.page(second.nextBefore, 2)
        assertEquals(listOf(1L), third.entries.map { it.id })
        assertNull(third.nextBefore)
        assertNull(reader.page(null, 6).nextBefore, "exactly one page")
    }
}
