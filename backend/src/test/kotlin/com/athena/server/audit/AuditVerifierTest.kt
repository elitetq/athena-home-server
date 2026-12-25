package com.athena.server.audit

import com.athena.server.crypto.HybridSignature
import com.athena.server.crypto.KeyRing
import com.athena.server.crypto.Rand
import com.athena.server.crypto.SignatureAlgorithm
import com.athena.server.crypto.SigningKeyStore
import com.athena.server.models.Actor
import com.athena.server.repository.Database
import com.athena.server.repository.query
import com.athena.server.repository.update
import com.athena.server.services.AlertLevel
import com.athena.server.services.AuditType
import com.athena.server.testing.MutableClock
import com.athena.server.testing.RecordingAlerts
import com.athena.server.testing.RecordingNotifier
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.runTest
import java.sql.Connection
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.minutes

/** Every way to tamper with the log, done with plain SQL like someone who can write the database file. */
class AuditVerifierTest {
    private val clock = MutableClock()
    private val db = Database.inMemory()
    private val alerts = RecordingAlerts()
    private var notifier = RecordingNotifier()
    private val keys = SigningKeyStore(db, clock, KeyRing(Rand.bytes(32)).box)
    private val audit = ChainedAuditLog(db, clock, notifier)
    private val verifier = AuditVerifier(db, keys)
    private var algorithm = SignatureAlgorithm.ED25519_MLDSA65
    private var checkpointer = checkpointer()

    @AfterTest
    fun close() = db.close()

    private fun checkpointer(notifier: RecordingNotifier = this.notifier) =
        AuditCheckpointer(db, clock, audit, keys, verifier, { algorithm }, alerts, notifier)

    private suspend fun record(n: Int) = repeat(n) { audit.record(AuditType.PC_WAKE, Actor.SYSTEM, mapOf("n" to "$it")) }
    private suspend fun sql(text: String, vararg args: Any?) = db.read { c -> c.update(text, *args) }
    private suspend fun checkpoints() = db.read { c -> c.query("SELECT last_audit_id FROM audit_checkpoints ORDER BY id") { it.getLong(1) } }
    private suspend fun problem() = verifier.verify().problems.first()

    /** Gives every entry from [from] on a correct number, link and hash again, as a careful intruder would. */
    private suspend fun rewriteFrom(from: Long) = db.tx { c ->
        val rows = c.query("SELECT * FROM audit_log WHERE id >= ? ORDER BY id", from) { AuditChain.row(it) }
        c.update("DELETE FROM audit_log WHERE id >= ?", from)
        var head = AuditChain.head(c)
        rows.forEach { row -> head = append(c, head, row) }
    }

    private fun append(c: Connection, head: AuditAnchor, row: AuditRow): AuditAnchor {
        val moved = AuditRow(head.sequence + 1, row.at, row.type, row.userId, row.sessionId, row.ip, row.ingress, row.detail)
        val hash = AuditChain.hash(head.hash, moved)
        c.update(
            "INSERT INTO audit_log(id, at, type, user_id, session_id, ip, ingress, detail, prev_hash, hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            moved.id, moved.at, moved.type, moved.userId, moved.sessionId, moved.ip, moved.ingress, moved.detail, head.hash, hash,
        )
        return AuditAnchor(moved.id, hash)
    }

    @Test
    fun `an intact log with checkpoints and rotated keys verifies across pages`() = runBlocking {
        record(600)
        assertTrue(checkpointer.checkpoint())
        algorithm = SignatureAlgorithm.ED25519_MLDSA87
        record(500)
        assertTrue(checkpointer.checkpoint())
        record(3)
        val report = verifier.verify()
        assertEquals(emptyList(), report.problems)
        assertEquals(1103, report.entries)
        assertEquals(2, report.validCheckpoints)
        assertEquals(1100, report.signedUpTo)
    }

    @Test
    fun `an empty log is intact`() = runBlocking {
        assertTrue(checkpointer.checkpoint())
        assertTrue(verifier.verify().ok)
        assertEquals(emptyList(), checkpoints())
    }

    @Test
    fun `an edited entry is found, whatever column was changed`() = runBlocking {
        record(5)
        val original = db.read { c -> c.query("SELECT * FROM audit_log WHERE id = 3") { AuditChain.row(it) } }.single()
        val edits = mapOf(
            "at" to original.at + 1, "type" to "SIGN_OUT", "user_id" to 9L, "session_id" to "s", "ip" to "1.2.3.4",
            "ingress" to "TUNNEL", "detail" to "{}", "hash" to Rand.bytes(32), "prev_hash" to Rand.bytes(32),
        )
        for ((column, value) in edits) {
            val before = db.read { c -> c.query("SELECT $column AS v FROM audit_log WHERE id = 3") { it.getObject("v") } }.singleOrNull()
            sql("UPDATE audit_log SET $column = ? WHERE id = 3", value)
            assertFalse(verifier.verify().ok, column)
            sql("UPDATE audit_log SET $column = ? WHERE id = 3", (before as? Int)?.toLong() ?: before)
            assertTrue(verifier.verify().ok, "$column restored")
        }
    }

    @Test
    fun `deleted entries are found at the start, in the middle and at the end`() = runBlocking {
        record(10)
        checkpointer.checkpoint()
        sql("DELETE FROM audit_log WHERE id = 10")
        assertContains(problem(), "Entry 10 is signed but missing")
        sql("DELETE FROM audit_log WHERE id BETWEEN 4 AND 6")
        assertContains(problem(), "Entries 4 to 6 are missing")
        sql("DELETE FROM audit_log WHERE id = 1")
        assertContains(problem(), "Entry 1 is missing")
        sql("DELETE FROM audit_log")
        assertFalse(verifier.verify().ok, "everything gone but a signature is left")
    }

    @Test
    fun `an inserted entry is found`() = runBlocking {
        record(3)
        db.read { c ->
            val fake = AuditRow(0, 1, "SIGN_IN", 1, null, null, null, "{}")
            c.update(
                "INSERT INTO audit_log(id, at, type, detail, prev_hash, hash) VALUES (0, 1, 'SIGN_IN', '{}', ?, ?)",
                Rand.bytes(32), AuditChain.hash(ByteArray(32), fake),
            )
        }
        assertContains(problem(), "Entry 0 should not exist")
        sql("DELETE FROM audit_log WHERE id = 0")
        sql("INSERT INTO audit_log(id, at, type, detail, prev_hash, hash) VALUES (4, 1, 'SIGN_IN', '{}', ?, ?)", Rand.bytes(32), Rand.bytes(32))
        assertContains(problem(), "Entry 4 doesn't follow")
    }

    @Test
    fun `a history rewritten with correct hashes fails at the next signature`() = runBlocking {
        record(5)
        checkpointer.checkpoint()
        record(2)
        sql("DELETE FROM audit_log WHERE id = 3")
        rewriteFrom(4)
        val problems = verifier.verify().problems
        assertEquals(1, problems.size, "the chain itself is fine again")
        assertContains(problems.single(), "Entry 5 is not the one that was signed")
    }

    @Test
    fun `forged and edited checkpoints are found`() = runBlocking {
        record(4)
        checkpointer.checkpoint()
        sql("UPDATE audit_checkpoints SET at = at + 1")
        assertContains(problem(), "The signature at entry 4 is not valid")
        sql("UPDATE audit_checkpoints SET at = at - 1, last_audit_id = 3")
        assertContains(problem(), "The signature at entry 3 is not valid")
        sql("DELETE FROM audit_checkpoints")

        // An intruder without ATHENA_SECRET_KEY signs the log with a key they put in the database.
        val own = HybridSignature.generate(SignatureAlgorithm.ED25519_MLDSA65)
        val head = verifier.verify().head
        sql(
            "INSERT INTO signing_keys(id, algorithm, public_key, private_key_enc, created_at) VALUES (?, ?, ?, ?, 1)",
            own.publicKey.fingerprint, own.algorithm.id, own.publicKey.encoded, Rand.bytes(80),
        )
        sql(
            "INSERT INTO audit_checkpoints(at, last_audit_id, head_hash, algorithm, key_id, signature) VALUES (1, ?, ?, ?, ?, ?)",
            head.sequence, head.hash, own.algorithm.id, own.publicKey.fingerprint,
            HybridSignature.sign(own, Checkpoint.DOMAIN, Checkpoint.message(1, head.sequence, head.hash)),
        )
        val report = verifier.verify()
        assertContains(report.problems.single(), "The signature at entry 4 is not valid")
        assertEquals(0, report.validCheckpoints)
    }

    @Test
    fun `an anchor from outside finds a rewrite that even the Pi's own key signed`() = runBlocking {
        record(5)
        val anchor = assertNotNull(AuditAnchor.parse("${verifier.verify().head}"))
        sql("UPDATE audit_log SET detail = '{}' WHERE id = 2")
        rewriteFrom(2)
        checkpointer.checkpoint()
        assertTrue(verifier.verify().ok, "without an anchor nothing shows")
        assertContains(verifier.verify(anchor).problems.single(), "Entry 5 doesn't match the anchor")

        sql("DELETE FROM audit_checkpoints")
        sql("DELETE FROM audit_log WHERE id > 3")
        assertTrue(verifier.verify().ok)
        assertContains(verifier.verify(anchor).problems.single(), "the log ends at 3")
    }

    @Test
    fun `anchors that aren't anchors are refused`() {
        val hash = "ab".repeat(32)
        assertEquals("12:$hash", "${AuditAnchor.parse(" 12:${hash.uppercase()}\n")}")
        for (bad in listOf("", "12", ":$hash", "-1:$hash", "12:${hash}0", "12:${hash.drop(1)}g", "9999999999999999999:$hash")) {
            assertNull(AuditAnchor.parse(bad), bad)
        }
    }

    @Test
    fun `checkpoints come every hour and only when there is something new`() = runBlocking {
        notifier = RecordingNotifier(configured = false)
        val checkpointer = checkpointer(notifier)
        record(1)
        checkpointer.tick()
        assertEquals(listOf(1L), checkpoints())
        record(1)
        clock.advance(59.minutes)
        checkpointer.tick()
        assertEquals(listOf(1L), checkpoints())
        clock.advance(1.minutes)
        checkpointer.tick()
        assertEquals(listOf(1L, 2L), checkpoints())
        clock.advance(2.hours)
        checkpointer.tick()
        assertEquals(listOf(1L, 2L), checkpoints())
        clock.advance((-48).hours)
        record(1)
        checkpointer.tick()
        assertEquals(listOf(1L, 2L, 3L), checkpoints(), "a clock that jumped back doesn't stop it")
        assertTrue(notifier.sent.isEmpty(), "no anchor without a phone")
    }

    @Test
    fun `shutdown writes the counted failures and signs them`() = runBlocking {
        val actor = Actor(null, null, "203.0.113.7", null)
        repeat(3) { audit.record(AuditType.SIGN_IN_FAILED, actor) }
        checkpointer.shutdown()
        val report = verifier.verify()
        assertEquals(2, report.entries)
        assertEquals(2, report.signedUpTo)
    }

    @Test
    fun `the anchor goes to the phone once a day and only counts when it arrived`() = runBlocking {
        record(1)
        checkpointer(RecordingNotifier(confirm = false)).tick()
        assertEquals(1, verifier.verify().entries, "not recorded as sent")

        checkpointer.tick()
        val sent = notifier.sent.single().message
        val anchor = assertNotNull(AuditAnchor.parse(sent.substringAfterLast(' ')))
        assertTrue(verifier.verify(anchor).ok)
        assertEquals("AUDIT_ANCHORED", AuditReader(db).page(null, 1).entries.single().type)

        repeat(23) { clock.advance(1.hours); checkpointer.tick() }
        checkpointer().also { clock.advance(30.minutes) }.tick() // A restart doesn't send it again.
        assertEquals(1, notifier.sent.size)
        clock.advance(30.minutes)
        checkpointer().tick()
        assertEquals(2, notifier.sent.size)
    }

    @Test
    fun `a tampered log is never signed`() = runBlocking {
        record(5)
        checkpointer.checkpoint()
        record(5)
        sql("UPDATE audit_log SET detail = '{}' WHERE id = 7")
        assertFalse(checkpointer.checkpoint())
        assertEquals(listOf(5L), checkpoints())
        assertEquals("audit_tampered" to AlertLevel.CRIT, alerts.raised.single().let { it.rule to it.level })
    }

    @Test
    fun `an old entry changed after it was signed is found by the daily check`() = runBlocking {
        record(5)
        checkpointer.tick()
        sql("UPDATE audit_log SET detail = '{}' WHERE id = 2")
        clock.advance(1.hours)
        record(1)
        checkpointer.tick()
        assertTrue(alerts.raised.isEmpty(), "the hourly check only covers what is new")
        clock.advance(23.hours)
        checkpointer.tick()
        assertEquals("audit_tampered", alerts.raised.single().rule)
        assertEquals(1, notifier.sent.size, "and no anchor is sent for it")
    }

    @Test
    fun `cutting off signed entries together with their signature is noticed while Athena runs`() = runBlocking {
        record(5)
        checkpointer.checkpoint()
        sql("DELETE FROM audit_checkpoints")
        sql("DELETE FROM audit_log WHERE id > 3")
        assertTrue(verifier.verify().ok)
        assertFalse(checkpointer.checkpoint())
        assertEquals("audit_tampered", alerts.raised.single().rule)
    }

    @Test
    fun `the background loop goes on after a failure`() = runTest {
        record(1)
        var tries = 0
        val flaky = AuditCheckpointer(db, clock, audit, keys, verifier, { if (++tries == 1) error("not yet") else algorithm }, alerts, notifier)
        val job = flaky.start(backgroundScope)
        for (i in 1..2000) {
            if (checkpoints().isNotEmpty()) break
            clock.advance(1.hours)
            delay(5.minutes) // Virtual time. Signing has its own thread, so also give it a real moment.
            Thread.sleep(2)
        }
        assertEquals("audit_not_signed", alerts.raised.single().rule)
        assertEquals(listOf(1L), checkpoints())
        job.cancel()
    }

    @Test
    fun `a signing problem is an alert, not an exception`() = runBlocking {
        record(1)
        val broken = AuditCheckpointer(db, clock, audit, keys, verifier, { error("no algorithm") }, alerts, notifier)
        assertFalse(broken.checkpoint())
        assertEquals("audit_not_signed", alerts.raised.single().rule)
    }
}
