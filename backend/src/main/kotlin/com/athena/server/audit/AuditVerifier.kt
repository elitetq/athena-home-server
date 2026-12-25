package com.athena.server.audit

import com.athena.server.crypto.FieldWriter
import com.athena.server.crypto.Hashes
import com.athena.server.crypto.HybridSignature
import com.athena.server.crypto.SignatureAlgorithm
import com.athena.server.crypto.SignaturePublicKey
import com.athena.server.crypto.SigningKeyStore
import com.athena.server.repository.Database
import com.athena.server.repository.query
import com.athena.server.repository.queryOne
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.sql.ResultSet

/** What [AuditVerifier] found. [problems] is plain text for the owner and empty when the log is intact. */
class AuditReport(
    val entries: Long,
    /** The newest entry. Compare it with an anchor from the phone or a backup, or keep it as one. */
    val head: AuditAnchor,
    val validCheckpoints: Int,
    /** Entries up to here are covered by a valid signature. 0 without one. */
    val signedUpTo: Long,
    val problems: List<String>,
) {
    val ok: Boolean get() = problems.isEmpty()
}

/**
 * Checks the audit log: every hash, every link, no gap in the numbers, every signed checkpoint, that the log still
 * reaches the newest checkpoint (so a cut-off end shows), and an anchor from outside the Pi if there is one.
 *
 * What this can't do alone: someone with full control of the Pi also has the signing key, so they can rewrite the log
 * and sign it again. Only an [AuditAnchor] that left the Pi before that (on the phone, in a backup) shows it.
 */
class AuditVerifier(private val db: Database, private val keys: SigningKeyStore) {

    suspend fun verify(anchor: AuditAnchor? = null): AuditReport = withContext(Dispatchers.Default) {
        val problems = Problems()
        var entries = 0L
        val head = walk(Long.MIN_VALUE, AuditAnchor.EMPTY, problems) { entries++ }
        val signed = checkCheckpoints(problems)
        if (anchor != null && !anchor.matches(AuditAnchor.EMPTY)) {
            val hash = hashOf(anchor.sequence)
            if (hash == null) {
                problems += "The anchor you gave is entry ${anchor.sequence}, but the log ends at ${head.sequence} or skips it. Entries were removed."
            } else if (!Hashes.equal(hash, anchor.hash)) {
                problems += "Entry ${anchor.sequence} doesn't match the anchor you gave. The log was rewritten after it was sent."
            }
        }
        AuditReport(entries, head, signed.count, signed.upTo, problems.list)
    }

    private class Signed(val count: Int, val upTo: Long)

    private suspend fun checkCheckpoints(problems: Problems): Signed {
        val trusted = HashMap<String, SignaturePublicKey?>()
        var count = 0
        var upTo = 0L
        var after = Long.MIN_VALUE
        while (true) {
            val page = db.read { c ->
                c.query(
                    "SELECT k.*, a.hash AS stored FROM audit_checkpoints k LEFT JOIN audit_log a ON a.id = k.last_audit_id " +
                        "WHERE k.id > ? ORDER BY k.id LIMIT $CHECKPOINT_PAGE",
                    after,
                ) { Checkpoint.of(it) to it.getBytes("stored") }
            }
            if (page.isEmpty()) return Signed(count, upTo)
            for ((checkpoint, stored) in page) {
                val key = trusted.getOrPut(checkpoint.keyId) { keys.publicKey(checkpoint.keyId) }
                when {
                    !checkpoint.signatureValid(key) -> problems += "The signature at entry ${checkpoint.sequence} is not valid."
                    stored == null -> problems += "Entry ${checkpoint.sequence} is signed but missing."
                    !Hashes.equal(stored, checkpoint.headHash) ->
                        problems += "Entry ${checkpoint.sequence} is not the one that was signed. The log was rewritten."
                    else -> {
                        count++
                        upTo = maxOf(upTo, checkpoint.sequence)
                    }
                }
            }
            after = page.last().first.id
        }
    }

    internal class Continuation(val head: AuditAnchor, val checkpoint: Checkpoint?, val problem: String?)

    /**
     * Checks only what was added since the newest checkpoint, and that [remembered] (what this process saw last) is
     * still there. Run before signing, so Athena never puts its signature under a log that was tampered with.
     */
    internal suspend fun sinceCheckpoint(remembered: AuditAnchor?): Continuation {
        val problems = Problems()
        val checkpoint = db.read { c ->
            c.queryOne("SELECT * FROM audit_checkpoints ORDER BY id DESC LIMIT 1") { Checkpoint.of(it) }
        }
        val from = checkpoint?.let { AuditAnchor(maxOf(it.sequence, 0), it.headHash) } ?: AuditAnchor.EMPTY
        for (known in listOfNotNull(from, remembered)) {
            if (known.sequence == 0L) continue
            val hash = hashOf(known.sequence)
            if (hash == null || !Hashes.equal(hash, known.hash)) problems += "Entry ${known.sequence} was changed or removed after it was signed."
        }
        if (checkpoint != null && !checkpoint.signatureValid(keys.publicKey(checkpoint.keyId))) {
            problems += "The signature at entry ${checkpoint.sequence} is not valid."
        }
        val head = walk(if (checkpoint == null) Long.MIN_VALUE else from.sequence, from, problems)
        return Continuation(head, checkpoint, problems.list.firstOrNull())
    }

    private suspend fun hashOf(id: Long): ByteArray? =
        db.read { c -> c.queryOne("SELECT hash FROM audit_log WHERE id = ?", id) { it.getBytes("hash") } }

    /** Walks the entries with an id above [afterId], which must continue from [start]. Returns the last one. */
    private suspend fun walk(afterId: Long, start: AuditAnchor, problems: Problems, onEntry: () -> Unit = {}): AuditAnchor {
        var after = afterId
        var last = start
        while (true) {
            val page = db.read { c ->
                c.query("SELECT * FROM audit_log WHERE id > ? ORDER BY id LIMIT $PAGE", after) {
                    Stored(AuditChain.row(it), it.getBytes("prev_hash"), it.getBytes("hash"))
                }
            }
            if (page.isEmpty()) return last
            for (entry in page) {
                val id = entry.row.id
                val expected = last.sequence + 1
                when {
                    id < expected -> problems += "Entry $id should not exist."
                    id > expected -> problems += if (id == expected + 1) "Entry $expected is missing." else "Entries $expected to ${id - 1} are missing."
                    !Hashes.equal(entry.previous, last.hash) -> problems += "Entry $id doesn't follow from the entry before it."
                }
                if (!Hashes.equal(AuditChain.hash(entry.previous, entry.row), entry.hash)) problems += "Entry $id was changed."
                last = AuditAnchor(maxOf(id, 0), entry.hash)
                onEntry()
            }
            after = page.last().row.id
        }
    }

    private class Stored(val row: AuditRow, val previous: ByteArray, val hash: ByteArray)

    /** A broken log can have a problem on every line, so only the first ones are kept. */
    private class Problems {
        val list = ArrayList<String>()

        operator fun plusAssign(text: String) {
            when {
                list.size < MAX_PROBLEMS -> list += text
                list.size == MAX_PROBLEMS -> list += "There are more problems after these."
            }
        }
    }

    private companion object {
        const val PAGE = 500
        const val CHECKPOINT_PAGE = 100
        const val MAX_PROBLEMS = 20
    }
}

/** A signed statement that the log up to entry [sequence] had [headHash]. */
internal class Checkpoint(
    val id: Long,
    val at: Long,
    val sequence: Long,
    val headHash: ByteArray,
    val algorithm: String,
    val keyId: String,
    val signature: ByteArray,
) {
    /** [key] must be the trusted key for [keyId], or null if there is none. */
    fun signatureValid(key: SignaturePublicKey?): Boolean =
        key != null && key.fingerprint == keyId && SignatureAlgorithm.byId(algorithm) == key.algorithm &&
            HybridSignature.verify(key, DOMAIN, message(at, sequence, headHash), signature)

    companion object {
        const val DOMAIN = "athena/audit-checkpoint/v1"

        fun message(at: Long, sequence: Long, headHash: ByteArray): ByteArray =
            FieldWriter(DOMAIN).long(at).long(sequence).bytes(headHash).toByteArray()

        fun of(rs: ResultSet) = Checkpoint(
            rs.getLong("id"), rs.getLong("at"), rs.getLong("last_audit_id"), rs.getBytes("head_hash"),
            rs.getString("algorithm"), rs.getString("key_id"), rs.getBytes("signature"),
        )
    }
}
