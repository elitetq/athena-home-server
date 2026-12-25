package com.athena.server.auth

import com.athena.server.crypto.Hashes
import com.athena.server.crypto.Rand
import com.athena.server.repository.Database
import com.athena.server.repository.insert
import com.athena.server.repository.queryOne
import com.athena.server.repository.update
import java.time.Clock

/**
 * Ten single-use recovery codes, shown once. Each is 80 random bits written as `XXXX-XXXX-XXXX-XXXX` (base32), so
 * guessing one online is hopeless. Only an HMAC (keyed from the root secret) is stored.
 */
class RecoveryCodeService(private val db: Database, private val codeKey: ByteArray, private val clock: Clock) {
    /** Replaces every code of [userId] with 10 new ones and returns them (the only time they exist in clear). */
    suspend fun regenerate(userId: Long): List<String> {
        val codes = List(COUNT) { format(TotpService.base32(Rand.bytes(10))) }
        db.tx { c ->
            c.update("DELETE FROM recovery_codes WHERE user_id = ?", userId)
            codes.forEach { c.insert("INSERT INTO recovery_codes(user_id, code_hash) VALUES (?, ?)", userId, hash(it)) }
        }
        return codes
    }

    /** Uses up [code] if it is one of [userId]'s unused codes. */
    suspend fun consume(userId: Long, code: String): Boolean {
        val normalized = normalize(code) ?: return false
        return db.read { c ->
            c.update(
                "UPDATE recovery_codes SET used_at = ? WHERE user_id = ? AND code_hash = ? AND used_at IS NULL",
                clock.millis(), userId, hash(normalized),
            ) == 1
        }
    }

    suspend fun remaining(userId: Long): Int = db.read { c ->
        c.queryOne("SELECT count(*) AS n FROM recovery_codes WHERE user_id = ? AND used_at IS NULL", userId) { it.getInt("n") } ?: 0
    }

    private fun hash(normalized: String): ByteArray = Hashes.hmacSha256(codeKey, normalized.replace("-", "").toByteArray(Charsets.US_ASCII))

    private fun format(raw: String) = raw.chunked(4).joinToString("-")

    private fun normalize(code: String): String? {
        val s = code.uppercase().filter { it.isLetterOrDigit() }
        if (s.length != 16 || !s.all { it in 'A'..'Z' || it in '2'..'7' }) return null
        return format(s)
    }

    companion object {
        const val COUNT = 10
    }
}
