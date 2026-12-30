package com.athena.server.auth

import com.athena.server.crypto.Rand
import com.athena.server.repository.Database
import com.athena.server.repository.insert
import com.athena.server.repository.query
import com.athena.server.repository.longOrNull
import com.athena.server.repository.queryOne
import com.athena.server.repository.update
import java.sql.ResultSet
import java.time.Clock

data class User(
    val id: Long,
    val username: String,
    val displayName: String,
    val passwordHash: String,
    val masterWrap: String,
    val totpSecretEnc: ByteArray?,
    val totpLastStep: Long?,
    val webauthnHandle: ByteArray,
    val createdAt: Long,
    val passwordChangedAt: Long,
) {
    // Never print hashes or secrets, even in a debug log.
    override fun toString(): String = "User(id=$id, username=$username)"
    override fun equals(other: Any?): Boolean = other is User && other.id == id
    override fun hashCode(): Int = id.hashCode()
}

/** Thrown when [UserRepository.create] would exceed an explicit [maxUsers] cap. */
class UserLimitReachedException(val maxUsers: Int) : RuntimeException("At most $maxUsers user account(s) are allowed.")

/** The users table. Only this class writes it. */
class UserRepository(private val db: Database, private val clock: Clock) {
    suspend fun byUsername(username: String): User? =
        db.read { c -> c.queryOne("SELECT * FROM users WHERE username = ?", username.trim(), map = ::row) }

    suspend fun byId(id: Long): User? = db.read { c -> c.queryOne("SELECT * FROM users WHERE id = ?", id, map = ::row) }

    suspend fun byWebauthnHandle(handle: ByteArray): User? =
        db.read { c -> c.queryOne("SELECT * FROM users WHERE webauthn_handle = ?", handle, map = ::row) }

    /** Every account id, oldest first. */
    suspend fun ids(): List<Long> = db.read { c -> c.query("SELECT id FROM users ORDER BY id") { it.getLong(1) } }

    suspend fun count(): Int = db.read { c -> c.queryOne("SELECT count(*) AS n FROM users") { it.getInt("n") } ?: 0 }

    /** [masterWrap] is made for the new id, so the row is inserted first with a placeholder inside one transaction. */
    suspend fun create(
        username: String,
        displayName: String,
        passwordHash: String,
        totpSecretEnc: ByteArray?,
        maxUsers: Int? = null,
        masterWrapFor: suspend (userId: Long) -> String,
    ): User {
        val now = clock.millis()
        val id = db.tx { c ->
            if (maxUsers != null) {
                val existing = c.queryOne("SELECT count(*) FROM users") { it.getInt(1) } ?: 0
                if (existing >= maxUsers) throw UserLimitReachedException(maxUsers)
            }
            c.insert(
                "INSERT INTO users(username, display_name, password_hash, master_wrap, totp_secret_enc, webauthn_handle, " +
                    "created_at, password_changed_at) VALUES (?, ?, ?, '', ?, ?, ?, ?)",
                username.trim(), displayName.trim(), passwordHash, totpSecretEnc, Rand.bytes(32), now, now,
            )
        }
        val wrap = try {
            masterWrapFor(id)
        } catch (e: Throwable) {
            // Never leave an account without a master password behind.
            db.read { c -> c.update("DELETE FROM users WHERE id = ?", id) }
            throw e
        }
        db.read { c -> c.update("UPDATE users SET master_wrap = ? WHERE id = ?", wrap, id) }
        return byId(id)!!
    }

    suspend fun setPassword(userId: Long, hash: String) = db.read { c ->
        c.update("UPDATE users SET password_hash = ?, password_changed_at = ? WHERE id = ?", hash, clock.millis(), userId)
    }

    /** Swaps a hash only if it is still [expected], so a background re-hash never overwrites a password change. */
    suspend fun replaceHash(userId: Long, expected: String, hash: String) = db.read { c ->
        c.update("UPDATE users SET password_hash = ? WHERE id = ? AND password_hash = ?", hash, userId, expected)
    }

    suspend fun setMasterWrap(userId: Long, wrap: String) =
        db.read { c -> c.update("UPDATE users SET master_wrap = ? WHERE id = ?", wrap, userId) }

    /** Swaps the vault key's wrap only if it is still [expected], so it never undoes a master password change. */
    suspend fun replaceMasterWrap(userId: Long, expected: String, wrap: String) = db.read { c ->
        c.update("UPDATE users SET master_wrap = ? WHERE id = ? AND master_wrap = ?", wrap, userId, expected)
    }

    suspend fun setTotp(userId: Long, secretEnc: ByteArray?) =
        db.read { c -> c.update("UPDATE users SET totp_secret_enc = ?, totp_last_step = NULL WHERE id = ?", secretEnc, userId) }

    suspend fun setDisplayName(userId: Long, name: String) =
        db.read { c -> c.update("UPDATE users SET display_name = ? WHERE id = ?", name, userId) }

    /**
     * Marks TOTP time step [step] as used. False if it (or a later one) was already used: each code works once,
     * across sign-in and step-up. A last step far in the future (a clock that once ran ahead) doesn't block forever:
     * it is ignored once it is more than [maxAheadSteps] past [currentStep].
     */
    suspend fun claimTotpStep(userId: Long, step: Long, currentStep: Long, maxAheadSteps: Long = 2): Boolean = db.read { c ->
        c.update(
            "UPDATE users SET totp_last_step = ? WHERE id = ? AND (totp_last_step IS NULL OR totp_last_step < ? OR totp_last_step > ?)",
            step, userId, step, currentStep + maxAheadSteps,
        ) == 1
    }

    private fun row(rs: ResultSet) = User(
        id = rs.getLong("id"),
        username = rs.getString("username"),
        displayName = rs.getString("display_name"),
        passwordHash = rs.getString("password_hash"),
        masterWrap = rs.getString("master_wrap"),
        totpSecretEnc = rs.getBytes("totp_secret_enc"),
        totpLastStep = rs.longOrNull("totp_last_step"),
        webauthnHandle = rs.getBytes("webauthn_handle"),
        createdAt = rs.getLong("created_at"),
        passwordChangedAt = rs.getLong("password_changed_at"),
    )
}
