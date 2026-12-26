package com.athena.server.crypto

import com.athena.server.repository.Database
import com.athena.server.repository.query
import com.athena.server.repository.queryOne
import com.athena.server.repository.update
import java.sql.Connection
import java.time.Clock

/**
 * The Pi's own signing keys, for audit checkpoints and backups. A row's id is the fingerprint of its public key.
 *
 * The private key is stored encrypted under the at-rest key and bound to its id. When the algorithm changes, the old
 * private key is erased and replaced by a sealed marker, and the public key stays so old checkpoints still verify.
 * Either way a row only counts if its sealed part opens, so someone who can edit the database file but doesn't have
 * `ATHENA_SECRET_KEY` can't add a key of their own and sign a rewritten history with it.
 */
class SigningKeyStore(private val db: Database, private val clock: Clock, private val box: SecretBox) {

    /** The key to sign with now. Makes the first one, and replaces it when [algorithm] is not the stored one's. */
    suspend fun current(algorithm: SignatureAlgorithm): SignaturePrivateKey = db.tx { c ->
        val active = c.query("SELECT * FROM signing_keys WHERE retired_at IS NULL ORDER BY created_at DESC, id") { Row.of(it) }
        active.firstOrNull { it.algorithm == algorithm.id }?.let { row ->
            (active - row).forEach { retire(c, it.id) }
            return@tx openActive(row)
                ?: throw HybridCryptoException("The signing key can't be opened. Was ATHENA_SECRET_KEY changed?")
        }
        val key = HybridSignature.generate(algorithm)
        val id = key.publicKey.fingerprint
        val secret = key.encoded
        try {
            c.update(
                "INSERT INTO signing_keys(id, algorithm, public_key, private_key_enc, created_at) VALUES (?, ?, ?, ?, ?)",
                id, algorithm.id, key.publicKey.encoded, box.seal(secret, activeAad(id)), clock.millis(),
            )
        } finally {
            secret.fill(0)
        }
        active.forEach { retire(c, it.id) }
        key
    }

    /** The public key [id], active or retired, or null if there is none or its row was not written by Athena. */
    suspend fun publicKey(id: String): SignaturePublicKey? {
        val row = db.read { c -> c.queryOne("SELECT * FROM signing_keys WHERE id = ?", id) { Row.of(it) } } ?: return null
        openActive(row)?.let { return it.publicKey }
        return try {
            box.open(row.sealed, retiredAad(row.id))
            row.publicKey()
        } catch (e: SecretBoxException) {
            null
        }
    }

    /** Whether this process's key opens the newest row. Null while there is none. */
    suspend fun opens(): Boolean? =
        db.read { c -> c.queryOne("SELECT id FROM signing_keys ORDER BY created_at DESC, id") { it.getString(1) } }?.let { publicKey(it) != null }

    private fun retire(c: Connection, id: String) {
        // secure_delete is on, so the old private key is overwritten on the card and not only unlinked.
        c.update(
            "UPDATE signing_keys SET private_key_enc = ?, retired_at = ? WHERE id = ?",
            box.seal(ByteArray(0), retiredAad(id)), clock.millis(), id,
        )
    }

    private fun openActive(row: Row): SignaturePrivateKey? {
        val algorithm = SignatureAlgorithm.byId(row.algorithm) ?: return null
        val secret = try {
            box.open(row.sealed, activeAad(row.id))
        } catch (e: SecretBoxException) {
            return null
        }
        try {
            return SignaturePrivateKey(algorithm, secret).takeIf { it.publicKey.fingerprint == row.id }
        } catch (e: HybridCryptoException) {
            return null
        } finally {
            secret.fill(0)
        }
    }

    private class Row(val id: String, val algorithm: String, val public: ByteArray, val sealed: ByteArray) {
        fun publicKey(): SignaturePublicKey? = try {
            SignatureAlgorithm.byId(algorithm)?.let { SignaturePublicKey(it, public) }?.takeIf { it.fingerprint == id }
        } catch (e: HybridCryptoException) {
            null
        }

        companion object {
            fun of(rs: java.sql.ResultSet) =
                Row(rs.getString("id"), rs.getString("algorithm"), rs.getBytes("public_key"), rs.getBytes("private_key_enc"))
        }
    }

    private companion object {
        fun activeAad(id: String) = "athena/signing-key/v1/$id"
        fun retiredAad(id: String) = "athena/signing-key/v1/$id/retired"
    }
}
