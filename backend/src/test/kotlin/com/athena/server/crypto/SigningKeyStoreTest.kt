package com.athena.server.crypto

import com.athena.server.repository.Database
import com.athena.server.repository.query
import com.athena.server.repository.update
import com.athena.server.testing.MutableClock
import kotlinx.coroutines.runBlocking
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull

class SigningKeyStoreTest {
    private val clock = MutableClock()
    private val db = Database.inMemory()
    private val rootKey = Rand.bytes(32)
    private val store = SigningKeyStore(db, clock, KeyRing(rootKey).box)

    @AfterTest
    fun close() = db.close()

    private suspend fun sealed(id: String) =
        db.read { c -> c.query("SELECT private_key_enc FROM signing_keys WHERE id = ?", id) { it.getBytes(1) } }.single()

    @Test
    fun `one key is made and then reused, also after a restart`() = runBlocking {
        val key = store.current(SignatureAlgorithm.ED25519_MLDSA65)
        assertContentEquals(key.encoded, store.current(SignatureAlgorithm.ED25519_MLDSA65).encoded)
        assertContentEquals(key.encoded, SigningKeyStore(db, clock, KeyRing(rootKey).box).current(SignatureAlgorithm.ED25519_MLDSA65).encoded)
        assertEquals(1, db.read { c -> c.query("SELECT id FROM signing_keys") { it.getString(1) } }.size)
        assertFalse(Hashes.hex(key.encoded.copyOf(32)) in Hashes.hex(sealed(key.publicKey.fingerprint)), "stored encrypted")
    }

    @Test
    fun `a new algorithm gets a new key, the old private key is erased and its public key still verifies`() = runBlocking {
        val old = store.current(SignatureAlgorithm.ED25519_MLDSA65)
        val signature = HybridSignature.sign(old, "audit", byteArrayOf(1))
        val before = sealed(old.publicKey.fingerprint)
        val new = store.current(SignatureAlgorithm.ED25519_MLDSA87)
        assertNotEquals(old.publicKey.fingerprint, new.publicKey.fingerprint)

        val stored = assertNotNull(store.publicKey(old.publicKey.fingerprint))
        assertEquals(true, HybridSignature.verify(stored, "audit", byteArrayOf(1), signature))
        val after = sealed(old.publicKey.fingerprint)
        assertFalse(before.contentEquals(after))
        val box = KeyRing(rootKey).box
        assertFailsWith<SecretBoxException> { box.open(after, "athena/signing-key/v1/${old.publicKey.fingerprint}") }

        // Going back makes a third key. The erased one can't come back.
        val back = store.current(SignatureAlgorithm.ED25519_MLDSA65)
        assertNotEquals(old.publicKey.fingerprint, back.publicKey.fingerprint)
    }

    @Test
    fun `a key that someone put into the database is not trusted`() = runBlocking {
        store.current(SignatureAlgorithm.ED25519_MLDSA65)
        val intruder = HybridSignature.generate(SignatureAlgorithm.ED25519_MLDSA65).publicKey
        for (retired in listOf(null, 5L)) {
            db.read { c ->
                c.update("DELETE FROM signing_keys WHERE id = ?", intruder.fingerprint)
                c.update(
                    "INSERT INTO signing_keys(id, algorithm, public_key, private_key_enc, created_at, retired_at) VALUES (?, ?, ?, ?, ?, ?)",
                    intruder.fingerprint, intruder.algorithm.id, intruder.encoded, Rand.bytes(80), 1L, retired,
                )
            }
            assertNull(store.publicKey(intruder.fingerprint))
        }
    }

    @Test
    fun `a sealed key copied to another row or a swapped public key is not trusted`() = runBlocking {
        val old = store.current(SignatureAlgorithm.ED25519_MLDSA65).publicKey
        val new = store.current(SignatureAlgorithm.ED25519_MLDSA87).publicKey
        db.read { c -> c.update("UPDATE signing_keys SET public_key = ? WHERE id = ?", HybridSignature.generate(old.algorithm).publicKey.encoded, old.fingerprint) }
        assertNull(store.publicKey(old.fingerprint))
        db.read { c ->
            val copy = "SELECT private_key_enc FROM signing_keys WHERE id = ?"
            c.update("UPDATE signing_keys SET private_key_enc = ($copy) WHERE id = ?", old.fingerprint, new.fingerprint)
        }
        assertNull(store.publicKey(new.fingerprint))
        assertNull(store.publicKey("nothing"))
    }

    @Test
    fun `a changed root key is an error, not a quiet new signer`() = runBlocking {
        val key = store.current(SignatureAlgorithm.ED25519_MLDSA65)
        val other = SigningKeyStore(db, clock, KeyRing(Rand.bytes(32)).box)
        assertFailsWith<HybridCryptoException> { other.current(SignatureAlgorithm.ED25519_MLDSA65) }
        assertNull(other.publicKey(key.publicKey.fingerprint))
        assertContentEquals(key.encoded, store.current(SignatureAlgorithm.ED25519_MLDSA65).encoded)
    }
}
