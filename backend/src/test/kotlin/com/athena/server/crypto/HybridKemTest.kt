package com.athena.server.crypto

import org.bouncycastle.crypto.kems.MLKEMExtractor
import org.bouncycastle.crypto.params.MLKEMParameters
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters
import org.junit.jupiter.api.Assumptions.assumeTrue
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.NoSuchAlgorithmException
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.KEM
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class HybridKemTest {
    private val hybrids = listOf(KemAlgorithm.X25519_MLKEM768, KemAlgorithm.X25519_MLKEM1024)

    @Test
    fun `hkdf matches RFC 5869 test case 3`() {
        val okm = Hkdf.derive(ByteArray(22) { 0x0b }, ByteArray(0), "", 42)
        assertEquals("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8", Hashes.hex(okm))
    }

    @Test
    fun `both sides get the same key and every run gets a new one`() {
        for (algorithm in KemAlgorithm.entries) {
            val recipient = HybridKem.generate(algorithm)
            val a = HybridKem.encapsulate(recipient.publicKey, "test")
            val b = HybridKem.encapsulate(recipient.publicKey, "test")
            assertEquals(algorithm.ciphertextBytes, a.ciphertext.size)
            assertContentEquals(a.key, HybridKem.decapsulate(recipient, a.ciphertext, "test"))
            assertFalse(a.key.contentEquals(b.key))
        }
    }

    @Test
    fun `the key is the documented combination of both halves`() {
        // Worked out again here from the formula in the KDoc, with the JDK's X25519 and HMAC instead of ours.
        for (algorithm in KemAlgorithm.entries) {
            val recipient = HybridKem.generate(algorithm)
            val sent = HybridKem.encapsulate(recipient.publicKey, "test")
            val xSecret = jdkX25519(recipient.encoded.copyOf(32), sent.ciphertext.copyOf(32))
            val pqSecret = algorithm.mlKem?.let {
                MLKEMExtractor(MLKEMPrivateKeyParameters(it, recipient.encoded.copyOfRange(32, 96)))
                    .extractSecret(sent.ciphertext.copyOfRange(32, sent.ciphertext.size))
            } ?: ByteArray(0)
            val prk = hmac("athena/hybrid-kem/v1".toByteArray(), pqSecret + xSecret + sent.ciphertext + recipient.publicKey.encoded)
            val key = hmac(prk, "athena/hybrid-kem/v1/${algorithm.id}/test".toByteArray() + 1)
            assertContentEquals(key, sent.key)
        }
    }

    @Test
    fun `another recipient or another purpose gets a different key`() {
        for (algorithm in KemAlgorithm.entries) {
            val recipient = HybridKem.generate(algorithm)
            val sent = HybridKem.encapsulate(recipient.publicKey, "test")
            assertFalse(sent.key.contentEquals(HybridKem.decapsulate(HybridKem.generate(algorithm), sent.ciphertext, "test")))
            assertFalse(sent.key.contentEquals(HybridKem.decapsulate(recipient, sent.ciphertext, "other")))
        }
    }

    @Test
    fun `replacing only one half of the private key is not enough`() {
        for (algorithm in hybrids) {
            val recipient = HybridKem.generate(algorithm)
            val other = HybridKem.generate(algorithm)
            val sent = HybridKem.encapsulate(recipient.publicKey, "test")
            val knowsOnlyMlKem = KemPrivateKey(algorithm, other.encoded.copyOf(32) + recipient.encoded.copyOfRange(32, 96))
            val knowsOnlyX25519 = KemPrivateKey(algorithm, recipient.encoded.copyOf(32) + other.encoded.copyOfRange(32, 96))
            assertFalse(sent.key.contentEquals(HybridKem.decapsulate(knowsOnlyMlKem, sent.ciphertext, "test")))
            assertFalse(sent.key.contentEquals(HybridKem.decapsulate(knowsOnlyX25519, sent.ciphertext, "test")))
        }
    }

    @Test
    fun `a change in either half of the ciphertext changes the key`() {
        for (algorithm in hybrids) {
            val recipient = HybridKem.generate(algorithm)
            val sent = HybridKem.encapsulate(recipient.publicKey, "test")
            for (position in listOf(0, 31, 32, sent.ciphertext.size - 1)) {
                val changed = sent.ciphertext.copyOf().also { it[position] = (it[position].toInt() xor 1).toByte() }
                assertFalse(sent.key.contentEquals(HybridKem.decapsulate(recipient, changed, "test")), "$algorithm byte $position")
            }
        }
    }

    @Test
    fun `an X25519 key that forces an all-zero secret is refused on both sides`() {
        // 0 and 1 have low order: every private key gives the same all-zero secret with them.
        val lowOrder = listOf(ByteArray(32), ByteArray(32).also { it[0] = 1 })
        for (algorithm in KemAlgorithm.entries) for (point in lowOrder) {
            val recipient = HybridKem.generate(algorithm)
            val badKey = KemPublicKey(algorithm, point + recipient.publicKey.encoded.drop(32))
            assertFailsWith<HybridCryptoException> { HybridKem.encapsulate(badKey, "test") }
            val good = HybridKem.encapsulate(recipient.publicKey, "test").ciphertext
            assertFailsWith<HybridCryptoException> { HybridKem.decapsulate(recipient, point + good.drop(32), "test") }
        }
    }

    @Test
    fun `wrong lengths are refused everywhere`() {
        for (algorithm in KemAlgorithm.entries) {
            val key = HybridKem.generate(algorithm)
            val ciphertext = HybridKem.encapsulate(key.publicKey, "test").ciphertext
            for (delta in listOf(-1, 1)) {
                assertFailsWith<HybridCryptoException> { KemPublicKey(algorithm, key.publicKey.encoded.copyOf(algorithm.publicKeyBytes + delta)) }
                assertFailsWith<HybridCryptoException> { KemPrivateKey(algorithm, key.encoded.copyOf(algorithm.privateKeyBytes + delta)) }
                assertFailsWith<HybridCryptoException> { HybridKem.decapsulate(key, ciphertext.copyOf(ciphertext.size + delta), "test") }
            }
        }
    }

    @Test
    fun `an ML-KEM key with numbers out of range is refused when it is loaded`() {
        for (algorithm in hybrids) {
            val encoded = HybridKem.generate(algorithm).publicKey.encoded
            encoded[32] = -1
            encoded[33] = -1
            assertFailsWith<HybridCryptoException> { KemPublicKey(algorithm, encoded) }
        }
    }

    @Test
    fun `a private key never prints itself`() {
        val key = HybridKem.generate(KemAlgorithm.X25519)
        assertEquals("KemPrivateKey(x25519, ****)", key.toString())
        assertTrue(Hashes.hex(key.encoded) !in key.toString())
    }

    @Test
    fun `ML-KEM agrees with the JDK's own implementation`() {
        for ((name, params) in listOf("ML-KEM-768" to MLKEMParameters.ml_kem_768, "ML-KEM-1024" to MLKEMParameters.ml_kem_1024)) {
            val generator = try {
                KeyPairGenerator.getInstance(name)
            } catch (e: NoSuchAlgorithmException) {
                assumeTrue(false, "needs Java 24 or newer")
                return
            }
            // The JDK encapsulates to a key made by Bouncy Castle, which then has to find the same secret.
            generator.generateKeyPair().public.encoded.let { template ->
                val seed = Rand.bytes(64)
                val key = MLKEMPrivateKeyParameters(params, seed)
                val spki = template.copyOf(template.size - key.publicKey.size) + key.publicKey
                val public = KeyFactory.getInstance(name).generatePublic(X509EncodedKeySpec(spki))
                val sent = KEM.getInstance("ML-KEM").newEncapsulator(public).encapsulate()
                assertContentEquals(sent.key().encoded, MLKEMExtractor(key).extractSecret(sent.encapsulation()))
            }
        }
    }

    private fun hmac(key: ByteArray, data: ByteArray): ByteArray =
        Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(key, "HmacSHA256")) }.doFinal(data)

    private fun jdkX25519(private: ByteArray, public: ByteArray): ByteArray {
        val factory = KeyFactory.getInstance("X25519")
        val own = factory.generatePrivate(PKCS8EncodedKeySpec(hex("302e020100300506032b656e04220420") + private))
        val peer = factory.generatePublic(X509EncodedKeySpec(hex("302a300506032b656e032100") + public))
        return KeyAgreement.getInstance("X25519").run {
            init(own)
            doPhase(peer, true)
            generateSecret()
        }
    }

    private fun hex(text: String) = text.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
}
