package com.athena.server.crypto

import org.junit.jupiter.api.Assumptions.assumeTrue
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.NoSuchAlgorithmException
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class HybridSignatureTest {
    private val message = "entry 7".toByteArray()

    @Test
    fun `a signature verifies for its message, domain and key only`() {
        for (algorithm in SignatureAlgorithm.entries) {
            val key = HybridSignature.generate(algorithm)
            val signature = HybridSignature.sign(key, "audit", message)
            assertEquals(algorithm.signatureBytes, signature.size)
            assertTrue(HybridSignature.verify(key.publicKey, "audit", message, signature))
            assertFalse(HybridSignature.verify(key.publicKey, "audit", "entry 8".toByteArray(), signature))
            assertFalse(HybridSignature.verify(key.publicKey, "backup", message, signature))
            assertFalse(HybridSignature.verify(HybridSignature.generate(algorithm).publicKey, "audit", message, signature))
        }
    }

    @Test
    fun `text can't move between the domain and the message`() {
        val key = HybridSignature.generate(SignatureAlgorithm.ED25519)
        val signature = HybridSignature.sign(key, "ab", "c".toByteArray())
        assertFalse(HybridSignature.verify(key.publicKey, "a", "bc".toByteArray(), signature))
    }

    @Test
    fun `both halves must verify`() {
        for (algorithm in listOf(SignatureAlgorithm.ED25519_MLDSA65, SignatureAlgorithm.ED25519_MLDSA87)) {
            val key = HybridSignature.generate(algorithm)
            val good = HybridSignature.sign(key, "audit", message)
            val other = HybridSignature.sign(HybridSignature.generate(algorithm), "audit", message)
            assertFalse(HybridSignature.verify(key.publicKey, "audit", message, good.copyOf(64) + other.drop(64)), "forged ML-DSA half")
            assertFalse(HybridSignature.verify(key.publicKey, "audit", message, other.copyOf(64) + good.drop(64)), "forged Ed25519 half")
            for (position in listOf(0, 63, 64, good.size - 1)) {
                val changed = good.copyOf().also { it[position] = (it[position].toInt() xor 1).toByte() }
                assertFalse(HybridSignature.verify(key.publicKey, "audit", message, changed), "byte $position")
            }
        }
    }

    @Test
    fun `stripping the ML-DSA half does not leave a valid Ed25519 signature`() {
        val key = HybridSignature.generate(SignatureAlgorithm.ED25519_MLDSA65)
        val signature = HybridSignature.sign(key, "audit", message)
        assertFalse(HybridSignature.verify(key.publicKey, "audit", message, signature.copyOf(64)))
        assertFalse(HybridSignature.verify(key.publicKey, "audit", message, signature.copyOf(64) + ByteArray(3309)))
        val classicOnly = SignaturePublicKey(SignatureAlgorithm.ED25519, key.publicKey.encoded.copyOf(32))
        assertFalse(HybridSignature.verify(classicOnly, "audit", message, signature.copyOf(64)))
    }

    @Test
    fun `damaged keys are refused and damaged signatures are just false`() {
        for (algorithm in SignatureAlgorithm.entries) {
            val key = HybridSignature.generate(algorithm)
            assertFailsWith<HybridCryptoException> { SignaturePublicKey(algorithm, key.publicKey.encoded.copyOf(algorithm.publicKeyBytes - 1)) }
            assertFailsWith<HybridCryptoException> { SignaturePrivateKey(algorithm, key.encoded.copyOf(algorithm.privateKeyBytes + 1)) }
            assertFailsWith<HybridCryptoException> { SignaturePublicKey(algorithm, ByteArray(algorithm.publicKeyBytes) { -1 }) }
            assertFalse(HybridSignature.verify(key.publicKey, "audit", message, ByteArray(0)))
            assertFalse(HybridSignature.verify(key.publicKey, "audit", message, ByteArray(algorithm.signatureBytes)))
            assertFalse(HybridSignature.verify(key.publicKey, "audit", message, ByteArray(algorithm.signatureBytes) { -1 }))
        }
    }

    @Test
    fun `the JDK's own Ed25519 and ML-DSA accept both halves over the documented bytes`() {
        val names = mapOf(SignatureAlgorithm.ED25519_MLDSA65 to "ML-DSA-65", SignatureAlgorithm.ED25519_MLDSA87 to "ML-DSA-87")
        for ((algorithm, name) in names) {
            val key = HybridSignature.generate(algorithm)
            val signature = HybridSignature.sign(key, "audit", message)
            val signed = ByteArrayOutputStream().also { out ->
                for (field in listOf("athena/hybrid-signature/v1".toByteArray(), algorithm.id.toByteArray(), "audit".toByteArray(), message)) {
                    DataOutputStream(out).writeLong(field.size.toLong())
                    out.write(field)
                }
            }.toByteArray()
            assertTrue(jdkVerifies("Ed25519", key.publicKey.encoded.copyOf(32), signed, signature.copyOf(64)))
            try {
                Signature.getInstance(name)
            } catch (e: NoSuchAlgorithmException) {
                assumeTrue(false, "needs Java 24 or newer")
            }
            assertTrue(jdkVerifies(name, key.publicKey.encoded.copyOfRange(32, algorithm.publicKeyBytes), signed, signature.copyOfRange(64, signature.size)))
        }
    }

    private fun jdkVerifies(name: String, rawKey: ByteArray, data: ByteArray, signature: ByteArray): Boolean {
        val template = KeyPairGenerator.getInstance(name).generateKeyPair().public.encoded
        val public = KeyFactory.getInstance(name).generatePublic(X509EncodedKeySpec(template.copyOf(template.size - rawKey.size) + rawKey))
        return Signature.getInstance(name).run {
            initVerify(public)
            update(data)
            verify(signature)
        }
    }
}
