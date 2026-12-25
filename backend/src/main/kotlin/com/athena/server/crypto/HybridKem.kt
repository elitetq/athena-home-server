package com.athena.server.crypto

import org.bouncycastle.crypto.kems.MLKEMExtractor
import org.bouncycastle.crypto.kems.MLKEMGenerator
import org.bouncycastle.crypto.params.MLKEMParameters
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters
import org.bouncycastle.crypto.params.MLKEMPublicKeyParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters

private const val X25519_BYTES = 32
private const val MLKEM_SEED_BYTES = 64

/** The key exchanges a backup can use, weakest first. [id] is the setting value, [code] the byte in a backup file. */
enum class KemAlgorithm(
    val id: String,
    val code: Byte,
    internal val mlKem: MLKEMParameters?,
    internal val mlKemPublicBytes: Int,
    internal val mlKemCiphertextBytes: Int,
) {
    X25519("x25519", 1, null, 0, 0),
    X25519_MLKEM768("x25519-mlkem768", 2, MLKEMParameters.ml_kem_768, 1184, 1088),
    X25519_MLKEM1024("x25519-mlkem1024", 3, MLKEMParameters.ml_kem_1024, 1568, 1568);

    val postQuantum: Boolean get() = mlKem != null
    val publicKeyBytes: Int get() = X25519_BYTES + mlKemPublicBytes
    val privateKeyBytes: Int get() = X25519_BYTES + if (postQuantum) MLKEM_SEED_BYTES else 0
    val ciphertextBytes: Int get() = X25519_BYTES + mlKemCiphertextBytes

    fun atLeast(minimum: KemAlgorithm): Boolean = ordinal >= minimum.ordinal

    companion object {
        fun byId(id: String): KemAlgorithm? = entries.find { it.id == id }
        fun byCode(code: Byte): KemAlgorithm? = entries.find { it.code == code }
    }
}

/** `X25519 public key || ML-KEM public key`. Made only with a checked length and a valid ML-KEM half. */
class KemPublicKey(val algorithm: KemAlgorithm, encoded: ByteArray) {
    private val bytes = encoded.copyOf()

    init {
        if (bytes.size != algorithm.publicKeyBytes) throw HybridCryptoException("The public key has the wrong length")
        // Runs the FIPS 203 modulus check now, so a damaged key fails when it is loaded, not during a backup.
        mlKemHalf()
    }

    val encoded: ByteArray get() = bytes.copyOf()

    /** SHA-256 over the algorithm and the key. Names the key in a backup header. */
    val fingerprint: ByteArray =
        Hashes.sha256(FieldWriter("athena/kem-public-key/v1").text(algorithm.id).bytes(bytes).toByteArray())

    internal fun x25519Half() = X25519PublicKeyParameters(bytes, 0)

    internal fun mlKemHalf(): MLKEMPublicKeyParameters? = algorithm.mlKem?.let { params ->
        try {
            MLKEMPublicKeyParameters(params, bytes.copyOfRange(X25519_BYTES, bytes.size))
        } catch (e: IllegalArgumentException) {
            throw HybridCryptoException("The ML-KEM half of the public key is not valid")
        }
    }
}

/** `X25519 private key || ML-KEM seed`. It never touches the Pi. */
class KemPrivateKey(val algorithm: KemAlgorithm, encoded: ByteArray) {
    private val bytes = encoded.copyOf()

    init {
        if (bytes.size != algorithm.privateKeyBytes) throw HybridCryptoException("The private key has the wrong length")
    }

    val encoded: ByteArray get() = bytes.copyOf()

    val publicKey: KemPublicKey by lazy {
        val x = x25519Half().generatePublicKey().encoded
        KemPublicKey(algorithm, x + (mlKemHalf()?.publicKey ?: ByteArray(0)))
    }

    internal fun x25519Half() = X25519PrivateKeyParameters(bytes, 0)

    internal fun mlKemHalf(): MLKEMPrivateKeyParameters? =
        algorithm.mlKem?.let { MLKEMPrivateKeyParameters(it, bytes.copyOfRange(X25519_BYTES, bytes.size)) }

    override fun toString(): String = "KemPrivateKey(${algorithm.id}, ****)"
}

/**
 * A key exchange made of X25519 and ML-KEM. The result stays secret while either half holds: X25519 covers a flaw in
 * the young ML-KEM, ML-KEM covers a future quantum computer.
 *
 * The combiner follows X-Wing's idea, with HKDF-SHA-256:
 *
 *     ikm = ML-KEM secret || X25519 secret || X25519 ciphertext || ML-KEM ciphertext || X25519 public || ML-KEM public
 *     key = HKDF(ikm, salt = "athena/hybrid-kem/v1", info = "athena/hybrid-kem/v1/<algorithm id>/<purpose>")
 *
 * Every part has a fixed length for a given algorithm, so the input can't be read two ways. Hashing both ciphertexts
 * and both public keys means nobody can swap one of them and get the same key, and the algorithm id keeps the keys
 * of different KEMs apart.
 */
object HybridKem {
    class Encapsulated(val ciphertext: ByteArray, val key: ByteArray)

    fun generate(algorithm: KemAlgorithm): KemPrivateKey {
        val seed = Rand.bytes(algorithm.privateKeyBytes)
        try {
            return KemPrivateKey(algorithm, seed)
        } finally {
            seed.fill(0)
        }
    }

    /** Makes a fresh 256-bit key for the owner of [recipient]. Zero the key after use. */
    fun encapsulate(recipient: KemPublicKey, purpose: String): Encapsulated {
        val ephemeral = X25519PrivateKeyParameters(Rand.secure)
        val xCiphertext = ephemeral.generatePublicKey().encoded
        val xSecret = agree(ephemeral, recipient.x25519Half())
        val pq = recipient.mlKemHalf()?.let { MLKEMGenerator(Rand.secure).generateEncapsulated(it) }
        val pqSecret = pq?.secret ?: ByteArray(0)
        try {
            val ciphertext = xCiphertext + (pq?.encapsulation ?: ByteArray(0))
            return Encapsulated(ciphertext, combine(recipient, ciphertext, pqSecret, xSecret, purpose))
        } finally {
            xSecret.fill(0)
            pqSecret.fill(0)
        }
    }

    /**
     * The same key on the recipient's side. A changed ML-KEM ciphertext does not fail here (ML-KEM rejects by
     * returning an unrelated secret), it gives a wrong key, so whatever is encrypted with the key must be
     * authenticated.
     */
    fun decapsulate(recipient: KemPrivateKey, ciphertext: ByteArray, purpose: String): ByteArray {
        if (ciphertext.size != recipient.algorithm.ciphertextBytes) throw HybridCryptoException("The key ciphertext has the wrong length")
        val xSecret = agree(recipient.x25519Half(), X25519PublicKeyParameters(ciphertext, 0))
        val pqSecret = recipient.mlKemHalf()
            ?.let { MLKEMExtractor(it).extractSecret(ciphertext.copyOfRange(X25519_BYTES, ciphertext.size)) }
            ?: ByteArray(0)
        try {
            return combine(recipient.publicKey, ciphertext, pqSecret, xSecret, purpose)
        } finally {
            xSecret.fill(0)
            pqSecret.fill(0)
        }
    }

    private fun agree(own: X25519PrivateKeyParameters, peer: X25519PublicKeyParameters): ByteArray {
        val secret = ByteArray(X25519_BYTES)
        // Bouncy Castle refuses the all-zero result that a low-order peer key gives. The second check keeps that
        // rule ours, whatever the library does.
        val ok = try {
            own.generateSecret(peer, secret, 0)
            !Hashes.equal(secret, ByteArray(X25519_BYTES))
        } catch (e: IllegalStateException) {
            false
        }
        if (!ok) throw HybridCryptoException("The X25519 key is not valid")
        return secret
    }

    private fun combine(recipient: KemPublicKey, ciphertext: ByteArray, pqSecret: ByteArray, xSecret: ByteArray, purpose: String): ByteArray {
        val ikm = pqSecret + xSecret + ciphertext + recipient.encoded
        try {
            return Hkdf.derive(ikm, LABEL.toByteArray(Charsets.UTF_8), "$LABEL/${recipient.algorithm.id}/$purpose", 32)
        } finally {
            ikm.fill(0)
        }
    }

    private const val LABEL = "athena/hybrid-kem/v1"
}
