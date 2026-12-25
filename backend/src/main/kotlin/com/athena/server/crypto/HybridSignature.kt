package com.athena.server.crypto

import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.params.MLDSAParameters
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters
import org.bouncycastle.crypto.params.ParametersWithRandom
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.bouncycastle.crypto.signers.MLDSASigner

private const val ED25519_KEY_BYTES = 32
private const val ED25519_SIGNATURE_BYTES = 64
private const val MLDSA_SEED_BYTES = 32

/** The signatures for audit checkpoints and backups, weakest first. [code] is the byte in a backup file. */
enum class SignatureAlgorithm(
    val id: String,
    val code: Byte,
    internal val mlDsa: MLDSAParameters?,
    internal val mlDsaPublicBytes: Int,
    internal val mlDsaSignatureBytes: Int,
) {
    ED25519("ed25519", 1, null, 0, 0),
    ED25519_MLDSA65("ed25519-mldsa65", 2, MLDSAParameters.ml_dsa_65, 1952, 3309),
    ED25519_MLDSA87("ed25519-mldsa87", 3, MLDSAParameters.ml_dsa_87, 2592, 4627);

    val postQuantum: Boolean get() = mlDsa != null
    val publicKeyBytes: Int get() = ED25519_KEY_BYTES + mlDsaPublicBytes
    val privateKeyBytes: Int get() = ED25519_KEY_BYTES + if (postQuantum) MLDSA_SEED_BYTES else 0
    val signatureBytes: Int get() = ED25519_SIGNATURE_BYTES + mlDsaSignatureBytes

    fun atLeast(minimum: SignatureAlgorithm): Boolean = ordinal >= minimum.ordinal

    companion object {
        fun byId(id: String): SignatureAlgorithm? = entries.find { it.id == id }
        fun byCode(code: Byte): SignatureAlgorithm? = entries.find { it.code == code }
    }
}

/** `Ed25519 public key || ML-DSA public key`. */
class SignaturePublicKey(val algorithm: SignatureAlgorithm, encoded: ByteArray) {
    private val bytes = encoded.copyOf()

    init {
        if (bytes.size != algorithm.publicKeyBytes) throw HybridCryptoException("The public key has the wrong length")
        try {
            Ed25519PublicKeyParameters(bytes, 0)
        } catch (e: IllegalArgumentException) {
            throw HybridCryptoException("The Ed25519 half of the public key is not valid")
        }
    }

    val encoded: ByteArray get() = bytes.copyOf()

    /** SHA-256 over the algorithm and the key, in hex. This is what the owner writes down to pin a signer. */
    val fingerprint: String =
        Hashes.hex(Hashes.sha256(FieldWriter("athena/signature-public-key/v1").text(algorithm.id).bytes(bytes).toByteArray()))

    internal fun ed25519Half() = Ed25519PublicKeyParameters(bytes, 0)

    internal fun mlDsaHalf(): MLDSAPublicKeyParameters? =
        algorithm.mlDsa?.let { MLDSAPublicKeyParameters(it, bytes.copyOfRange(ED25519_KEY_BYTES, bytes.size)) }
}

/** `Ed25519 private key || ML-DSA seed`. */
class SignaturePrivateKey(val algorithm: SignatureAlgorithm, encoded: ByteArray) {
    private val bytes = encoded.copyOf()

    init {
        if (bytes.size != algorithm.privateKeyBytes) throw HybridCryptoException("The private key has the wrong length")
    }

    val encoded: ByteArray get() = bytes.copyOf()

    val publicKey: SignaturePublicKey by lazy {
        val ed = ed25519Half().generatePublicKey().encoded
        SignaturePublicKey(algorithm, ed + (mlDsaHalf()?.publicKey ?: ByteArray(0)))
    }

    internal fun ed25519Half() = Ed25519PrivateKeyParameters(bytes, 0)

    internal fun mlDsaHalf(): MLDSAPrivateKeyParameters? =
        algorithm.mlDsa?.let { MLDSAPrivateKeyParameters(it, bytes.copyOfRange(ED25519_KEY_BYTES, bytes.size)) }

    override fun toString(): String = "SignaturePrivateKey(${algorithm.id}, ****)"
}

/**
 * Ed25519 and ML-DSA over the same bytes. Both have to verify, so forging a signature means breaking both.
 *
 * The algorithm id and the domain (what the signature is for) are part of the signed bytes. So the Ed25519 half cut
 * out of a hybrid signature is not a valid `ed25519` signature, and a signed audit checkpoint can't be passed off as
 * a signed backup.
 */
object HybridSignature {
    fun generate(algorithm: SignatureAlgorithm): SignaturePrivateKey {
        val seed = Rand.bytes(algorithm.privateKeyBytes)
        try {
            return SignaturePrivateKey(algorithm, seed)
        } finally {
            seed.fill(0)
        }
    }

    fun sign(key: SignaturePrivateKey, domain: String, message: ByteArray): ByteArray {
        val input = signedBytes(key.algorithm, domain, message)
        val ed = Ed25519Signer().run {
            init(true, key.ed25519Half())
            update(input, 0, input.size)
            generateSignature()
        }
        val pq = key.mlDsaHalf()?.let { half ->
            MLDSASigner().run {
                init(true, ParametersWithRandom(half, Rand.secure))
                update(input, 0, input.size)
                generateSignature()
            }
        } ?: ByteArray(0)
        return ed + pq
    }

    /** False for a wrong length, a wrong algorithm or a failed half. Never throws on bad input. */
    fun verify(key: SignaturePublicKey, domain: String, message: ByteArray, signature: ByteArray): Boolean {
        if (signature.size != key.algorithm.signatureBytes) return false
        val input = signedBytes(key.algorithm, domain, message)
        val edOk = Ed25519Signer().run {
            init(false, key.ed25519Half())
            update(input, 0, input.size)
            verifySignature(signature.copyOfRange(0, ED25519_SIGNATURE_BYTES))
        }
        val pqHalf = key.mlDsaHalf() ?: return edOk
        val pqOk = MLDSASigner().run {
            init(false, pqHalf)
            update(input, 0, input.size)
            verifySignature(signature.copyOfRange(ED25519_SIGNATURE_BYTES, signature.size))
        }
        return edOk && pqOk
    }

    internal fun signedBytes(algorithm: SignatureAlgorithm, domain: String, message: ByteArray): ByteArray =
        FieldWriter("athena/hybrid-signature/v1").text(algorithm.id).text(domain).bytes(message).toByteArray()
}
