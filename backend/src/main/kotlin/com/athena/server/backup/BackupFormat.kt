package com.athena.server.backup

import com.athena.server.audit.AuditAnchor
import com.athena.server.crypto.FieldWriter
import com.athena.server.crypto.Hashes
import com.athena.server.crypto.HybridCryptoException
import com.athena.server.crypto.HybridKem
import com.athena.server.crypto.HybridSignature
import com.athena.server.crypto.KemAlgorithm
import com.athena.server.crypto.KemPrivateKey
import com.athena.server.crypto.KemPublicKey
import com.athena.server.crypto.SignatureAlgorithm
import com.athena.server.crypto.SignaturePrivateKey
import com.athena.server.crypto.SignaturePublicKey
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.security.DigestInputStream
import java.security.DigestOutputStream
import java.security.GeneralSecurityException
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Backup file format, version 1. Numbers are big-endian, and lengths that follow from an algorithm are not stored.
 *
 *     header   magic "ATHENABK" (8), version (1), KEM code (1), recipient key id (32),
 *              ephemeral X25519 public key (32), ML-KEM ciphertext, audit anchor: sequence (8) and hash (32)
 *     body     one or more chunks: final flag (1), length (4), AES-256-GCM ciphertext and tag
 *     trailer  signature algorithm code (1), the signer's public key, the signature
 *
 * Every chunk but the last holds exactly 64 KiB. Its nonce is its number and the final flag, and the whole header is
 * its additional data, so a chunk can't be moved, dropped, repeated or taken from another backup, and the last one
 * can't be cut off. The key is used for one file only. The signature covers the header and the SHA-256 of the body.
 */
internal object BackupFormat {
    const val CHUNK = 64 * 1024
    private const val TAG = 16
    private const val VERSION: Byte = 1
    private const val PURPOSE = "athena/backup/v1"
    private val MAGIC = "ATHENABK".toByteArray(Charsets.US_ASCII)

    class Header(val kem: KemAlgorithm, val recipient: ByteArray, val kemCiphertext: ByteArray, val anchor: AuditAnchor) {
        val bytes: ByteArray =
            MAGIC + VERSION + kem.code + recipient + kemCiphertext + ByteBuffer.allocate(8).putLong(anchor.sequence).array() + anchor.hash
    }

    /** What a whole file says about itself. Nothing in it is trusted until [signatureValid]. */
    class Scanned(val header: Header, val bodyDigest: ByteArray, val signer: SignaturePublicKey, val signature: ByteArray) {
        fun signatureValid(): Boolean = HybridSignature.verify(signer, PURPOSE, signedMessage(header, bodyDigest), signature)
    }

    /** Encrypts [input] to [recipient]. Holds two chunks in memory, whatever the size of the input. */
    fun write(input: InputStream, output: OutputStream, recipient: KemPublicKey, anchor: AuditAnchor, signer: SignaturePrivateKey) {
        val encapsulated = HybridKem.encapsulate(recipient, PURPOSE)
        val key = SecretKeySpec(encapsulated.key, "AES")
        encapsulated.key.fill(0)
        val header = Header(recipient.algorithm, recipient.fingerprint, encapsulated.ciphertext, anchor)
        output.write(header.bytes)

        val digest = MessageDigest.getInstance("SHA-256")
        val body = DataOutputStream(DigestOutputStream(output, digest))
        var chunk = ByteArray(CHUNK)
        var next = ByteArray(CHUNK)
        try {
            var size = input.readNBytes(chunk, 0, CHUNK)
            var index = 0L
            while (true) {
                // Only the chunk after this one tells if this one is the last.
                val nextSize = if (size < CHUNK) 0 else input.readNBytes(next, 0, CHUNK)
                val final = nextSize == 0
                val sealed = cipher(Cipher.ENCRYPT_MODE, key, header, index, final).doFinal(chunk, 0, size)
                body.writeBoolean(final)
                body.writeInt(sealed.size)
                body.write(sealed)
                if (final) break
                chunk = next.also { next = chunk }
                size = nextSize
                index++
            }
        } finally {
            chunk.fill(0)
            next.fill(0)
        }
        body.flush()

        output.write(signer.algorithm.code.toInt())
        output.write(signer.publicKey.encoded)
        output.write(HybridSignature.sign(signer, PURPOSE, signedMessage(header, digest.digest())))
    }

    /**
     * Reads a whole file and checks its shape: known magic, version and algorithms, full chunks up to one marked
     * final, a complete trailer and nothing after it. [onChunk] gets each chunk while its content is still unproven.
     */
    fun scan(input: InputStream, onChunk: (header: Header, index: Long, final: Boolean, sealed: ByteArray, size: Int) -> Unit = { _, _, _, _, _ -> }): Scanned = try {
        val header = readHeader(DataInputStream(input))
        val digest = MessageDigest.getInstance("SHA-256")
        val body = DataInputStream(DigestInputStream(input, digest))
        val sealed = ByteArray(CHUNK + TAG)
        var index = 0L
        while (true) {
            val final = when (body.readUnsignedByte()) {
                0 -> false
                1 -> true
                else -> throw damaged()
            }
            val size = body.readInt()
            // An empty chunk only exists in a backup of nothing.
            val allowed = if (!final) sealed.size..sealed.size else (if (index == 0L) TAG else TAG + 1)..sealed.size
            if (size !in allowed) throw damaged()
            body.readFully(sealed, 0, size)
            onChunk(header, index, final, sealed, size)
            if (final) break
            index++
        }
        val trailer = DataInputStream(input)
        val algorithm = SignatureAlgorithm.byCode(trailer.readByte()) ?: throw BackupException("The backup uses a signature this version doesn't know.")
        val signer = SignaturePublicKey(algorithm, trailer.exactly(algorithm.publicKeyBytes))
        val signature = trailer.exactly(algorithm.signatureBytes)
        if (input.read() != -1) throw BackupException("There is something after the end of the backup.")
        Scanned(header, digest.digest(), signer, signature)
    } catch (e: EOFException) {
        throw BackupException("The backup is cut off.")
    } catch (e: IOException) {
        throw BackupException("The backup can't be read (${e.javaClass.simpleName}).", e)
    } catch (e: HybridCryptoException) {
        throw BackupException("The backup's signing key is not valid.", e)
    }

    /** The content of one chunk, or a [BackupException] if it isn't chunk [index] of the backup that [key] belongs to. */
    fun open(key: SecretKeySpec, header: Header, index: Long, final: Boolean, sealed: ByteArray, size: Int): ByteArray = try {
        cipher(Cipher.DECRYPT_MODE, key, header, index, final).doFinal(sealed, 0, size)
    } catch (e: GeneralSecurityException) {
        throw BackupException("The backup was changed or damaged.")
    }

    fun key(recipient: KemPrivateKey, header: Header): SecretKeySpec = try {
        val raw = HybridKem.decapsulate(recipient, header.kemCiphertext, PURPOSE)
        SecretKeySpec(raw, "AES").also { raw.fill(0) }
    } catch (e: HybridCryptoException) {
        throw BackupException("The backup was changed or damaged.")
    }

    private fun readHeader(input: DataInputStream): Header {
        if (!input.readNBytes(MAGIC.size).contentEquals(MAGIC)) throw BackupException("This is not an Athena backup.")
        if (input.readByte() != VERSION) throw BackupException("The backup is from another version of Athena.")
        val kem = KemAlgorithm.byCode(input.readByte()) ?: throw BackupException("The backup uses an encryption this version doesn't know.")
        val recipient = input.exactly(32)
        val kemCiphertext = input.exactly(kem.ciphertextBytes)
        val sequence = input.readLong()
        val hash = input.exactly(32)
        if (sequence < 0) throw damaged()
        return Header(kem, recipient, kemCiphertext, AuditAnchor(sequence, hash))
    }

    private fun DataInputStream.exactly(n: Int): ByteArray = ByteArray(n).also(::readFully)

    private fun damaged() = BackupException("The backup was changed or damaged.")

    private fun signedMessage(header: Header, bodyDigest: ByteArray): ByteArray =
        FieldWriter(PURPOSE).bytes(header.bytes).bytes(bodyDigest).toByteArray()

    private fun cipher(mode: Int, key: SecretKeySpec, header: Header, index: Long, final: Boolean): Cipher {
        // 3 zero bytes, the chunk number (8), the final flag (1).
        val nonce = ByteBuffer.allocate(12).position(3).putLong(index).put(if (final) 1 else 0).array()
        return Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(mode, key, GCMParameterSpec(TAG * 8, nonce))
            updateAAD(header.bytes)
        }
    }

    fun sameFile(a: Scanned, b: Scanned): Boolean =
        Hashes.equal(a.header.bytes, b.header.bytes) && Hashes.equal(a.bodyDigest, b.bodyDigest)
}
