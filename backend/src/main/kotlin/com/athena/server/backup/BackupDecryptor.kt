package com.athena.server.backup

import com.athena.server.audit.AuditAnchor
import com.athena.server.config.CryptoFloor
import com.athena.server.crypto.Hashes
import com.athena.server.crypto.KemAlgorithm
import com.athena.server.crypto.KemPrivateKey
import com.athena.server.crypto.SignatureAlgorithm
import com.athena.server.crypto.allows
import java.io.IOException
import java.io.InputStream
import java.nio.file.Files
import java.nio.file.Path

/** What a decrypted backup said about itself. */
class DecryptedBackup(
    val kem: KemAlgorithm,
    val signature: SignatureAlgorithm,
    /** Fingerprint of the key that signed the backup. */
    val signer: String,
    /** True if [signer] is the one the caller asked for. See [BackupDecryptor] for what it means when it is false. */
    val signerPinned: Boolean,
    /** The end of the audit log inside the backup. A backup with a lower number than an older one was swapped. */
    val anchor: AuditAnchor,
    val bytes: Long,
)

/**
 * Opens a backup, on the machine that has the private key.
 *
 * **What the signature proves.** The key that signs a backup is made by the Pi and stored on the Pi.
 * - With `expectedSigner`, a valid signature means the file was made by something that had the Pi's key: the Pi
 *   itself, or someone who fully controlled it. It rules out a file made by anyone else, such as whoever runs the
 *   backup storage. It does not say that the Pi was healthy when it made the backup.
 * - Without `expectedSigner`, it only shows that the file is complete and undamaged. The recipient key is public, so
 *   anyone can encrypt a database of their own to it and sign it with a key of their own.
 *
 * So write the fingerprint down when backups are set up (it changes when the signature setting changes) and give it
 * here before restoring anything.
 */
object BackupDecryptor {
    /**
     * Checks the whole file first, then decrypts it to a temporary file that becomes [output] only once every chunk
     * was authentic. Blocks, for the command line. Throws [BackupException].
     */
    fun decrypt(
        input: Path,
        output: Path,
        key: KemPrivateKey,
        expectedSigner: String?,
        floor: CryptoFloor = CryptoFloor.HYBRID,
    ): DecryptedBackup {
        val pinned = expectedSigner?.let(::fingerprint)
        val checked = open(input) { BackupFormat.scan(it) }
        val header = checked.header
        if (!floor.allows(header.kem.postQuantum) || !floor.allows(checked.signer.algorithm.postQuantum)) {
            throw BackupException("The backup is not protected against quantum computers, which the settings require.")
        }
        if (header.kem != key.algorithm || !Hashes.equal(header.recipient, key.publicKey.fingerprint)) {
            throw BackupException("The backup was made for a different key.")
        }
        if (pinned != null && !Hashes.equal(pinned, checked.signer.fingerprint)) {
            throw BackupException("The backup was signed by a different key than the one you expect. Don't restore it.")
        }
        if (!checked.signatureValid()) throw BackupException("The backup was changed or damaged.")

        val contentKey = BackupFormat.key(key, header)
        var bytes = 0L
        PrivateFiles.writeNew(output) { out ->
            val decrypted = open(input) { stream ->
                BackupFormat.scan(stream) { _, index, final, sealed, size ->
                    // Uses the header that was checked, so a file swapped after the first pass fails here.
                    val plain = BackupFormat.open(contentKey, header, index, final, sealed, size)
                    out.write(plain)
                    bytes += plain.size
                    plain.fill(0)
                }
            }
            if (!BackupFormat.sameFile(checked, decrypted)) throw BackupException("The backup changed while it was being read.")
        }
        return DecryptedBackup(header.kem, checked.signer.algorithm, checked.signer.fingerprint, pinned != null, header.anchor, bytes)
    }

    private fun fingerprint(text: String): String {
        val hex = text.lowercase().filterNot { it.isWhitespace() || it == ':' }
        if (!FINGERPRINT.matches(hex)) throw BackupException("The expected signer must be a fingerprint of 64 hex digits.")
        return hex
    }

    private fun <T> open(file: Path, read: (InputStream) -> T): T {
        val stream = try {
            Files.newInputStream(file)
        } catch (e: IOException) {
            throw BackupException("The backup $file can't be read.", e)
        }
        return stream.buffered(128 * 1024).use(read)
    }

    private val FINGERPRINT = Regex("^[0-9a-f]{64}$")
}
