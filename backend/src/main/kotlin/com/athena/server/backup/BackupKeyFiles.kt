package com.athena.server.backup

import com.athena.server.crypto.Hashes
import com.athena.server.crypto.HybridCryptoException
import com.athena.server.crypto.HybridKem
import com.athena.server.crypto.KemAlgorithm
import com.athena.server.crypto.KemPrivateKey
import com.athena.server.crypto.KemPublicKey
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.util.Base64

/**
 * The backup key pair as text files. The public file goes on the Pi (`ATHENA_BACKUP_RECIPIENT`). The private file
 * stays on another machine and is the only thing that opens a backup: without it the backups are useless, and with it
 * they are readable, so keep a copy of it offline.
 *
 *     athena-backup-public-key v1
 *     algorithm x25519-mlkem768
 *     id <fingerprint of the public key, hex>
 *     key <base64>
 *
 * The id is the same in both files and is checked on reading, so a damaged or mixed-up file is noticed at once.
 */
object BackupKeyFiles {
    /** Makes a key pair and writes both files with mode 0600. Never overwrites a file. Returns the public key. */
    fun generate(algorithm: KemAlgorithm, publicFile: Path, privateFile: Path): KemPublicKey {
        // A lost private key means lost backups, so refuse before writing anything if either name is taken.
        listOf(publicFile, privateFile).forEach { if (Files.exists(it)) throw BackupException("$it already exists. It was left as it is.") }
        val key = HybridKem.generate(algorithm)
        write(privateFile, PRIVATE, algorithm, key.publicKey, key.encoded)
        try {
            write(publicFile, PUBLIC, algorithm, key.publicKey, key.publicKey.encoded)
        } catch (e: Exception) {
            Files.deleteIfExists(privateFile)
            throw e
        }
        return key.publicKey
    }

    fun readPublic(file: Path): KemPublicKey {
        val content = read(file, PUBLIC)
        return usable(file) { KemPublicKey(content.algorithm, content.key) }.also { checkId(file, content, it) }
    }

    fun readPrivate(file: Path): KemPrivateKey {
        val content = read(file, PRIVATE)
        return usable(file) { KemPrivateKey(content.algorithm, content.key).also { checkId(file, content, it.publicKey) } }
    }

    /** For the check that a stronger setting doesn't end all backups. Null without a key, or when it can't be read. */
    suspend fun algorithmOf(publicFile: Path?): KemAlgorithm? = withContext(Dispatchers.IO) {
        try {
            publicFile?.let(::readPublic)?.algorithm
        } catch (e: BackupException) {
            null
        }
    }

    private fun write(file: Path, kind: String, algorithm: KemAlgorithm, public: KemPublicKey, key: ByteArray) {
        val text = "$kind\nalgorithm ${algorithm.id}\nid ${Hashes.hex(public.fingerprint)}\nkey ${Base64.getEncoder().encodeToString(key)}\n"
        PrivateFiles.writeNew(file) { it.write(text.toByteArray(Charsets.US_ASCII)) }
    }

    private class Content(val algorithm: KemAlgorithm, val id: String, val key: ByteArray)

    private fun read(file: Path, kind: String): Content {
        val text = try {
            Files.newInputStream(file).use { it.readNBytes(MAX_BYTES + 1) }
        } catch (e: IOException) {
            throw BackupException("The key file $file can't be read.", e)
        }
        val lines = text.takeIf { it.size <= MAX_BYTES }?.toString(Charsets.US_ASCII)?.trim()?.lines()?.map { it.trim() }.orEmpty()
        if (lines.firstOrNull() != kind && lines.firstOrNull() in listOf(PUBLIC, PRIVATE)) {
            throw BackupException("$file is the wrong half of the key pair.")
        }
        val fields = listOf("algorithm", "id", "key").mapIndexed { i, name -> lines.getOrNull(i + 1)?.takeIf { it.startsWith("$name ") }?.substringAfter(' ') }
        val key = fields[2]?.let {
            try {
                Base64.getDecoder().decode(it)
            } catch (e: IllegalArgumentException) {
                null
            }
        }
        if (lines.size != 4 || lines[0] != kind || fields[1] == null || key == null) throw BackupException("$file is not an Athena backup key.")
        val algorithm = fields[0]?.let(KemAlgorithm::byId) ?: throw BackupException("$file uses an algorithm this version doesn't know.")
        return Content(algorithm, fields[1]!!, key)
    }

    private fun checkId(file: Path, content: Content, public: KemPublicKey) {
        if (content.id != Hashes.hex(public.fingerprint)) throw BackupException("$file is damaged: the key doesn't match its id.")
    }

    private inline fun <T> usable(file: Path, make: () -> T): T = try {
        make()
    } catch (e: HybridCryptoException) {
        throw BackupException("$file is damaged: ${e.message}.", e)
    }

    private const val PUBLIC = "athena-backup-public-key v1"
    private const val PRIVATE = "athena-backup-private-key v1"
    private const val MAX_BYTES = 8 * 1024
}
