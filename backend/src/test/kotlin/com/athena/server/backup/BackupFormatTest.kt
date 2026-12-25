package com.athena.server.backup

import com.athena.server.audit.AuditAnchor
import com.athena.server.config.CryptoFloor
import com.athena.server.crypto.FieldWriter
import com.athena.server.crypto.Hashes
import com.athena.server.crypto.HybridKem
import com.athena.server.crypto.HybridSignature
import com.athena.server.crypto.KemAlgorithm
import com.athena.server.crypto.KemPrivateKey
import com.athena.server.crypto.Rand
import com.athena.server.crypto.SignatureAlgorithm
import com.athena.server.crypto.SignaturePrivateKey
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.util.Base64
import kotlin.io.path.ExperimentalPathApi
import kotlin.io.path.deleteRecursively
import kotlin.io.path.listDirectoryEntries
import kotlin.io.path.name
import kotlin.io.path.readBytes
import kotlin.io.path.writeBytes
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class BackupFormatTest {
    private val dir: Path = Files.createTempDirectory("athena-format")
    private val recipient = HybridKem.generate(KemAlgorithm.X25519_MLKEM768)
    private val signer = HybridSignature.generate(SignatureAlgorithm.ED25519_MLDSA65)
    private val anchor = AuditAnchor(42, Rand.bytes(32))

    /** Three full chunks and a bit. */
    private val content = Rand.bytes(3 * BackupFormat.CHUNK + 100)

    @OptIn(ExperimentalPathApi::class)
    @AfterTest
    fun cleanUp() = dir.deleteRecursively()

    private fun encrypt(
        plain: ByteArray = content,
        to: KemPrivateKey = recipient,
        by: SignaturePrivateKey = signer,
    ): ByteArray = ByteArrayOutputStream().also { BackupFormat.write(plain.inputStream(), it, to.publicKey, anchor, by) }.toByteArray()

    private fun decrypt(
        file: ByteArray,
        key: KemPrivateKey = recipient,
        expectedSigner: String? = signer.publicKey.fingerprint,
        floor: CryptoFloor = CryptoFloor.HYBRID,
    ): Pair<DecryptedBackup, ByteArray> {
        val input = dir.resolve("in").also { it.writeBytes(file) }
        val output = dir.resolve("out")
        Files.deleteIfExists(output)
        return BackupDecryptor.decrypt(input, output, key, expectedSigner, floor) to output.readBytes()
    }

    /** Decrypting [file] must fail and must leave neither an output file nor a half-written one. */
    private fun assertRefused(file: ByteArray, what: String, key: KemPrivateKey = recipient, expectedSigner: String? = null): String {
        val message = assertFailsWith<BackupException>(what) { decrypt(file, key, expectedSigner) }.message!!
        assertEquals(listOf("in"), dir.listDirectoryEntries().map { it.name }, what)
        return message
    }

    /** A backup taken apart, to put it together wrongly. */
    private class Parts(file: ByteArray, kem: KemAlgorithm, signature: SignatureAlgorithm) {
        val headerSize = 8 + 1 + 1 + 32 + kem.ciphertextBytes + 40
        val trailerSize = 1 + signature.publicKeyBytes + signature.signatureBytes
        val header = file.copyOf(headerSize)
        val trailer = file.copyOfRange(file.size - trailerSize, file.size)
        val chunks: List<ByteArray> = buildList {
            var at = headerSize
            while (at < file.size - trailerSize) {
                val size = 5 + ByteBuffer.wrap(file, at + 1, 4).int
                add(file.copyOfRange(at, at + size))
                at += size
            }
        }
    }

    private fun parts(file: ByteArray) = Parts(file, KemAlgorithm.X25519_MLKEM768, SignatureAlgorithm.ED25519_MLDSA65)

    /** What anyone can do with a backup they changed: sign it again with a key of their own. */
    private fun signAgain(header: ByteArray, chunks: List<ByteArray>, by: SignaturePrivateKey = HybridSignature.generate(SignatureAlgorithm.ED25519_MLDSA65)): ByteArray {
        val body = chunks.fold(ByteArray(0), ByteArray::plus)
        val message = FieldWriter("athena/backup/v1").bytes(header).bytes(Hashes.sha256(body)).toByteArray()
        return header + body + by.algorithm.code + by.publicKey.encoded + HybridSignature.sign(by, "athena/backup/v1", message)
    }

    private fun flip(file: ByteArray, at: Int) = file.copyOf().also { it[at] = (it[at].toInt() xor 1).toByte() }

    @Test
    fun `a backup comes back the same for every algorithm and at every chunk edge`() {
        for (kem in KemAlgorithm.entries) for (signature in SignatureAlgorithm.entries) {
            val key = HybridKem.generate(kem)
            val by = HybridSignature.generate(signature)
            val (info, plain) = decrypt(encrypt(content, key, by), key, by.publicKey.fingerprint, CryptoFloor.CLASSIC)
            assertContentEquals(content, plain)
            assertEquals(listOf(kem, signature, true, content.size.toLong()), listOf(info.kem, info.signature, info.signerPinned, info.bytes))
            assertTrue(info.anchor.matches(anchor))
        }
        val chunk = BackupFormat.CHUNK
        for (size in listOf(0, 1, chunk - 1, chunk, chunk + 1, 2 * chunk)) {
            val plain = Rand.bytes(size)
            assertContentEquals(plain, decrypt(encrypt(plain)).second, "$size bytes")
        }
    }

    @Test
    fun `the same content never encrypts to the same bytes and the output is private`() {
        assertFalse(encrypt().contentEquals(encrypt()))
        decrypt(encrypt())
        assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(dir.resolve("out"))))
    }

    @Test
    fun `one changed bit anywhere is refused`() {
        val file = encrypt()
        val p = parts(file)
        val trailer = file.size - p.trailerSize
        val places = mapOf(
            "magic" to 0, "version" to 8, "KEM code" to 9, "recipient" to 10, "X25519 ciphertext" to 42, "ML-KEM ciphertext start" to 74,
            "ML-KEM ciphertext end" to 74 + 1087, "anchor sequence" to 1162 + 7, "anchor hash" to 1170, "final flag" to p.headerSize,
            "chunk length" to p.headerSize + 4, "first chunk" to p.headerSize + 5, "first tag" to p.headerSize + p.chunks[0].size - 1,
            "last chunk" to trailer - 20, "last tag" to trailer - 1, "signature code" to trailer, "Ed25519 key" to trailer + 1,
            "ML-DSA key" to trailer + 40, "Ed25519 signature" to trailer + 1 + 1984, "ML-DSA signature" to trailer + 1 + 1984 + 64,
            "end" to file.size - 1,
        )
        assertEquals(1202, p.headerSize)
        places.forEach { (what, at) -> assertRefused(flip(file, at), what) }
    }

    @Test
    fun `a changed file that was signed again still fails on the chunks`() {
        val file = encrypt()
        val p = parts(file)
        assertEquals(4, p.chunks.size)
        val (a, b, c, last) = p.chunks
        fun asFinal(chunk: ByteArray) = chunk.copyOf().also { it[0] = 1 }
        fun asMiddle(chunk: ByteArray) = chunk.copyOf().also { it[0] = 0 }

        val cases = mapOf(
            "two chunks swapped" to listOf(b, a, c, last),
            "a chunk dropped" to listOf(a, c, last),
            "a chunk repeated" to listOf(a, a, c, last),
            "cut at a chunk boundary" to listOf(a, b, asFinal(c)),
            "only the last chunk" to listOf(last),
            "a changed chunk" to listOf(flip(a, 100), b, c, last),
            "a chunk of another backup" to listOf(parts(encrypt()).chunks[0], b, c, last),
        )
        cases.forEach { (what, chunks) -> assertRefused(signAgain(p.header, chunks), what) }
        assertRefused(signAgain(p.header, listOf(a, b, c)), "no final chunk")
        assertRefused(signAgain(p.header, listOf(a, b, c, asMiddle(last))), "a short chunk that isn't final")
        assertRefused(signAgain(p.header, listOf(a, b, c, last, asFinal(a))), "a chunk after the final one")
        assertRefused(signAgain(p.header, emptyList()), "no chunks")
        // Every header field is bound to the chunks too, so the anchor can't be swapped.
        for (at in listOf(42, 74, 1169, 1170)) assertRefused(signAgain(flip(p.header, at), p.chunks), "header byte $at")
        // The helper itself makes valid files, so the refusals above are real.
        assertContentEquals(content, decrypt(signAgain(p.header, p.chunks), expectedSigner = null).second)
    }

    @Test
    fun `truncation and extra bytes are refused`() {
        val file = encrypt()
        val p = parts(file)
        val firstChunkEnd = p.headerSize + p.chunks[0].size
        for (size in listOf(0, 7, 9, 100, p.headerSize, firstChunkEnd - 1, firstChunkEnd, file.size - p.trailerSize, file.size - 1)) {
            assertRefused(file.copyOf(size), "cut to $size")
        }
        assertContains(assertRefused(file + 0, "one more byte"), "after the end")
    }

    @Test
    fun `the wrong recipient is refused`() {
        val file = encrypt()
        assertContains(assertRefused(file, "other key", HybridKem.generate(KemAlgorithm.X25519_MLKEM768)), "different key")
        // Same X25519 half, other ML-KEM half.
        val half = KemPrivateKey(recipient.algorithm, recipient.encoded.copyOf(32) + Rand.bytes(64))
        assertContains(assertRefused(file, "half the key", half), "different key")
    }

    @Test
    fun `the ML-KEM half can't be taken out`() {
        val p = parts(encrypt())
        val classic = KemPrivateKey(KemAlgorithm.X25519, recipient.encoded.copyOf(32))
        // Relabelled as x25519, without the ML-KEM ciphertext and for the matching classic key.
        val header = p.header.copyOf(9) + 1 + classic.publicKey.fingerprint + p.header.copyOfRange(42, 74) + p.header.copyOfRange(1162, 1202)
        val file = signAgain(header, p.chunks)
        assertContains(assertRefused(file, "below the floor", classic), "quantum")
        val e = assertFailsWith<BackupException> { decrypt(file, classic, null, CryptoFloor.CLASSIC) }
        assertContains(e.message!!, "changed or damaged")
        assertRefused(file, "with the hybrid key")
    }

    @Test
    fun `the ML-DSA half can't be taken out`() {
        val p = parts(encrypt())
        val body = p.chunks.fold(ByteArray(0), ByteArray::plus)
        val edKey = p.trailer.copyOfRange(1, 33)
        val edSignature = p.trailer.copyOfRange(1 + 1984, 1 + 1984 + 64)
        val file = p.header + body + byteArrayOf(1) + edKey + edSignature
        assertContains(assertRefused(file, "below the floor"), "quantum")
        val e = assertFailsWith<BackupException> { decrypt(file, expectedSigner = null, floor = CryptoFloor.CLASSIC) }
        assertContains(e.message!!, "changed or damaged")
    }

    @Test
    fun `classic backups need the classic floor`() {
        val key = HybridKem.generate(KemAlgorithm.X25519)
        val classicKem = encrypt(to = key)
        assertFailsWith<BackupException> { decrypt(classicKem, key) }
        assertContentEquals(content, decrypt(classicKem, key, floor = CryptoFloor.CLASSIC).second)
        val by = HybridSignature.generate(SignatureAlgorithm.ED25519)
        assertFailsWith<BackupException> { decrypt(encrypt(by = by), expectedSigner = by.publicKey.fingerprint) }
    }

    @Test
    fun `a pinned signer refuses a backup made by someone else for the same recipient`() {
        val stranger = HybridSignature.generate(SignatureAlgorithm.ED25519_MLDSA65)
        val forged = encrypt(by = stranger)
        assertContains(assertRefused(forged, "pinned", expectedSigner = signer.publicKey.fingerprint), "different key than the one you expect")
        val (info, _) = decrypt(forged, expectedSigner = null)
        assertFalse(info.signerPinned)
        assertEquals(stranger.publicKey.fingerprint, info.signer)

        val spaced = signer.publicKey.fingerprint.uppercase().chunked(4).joinToString(" ")
        assertTrue(decrypt(encrypt(), expectedSigner = spaced).first.signerPinned)
        assertFailsWith<BackupException> { decrypt(encrypt(), expectedSigner = signer.publicKey.fingerprint.dropLast(1)) }
    }

    @Test
    fun `an existing output file is never overwritten`() {
        val input = dir.resolve("in").also { it.writeBytes(encrypt()) }
        val output = dir.resolve("out").also { it.writeBytes(byteArrayOf(7)) }
        assertFailsWith<BackupException> { BackupDecryptor.decrypt(input, output, recipient, null) }
        assertContentEquals(byteArrayOf(7), output.readBytes())
    }

    @Test
    fun `a file from the first version of the format still opens`() {
        // Made once by this code and kept, so an accidental change to the format fails here.
        val key = KemPrivateKey(KemAlgorithm.X25519, ByteArray(32) { it.toByte() })
        val (info, plain) = decrypt(Base64.getDecoder().decode(GOLDEN), key, GOLDEN_SIGNER, CryptoFloor.CLASSIC)
        assertEquals("golden backup", plain.decodeToString())
        assertEquals(7, info.anchor.sequence)
    }

    private companion object {
        const val GOLDEN = "QVRIRU5BQksBAV5+h+W2MR99bCLsXJXHC/nHvQwugGFpi6NG9GH+zylHwKLglQ5b/cLgHLZ7UcieeRxbS/1qAgvW3MR8zAFVBnAAAAAAAAAABw" +
            "cHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHAQAAAB0zIjUxNM7Ic/wyMuWvggvFhhxy+8Fgj7snJjBW6wEprLrhQbzK8LIuGpTTTQvH" +
            "Nh5SbQv+EsiXlLyTIpZt16YrMh+w7AD5D9K2K1dxfrAjy2Jd302v9ErHTd11vahJFiHOK5Bn0idi3pcgzxBI25Q73JtRxgjQerQq/Xotjwo="
        const val GOLDEN_SIGNER = "2e6054a71ec56a153107efc75e3345192cdfc9830ead432042cb72ab561e6ec6"
    }
}
