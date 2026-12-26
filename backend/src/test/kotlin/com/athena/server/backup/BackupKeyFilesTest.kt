package com.athena.server.backup

import com.athena.server.crypto.KemAlgorithm
import kotlinx.coroutines.runBlocking
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import kotlin.io.path.ExperimentalPathApi
import kotlin.io.path.deleteRecursively
import kotlin.io.path.exists
import kotlin.io.path.readLines
import kotlin.io.path.readText
import kotlin.io.path.writeText
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull

class BackupKeyFilesTest {
    private val dir: Path = Files.createTempDirectory("athena-keys")
    private val public = dir.resolve("athena-backup.pub")
    private val private = dir.resolve("athena-backup.key")

    @OptIn(ExperimentalPathApi::class)
    @AfterTest
    fun cleanUp() = dir.deleteRecursively()

    @Test
    fun `both files read back as one pair, owner-only`() = runBlocking {
        for (algorithm in KemAlgorithm.entries) {
            val made = BackupKeyFiles.generate(algorithm, public, private)
            assertContentEquals(made.encoded, BackupKeyFiles.readPublic(public).encoded)
            assertContentEquals(made.encoded, BackupKeyFiles.readPrivate(private).publicKey.encoded)
            assertEquals(algorithm, BackupKeyFiles.algorithmOf(public))
            for (file in listOf(public, private)) {
                assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file)))
                Files.delete(file)
            }
        }
        assertNull(BackupKeyFiles.algorithmOf(public))
        assertNull(BackupKeyFiles.algorithmOf(null))
    }

    @Test
    fun `nothing is ever overwritten and no half pair is left`() {
        public.writeText("mine")
        assertFailsWith<BackupException> { BackupKeyFiles.generate(KemAlgorithm.X25519_MLKEM768, public, private) }
        assertEquals("mine", public.readText())
        assertFalse(private.exists())

        val nowhere = dir.resolve("missing/athena-backup.pub")
        assertFailsWith<BackupException> { BackupKeyFiles.generate(KemAlgorithm.X25519_MLKEM768, nowhere, private) }
        assertFalse(private.exists(), "the private file is taken back when the public one can't be written")
    }

    @Test
    fun `the two halves can't be mixed up`() {
        BackupKeyFiles.generate(KemAlgorithm.X25519_MLKEM768, public, private)
        assertContains(assertFailsWith<BackupException> { BackupKeyFiles.readPublic(private) }.message!!, "wrong half")
        assertContains(assertFailsWith<BackupException> { BackupKeyFiles.readPrivate(public) }.message!!, "wrong half")
    }

    @Test
    fun `damaged files are refused without quoting them`() {
        BackupKeyFiles.generate(KemAlgorithm.X25519_MLKEM768, public, private)
        val lines = private.readLines()
        val key = lines[3].removePrefix("key ")
        // Not the first letter: X25519 ignores the lowest bits of a private key, so some changes there leave the same key.
        val changedKey = key.replaceRange(10, 11, if (key[10] == 'A') "B" else "A")
        val broken = listOf(
            "", "hello", lines.take(3).joinToString("\n"), (lines + "more").joinToString("\n"),
            listOf(lines[0], "algorithm x25519-mlkem1024", lines[2], lines[3]).joinToString("\n"),
            listOf(lines[0], "algorithm rot13", lines[2], lines[3]).joinToString("\n"),
            listOf(lines[0], lines[1], lines[2], "key !!!").joinToString("\n"),
            listOf(lines[0], lines[1], lines[2], "key ${key.drop(4)}").joinToString("\n"),
            listOf(lines[0], lines[1], lines[2], "key $changedKey").joinToString("\n"),
            lines.joinToString("\n") + " ".repeat(9000),
        )
        for (text in broken) {
            private.writeText(text)
            val message = assertFailsWith<BackupException> { BackupKeyFiles.readPrivate(private) }.message!!
            assertFalse(key.take(20) in message)
        }
        private.writeText(lines.joinToString("\r\n"))
        assertEquals(KemAlgorithm.X25519_MLKEM768, BackupKeyFiles.readPrivate(private).algorithm, "Windows line ends are fine")
    }
}
