package com.athena.server.backup

import java.io.BufferedOutputStream
import java.io.IOException
import java.io.OutputStream
import java.nio.channels.Channels
import java.nio.channels.FileChannel
import java.nio.file.FileAlreadyExistsException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.FileAttribute
import java.nio.file.attribute.PosixFilePermissions

/** A backup that couldn't be made, read or decrypted. [message] is plain text for the owner, without secrets. */
class BackupException(message: String, cause: Throwable? = null) : RuntimeException(message, cause)

/** Files only their owner can read, that either appear whole under their real name or not at all. */
internal object PrivateFiles {
    /** Backups are decrypted on another machine, which may be Windows and have no POSIX permissions. */
    fun isPosix(path: Path): Boolean = "posix" in path.fileSystem.supportedFileAttributeViews()

    /** Creates an empty file with mode 0600. Fails if there is one already, also if it is a link. */
    fun create(path: Path) {
        Files.createFile(path, *mode(path, "rw-------"))
    }

    fun createDirectory(path: Path) {
        Files.createDirectory(path, *mode(path, "rwx------"))
    }

    /**
     * Writes [target] through a temporary file next to it: mode 0600, flushed to the disk, then renamed. An existing
     * [target] is never replaced, and nothing is left behind when [write] fails.
     */
    fun writeNew(target: Path, write: (OutputStream) -> Unit) {
        if (Files.exists(target)) throw BackupException("$target already exists. It was left as it is.")
        val temp = target.resolveSibling("$TEMP_PREFIX${target.fileName}")
        try {
            create(temp)
        } catch (e: FileAlreadyExistsException) {
            throw BackupException("$temp is in the way. Is another run still going? Delete it if not.")
        } catch (e: IOException) {
            throw BackupException("$target can't be created there.", e)
        }
        try {
            FileChannel.open(temp, StandardOpenOption.WRITE).use { channel ->
                val out = BufferedOutputStream(Channels.newOutputStream(channel), 128 * 1024)
                write(out)
                out.flush()
                channel.force(true)
            }
            Files.move(temp, target)
            syncDirectory(target.toAbsolutePath().parent)
        } catch (e: IOException) {
            throw BackupException("Making $target failed while reading or writing (${e.javaClass.simpleName}). Is there enough space?", e)
        } finally {
            Files.deleteIfExists(temp)
        }
    }

    /** Makes the rename itself survive a power cut. Not possible, and not needed, on Windows. */
    private fun syncDirectory(directory: Path) {
        if (!isPosix(directory)) return
        try {
            FileChannel.open(directory, StandardOpenOption.READ).use { it.force(true) }
        } catch (e: IOException) {
            // Some network drives can't sync a directory. The file itself is already on the disk.
        }
    }

    private fun mode(path: Path, permissions: String): Array<FileAttribute<*>> =
        if (isPosix(path)) arrayOf(PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString(permissions))) else emptyArray()

    const val TEMP_PREFIX = ".tmp-"
}
