package com.athena.server.backup

import com.athena.server.audit.AuditAnchor
import com.athena.server.audit.AuditChain
import com.athena.server.config.BackupConfig
import com.athena.server.crypto.CryptoChoice
import com.athena.server.crypto.HybridCryptoException
import com.athena.server.crypto.KemAlgorithm
import com.athena.server.crypto.SigningKeyStore
import com.athena.server.models.Actor
import com.athena.server.repository.Database
import com.athena.server.services.AuditLog
import com.athena.server.services.AuditType
import com.athena.server.services.BackupStatus
import com.athena.server.services.Notification
import com.athena.server.services.Notifier
import com.athena.server.services.Priority
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.asExecutor
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.slf4j.LoggerFactory
import java.io.IOException
import java.nio.channels.FileChannel
import java.nio.channels.OverlappingFileLockException
import java.nio.file.FileAlreadyExistsException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermission
import java.sql.DriverManager
import java.sql.SQLException
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.time.format.DateTimeParseException
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.coroutines.resume
import kotlin.io.path.name
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

class CreatedBackup(
    val file: Path,
    val bytes: Long,
    val anchor: AuditAnchor,
    val kem: KemAlgorithm,
    /** Fingerprint of the Pi's signing key. Pin it when decrypting (see [BackupDecryptor]). */
    val signer: String,
)

/**
 * Makes encrypted backups: a snapshot of the database in memory (tmpfs), checked, then encrypted to a key whose private
 * half is not on the Pi. The plain snapshot never touches the SD card and is deleted whatever happens. A lock file in
 * the data directory keeps the daily timer and a backup made by hand apart: each has a runtime directory of its own.
 */
class BackupService(
    private val db: Database,
    private val config: BackupConfig,
    private val runtimeDir: Path,
    private val dataDir: Path,
    private val clock: Clock,
    private val choice: suspend () -> CryptoChoice,
    private val keys: SigningKeyStore,
    private val audit: AuditLog,
    private val notifier: Notifier,
) : BackupStatus {
    private class Newest(val at: Long?, val readAt: Long)

    private val log = LoggerFactory.getLogger(BackupService::class.java)
    private val reading = AtomicBoolean()

    @Volatile
    private var newest: Newest? = null

    override val configured: Boolean get() = config.recipientFile != null && config.dir != null

    /**
     * Read from the file names, at most once a minute. If the drive hangs (a network share that is gone), callers get
     * the last known answer after a few seconds, and no second thread is spent on it.
     */
    override suspend fun newestAt(): Long? {
        val known = newest
        val fresh = known != null && clock.millis() - known.readAt in 0 until CACHE_MS
        if (config.dir == null || fresh || !reading.compareAndSet(false, true)) return known?.at
        withTimeoutOrNull(READ_TIMEOUT) {
            // Not withContext: that would wait for a stuck read even after the timeout.
            suspendCancellableCoroutine { waiting ->
                Dispatchers.IO.asExecutor().execute {
                    try {
                        // A name from the future means the clock was wrong then. It must not hide that backups stopped.
                        val now = clock.millis()
                        newest = Newest(backups(config.dir).map { it.at }.filter { it <= now + CLOCK_SLACK_MS }.maxOrNull(), now)
                    } finally {
                        reading.set(false)
                        waiting.resume(Unit)
                    }
                }
            }
        }
        return newest?.at
    }

    /**
     * Makes one backup. Success and failure are both audited, and a failure also goes to the phone. Throws
     * [BackupException].
     */
    suspend fun create(actor: Actor = Actor.SYSTEM): CreatedBackup {
        val dir = config.dir
        val recipientFile = config.recipientFile
        if (dir == null || recipientFile == null) throw BackupException("Backups aren't set up. Set ATHENA_BACKUP_RECIPIENT and ATHENA_BACKUP_DIR.")
        val made = try {
            withContext(Dispatchers.IO) { make(dir, recipientFile) }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            val failure = when (e) {
                is BackupException -> e
                is HybridCryptoException -> BackupException(e.message.orEmpty(), e)
                else -> BackupException("The backup failed (${e.javaClass.simpleName}). Is there enough space in $dir and $runtimeDir?", e)
            }
            log.error("The backup failed", failure)
            audit.record(AuditType.BACKUP_FAILED, actor, mapOf("reason" to failure.message.orEmpty()))
            // Waits for the phone alert: the command line process ends right after this.
            notifier.sendAndConfirm(
                Notification("Backup failed", "Athena couldn't make its backup. The reason is in the system log on the Pi.", Priority.HIGH, listOf("warning")),
            )
            throw failure
        }
        newest = null
        audit.record(
            AuditType.BACKUP_CREATED, actor,
            mapOf("file" to made.file.name, "bytes" to "${made.bytes}", "kem" to made.kem.id, "anchor" to "${made.anchor}"),
        )
        return made
    }

    /** Deletes a snapshot that a power cut or a kill left behind. Run at start-up. Does nothing during a backup. */
    suspend fun cleanUp() = withContext(Dispatchers.IO) {
        if (!Files.isDirectory(runtimeDir)) return@withContext
        try {
            locked { }
        } catch (e: IOException) {
            log.warn("Couldn't look for leftover snapshots in {}", runtimeDir, e)
        }
    }

    private suspend fun make(dir: Path, recipientFile: Path): CreatedBackup {
        val recipient = BackupKeyFiles.readPublic(recipientFile)
        val wanted = choice()
        if (!recipient.algorithm.atLeast(wanted.kem)) {
            throw BackupException("The backup key is ${recipient.algorithm.id}, but the settings ask for ${wanted.kem.id} or stronger. Make a new key.")
        }
        // Not created here: a missing directory usually means the backup drive isn't mounted.
        if (!Files.isDirectory(dir)) throw BackupException("The backup directory $dir doesn't exist. Is the drive connected?")
        prepareRuntimeDir()
        val signer = keys.current(wanted.signature)

        return locked {
            val work = runtimeDir.resolve("$SNAPSHOT_PREFIX${clock.millis()}")
            PrivateFiles.createDirectory(work)
            try {
                val snapshot = work.resolve("athena.db")
                // SQLite writes into an empty file, so making it first gives the snapshot mode 0600 from the start.
                PrivateFiles.create(snapshot)
                db.snapshotTo(snapshot)
                val anchor = check(snapshot)
                deletePartial(dir)
                val file = dir.resolve(nameFor(clock.instant()))
                PrivateFiles.writeNew(file) { out ->
                    Files.newInputStream(snapshot).use { BackupFormat.write(it, out, recipient, anchor, signer) }
                }
                prune(dir, file)
                CreatedBackup(file, Files.size(file), anchor, recipient.algorithm, signer.publicKey.fingerprint)
            } finally {
                deleteTree(work)
            }
        } ?: throw BackupException("Another backup is still running.")
    }

    /** Checks the snapshot and returns the end of the audit log inside it, so the anchor always fits the content. */
    private fun check(snapshot: Path): AuditAnchor {
        try {
            // Not opened read-only: quick_check then skips the CHECK constraints (seen with SQLite 3.55).
            DriverManager.getConnection("jdbc:sqlite:$snapshot").use { c ->
                val result = c.createStatement().use { st -> st.executeQuery("PRAGMA quick_check").use { if (it.next()) it.getString(1) else "" } }
                if (result != "ok") throw BackupException("The database is damaged, so it was not backed up. Older backups were kept.")
                return AuditChain.head(c)
            }
        } catch (e: SQLException) {
            throw BackupException("The database is damaged, so it was not backed up. Older backups were kept.", e)
        }
    }

    private fun prepareRuntimeDir() {
        if (!Files.exists(runtimeDir)) {
            try {
                runtimeDir.parent?.let(Files::createDirectories)
                PrivateFiles.createDirectory(runtimeDir)
            } catch (e: IOException) {
                throw BackupException("The runtime directory $runtimeDir can't be created.", e)
            }
        }
        val others = setOf(PosixFilePermission.GROUP_WRITE, PosixFilePermission.OTHERS_WRITE)
        if (!Files.isDirectory(runtimeDir) || Files.getPosixFilePermissions(runtimeDir).any { it in others }) {
            throw BackupException("The runtime directory $runtimeDir must be a directory only Athena can write to.")
        }
        val type = Files.getFileStore(runtimeDir).type()
        if (type != "tmpfs") log.warn("{} is on {}, not tmpfs. The plain snapshot will touch the disk.", runtimeDir, type)
    }

    /**
     * Runs [block] while holding the lock file, or returns null if a backup holds it (in this process or another).
     * Whatever snapshot is there once the lock is ours was left behind, so it is deleted first.
     */
    private inline fun <T : Any> locked(block: () -> T): T? {
        val lockFile = dataDir.resolve("backup.lock")
        if (!Files.exists(lockFile, LinkOption.NOFOLLOW_LINKS)) {
            try {
                PrivateFiles.create(lockFile)
            } catch (e: FileAlreadyExistsException) {
                // Another process was faster. Both go on to the lock itself.
            }
        }
        FileChannel.open(lockFile, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS).use { channel ->
            val lock = try {
                channel.tryLock()
            } catch (e: OverlappingFileLockException) {
                null
            } ?: return null
            lock.use {
                list(runtimeDir).filter { it.name.startsWith(SNAPSHOT_PREFIX) }.forEach(::deleteTree)
                return block()
            }
        }
    }

    private fun prune(dir: Path, justMade: Path) {
        // The new one always stays, even if a wrong clock gave it an old name.
        backups(dir).filter { it.file.name != justMade.name }.sortedByDescending { it.at }.drop(config.keep - 1).forEach { old ->
            try {
                Files.deleteIfExists(old.file)
            } catch (e: IOException) {
                log.warn("The old backup {} couldn't be deleted", old.file.name, e)
            }
        }
    }

    /** Half-written files from a run that was killed. The lock is held, so nobody is writing them now. */
    private fun deletePartial(dir: Path) {
        list(dir).filter { it.name.startsWith(PrivateFiles.TEMP_PREFIX) && timeOf(it.name.removePrefix(PrivateFiles.TEMP_PREFIX)) != null }
            .forEach { Files.deleteIfExists(it) }
    }

    private class Found(val file: Path, val at: Long)

    private fun backups(dir: Path): List<Found> = try {
        list(dir).mapNotNull { file -> timeOf(file.name)?.let { Found(file, it) } }
    } catch (e: IOException) {
        emptyList()
    }

    private fun list(dir: Path): List<Path> = Files.newDirectoryStream(dir).use { it.toList() }

    private fun deleteTree(dir: Path) {
        list(dir).forEach { Files.deleteIfExists(it) }
        Files.deleteIfExists(dir)
    }

    companion object {
        private const val SNAPSHOT_PREFIX = "snapshot-"
        private val READ_TIMEOUT = 3.seconds
        private val CACHE_MS = 1.minutes.inWholeMilliseconds
        private val CLOCK_SLACK_MS = 5.minutes.inWholeMilliseconds
        private val NAME = Regex("^athena-([0-9]{8}T[0-9]{9}Z)\\.backup$")
        private val TIME = DateTimeFormatter.ofPattern("uuuuMMdd'T'HHmmssSSS'Z'").withZone(ZoneOffset.UTC)

        internal fun nameFor(at: Instant): String = "athena-${TIME.format(at)}.backup"

        /** When a finished backup was made, or null if [name] is not one of ours (then it is never touched). */
        internal fun timeOf(name: String): Long? {
            val time = NAME.matchEntire(name)?.groupValues?.get(1) ?: return null
            return try {
                Instant.from(TIME.parse(time)).toEpochMilli()
            } catch (e: DateTimeParseException) {
                null
            }
        }
    }
}
