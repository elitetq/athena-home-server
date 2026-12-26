package com.athena.server.backup

import com.athena.server.audit.AuditVerifier
import com.athena.server.audit.ChainedAuditLog
import com.athena.server.config.BackupConfig
import com.athena.server.config.CryptoConfig
import com.athena.server.config.CryptoFloor
import com.athena.server.crypto.CryptoSettingsService
import com.athena.server.crypto.KemAlgorithm
import com.athena.server.crypto.KeyRing
import com.athena.server.crypto.Rand
import com.athena.server.crypto.SigningKeyStore
import com.athena.server.models.Actor
import com.athena.server.models.ClientContext
import com.athena.server.models.UserPrincipal
import com.athena.server.repository.Database
import com.athena.server.repository.SettingKeys
import com.athena.server.repository.SettingsRepository
import com.athena.server.services.AuditType
import com.athena.server.services.MasterPasswordCheck
import com.athena.server.testing.MutableClock
import com.athena.server.testing.RecordingAlerts
import com.athena.server.testing.RecordingAudit
import com.athena.server.testing.RecordingNotifier
import kotlinx.coroutines.runBlocking
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermissions
import java.time.Instant
import kotlin.io.path.ExperimentalPathApi
import kotlin.io.path.createDirectory
import kotlin.io.path.deleteRecursively
import kotlin.io.path.exists
import kotlin.io.path.listDirectoryEntries
import kotlin.io.path.name
import kotlin.io.path.writeText
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.minutes

class BackupServiceTest {
    private val root: Path = Files.createTempDirectory("athena-backup")
    private val runtime = root.resolve("run")
    private val target = root.resolve("backups").createDirectory()
    private val publicFile = root.resolve("key.pub")
    private val privateFile = root.resolve("key")
    private val clock = MutableClock()
    private val db = Database.open(root.resolve("athena.db"), create = true)
    private val keys = SigningKeyStore(db, clock, KeyRing(Rand.bytes(32)).box)
    private val settings = SettingsRepository(db, clock)
    private val audit = RecordingAudit()
    private val notifier = RecordingNotifier()
    private val crypto = CryptoSettingsService(
        settings, CryptoConfig(CryptoFloor.HYBRID, false),
        object : MasterPasswordCheck {
            override suspend fun check(user: UserPrincipal, client: ClientContext, password: String) = false
        },
        audit, RecordingAlerts(), notifier,
    )

    init {
        BackupKeyFiles.generate(KemAlgorithm.X25519_MLKEM768, publicFile, privateFile)
    }

    @OptIn(ExperimentalPathApi::class)
    @AfterTest
    fun cleanUp() {
        db.close()
        root.deleteRecursively()
    }

    private fun service(keep: Int = 3, dir: Path? = target, runtimeDir: Path = runtime) =
        BackupService(db, BackupConfig(publicFile, dir, keep), runtimeDir, root, clock, crypto::current, keys, audit, notifier)

    private fun files() = target.listDirectoryEntries().map { it.name }.sorted()
    private fun snapshots() = runtime.listDirectoryEntries("snapshot-*")

    private suspend fun assertFails(service: BackupService): String {
        val message = assertFailsWith<BackupException> { service.create() }.message!!
        assertEquals(AuditType.BACKUP_FAILED, audit.types().last())
        assertEquals("Backup failed", notifier.sent.last().title)
        assertTrue(!runtime.exists() || snapshots().isEmpty(), "no plain snapshot is left")
        return message
    }

    @Test
    fun `a backup decrypts to a working database that matches its anchor`() = runBlocking {
        val log = ChainedAuditLog(db, clock, notifier)
        repeat(3) { log.record(AuditType.PC_WAKE, Actor.SYSTEM) }
        settings.put(SettingKeys.SITE_NAME, "My Pi")
        val made = service().create()

        assertEquals(listOf("athena-20261223T042640000Z.backup"), files())
        assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(made.file)))
        assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(runtime)))
        assertTrue(snapshots().isEmpty())
        assertEquals("x25519-mlkem768", audit.entries.single { it.type == AuditType.BACKUP_CREATED }.detail["kem"])
        assertFalse("My Pi".toByteArray().let { needle -> Files.readAllBytes(made.file).toList().windowed(needle.size).any { it == needle.toList() } })

        val restored = root.resolve("restored.db")
        val info = BackupDecryptor.decrypt(made.file, restored, BackupKeyFiles.readPrivate(privateFile), made.signer)
        assertTrue(info.signerPinned)
        Database.open(restored, create = false).use { copy ->
            assertEquals("My Pi", SettingsRepository(copy, clock).get(SettingKeys.SITE_NAME))
            val report = AuditVerifier(copy, SigningKeyStore(copy, clock, KeyRing(Rand.bytes(32)).box)).verify(info.anchor)
            assertEquals(3, report.entries)
            assertTrue(report.ok && info.anchor.matches(report.head))
        }
    }

    @Test
    fun `only the newest backups are kept and other files are left alone`() = runBlocking {
        val others = listOf("notes.txt", "athena-old.backup", "athena-20260101T000000000Z.backup.txt")
        others.forEach { target.resolve(it).writeText("mine") }
        target.resolve(".tmp-athena-20260101T000000000Z.backup").writeText("half written")
        val made = (1..5).map { clock.advance(24.hours); service(keep = 3).create().file.name }
        assertEquals((others + made.takeLast(3)).sorted(), files())
    }

    @Test
    fun `a backup made while the clock was wrong is still kept`() = runBlocking {
        repeat(3) { clock.advance(1.hours); service(keep = 2).create() }
        clock.set(Instant.parse("2020-01-01T00:00:00Z").toEpochMilli())
        val made = service(keep = 2).create()
        assertTrue(made.file.exists())
        assertEquals(2, files().size)
    }

    @Test
    fun `a backup key weaker than the setting is refused`() = runBlocking {
        settings.put(SettingKeys.CRYPTO_KEM, "x25519-mlkem1024")
        assertContains(assertFails(service()), "Make a new key")
        Files.delete(publicFile)
        Files.delete(privateFile)
        BackupKeyFiles.generate(KemAlgorithm.X25519, publicFile, privateFile)
        settings.put(SettingKeys.CRYPTO_KEM, "x25519")
        assertContains(assertFails(service()), "Make a new key")
        assertEquals(emptyList(), files())
    }

    @Test
    fun `a missing drive is an error, not a new directory`() = runBlocking {
        val missing = root.resolve("not-mounted")
        assertContains(assertFails(service(dir = missing)), "Is the drive connected")
        assertFalse(missing.exists())
        assertNull(service(dir = missing).newestAt())
    }

    @Test
    fun `a damaged database is not backed up and the old backups stay`() = runBlocking {
        repeat(2) { clock.advance(1.hours); service(keep = 1).create() }
        val before = files()
        db.read { c ->
            c.createStatement().use { st ->
                st.execute("PRAGMA ignore_check_constraints = ON")
                st.execute("INSERT INTO metric_buckets(bucket_start, samples, pc_awake_ratio) VALUES (1, -5, 7)")
            }
        }
        clock.advance(1.hours)
        assertContains(assertFails(service(keep = 1)), "damaged")
        assertEquals(before, files())
    }

    @Test
    fun `a runtime directory that others can write to is refused`() = runBlocking {
        val open = root.resolve("open").createDirectory()
        Files.setPosixFilePermissions(open, PosixFilePermissions.fromString("rwxrwxrwx"))
        assertContains(assertFails(service(runtimeDir = open)), "only Athena can write to")
    }

    @Test
    fun `two backups can't run at once, and a running one's snapshot is not cleaned up`() = runBlocking {
        service().create()
        val snapshot = runtime.resolve("snapshot-1").createDirectory().resolve("athena.db").also { it.writeText("plain") }
        FileChannel.open(root.resolve("backup.lock"), StandardOpenOption.WRITE).use { channel ->
            channel.lock().use {
                assertContains(assertFailsWith<BackupException> { service().create() }.message!!, "still running")
                // The timer and athena-ctl each have a runtime directory of their own.
                assertContains(assertFailsWith<BackupException> { service(runtimeDir = root.resolve("run2")).create() }.message!!, "still running")
                service().cleanUp()
                assertTrue(snapshot.exists())
            }
        }
        service().cleanUp()
        assertFalse(snapshot.exists(), "a snapshot nobody holds was left by a crash")
    }

    @Test
    fun `the newest backup is found by name, without half-written or future ones`() = runBlocking {
        assertNull(service().newestAt())
        val service = service()
        val at = clock.millis()
        service.create()
        assertEquals(at, service.newestAt())

        target.resolve(".tmp-athena-20261223T042700000Z.backup").writeText("half")
        target.resolve("athena-20991231T000000000Z.backup").writeText("wrong clock")
        target.resolve("athena-20261399T000000000Z.backup").writeText("not a date")
        target.resolve("athena-20261223T042700000Z.backup").writeText("newer")
        assertEquals(at, service.newestAt(), "read at most once a minute")
        clock.advance(1.minutes)
        assertEquals(at + 20_000, service.newestAt())
    }

    @Test
    fun `backups that aren't set up say so`() = runBlocking {
        val service = BackupService(db, BackupConfig(null, null, 3), runtime, root, clock, crypto::current, keys, audit, notifier)
        assertFalse(service.configured)
        assertNull(service.newestAt())
        assertContains(assertFailsWith<BackupException> { service.create() }.message!!, "ATHENA_BACKUP_RECIPIENT")
    }
}
