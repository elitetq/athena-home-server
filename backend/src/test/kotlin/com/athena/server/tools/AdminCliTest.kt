package com.athena.server.tools

import com.athena.server.auth.AccountAdmin
import com.athena.server.auth.TotpService
import com.athena.server.auth.UserRepository
import com.athena.server.config.AppConfig
import com.athena.server.config.ConfigException
import com.athena.server.config.EmergencyConfig
import com.athena.server.crypto.SecretBox
import com.athena.server.models.Actor
import com.athena.server.repository.Database
import com.athena.server.repository.SettingsRepository
import com.athena.server.services.LockdownService
import com.athena.server.testing.MutableClock
import com.athena.server.testing.RecordingAudit
import com.athena.server.testing.RecordingNotifier
import com.athena.server.testing.testConfig
import kotlinx.coroutines.runBlocking
import java.nio.file.Files
import kotlin.io.path.createDirectory
import kotlin.io.path.deleteRecursively
import kotlin.io.path.exists
import kotlin.io.path.listDirectoryEntries
import kotlin.io.path.readBytes
import kotlin.io.path.writeBytes
import kotlin.io.path.writeText
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

class AdminCliTest {
    private val dir = Files.createTempDirectory("athena-cli")
    private val clock = MutableClock()
    private val config = testConfig(
        mapOf(
            "ATHENA_DATA_DIR" to dir.toString(), "ATHENA_RUNTIME_DIR" to "$dir/run",
            "ATHENA_BACKUP_DIR" to "$dir/backups", "ATHENA_BACKUP_RECIPIENT" to "$dir/pub",
        ),
    )

    /** Types [answers] in order. "CODE" is replaced by the code for the secret that was shown. */
    private inner class Person(vararg answers: String) : Terminal {
        val typed = ArrayDeque(answers.toList())
        val seen = mutableListOf<String>()
        override fun say(text: String) { seen += text }
        override fun complain(text: String) { seen += text }
        override fun askSecret(question: String) = ask(question)
        override fun ask(question: String): String = typed.removeFirst().let { answer ->
            if (answer != "CODE") answer
            else TotpService(SecretBox(ByteArray(32)), clock).run { codeAt(shownSecret(), currentStep()) }
        }

        private fun shownSecret(): ByteArray {
            val bits = seen.last { it.startsWith("  ") }.filterNot { it.isWhitespace() }
                .map { "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(it).toString(2).padStart(5, '0') }.joinToString("")
            return bits.chunked(8).filter { it.length == 8 }.map { it.toInt(2).toByte() }.toByteArray()
        }
    }

    /** Never the real settings of this machine. */
    private fun emergency() = EmergencyConfig(dir, dir.resolve("no-systemctl"), listOf("cloudflared-athena.service"))
    private fun run(person: Person, command: String, wait: Duration = 10.seconds, load: (Boolean) -> AppConfig = { config }) =
        AdminCli(person, clock, ::emergency, wait, load).run(command.split(' '))
    private fun run(command: String, vararg answers: String): Pair<Int, String> = Person(*answers).let { run(it, command) to it.seen.joinToString("\n") }

    @OptIn(kotlin.io.path.ExperimentalPathApi::class)
    @AfterTest
    fun clean() = dir.deleteRecursively()

    @Test
    fun `an account from nothing, with a mistyped code on the way`() {
        assertEquals(1, run("user list").first, "init comes first")
        assertEquals(0, run("init").first)
        assertTrue("left as it is" in run("init").second)

        val (exit, seen) = run("user add", "owner", "", PASSWORD, PASSWORD, MASTER, MASTER, "000000", "CODE")
        assertEquals(0, exit, seen)
        assertFalse(PASSWORD in seen || MASTER in seen)
        assertTrue("owner (owner): authenticator yes, 0 passkey(s), 10 recovery codes left" in run("user list").second)
        val (secondExit, secondSeen) = run("user add")
        assertEquals(1, secondExit, "single-user mode refuses a second account before prompting")
        assertTrue("single-user" in secondSeen, secondSeen)
        assertEquals(1, run("user reset-password owner", PASSWORD, "$PASSWORD.").first, "not the same twice")
        assertEquals(0, run("audit verify").first)
    }

    @Test
    fun `the kill switch works from here, even without a database`() {
        run("init")
        run("kill")
        assertTrue("Kill switch:  ON" in run("status").second)
        assertEquals(0, run("unkill").first)
        assertFalse(dir.resolve("killswitch").exists())

        config.databasePath.writeText("this is not a database")
        assertEquals(1, run("kill").first)
        assertTrue(dir.resolve("killswitch").exists())
    }

    @Test
    fun `the kill switch works with settings that can't be read, or another key`() {
        run("init")
        run("status")
        val broken = Person()
        assertEquals(1, run(broken, "kill") { throw ConfigException(listOf("ATHENA_PIHOLE_URL is wrong")) })
        assertTrue(dir.resolve("killswitch").exists())
        val said = broken.seen.joinToString("\n")
        assertTrue("ATHENA_PIHOLE_URL is wrong" in said && "only the tunnel was closed" in said, said)
        assertTrue("cloudflared-athena.service may still be running" in said, said)
        assertEquals(0, run("unkill").first)

        val otherKey = testConfig(mapOf("ATHENA_DATA_DIR" to dir.toString(), "ATHENA_RUNTIME_DIR" to "$dir/run"))
        val person = Person()
        assertEquals(1, run(person, "status") { otherKey })
        assertTrue("isn't the key this database was made with" in person.seen.last(), "${person.seen}")
        run(Person(), "kill") { otherKey }
        assertTrue("Kill switch:  ON" in run("status").second)
    }

    @Test
    fun `pressing it again without a database leaves a sign for a release that is running`() {
        run("init")
        run("kill")
        val file = dir.resolve("killswitch")
        java.nio.file.Files.setLastModifiedTime(file, java.nio.file.attribute.FileTime.fromMillis(12_345))
        run(Person(), "kill") { throw ConfigException(listOf("ATHENA_PIHOLE_URL is wrong")) }
        assertTrue(java.nio.file.Files.getLastModifiedTime(file).toMillis() != 12_345L)
    }

    @Test
    fun `the kill switch doesn't wait for an SD card that hangs`() {
        run("init")
        val person = Person()
        val started = System.nanoTime()
        assertEquals(1, run(person, "kill", 300.milliseconds) { Thread.sleep(60_000); config })
        assertTrue(System.nanoTime() - started < 10_000_000_000)
        assertTrue(dir.resolve("killswitch").exists())
        assertTrue(person.seen.any { "doesn't answer" in it }, "${person.seen}")
    }

    @Test
    fun `a wrong key isn't taken for the right one in a database from before the check`() {
        addOwner()
        fun forget() = Database.open(config.databasePath, create = false).use { db ->
            runBlocking { db.read { c -> c.createStatement().use { it.execute("DELETE FROM settings WHERE key = 'crypto.key_check'") } } }
        }
        val otherKey = testConfig(mapOf("ATHENA_DATA_DIR" to dir.toString(), "ATHENA_RUNTIME_DIR" to "$dir/run"))
        forget()
        assertEquals(1, run(Person(), "status") { otherKey })
        assertEquals(0, run("status").first)
        assertEquals(1, run(Person(), "status") { otherKey })
        assertEquals(0, run("status").first)
    }

    @Test
    fun `only check-config looks at the settings the way the server does`() {
        val asked = mutableListOf<Boolean>()
        run("init")
        for (command in listOf("check-config", "status")) run(Person(), command) { asked += it; config }
        assertEquals(listOf(false, true), asked)
    }

    private fun addOwner() {
        run("init")
        assertEquals(0, run("user add", "owner", "", PASSWORD, PASSWORD, MASTER, MASTER, "CODE").first)
        clock.advance(60.seconds)
    }

    @Test
    fun `every way to reset an account`() {
        addOwner()
        val (reset, note) = run("user reset-password owner", "another long password", "another long password")
        assertEquals(0, reset, note)
        assertTrue(AccountAdmin.VAULT_NOTE in note)
        assertEquals(1, run("user reset-password owner", "short", "short").first)
        assertEquals(0, run("user reset-totp owner", "CODE").first)
        val codes = run("user recovery-codes owner").second.lines().filter { it.startsWith("  ") }
        assertEquals(10, codes.toSet().size)
        assertEquals(0, run("user sign-out owner").first)
        assertEquals(0, run("user unblock owner").first)
        assertTrue("no passkeys" in run("user passkeys owner").second)
        assertEquals(1, run("user remove-passkey owner 1").first)
        assertEquals(2, run("user remove-passkey owner one").first)
        for (command in listOf("sign-out", "unblock", "recovery-codes", "passkeys", "reset-totp")) {
            assertEquals(1, run("user $command nobody").first, command)
        }
        assertEquals(0, run("audit verify").first)
    }

    @Test
    fun `Lockdown can be turned on from here`() {
        addOwner()
        Database.open(config.databasePath, create = false).use { db ->
            runBlocking { LockdownService(SettingsRepository(db, clock), RecordingAudit(), RecordingNotifier()).turnOffVerified(Actor.SYSTEM) }
        }
        assertTrue("Lockdown:     off" in run("status").second)
        assertEquals(0, run("lockdown").first)
        assertTrue("Lockdown:     on" in run("status").second)
    }

    @Test
    fun `a backup opens with the private key only, and only an unchanged one`() {
        addOwner()
        assertEquals(1, run("backup run").first, "there is no key yet")
        dir.resolve("backups").createDirectory()
        assertEquals(0, run("backup keygen $dir/pub $dir/priv").first)
        val (made, said) = run("backup run")
        assertEquals(0, made, said)
        val signer = run("backup signer").second
        assertTrue(signer in said)
        assertTrue("only be used together with athena-secret-key" in said)
        val file = dir.resolve("backups").listDirectoryEntries("*").single()
        assertTrue("Last backup:  none yet" !in run("status").second)

        val (opened, warned) = run("backup decrypt $file $dir/open.db --key $dir/priv")
        assertEquals(0, opened, warned)
        assertTrue("Nobody checked who made this backup" in warned)
        assertTrue("only be used together with athena-secret-key" in warned && "sign-out" in warned)
        Database.open(dir.resolve("open.db"), create = false).use { db ->
            assertEquals(1, runBlocking { UserRepository(db, clock).count() })
        }
        assertFalse("Nobody checked" in run("backup decrypt $file $dir/pinned.db --key $dir/priv --signer $signer").second)
        assertEquals(1, run("backup decrypt $file $dir/pinned.db --key $dir/priv").first, "never overwritten")
        assertEquals(1, run("backup decrypt $file $dir/x.db --key $dir/priv --signer ${"0".repeat(signer.length)}").first)

        run("backup keygen $dir/pub2 $dir/priv2")
        assertEquals(1, run("backup decrypt $file $dir/x.db --key $dir/priv2").first, "someone else's key")
        val bytes = file.readBytes()
        file.writeBytes(bytes.also { it[it.size / 2] = (it[it.size / 2] + 1).toByte() })
        assertEquals(1, run("backup decrypt $file $dir/x.db --key $dir/priv").first, "changed")
        assertEquals(emptyList(), dir.listDirectoryEntries("*x.db*"), "nothing is left behind")
    }

    @Test
    fun `backup keys are made without settings, and wrong commands do nothing`() {
        val person = Person()
        val cli = AdminCli(person, clock, ::emergency, 10.seconds) { error("the settings aren't needed") }
        assertEquals(0, cli.run(listOf("backup", "keygen", "$dir/pub", "$dir/priv")))
        assertEquals(1, cli.run(listOf("backup", "keygen", "$dir/pub", "$dir/priv")), "never overwritten")
        for (wrong in listOf("nothing", "user", "user unblock", "backup decrypt a b", "backup keygen a b --what", "audit verify nonsense", "kill now")) {
            assertEquals(2, cli.run(wrong.split(' ')), wrong)
        }
    }

    private companion object {
        const val PASSWORD = "a long enough password"
        const val MASTER = "something else entirely"
    }
}
