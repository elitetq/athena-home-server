package com.athena.server.tools

import com.athena.server.Core
import com.athena.server.audit.AuditAnchor
import com.athena.server.audit.AuditReader
import com.athena.server.auth.AccountAdmin
import com.athena.server.auth.AccountAdminException
import com.athena.server.auth.TotpSetup
import com.athena.server.backup.BackupDecryptor
import com.athena.server.backup.BackupException
import com.athena.server.backup.BackupKeyFiles
import com.athena.server.config.AppConfig
import com.athena.server.config.ConfigException
import com.athena.server.config.ConfigLoader
import com.athena.server.config.CryptoFloor
import com.athena.server.config.EmergencyConfig
import com.athena.server.connectors.ProcessRunner
import com.athena.server.connectors.Systemctl
import com.athena.server.crypto.HybridCryptoException
import com.athena.server.crypto.KemAlgorithm
import com.athena.server.killswitch.UnitState
import com.athena.server.killswitch.stateOf
import com.athena.server.models.Actor
import com.athena.server.plugins.ApiException
import com.athena.server.repository.Database
import com.athena.server.repository.StorageException
import com.athena.server.services.Notification
import com.athena.server.services.Notifier
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.FileTime
import java.nio.file.attribute.PosixFilePermissions
import java.time.Clock
import java.time.Instant
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import kotlin.concurrent.thread
import kotlin.system.exitProcess
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

fun main(args: Array<String>) {
    exitProcess(AdminCli(ConsoleTerminal).run(args.toList()))
}

/** The person at the keyboard. Tests stand in for them. */
interface Terminal {
    fun say(text: String = "")
    fun complain(text: String)
    fun ask(question: String): String

    /** Like [ask], without showing what is typed when there is a real terminal. */
    fun askSecret(question: String): String
}

object ConsoleTerminal : Terminal {
    override fun say(text: String) = println(text)
    override fun complain(text: String) = System.err.println(text)

    override fun ask(question: String): String {
        print("$question: ")
        System.out.flush()
        return readlnOrNull() ?: throw UsageException("There was no answer.")
    }

    override fun askSecret(question: String): String {
        val console = System.console() ?: return ask(question)
        return console.readPassword("%s: ", question)?.concatToString() ?: throw UsageException("There was no answer.")
    }
}

/** The command itself was wrong. */
class UsageException(message: String) : RuntimeException(message)

/**
 * `athena-admin`: the owner's tool on the Pi, for what must not be possible over the network. A shell on the Pi is the
 * boundary. It shares the database with the running server, which notices the changes within seconds.
 */
class AdminCli(
    private val terminal: Terminal,
    private val clock: Clock = Clock.systemUTC(),
    private val emergencyConfig: () -> EmergencyConfig = ConfigLoader::emergency,
    /** Longest `kill` waits for the settings and the database, which can hang with a dying SD card. */
    private val killWait: Duration = 10.seconds,
    /** Given true for everything but `check-config`, which must see what the server would see. */
    private val loadConfig: (forAdmin: Boolean) -> AppConfig = ConfigLoader::fromEnvironment,
) {
    /** Runs one command. 0: done, 1: it didn't work or something is wrong, 2: not a command. */
    fun run(args: List<String>): Int = try {
        runBlocking { dispatch(args) }
    } catch (e: UsageException) {
        terminal.complain("${e.message}\nRun athena-admin help to see every command.")
        2
    } catch (e: Exception) {
        // These are written for the owner and hold no secrets. Anything else could, so only its kind is shown.
        terminal.complain(
            when (e) {
                is AccountAdminException, is BackupException, is ConfigException, is StorageException, is ApiException,
                is HybridCryptoException,
                -> e.message.orEmpty()
                else -> "It failed (${e.javaClass.simpleName})."
            },
        )
        1
    }

    private suspend fun dispatch(args: List<String>): Int {
        val rest = args.drop(1)
        return when (args.firstOrNull()) {
            null, "help", "-h", "--help" -> done { terminal.say(HELP) }
            "init" -> init(rest)
            "check-config" -> checkConfig(rest)
            "status" -> none(rest) { withCore(::status) }
            "user" -> user(rest)
            "lockdown" -> none(rest) { withCore(::lockdown) }
            "kill" -> none(rest) { kill() }
            "unkill" -> none(rest) { withCore(::unkill) }
            "audit" -> audit(rest)
            "backup" -> backup(rest)
            else -> throw UsageException("There is no command '${args.first()}'.")
        }
    }

    // ---- setting up

    private fun init(args: List<String>): Int {
        noMore(args)
        val config = loadConfig(true)
        if (Files.exists(config.databasePath)) {
            terminal.say("${config.databasePath} is already there. It was left as it is.")
            return 0
        }
        checkOwner(config)
        Database.open(config.databasePath, create = true).close()
        terminal.say("Created ${config.databasePath}. Lockdown is on. Next: athena-admin user add")
        terminal.say("Now copy /etc/athena/credentials/athena-secret-key to a safe place off this Pi. $NEEDS_KEY")
        return 0
    }

    private fun checkConfig(args: List<String>): Int {
        noMore(args)
        val config = loadConfig(false)
        fun on(what: Any?) = if (what == null || what == false) "off" else "on"
        terminal.say("The settings are fine.")
        config.warnings.forEach(terminal::complain)
        terminal.say("  tunnel listener    ${on(config.listeners.tunnel)}")
        terminal.say("  private listener   ${on(config.listeners.private)}")
        terminal.say("  Cloudflare Access  ${on(config.cfAccess)}")
        terminal.say("  passkeys           ${on(config.auth.webAuthn)}")
        terminal.say("  PC                 ${on(config.pc)}")
        terminal.say("  Pi-hole            ${on(config.pihole)}")
        terminal.say("  phone alerts       ${on(config.ntfy)}")
        terminal.say("  backups            ${on(config.backup.recipientFile != null && config.backup.dir != null)}")
        terminal.say("  remote desktop     ${on(config.remote.enabled)}")
        return 0
    }

    // ---- accounts

    private suspend fun user(args: List<String>): Int {
        val rest = args.drop(1)
        return when (args.firstOrNull()) {
            "add" -> none(rest) { withCore { addUser(it.accounts) } }
            "list" -> none(rest) { withCore { listUsers(it.accounts) } }
            "unblock" -> withUser(rest) { accounts, name ->
                terminal.say("Lifted ${accounts.unblock(name)} block(s). $name can sign in again.")
            }
            "sign-out" -> withUser(rest) { accounts, name -> terminal.say("Ended ${accounts.signOutEverywhere(name)} session(s).") }
            "reset-password" -> withUser(rest) { accounts, name ->
                accounts.resetPassword(name, newSecret("New password", accounts::checkPassword))
                terminal.say("The password was changed and every session was ended.")
                terminal.say(AccountAdmin.VAULT_NOTE)
            }
            "reset-totp" -> withUser(rest) { accounts, name ->
                val setup = accounts.startTotpReset(name)
                enrol(setup) { accounts.finishTotpReset(setup, it) }
                terminal.say("The authenticator was replaced and every session was ended.")
            }
            "recovery-codes" -> withUser(rest) { accounts, name -> showCodes(accounts.newRecoveryCodes(name)) }
            "passkeys" -> withUser(rest) { accounts, name ->
                val passkeys = accounts.listPasskeys(name)
                if (passkeys.isEmpty()) terminal.say("$name has no passkeys.")
                passkeys.forEach { terminal.say("${it.id}  ${it.label}  for ${it.rpId}  added ${time(it.createdAt)}") }
            }
            "remove-passkey" -> {
                if (rest.size != 2) throw UsageException("Give a user name and a passkey number.")
                val id = rest[1].toLongOrNull() ?: throw UsageException("The passkey number is in athena-admin user passkeys <name>.")
                withCore {
                    it.accounts.removePasskey(rest[0], id)
                    done { terminal.say("The passkey was removed and every session was ended.") }
                }
            }
            else -> throw UsageException("Use user add, list, unblock, sign-out, reset-password, reset-totp, recovery-codes, passkeys or remove-passkey.")
        }
    }

    private suspend fun addUser(accounts: AccountAdmin): Int {
        accounts.checkCanCreate()
        val name = terminal.ask("User name").trim()
        accounts.checkUsername(name)
        val display = terminal.ask("Name to show (empty for the same)")
        val password = newSecret("Password", accounts::checkPassword)
        terminal.say("The master password turns Lockdown off and opens the vault. Nothing can recover it.")
        val master = newSecret("Master password") { accounts.checkMasterPassword(password, it) }
        val account = accounts.startCreate(name, display, password, master)
        enrol(account.totp) { showCodes(accounts.finishCreate(account, it).recoveryCodes) }
        terminal.say("$name was created. Sign in, then add a passkey for each address.")
        return 0
    }

    private suspend fun listUsers(accounts: AccountAdmin): Int {
        val all = accounts.list()
        if (all.isEmpty()) terminal.say("There are no users yet. Run athena-admin user add.")
        all.forEach { u ->
            val blocked = if (u.blockedOn.isEmpty()) "" else ", BLOCKED on ${u.blockedOn.joinToString { it.name.lowercase() }}"
            terminal.say(
                "${u.username} (${u.displayName}): authenticator ${if (u.totp) "yes" else "NO"}, ${u.passkeys} passkey(s), " +
                    "${u.recoveryCodesLeft} recovery codes left, ${u.sessions} session(s)$blocked",
            )
        }
        return 0
    }

    /** Shows the secret and asks for a code until one is right, so a typing mistake doesn't mean starting over. */
    private suspend fun enrol(setup: TotpSetup, finish: suspend (String) -> Unit) {
        terminal.say("Add Athena to your authenticator app with this secret (type: time-based):")
        terminal.say("  ${setup.secretText.chunked(4).joinToString(" ")}")
        terminal.say("or this address: ${setup.otpauthUri}")
        repeat(CODE_TRIES) { attempt ->
            try {
                return finish(terminal.ask("Code from the app").filterNot { it.isWhitespace() })
            } catch (e: AccountAdminException) {
                if (attempt == CODE_TRIES - 1) throw e
                terminal.complain(e.message.orEmpty())
            }
        }
    }

    private fun showCodes(codes: List<String>) {
        terminal.say("Recovery codes. Each works once. Write them down now, they are not shown again:")
        codes.forEach { terminal.say("  $it") }
    }

    private fun newSecret(what: String, check: (String) -> Unit): String {
        val first = terminal.askSecret(what)
        check(first)
        if (terminal.askSecret("$what again") != first) throw AccountAdminException("They weren't the same. Nothing was changed.")
        return first
    }

    // ---- Lockdown and the kill switch

    private suspend fun lockdown(core: Core): Int {
        core.lockdown.turnOn(Actor.SYSTEM, VIA)
        terminal.say("Lockdown is on. A running server follows within a few seconds.")
        return 0
    }

    private suspend fun kill(): Int {
        val core = try {
            within(killWait) {
                val config = loadConfig(true)
                checkOwner(config)
                Core(config, Database.open(config.databasePath, create = false), clock, ::WaitingNotifier)
            }
        } catch (e: Exception) {
            return killWithoutDatabase(e)
        }
        return use(core, checkKey = false) {
            val result = core.killSwitch.engage(Actor.SYSTEM, VIA)
            terminal.say("The kill switch is on. Athena is closed to the internet.")
            result.problems.forEach { terminal.complain(it) }
            if (result.problems.isEmpty()) 0 else 1
        }
    }

    /** Wrong settings or a broken database must not keep the tunnel open. The file alone keeps it down, also after a restart. */
    private suspend fun killWithoutDatabase(reason: Exception): Int = coroutineScope {
        val config = emergencyConfig()
        val systemd = Systemctl(config.systemctl, ProcessRunner())
        // At the same time: the file can hang with the SD card, and stopping a tunnel can take 30 s.
        val stops = config.tunnelUnits.map { unit ->
            async(Dispatchers.IO) {
                systemd.stop(unit)
                unit.takeIf { systemd.stateOf(it) != UnitState.STOPPED }
            }
        }
        val file = config.dataDir.resolve(Core.KILL_SWITCH_FILE)
        val saved = runCatching {
            within(killWait) {
                // On already: the new time tells a release that is running right now that it was pressed again.
                if (Files.exists(file)) runCatching { Files.setLastModifiedTime(file, FileTime.from(clock.instant())) }
                else Files.createFile(file, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))
            }
        }.isSuccess
        val up = stops.awaitAll().filterNotNull()
        terminal.complain(when (reason) {
            is ConfigException -> reason.message.orEmpty()
            is TimeoutException -> "The SD card doesn't answer."
            else -> "The database can't be opened."
        })
        terminal.complain("So only the tunnel was closed. Lockdown and the sessions weren't touched.")
        if (config.tunnelUnits.isEmpty()) terminal.complain("ATHENA_TUNNEL_UNIT isn't set, so no tunnel was stopped. Stop it with systemctl.")
        if (!saved) terminal.complain("The kill switch couldn't be saved. A restart would open the tunnel again.")
        up.forEach { terminal.complain("$it may still be running. Stop it with systemctl.") }
        1
    }

    /** Runs [work] on a thread of its own, which is left behind if it takes too long: a read that hangs can't be stopped. */
    private fun <T> within(limit: Duration, work: () -> T): T {
        val result = CompletableFuture<T>()
        thread(isDaemon = true, name = "kill") {
            try {
                result.complete(work())
            } catch (e: Throwable) {
                result.completeExceptionally(e)
            }
        }
        return try {
            result.get(limit.inWholeMilliseconds, TimeUnit.MILLISECONDS)
        } catch (e: ExecutionException) {
            throw e.cause as? Exception ?: e
        }
    }

    private suspend fun unkill(core: Core): Int {
        val released = core.killSwitch.release(Actor.SYSTEM, core.killSwitch.presses())
        terminal.say("The kill switch is off. Lockdown stays as it was. The tunnel is ${released.tunnel.wire.replace('_', ' ')}.")
        return 0
    }

    private suspend fun status(core: Core): Int {
        val config = core.config
        terminal.say("Kill switch:  ${if (core.killSwitchFlag.engaged) "ON" else "off"}")
        terminal.say("Lockdown:     ${if (core.lockdown.isOn()) "on" else "off"}")
        listOfNotNull(config.tunnelUnit, config.remote.streamTunnel).forEach {
            terminal.say("${it.unit}: ${core.systemd.stateOf(it.unit).wire}")
        }
        terminal.say("Users:        ${core.users.count()}")
        terminal.say("Last backup:  ${core.backups.newestAt()?.let(::time) ?: if (core.backups.configured) "none yet" else "not set up"}")
        terminal.say("Log signed:   ${AuditReader(core.db).lastCheckpoint()?.let { "${time(it.at)}, up to entry ${it.sequence}" } ?: "not yet"}")
        return 0
    }

    // ---- the audit log and backups

    private suspend fun audit(args: List<String>): Int {
        if (args.firstOrNull() != "verify" || args.size > 2) throw UsageException("Use audit verify, and an anchor from your phone or a backup if you have one.")
        val anchor = args.getOrNull(1)?.let { AuditAnchor.parse(it) ?: throw UsageException("An anchor looks like 1234:<64 hex digits>.") }
        return withCore { core ->
            val report = core.verifier.verify(anchor)
            terminal.say("${report.entries} entries, ${report.validCheckpoints} valid signatures, signed up to entry ${report.signedUpTo}.")
            terminal.say("The log ends at ${report.head}")
            report.problems.forEach { terminal.complain(it) }
            when {
                !report.ok -> terminal.complain("The log was changed or is damaged.")
                anchor == null -> terminal.say("Nothing is wrong inside the log. Only an anchor from outside the Pi can show that all of it was replaced.")
                else -> terminal.say("The log is intact and matches the anchor.")
            }
            if (report.ok) 0 else 1
        }
    }

    private suspend fun backup(args: List<String>): Int {
        val rest = args.drop(1)
        return when (args.firstOrNull()) {
            "run" -> none(rest) {
                withCore { core ->
                    val made = core.backups.create()
                    terminal.say("Made ${made.file} (${made.bytes / 1024} KiB, ${made.kem.id}).")
                    terminal.say("Signed by ${made.signer}")
                    terminal.say(NEEDS_KEY)
                    0
                }
            }
            "signer" -> none(rest) {
                withCore { core ->
                    val signer = core.signingKeys.current(core.crypto.current().signature).publicKey.fingerprint
                    done { terminal.say(signer) }
                }
            }
            // These two are for another computer: they need neither the settings nor the database.
            "keygen" -> keygen(rest)
            "decrypt" -> decrypt(rest)
            else -> throw UsageException("Use backup run, signer, keygen or decrypt.")
        }
    }

    private fun keygen(args: List<String>): Int {
        val o = Options(args, values = setOf("--algorithm"))
        if (o.plain.size != 2) throw UsageException("Give two file names: backup keygen <public file> <private file>.")
        val algorithm = o["--algorithm"]?.let { KemAlgorithm.byId(it) ?: throw UsageException("There is no algorithm '$it'.") } ?: KemAlgorithm.X25519_MLKEM768
        BackupKeyFiles.generate(algorithm, Path.of(o.plain[0]), Path.of(o.plain[1]))
        terminal.say("Copy ${o.plain[0]} to the Pi. Never copy ${o.plain[1]} there: it opens every backup, and without it they are useless.")
        terminal.say("Keep a second copy of it offline. It isn't protected by a password.")
        terminal.say(NEEDS_KEY)
        return 0
    }

    private fun decrypt(args: List<String>): Int {
        val o = Options(args, values = setOf("--key", "--signer"), flags = setOf("--allow-classic"))
        val key = o["--key"]
        if (o.plain.size != 2 || key == null) throw UsageException("Use backup decrypt <backup> <new file> --key <private file> [--signer <fingerprint>].")
        val floor = if ("--allow-classic" in o) CryptoFloor.CLASSIC else CryptoFloor.HYBRID
        val made = BackupDecryptor.decrypt(Path.of(o.plain[0]), Path.of(o.plain[1]), BackupKeyFiles.readPrivate(Path.of(key)), o["--signer"], floor)
        terminal.say("Wrote ${o.plain[1]} (${made.bytes / 1024} KiB). It is NOT encrypted: delete it when you are done.")
        terminal.say("Signed by ${made.signer}")
        terminal.say("Audit log anchor ${made.anchor}")
        terminal.say(NEEDS_KEY)
        terminal.say("On the Pi, run athena-admin user sign-out and user recovery-codes for each user after restoring it: sign-outs and used codes since the backup are undone.")
        if (!made.signerPinned) {
            terminal.complain("Nobody checked who made this backup. Anyone with the public key could have. Compare the signer with athena-admin backup signer on the Pi.")
        }
        return 0
    }

    // ---- helpers

    /** Splits `--name value` and `--flag` from the rest. */
    private class Options(args: List<String>, values: Set<String>, private val flags: Set<String> = emptySet()) {
        val plain = mutableListOf<String>()
        private val given = HashMap<String, String>()

        init {
            val left = args.iterator()
            while (left.hasNext()) {
                val arg = left.next()
                when {
                    arg in flags -> given[arg] = ""
                    arg in values -> given[arg] = if (left.hasNext()) left.next() else throw UsageException("$arg needs a value.")
                    arg.startsWith("--") -> throw UsageException("There is no option '$arg'.")
                    else -> plain += arg
                }
            }
        }

        operator fun get(name: String): String? = given[name]
        operator fun contains(flag: String): Boolean = flag in given
    }

    private suspend fun withUser(args: List<String>, action: suspend (AccountAdmin, String) -> Unit): Int {
        val name = args.singleOrNull() ?: throw UsageException("Give one user name.")
        return withCore {
            action(it.accounts, name)
            0
        }
    }

    private suspend fun withCore(action: suspend (Core) -> Int): Int {
        val config = loadConfig(true)
        checkOwner(config)
        return use(Core(config, Database.open(config.databasePath, create = false), clock, ::WaitingNotifier), checkKey = true, action)
    }

    private suspend fun use(core: Core, checkKey: Boolean, action: suspend (Core) -> Int): Int = try {
        if (checkKey) core.checkSecretKey()
        core.killSwitchFlag.load()
        action(core)
    } finally {
        if ((core.notifier as? WaitingNotifier)?.finish() == false) terminal.complain("The alert didn't reach your phone.")
        core.audit.flush(all = true)
        core.close()
    }

    /** SQLite files made by root (or anyone else) would lock the server out of its own database. */
    private fun checkOwner(config: AppConfig) {
        val dir = config.dataDir
        if (!Files.exists(dir)) return
        val owner = Files.getOwner(dir).name
        if (owner != System.getProperty("user.name")) throw StorageException("$dir belongs to $owner. Run this as that user, on the Pi with: sudo athena-ctl")
    }

    private inline fun done(action: () -> Unit): Int {
        action()
        return 0
    }

    private suspend fun none(args: List<String>, action: suspend () -> Int): Int {
        noMore(args)
        return action()
    }

    private fun noMore(args: List<String>) {
        if (args.isNotEmpty()) throw UsageException("'${args.first()}' is too much here.")
    }

    private fun time(ms: Long): String = Instant.ofEpochMilli(ms).toString()

    private companion object {
        const val VIA = "athena-admin"
        const val CODE_TRIES = 5
        /** Said wherever someone thinks about backups, because it is easy to find out too late. */
        const val NEEDS_KEY = "A backup can only be used together with athena-secret-key from this Pi. It is not in the backup: without a copy of it, nobody can sign in and the vault is lost."

        val HELP = """
            Athena's admin tool. On the Pi, run it as: sudo athena-ctl <command>

              init                              create the database (once)
              check-config                      check the settings
              status                            kill switch, Lockdown, tunnels, backups

              user add                          create the owner account (single-user)
              user list
              user unblock <name>               lift a sign-in block
              user sign-out <name>              end every session
              user reset-password <name>
              user reset-totp <name>            replace the authenticator app
              user recovery-codes <name>        make new ones
              user passkeys <name>
              user remove-passkey <name> <number>

              lockdown                          turn Lockdown on
              kill                              close Athena to the internet
              unkill                            open it again

              audit verify [anchor]             check the security log

              backup run                        make a backup now
              backup signer                     the fingerprint that signs backups
              backup keygen <public file> <private file> [--algorithm x25519-mlkem1024]
              backup decrypt <backup> <new file> --key <private file> [--signer <fingerprint>] [--allow-classic]
                                                these two are for another computer, never the Pi
        """.trimIndent()
    }
}

/** Sends each alert at once and lets the command wait for them, because the process ends right after. */
private class WaitingNotifier(private val inner: Notifier, private val scope: CoroutineScope) : Notifier {
    private val sending = CopyOnWriteArrayList<Deferred<Boolean>>()

    override val configured: Boolean get() = inner.configured

    override fun send(notification: Notification) {
        if (configured) sending += scope.async { inner.sendAndConfirm(notification) }
    }

    override suspend fun sendAndConfirm(notification: Notification): Boolean = inner.sendAndConfirm(notification)

    /** False if an alert wasn't accepted, or not within ten seconds. */
    suspend fun finish(): Boolean = withTimeoutOrNull(10.seconds) { sending.toList().awaitAll().all { it } } ?: false
}
