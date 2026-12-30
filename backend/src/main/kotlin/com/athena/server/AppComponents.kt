package com.athena.server

import com.athena.server.audit.AuditCheckpointer
import com.athena.server.audit.AuditReader
import com.athena.server.audit.AuditVerifier
import com.athena.server.audit.ChainedAuditLog
import com.athena.server.auth.AccountAdmin
import com.athena.server.auth.LoginService
import com.athena.server.auth.MasterPasswordService
import com.athena.server.auth.PasskeyService
import com.athena.server.auth.PreAuthStore
import com.athena.server.auth.RecoveryCodeService
import com.athena.server.auth.SessionService
import com.athena.server.auth.SignInLimits
import com.athena.server.auth.StepUpService
import com.athena.server.auth.TotpService
import com.athena.server.auth.UserRepository
import com.athena.server.backup.BackupKeyFiles
import com.athena.server.backup.BackupService
import com.athena.server.config.AppConfig
import com.athena.server.connectors.ConnectorRegistry
import com.athena.server.connectors.Heartbeat
import com.athena.server.connectors.HostChecks
import com.athena.server.connectors.HttpFetcher
import com.athena.server.connectors.LhmClient
import com.athena.server.connectors.NtfyNotifier
import com.athena.server.connectors.PcMonitorService
import com.athena.server.connectors.PiSystemMonitor
import com.athena.server.connectors.PiholeClient
import com.athena.server.connectors.ProcessRunner
import com.athena.server.connectors.ServicePoller
import com.athena.server.connectors.SunshineClient
import com.athena.server.connectors.Systemctl
import com.athena.server.crypto.Argon2Runner
import com.athena.server.crypto.CryptoSettingsService
import com.athena.server.crypto.KeyRing
import com.athena.server.crypto.MasterKey
import com.athena.server.crypto.PasswordHasher
import com.athena.server.crypto.SigningKeyStore
import com.athena.server.killswitch.KillSwitchService
import com.athena.server.killswitch.repeatEvery
import com.athena.server.killswitch.runWithin
import com.athena.server.metrics.HistoryService
import com.athena.server.metrics.MetricsExporter
import com.athena.server.metrics.MetricsRepository
import com.athena.server.metrics.MetricsSampler
import com.athena.server.metrics.Monitors
import com.athena.server.metrics.SdWearService
import com.athena.server.metrics.SettingsService
import com.athena.server.metrics.StorageHealth
import com.athena.server.models.Actor
import com.athena.server.remote.RemoteDesktopService
import com.athena.server.remote.StreamAccessCheck
import com.athena.server.repository.Database
import com.athena.server.repository.SettingKeys
import com.athena.server.repository.SettingsRepository
import com.athena.server.repository.StorageException
import com.athena.server.services.AuditType
import com.athena.server.services.KillSwitchFlag
import com.athena.server.services.LockdownService
import com.athena.server.services.Notifier
import com.athena.server.services.VaultKeyHolder
import com.athena.server.vault.VaultService
import com.athena.server.watchdog.AlertRepository
import com.athena.server.watchdog.AlertService
import com.athena.server.watchdog.NamedJob
import com.athena.server.watchdog.Watchdog
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import java.time.Clock
import kotlin.time.Duration.Companion.seconds

/**
 * The parts that the server and `athena-admin` share: storage, accounts, the audit log, crypto, backups, Lockdown and
 * the kill switch. Wired by hand, in dependency order. Nothing here starts by itself.
 */
class Core(
    val config: AppConfig,
    val db: Database,
    val clock: Clock,
    /** What the rest uses for phone alerts. `athena-admin` wraps it, because it has no worker for the queue. */
    wrapNotifier: (NtfyNotifier, CoroutineScope) -> Notifier = { ntfy, _ -> ntfy },
) : AutoCloseable {
    /** One failure never takes the other loops down. */
    val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val auth = config.auth
    private val keyRing = KeyRing(config.secretKey.copy())

    val http = HttpFetcher()
    val processes = ProcessRunner()
    val systemd = Systemctl(config.system.systemctl, processes)
    val ntfy = NtfyNotifier(config.ntfy, http, clock)
    val notifier: Notifier = wrapNotifier(ntfy, scope)

    val settings = SettingsRepository(db, clock)
    val storage = StorageHealth()
    val alerts = AlertService(AlertRepository(db), notifier, clock, storage, scope)
    val audit = ChainedAuditLog(db, clock, notifier)
    val lockdown = LockdownService(settings, audit, notifier)
    val vaultKeys = VaultKeyHolder()

    val users = UserRepository(db, clock)
    val limits = SignInLimits(db, clock, auth, audit, alerts)
    val sessions = SessionService(db, clock, auth, audit, alerts, notifier)
    val totp = TotpService(keyRing.box, clock)
    val recovery = RecoveryCodeService(db, keyRing.codeKey, clock)
    val passkeys = auth.webAuthn?.let { PasskeyService(db, clock, it, users) }

    private val argon2 = Argon2Runner(auth.argon2MaxWaiting, auth.argon2QueueTimeout)

    /** Lazy: making it runs one full hash, which most admin commands don't need. */
    val hasher by lazy { PasswordHasher(argon2, auth.argon2, keyRing.pepper) }
    val masterKey = MasterKey(argon2, auth.vaultArgon2, keyRing.masterPepper)
    val master = MasterPasswordService(users, masterKey, limits, lockdown, vaultKeys, audit) { killSwitchFlag.engaged }
    val accounts by lazy { AccountAdmin(db, users, hasher, masterKey, totp, recovery, passkeys, sessions, limits, audit, notifier) }

    /** Keeps the second factors shown for unknown user names the same across restarts. */
    val decoyKey: ByteArray get() = keyRing.decoyKey

    val signingKeys = SigningKeyStore(db, clock, keyRing.box)
    val crypto = CryptoSettingsService(settings, config.crypto, master, audit, alerts, notifier) {
        BackupKeyFiles.algorithmOf(config.backup.recipientFile)
    }
    val verifier = AuditVerifier(db, signingKeys)
    val backups = BackupService(db, config.backup, config.runtimeDir, config.dataDir, clock, crypto::current, signingKeys, audit, notifier)

    private val killSwitchFile = config.dataDir.resolve(KILL_SWITCH_FILE)
    val killSwitchFlag = KillSwitchFlag(settings, killSwitchFile)
    val killSwitch = KillSwitchService(
        killSwitchFlag, killSwitchFile, settings, config.tunnelUnit, config.remote.streamTunnel, systemd,
        lockdown, sessions, vaultKeys, audit, notifier, scope,
    )

    /**
     * Refuses to go on with another `athena-secret-key` than the one this database was made with. Without this, every
     * password would just be wrong, and new secrets would be saved under the new key.
     */
    suspend fun checkSecretKey() {
        // A database from before the check has no value yet. Then the key must open what is there, or a wrong one would
        // be written down as the right one.
        val expected = settings.get(SettingKeys.KEY_CHECK)
            ?: if (opensStored() == false) null else settings.putIfMissing(SettingKeys.KEY_CHECK, keyRing.checkValue)
        if (expected != keyRing.checkValue) throw StorageException(
            "athena-secret-key isn't the key this database was made with. Put the old key back. Without it nobody can sign in, and the vault can't be opened.",
        )
    }

    /** Whether the secret key opens something that was stored with it. Null if there is nothing yet. */
    private suspend fun opensStored(): Boolean? {
        val user = users.ids().firstOrNull()?.let { users.byId(it) }
        val sealed = user?.totpSecretEnc ?: return signingKeys.opens()
        return runCatching { totp.open(user.id, sealed).fill(0) }.isSuccess
    }

    override fun close() {
        vaultKeys.wipeAll()
        scope.cancel()
        argon2.close()
        db.close()
    }

    companion object {
        /** In the data directory. The tunnel units don't start while it exists (`ConditionPathExists=` in `deploy/`). */
        const val KILL_SWITCH_FILE = "killswitch"
    }
}

/** Everything the server runs, on top of [Core]. Call [prepare] before the listeners open, then [start], and [stop] last. */
class AppComponents(val core: Core) {
    private val config = core.config
    private val db = core.db
    private val clock = core.clock
    private val scope = core.scope
    private val audit = core.audit
    private val alerts = core.alerts
    private val notifier = core.notifier
    private val lockdown = core.lockdown

    val login = LoginService(
        db, clock, config.auth, core.users, core.hasher, core.master, core.totp, core.recovery, core.passkeys, core.sessions,
        core.limits, PreAuthStore(clock, config.auth.preAuthLifetime), lockdown, audit, alerts, notifier, scope,
        core.decoyKey,
    )
    val stepUp = StepUpService(clock, config.auth, core.users, login, core.sessions, core.passkeys, audit)
    val vault = VaultService(db, clock, core.vaultKeys, audit, lockdown)

    // The connectors. One without settings reports itself as disabled and does nothing.
    val pc = PcMonitorService(
        config.pc, config.pc?.let { LhmClient(it, core.http) }, config.sunshine?.let { SunshineClient(it, core.http) }, clock, alerts,
    )
    val pi = PiSystemMonitor(config.system, core.processes, clock, config.dataDir)
    val pihole = PiholeClient(config.pihole, core.http, clock)
    val services = ServicePoller(config.services, core.systemd, clock)
    private val heartbeat = Heartbeat(config.heartbeatUrl, core.http, clock, ::healthy)
    val connectors = ConnectorRegistry(listOf(pc, pihole, core.ntfy, services, pi, heartbeat), clock)

    val remote = RemoteDesktopService(
        config.remote, StreamAccessCheck(core.http, config.cfAccess?.teamDomain), db, clock, core.systemd, pc, lockdown,
        core.killSwitch, notifier, audit, alerts, scope,
    )

    /** Not on a developer's machine, where none of that is set up. */
    private val host = HostChecks(config.system, listOfNotNull(config.listeners.tunnel, config.listeners.private)).takeUnless { config.dev }
    private val monitors = Monitors(pc, pi, pihole, services, connectors, core.backups, core.killSwitch, host)
    private val metrics = MetricsRepository(db)
    private val sampler = MetricsSampler(metrics, pc, pi, clock, core.storage)
    val siteSettings = SettingsService(core.settings)
    val history = HistoryService(metrics, sampler, siteSettings, clock, config.timezone)
    val sd = SdWearService(db, core.settings, pi, clock, core.storage)
    val exporter = MetricsExporter(monitors, sd, alerts, lockdown, clock)
    val auditReader = AuditReader(db)
    private val checkpointer = AuditCheckpointer(
        db, clock, audit, core.signingKeys, core.verifier, { core.crypto.current().signature }, alerts, notifier,
    )
    private val watchdog = Watchdog(
        monitors, sd, alerts, core.storage, db, clock, scope,
        hourly = listOf(
            NamedJob("history purge") { sampler.purge() },
            NamedJob("alerts purge") { alerts.purge() },
            NamedJob("sign-in failures") { core.limits.purge() },
            NamedJob("sessions") { core.sessions.purgeExpired() },
            NamedJob("backup files") { core.backups.cleanUp() },
        ),
    )

    init {
        // Sign with the new algorithm at once, so the old private key is gone too.
        core.crypto.onChange { checkpointer.checkpoint() }
    }

    /** Must be done before the first request: until the kill switch is loaded, the tunnel would count as open. */
    suspend fun prepare() {
        core.checkSecretKey()
        val userCount = core.users.count()
        if (userCount > AccountAdmin.MAX_USERS) {
            throw StorageException(
                "This database has $userCount user accounts, but Athena is locked to single-user mode (at most ${AccountAdmin.MAX_USERS}).",
            )
        }
        core.killSwitchFlag.load()
        core.backups.cleanUp()
        audit.record(AuditType.SERVER_STARTED, Actor.SYSTEM)
    }

    /** Starts the background loops. The notifier goes first, so nothing the others say is lost. */
    fun start() {
        core.ntfy.start(scope)
        audit.start(scope)
        core.killSwitch.start(scope)
        scope.launch { repeatEvery(LOCKDOWN_CHECK, "the Lockdown check") { lockdown.sync() } }
        pi.start(scope)
        pc.start(scope)
        pihole.start(scope)
        services.start(scope)
        remote.start(scope)
        sampler.start(scope)
        sd.start(scope)
        checkpointer.start(scope)
        watchdog.start(scope)
        heartbeat.start(scope)
    }

    /**
     * Saves what is only in memory and closes everything. Call it once no more requests come in. Every step has its own
     * time limit, so a dead SD card or Pi-hole can't hold up the shutdown until systemd kills the process.
     */
    suspend fun stop() {
        core.vaultKeys.wipeAll()
        runWithin(scope, STOP_STEP) { pihole.close() }
        runWithin(scope, STOP_STEP) { sampler.flush() }
        runWithin(scope, STOP_STEP) { sd.flush() }
        runWithin(scope, STOP_STEP) {
            audit.record(AuditType.SERVER_STOPPED, Actor.SYSTEM)
            checkpointer.shutdown()
        }
        core.close()
    }

    /** For the heartbeat: a Pi whose storage is gone must go quiet, so the owner hears about it. */
    private suspend fun healthy(): Boolean =
        core.storage.ok && db.read { c -> c.createStatement().use { st -> st.executeQuery("SELECT 1").use { it.next() } } }

    private companion object {
        val LOCKDOWN_CHECK = 5.seconds
        val STOP_STEP = 4.seconds
    }
}
