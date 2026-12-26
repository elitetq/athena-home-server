package com.athena.server.killswitch

import com.athena.server.config.UnitRef
import com.athena.server.metrics.Bounded
import com.athena.server.models.Actor
import com.athena.server.models.Ingress
import com.athena.server.plugins.Errors
import com.athena.server.repository.SettingKeys
import com.athena.server.repository.SettingsRepository
import com.athena.server.services.AuditLog
import com.athena.server.services.AuditType
import com.athena.server.services.KillSwitchFlag
import com.athena.server.services.KillSwitchStatus
import com.athena.server.services.LockdownService
import com.athena.server.services.Notification
import com.athena.server.services.Notifier
import com.athena.server.services.Priority
import com.athena.server.services.ServiceControl
import com.athena.server.services.SessionRevoker
import com.athena.server.services.VaultKeyHolder
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.slf4j.LoggerFactory
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

/** What pressing the kill switch achieved. [problems] says in plain words what is not closed or not saved. */
class Engaged(val tunnel: UnitState, val stream: UnitState, val lockdown: Boolean, val problems: List<String>)

/** What releasing it achieved. The tunnel is started again; the stream tunnel never is. */
class Released(val tunnel: UnitState)

/**
 * The kill switch (bible rule 8, DESIGN.md §5). Engaging it closes the tunnel listener through [KillSwitchFlag]
 * before anything else, then stops the tunnel units, turns Lockdown on, ends every session from the internet and
 * wipes the vault key. A step that fails never stops the ones after it.
 *
 * `athena-admin kill` does the same from another process, which can't reach this one's memory. [start] watches the
 * marker file and the database for that and does the in-memory part here. It also keeps stopping the units for as
 * long as the switch is on, in case something starts them again.
 *
 * Everything that touches the SD card has a time limit. A card that hangs is a likely companion of the day this is
 * needed, and it must not keep the tunnels open.
 */
class KillSwitchService(
    private val flag: KillSwitchFlag,
    /** The same file [flag] was given. The tunnel units refuse to start while it exists. */
    private val markerFile: Path,
    private val settings: SettingsRepository,
    private val tunnelUnit: UnitRef?,
    private val streamUnit: UnitRef?,
    private val control: ServiceControl,
    private val lockdown: LockdownService,
    private val sessions: SessionRevoker,
    private val vaultKeys: VaultKeyHolder,
    private val audit: AuditLog,
    private val notifier: Notifier,
    private val background: CoroutineScope,
    /** Longest a request waits for systemd. Stopping goes on after that, and the answer says what is still up. */
    private val unitWait: Duration = 10.seconds,
) : KillSwitchStatus {
    private val log = LoggerFactory.getLogger(KillSwitchService::class.java)

    /** Held only while the flag is read or written, so engaging never waits on systemd. */
    private val flagLock = Mutex()
    private val storage = Bounded(background)

    /** Held while everything is being closed or opened again. */
    private val running = Mutex()

    /** Held while the watch loop stops units, so it can't stop a tunnel that was just released. */
    private val unitsLock = Mutex()

    private var last: Engaged? = null

    /** The last press isn't in the database yet. Until it is, "file and row are gone" doesn't mean that someone released it. */
    private var unsaved = false

    /** How many presses of this process went through [turnOn]. A later one is still on its way there. */
    private var handled = 0L
    private var halfSaved = 0
    private var firstLook = true

    /** The switch went on and nobody was told yet. Whoever closes everything first takes it, not always who pressed first. */
    private val news = AtomicBoolean()

    @Volatile private var lockFailed = false
    @Volatile private var signOutFailed = false
    @Volatile private var unitUp = false

    override val engaged: Boolean get() = flag.engaged
    override val tunnelStillUp: Boolean get() = flag.engaged && unitUp

    /**
     * Turns the kill switch on. Safe to call again while it is on: everything is closed once more. It finishes even
     * if the request that asked for it is cut off, which happens when that request came through the tunnel.
     */
    suspend fun engage(actor: Actor, source: String): Engaged = withContext(NonCancellable) {
        // From memory and before waiting for anything: the listener closes, the vault key goes, the tunnels are told to stop.
        if (flag.press()) news.set(true)
        vaultKeys.wipeAll()
        val shared = !running.tryLock()
        val stopping = if (shared) emptyList() else stopUnits()
        // Always saved: another process may have just cleared the file and the row, and this press must not be taken
        // for that release.
        val savedNow = turnOn()
        if (shared) running.lock()
        try {
            // A release may have finished between the press and here, and would have cleared the flag again.
            val saved = if (flag.engaged) savedNow else turnOn().also { last = null }
            // If someone else was closing everything just now, share that result instead of doing it all again.
            last?.takeIf { shared } ?: closeEverything(actor, source, saved, stopping.ifEmpty { stopUnits() })
        } finally {
            running.unlock()
        }
    }

    private fun closeFlag() {
        if (flag.close()) news.set(true)
    }

    /** True if it could be saved. */
    private suspend fun turnOn(): Boolean = flagLock.withLock {
        handled = flag.pressed
        closeFlag()
        val retry = unsaved
        val rowWasOn = saveRow()
        // Released by another process, and not noticed here yet: this is a new press, not the old one once more.
        if (!retry && (rowWasOn ?: rowState()) == false) {
            news.set(true)
            last = null
        }
        saveFile() || rowWasOn != null
    }

    /** For [release]. Read it before anything that takes time, such as checking the master password. */
    suspend fun presses(): KillSwitchFlag.Presses =
        inTime("looking when it was pressed") { withContext(Dispatchers.IO) { flag.presses() } }

    /**
     * Turns the kill switch off and starts the tunnel again. Lockdown stays on. Call only after the master password
     * was checked for [actor] on the private listener, or from the admin CLI. Throws if it could not be turned off, or
     * if it was pressed again since [asOf], here or in another process: then it never opens.
     */
    suspend fun release(actor: Actor, asOf: KillSwitchFlag.Presses): Released = withContext(NonCancellable) {
        running.withLock {
            if (!flag.engaged) throw Errors.conflict("The kill switch isn't on.", "not_engaged")
            unitsLock.withLock { open(actor, asOf) }
            notifier.send(
                Notification("The kill switch is off", "Athena can be reached from the internet again. Lockdown stays as it was.", Priority.HIGH, listOf("unlock")),
            )
            Released(startTunnel())
        }
    }

    private suspend fun open(actor: Actor, asOf: KillSwitchFlag.Presses) {
        last = null
        flagLock.withLock {
            if (flag.pressed != asOf.here) throw pressedAgain()
            // A session from before the kill switch must not come back to life, whatever failed back then.
            inTime("signing out sessions from the internet") { sessions.revokeAllOnIngress(Ingress.TUNNEL, "kill switch") }
            try {
                // Audited first: if that can't be written, the switch stays on.
                inTime("auditing the release") { audit.record(AuditType.KILL_SWITCH_OFF, actor) }
                clearFlag(asOf)
            } catch (e: Exception) {
                auditStillOn(actor, asOf)
                throw e
            }
        }
        unitUp = false
        signOutFailed = false
    }

    /** The security log may say "off" by now, and it must not end there. */
    private suspend fun auditStillOn(actor: Actor, asOf: KillSwitchFlag.Presses) {
        val written = flag.pressed == asOf.here &&
            stored("auditing the failed release") { audit.record(AuditType.KILL_SWITCH_ON, actor, mapOf("source" to "failed release")) } != null
        // Otherwise the press that got in the way writes it, or the next one.
        if (!written) news.set(true)
    }

    /** Runs the two watch loops. Load [KillSwitchFlag] before the listeners open, then call this. */
    fun start(scope: CoroutineScope) {
        scope.launch { repeatEvery(SYNC_EVERY, "kill switch check") { sync() } }
        scope.launch { repeatEvery(UNITS_EVERY, "keeping the tunnel down") { holdUnitsDown() } }
    }

    // ---- closing

    /** Only starts it. cloudflared can take 30 s to stop, and nothing else may wait for that. */
    private fun stopUnits(): List<Job> = listOfNotNull(tunnelUnit, streamUnit).map { ref ->
        background.launch { attempt("stopping a tunnel unit") { control.stop(ref.unit) } }
    }

    private suspend fun closeEverything(actor: Actor, source: String, saved: Boolean, stopping: List<Job> = stopUnits()): Engaged {
        val fresh = news.getAndSet(false)
        vaultKeys.wipeAll()
        if (fresh) {
            notifier.send(Notification("The kill switch is on", "Athena is closed to the internet.", Priority.URGENT, listOf("octagonal_sign")))
        }
        val lockDone = turnLockdownOn(actor)
        // It can be on although a part of turning it on failed, and the answer must say what is true now.
        val locked = lockDone || attempt("checking Lockdown") { lockdown.isOn() } == true
        val signedOut = signOutTunnel()
        if (fresh) stored("auditing the kill switch") { audit.record(AuditType.KILL_SWITCH_ON, actor, mapOf("source" to source)) }

        withTimeoutOrNull(unitWait) { stopping.joinAll() }
        val tunnel = check(tunnelUnit)
        val stream = check(streamUnit)
        unitUp = tunnel == UnitState.RUNNING || stream == UnitState.RUNNING

        val problems = buildList {
            if (!saved) add("The kill switch is on, but it couldn't be saved. A restart could turn it off.")
            when (tunnel) {
                UnitState.RUNNING -> add("The tunnel service is still running. Athena refuses everything that comes through it and keeps trying to stop it.")
                UnitState.UNKNOWN -> add("Athena couldn't check whether the tunnel service stopped. It refuses everything that comes through it.")
                UnitState.NOT_SET_UP -> add("No tunnel service is set up, so none was stopped. Athena refuses everything that comes through a tunnel.")
                UnitState.STOPPED -> Unit
            }
            when (stream) {
                UnitState.RUNNING -> add("The remote desktop tunnel is still running. Stop it on the Pi now.")
                UnitState.UNKNOWN -> add("Athena couldn't check whether the remote desktop tunnel stopped. Check it on the Pi.")
                else -> Unit
            }
            if (!locked) add("Lockdown couldn't be turned on. Athena keeps trying.")
            if (locked && !lockDone) add("Lockdown is on, but it may not last through a restart. Athena keeps trying to save it.")
            if (!signedOut) add("Sessions from the internet couldn't be signed out. They can't reach Athena while the kill switch is on.")
        }
        if (fresh && unitUp) {
            notifier.send(Notification("A tunnel is still running", "The kill switch is on, but a tunnel service didn't stop yet. Check it on the Pi.", Priority.URGENT, listOf("warning")))
        }
        if (problems.isNotEmpty()) log.warn("The kill switch is on with {} problem(s): {}", problems.size, problems)
        return Engaged(tunnel, stream, locked, problems).also { last = it }
    }

    private suspend fun check(ref: UnitRef?): UnitState =
        if (ref == null) UnitState.NOT_SET_UP else runWithin(background, CHECK_WAIT) { control.stateOf(ref.unit) } ?: UnitState.UNKNOWN

    private suspend fun turnLockdownOn(actor: Actor): Boolean {
        val done = stored("turning Lockdown on", LOCK_WAIT) { lockdown.turnOn(actor, "kill switch") } != null
        lockFailed = !done
        return done
    }

    private suspend fun signOutTunnel(): Boolean {
        val done = stored("signing out sessions from the internet") { sessions.revokeAllOnIngress(Ingress.TUNNEL, "kill switch") } != null
        signOutFailed = !done
        return done
    }

    private suspend fun startTunnel(): UnitState {
        val unit = tunnelUnit?.unit ?: return UnitState.NOT_SET_UP
        runWithin(background, unitWait) {
            control.start(unit)
            // The switch may have been pressed again meanwhile, here or in another process. Its own stop could have run before this start.
            if (flag.engaged || rowState() == true) control.stop(unit)
        }
        return check(tunnelUnit)
    }

    // ---- the flag, always under flagLock

    /** Puts back what is missing of the file and the row. Either alone survives a restart, so one failing doesn't stop the other. */
    private suspend fun save() {
        saveRow()
        saveFile()
    }

    /** Whether the row was on before, or null if it couldn't be written. */
    private suspend fun saveRow(): Boolean? = stored("saving the kill switch in the database") { flag.saveRow() }.also {
        unsaved = it == null
        halfSaved = 0
    }

    private suspend fun saveFile(): Boolean =
        stored("saving the kill switch file") { withContext(Dispatchers.IO) { flag.saveFile() } } != null

    private suspend fun clearFlag(asOf: KillSwitchFlag.Presses) {
        // If this fails half-way, the gone half must be put back and not be taken for a release.
        unsaved = true
        val cleared = try {
            inTime("clearing the kill switch") { withContext(Dispatchers.IO) { flag.clear(asOf) } }
        } catch (e: Exception) {
            // Both halves can be gone by now, and athena-admin ends right after this.
            save()
            if (e !is IOException) throw e
            log.error("Could not remove the kill switch file", e)
            throw Errors.unavailable("The kill switch couldn't be turned off. Try again, or run athena-admin unkill on the Pi.")
        }
        if (!cleared || !flag.forget(asOf.here)) {
            save()
            throw pressedAgain()
        }
        unsaved = false
        halfSaved = 0
    }

    private fun pressedAgain() = Errors.conflict("The kill switch was pressed again, so it stays on.", "pressed_again")

    // ---- time limits for storage

    /** One step that needs the SD card. Null if it failed or took too long; the steps after it still run. */
    private suspend fun <T : Any> stored(what: String, limit: Duration = STORAGE_WAIT, step: suspend () -> T?): T? =
        attempt(what) { storage.run(what, limit, step) }

    /** One step of a release. It must work, and in time, or the switch stays on. */
    private suspend fun <T> inTime(what: String, step: suspend () -> T): T = try {
        storage.run("release: $what", STORAGE_WAIT, step)
    } catch (e: TimeoutException) {
        log.error("The kill switch stays on: {}", e.message)
        throw Errors.unavailable("The storage doesn't answer, so the kill switch stays on. Try again, or run athena-admin unkill on the Pi.")
    }

    // ---- the watch loops

    /** Compares this process with the file and the row, which the admin CLI changes from its own process. */
    internal suspend fun sync() {
        val starting = firstLook
        var noticed = false
        flagLock.withLock {
            val file = fileState()
            val row = rowState()
            firstLook = false
            val saved = row == true || file == true
            when {
                !flag.engaged && saved -> {
                    closeFlag()
                    halfSaved = 1
                    noticed = true
                }
                !flag.engaged -> Unit
                unsaved -> save()
                releasedElsewhere(row, file) -> {
                    // Memory only: both halves are gone already, and writing here could undo a new `athena-admin kill`.
                    if (flag.forget(handled)) log.warn("The kill switch was released from another process")
                    halfSaved = 0
                    last = null
                }
                row == true && file == true -> halfSaved = 0
                // Half saved. A release in progress looks like this for a moment, so look twice.
                else -> if (++halfSaved >= 2) save()
            }
        }
        when {
            noticed -> {
                log.warn("The kill switch was turned on from another process")
                running.withLock { closeEverything(Actor.SYSTEM, "another process", saved = true) }
            }
            // Engaged before the last restart, which may have cut it short: close everything again, quietly.
            starting && flag.engaged -> running.withLock { closeEverything(Actor.SYSTEM, "start-up", saved = true) }
            flag.engaged -> {
                if (lockFailed) turnLockdownOn(Actor.SYSTEM)
                if (signOutFailed) signOutTunnel()
            }
        }
    }

    private fun releasedElsewhere(row: Boolean?, file: Boolean?) = !unsaved && row == false && file == false

    /** True if the file is there, false if it surely isn't, null if that can't be told. */
    private suspend fun fileState(): Boolean? = stored("looking for the kill switch file") {
        withContext(Dispatchers.IO) {
            when {
                Files.exists(markerFile) -> true
                Files.notExists(markerFile) -> false
                else -> null
            }
        }
    }

    /** Reads past the settings cache, which only sees this process's own writes. Null if it can't be read. */
    private suspend fun rowState(): Boolean? = stored("reading the kill switch") { settings.stored(SettingKeys.KILL_SWITCH) == "true" }

    /** While engaged, stops any tunnel unit that isn't down. */
    internal suspend fun holdUnitsDown() {
        if (!flag.engaged) return
        // The CLI may have released it and started the tunnel a moment ago. [sync] will notice; don't stop it again here.
        val released = flagLock.withLock { releasedElsewhere(rowState(), fileState()) }
        if (released) return
        unitsLock.withLock {
            if (!flag.engaged) return
            val states = listOfNotNull(tunnelUnit, streamUnit).map { ref ->
                val now = control.stateOf(ref.unit)
                if (now == UnitState.STOPPED) now else control.stopAndCheck(ref.unit)
            }
            unitUp = states.any { it == UnitState.RUNNING }
        }
    }

    private companion object {
        val SYNC_EVERY = 5.seconds
        val UNITS_EVERY = 30.seconds
        val CHECK_WAIT = 5.seconds
        val STORAGE_WAIT = 3.seconds

        /** Longer, because closing the remote desktop belongs to it. */
        val LOCK_WAIT = 8.seconds
    }
}
