package com.athena.server.remote

import com.athena.server.config.RemoteConfig
import com.athena.server.killswitch.UnitState
import com.athena.server.killswitch.attempt
import com.athena.server.killswitch.repeatEvery
import com.athena.server.killswitch.runWithin
import com.athena.server.killswitch.stateOf
import com.athena.server.killswitch.stopAndCheck
import com.athena.server.models.Actor
import com.athena.server.models.ClientContext
import com.athena.server.models.UserPrincipal
import com.athena.server.plugins.Errors
import com.athena.server.repository.Database
import com.athena.server.repository.insert
import com.athena.server.repository.update
import com.athena.server.services.AlertLevel
import com.athena.server.services.AlertSink
import com.athena.server.services.AuditLog
import com.athena.server.services.AuditType
import com.athena.server.services.KillSwitchStatus
import com.athena.server.services.LockdownService
import com.athena.server.services.Notification
import com.athena.server.services.Notifier
import com.athena.server.services.PcMonitor
import com.athena.server.services.PcPowerState
import com.athena.server.services.Priority
import com.athena.server.services.ServiceControl
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.withContext
import org.slf4j.LoggerFactory
import java.time.Clock
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

/** One condition a launch needs. [reason] says in plain words what is missing, or is null when it holds. */
class Gate(val id: String, val label: String, val reason: String?) {
    val ok: Boolean get() = reason == null
}

class Launched(val url: String, val pcWaking: Boolean, val idleMinutes: Int)

/** The launch that is open now. */
class OpenLaunch(val startedAt: Long, val closesAt: Long)

/**
 * The gate in front of the remote desktop (DESIGN.md §11, issue 25). The stream has its own cloudflared unit, which
 * is down unless a launch opened it, so the stream can't be reached from the internet otherwise.
 *
 * A launch tells the phone first and opens nothing unless the phone's server accepted the message. The tunnel closes
 * on stop, Lockdown, the kill switch and after some minutes without a stream, and it is closed at start-up, because
 * this process doesn't remember launches from before. Whenever something is unclear, the tunnel is closed.
 */
class RemoteDesktopService(
    private val config: RemoteConfig,
    private val access: StreamAccess,
    private val db: Database,
    private val clock: Clock,
    private val control: ServiceControl,
    private val pc: PcMonitor,
    private val lockdown: LockdownService,
    private val killSwitch: KillSwitchStatus,
    private val notifier: Notifier,
    private val audit: AuditLog,
    private val alerts: AlertSink,
    private val background: CoroutineScope,
) {
    private val log = LoggerFactory.getLogger(RemoteDesktopService::class.java)

    private class Launch(val rowId: Long, val startedAt: Long, val wokePc: Boolean) {
        /** When a stream was last seen running, or the start. The idle time counts from here. */
        @Volatile var lastStreamAt: Long = startedAt

        /** How long it has been open, added up at each look, so that a clock set back can't stretch it. */
        @Volatile var openMs = 0L
        @Volatile var lookedAt: Long = startedAt
    }

    private val streamUnit: String? = config.streamTunnel?.unit

    /** A stream unit in the settings means the stream goes through Cloudflare, whatever the flag says. */
    private val viaCloudflare = config.streamViaCloudflare || config.streamTunnel != null
    private val idleMs = config.idleMinutes.minutes.inWholeMilliseconds
    private val maxMs = config.maxHours.hours.inWholeMilliseconds

    private val current = AtomicReference<Launch?>()

    /** Held by a launch and by the watch loop while it closes things, so neither undoes the other. */
    private val busy = Mutex()

    /** How often something closed the remote desktop. A launch that sees it change was overtaken and must not stay open. */
    private val closes = AtomicLong()
    private val closing = AtomicInteger()

    @Volatile private var tunnel: UnitState = if (streamUnit == null) UnitState.NOT_SET_UP else UnitState.UNKNOWN
    @Volatile private var stuckReported = false
    private var recovered = false
    private var launchLeftOpen = false
    private var ticks = 0
    private var streamSeen: Boolean? = null
    private var hour = 0L
    private var startsThisHour = 0

    init {
        lockdown.onLock {
            // Lockdown must not wait half a minute for systemd: closing goes on in the background.
            if (streamUnit != null || current.get() != null) {
                runWithin(background, HOOK_WAIT) { close(if (killSwitch.engaged) "kill_switch" else "lockdown") }
            }
        }
    }

    /** What systemd last said about the stream's tunnel. */
    val tunnelState: UnitState get() = tunnel

    fun open(): OpenLaunch? = current.get()?.let { OpenLaunch(it.startedAt, minOf(it.lastStreamAt + idleMs, it.lookedAt + maxMs - it.openMs)) }

    /** Null when Sunshine doesn't say, or the PC wasn't checked lately. */
    fun streaming(): Boolean? = pc.current().let { s ->
        s.streaming.takeIf { clock.millis() - s.checkedAt in -STALE_MS..STALE_MS }
    }

    /** Every condition a launch by [user] needs, in the order they are worth fixing. */
    suspend fun gates(user: UserPrincipal): List<Gate> {
        val url = config.streamUrl
        fun gate(id: String, label: String, ok: Boolean, reason: String) = Gate(id, label, if (ok) null else reason)
        return listOf(
            gate("enabled", "Remote desktop is turned on", config.enabled, "Remote desktop is off in the Pi's settings."),
            gate(
                "checklist", "The security checklist is confirmed", config.checklistAck == CHECKLIST,
                "Finish the checklist in issue 25, then confirm it in the Pi's settings.",
            ),
            when {
                url == null -> Gate("https", "The stream address uses https", "No stream address is set.")
                else -> gate("https", "The stream address uses https", url.scheme.equals("https", ignoreCase = true), "The stream address isn't https.")
            },
            gate(
                "closable", "Athena can close the stream's tunnel", !viaCloudflare || streamUnit != null,
                "The stream goes through Cloudflare, but its own tunnel service isn't set, so Athena couldn't close it.",
            ),
            gate(
                "access", "Cloudflare Access protects the stream", !viaCloudflare || access.configured,
                "The stream goes through Cloudflare, but Cloudflare Access isn't set up here.",
            ),
            gate("phone", "Phone alerts are set up", notifier.configured, "Every launch has to tell your phone first, and phone alerts aren't set up."),
            gate("kill_switch", "The kill switch is off", !killSwitch.engaged, "The kill switch is on."),
            gate("lockdown", "Lockdown is off", !lockdown.isOn(), "Lockdown is on."),
            gate(
                "second_factor", "You confirmed it's you", user.elevatedUntil > clock.millis(),
                "Confirm it's you with a code or a passkey first.",
            ),
        )
    }

    /**
     * Opens the remote desktop and returns its address. Nothing is opened before the phone alert was accepted, and
     * if any later step fails, or the caller goes away, the tunnel is closed again.
     */
    suspend fun launch(user: UserPrincipal, client: ClientContext): Launched {
        requireGates(user)
        if (closing.get() > 0 || !busy.tryLock()) {
            throw Errors.conflict("Remote desktop is starting or closing. Try again in a moment.", "remote_busy")
        }
        try {
            return openStream(user, client)
        } catch (e: Throwable) {
            withContext(NonCancellable) { runWithin(background, CLOSE_WAIT) { close("launch_failed") } }
            throw e
        } finally {
            busy.unlock()
        }
    }

    private suspend fun openStream(user: UserPrincipal, client: ClientContext): Launched {
        val url = config.streamUrl ?: throw Errors.notConfigured("Remote desktop")
        val closesBefore = closes.get()
        // The settings only say that Access should be there. Ask the stream's own address before anything opens.
        if (viaCloudflare && !access.isProtected(url)) {
            throw Errors.conflict(
                "Cloudflare Access didn't answer at the stream's address, so it stays closed. Check its Access application.", "stream_not_protected",
            )
        }
        val told = notifier.sendAndConfirm(
            Notification("Remote desktop is starting", "Someone signed in to Athena opened the remote desktop. If it wasn't you, use the kill switch.", Priority.HIGH, listOf("desktop_computer")),
        )
        if (!told) throw Errors.unavailable("Your phone couldn't be told, so remote desktop stays closed. Check the phone alerts.")
        // Telling the phone can take seconds. Lockdown or the kill switch may have come on since.
        requireGates(user)
        val actor = Actor.of(user, client)
        val asleep = pc.configured && pc.current().state == PcPowerState.ASLEEP
        if (asleep) {
            pc.wake(actor)
            audit.record(AuditType.PC_WAKE, actor, mapOf("for" to "remote desktop"))
        }

        // Not cut off halfway: a row without a launch in memory would never be ended.
        val launch = withContext(NonCancellable) { begin(user, client, asleep) }
        if (streamUnit != null) {
            val up = control.start(streamUnit) && control.isActive(streamUnit) == true
            if (!up) throw Errors.unavailable("The stream's tunnel didn't start.")
            tunnel = UnitState.RUNNING
        }
        audit.record(AuditType.REMOTE_LAUNCH, actor, mapOf("launch" to "${launch.rowId}", "wokePc" to "$asleep"))
        // A stop, Lockdown or the kill switch may have closed the tunnel just before it was started here.
        if (closes.get() != closesBefore) throw Errors.conflict("Remote desktop was closed while it was starting.", "remote_closed")
        requireGates(user)
        return Launched(url.toString(), asleep, config.idleMinutes)
    }

    private suspend fun requireGates(user: UserPrincipal) {
        val closed = gates(user).firstOrNull { !it.ok } ?: return
        throw when (closed.id) {
            "lockdown" -> Errors.lockdown()
            "second_factor" -> Errors.stepUpRequired()
            else -> Errors.conflict(closed.reason!!, "remote_not_ready")
        }
    }

    private suspend fun begin(user: UserPrincipal, client: ClientContext, wokePc: Boolean): Launch {
        val now = clock.millis()
        val id = db.tx { c ->
            c.update("UPDATE remote_sessions SET ended_at = ?, end_reason = 'relaunched' WHERE ended_at IS NULL", now)
            c.insert(
                "INSERT INTO remote_sessions(session_id, user_id, started_at, ip, place) VALUES (?, ?, ?, ?, ?)",
                user.sessionId, user.userId, now, client.ip, client.place,
            )
        }
        return Launch(id, now, wokePc).also(current::set)
    }

    /** Closes the remote desktop. The answer is what systemd says now, [UnitState.UNKNOWN] while it is still closing. */
    suspend fun stop(actor: Actor): UnitState {
        val wasOpen = current.get() != null || tunnel == UnitState.RUNNING
        val state = runWithin(background, CLOSE_WAIT) { close("stopped") } ?: UnitState.UNKNOWN
        if (wasOpen) audit.record(AuditType.REMOTE_STOP, actor, mapOf("reason" to "stopped", "tunnel" to state.wire))
        return state
    }

    /** Forgets the launch, stops the unit and ends the row. Works at any time, as often as needed. */
    private suspend fun close(reason: String): UnitState {
        closes.incrementAndGet()
        closing.incrementAndGet()
        try {
            val launch = current.getAndSet(null)
            val state = when {
                streamUnit == null -> UnitState.NOT_SET_UP
                else -> attempt("closing the stream tunnel") { control.stopAndCheck(streamUnit) } ?: UnitState.UNKNOWN
            }
            if (launch != null) attempt("ending the remote desktop record") { endRecord(launch, reason) }
            report(state)
            return state
        } finally {
            closing.decrementAndGet()
        }
    }

    private suspend fun endRecord(launch: Launch, reason: String) = db.read { c ->
        c.update("UPDATE remote_sessions SET ended_at = ?, end_reason = ? WHERE id = ? AND ended_at IS NULL", clock.millis(), reason, launch.rowId)
    }

    private suspend fun report(state: UnitState) {
        tunnel = state
        if (state == UnitState.STOPPED) stuckReported = false
        if (state != UnitState.RUNNING || stuckReported) return
        stuckReported = true
        alerts.raise(
            "stream_tunnel_open", "stream", AlertLevel.CRIT, "The remote desktop tunnel won't close",
            "Athena tried to stop it, but it is still running, so the stream can be reached from the internet. Stop its service on the Pi.",
        )
    }

    // ---- the watch loop

    /** Closes a tunnel left open by an earlier run, then watches streams and idle time. */
    fun start(scope: CoroutineScope) {
        scope.launch { repeatEvery(WATCH_EVERY, "remote desktop check") { tick() } }
    }

    internal suspend fun tick() {
        attempt("closing old remote desktop records") { recover() }
        attempt("watching for streams") { watchStreams() }
        if (!busy.tryLock()) return // A launch is under way.
        try {
            val launch = current.get()
            when {
                launch == null -> keepClosed()
                // Their own hook closes it at once. This is for when that hook could not run.
                killSwitch.engaged || lockdown.isOn() -> close(if (killSwitch.engaged) "kill_switch" else "lockdown")
                else -> closeWhenOver(launch)
            }
            ticks++
        } finally {
            busy.unlock()
        }
    }

    private suspend fun recover() {
        if (recovered) return
        val left = db.read { c ->
            c.update(
                "UPDATE remote_sessions SET ended_at = ?, end_reason = 'restart' WHERE ended_at IS NULL AND id <> ?",
                clock.millis(), current.get()?.rowId ?: -1L,
            )
        }
        launchLeftOpen = left > 0
        recovered = true
    }

    /** With no launch open, the stream's tunnel must be down: after a restart, a failed stop, or a start by hand. */
    private suspend fun keepClosed() {
        val unit = streamUnit ?: return
        if (closing.get() > 0 || (tunnel != UnitState.RUNNING && ticks % RECHECK_TICKS != 0)) return
        val state = control.stateOf(unit)
        if (state == UnitState.STOPPED) return report(state)
        val foundOpen = state == UnitState.RUNNING && !stuckReported
        val after = close("found_open")
        if (foundOpen) {
            log.warn("The stream tunnel was open without a launch. It is now {}", after.wire)
            audit.record(AuditType.REMOTE_STOP, Actor.SYSTEM, mapOf("reason" to "open without a launch", "tunnel" to after.wire))
        }
    }

    private suspend fun closeWhenOver(launch: Launch) {
        val now = clock.millis()
        // Only a stream that is surely running keeps the tunnel open. "Can't tell" counts as idle, the safe side.
        // The second check is for a clock that was set back.
        if (streaming() == true || now < launch.lastStreamAt) launch.lastStreamAt = now
        launch.openMs += (now - launch.lookedAt).coerceAtLeast(0)
        launch.lookedAt = now
        val reason = when {
            launch.openMs >= maxMs -> "time_limit"
            now - launch.lastStreamAt >= idleMs -> "idle"
            else -> return
        }
        val state = close(reason)
        audit.record(AuditType.REMOTE_STOP, Actor.SYSTEM, mapOf("reason" to reason, "tunnel" to state.wire))
    }

    private suspend fun watchStreams() {
        // Unknown changes nothing, so a missed reading in the middle of a stream isn't a new stream.
        val running = streaming() ?: return
        val before = streamSeen
        streamSeen = running
        if (!running || before == true) return
        if (!underHourlyLimit()) return log.warn("Another stream start was seen. Too many this hour to report each one")
        // The first look after a restart may find the stream of a launch from before it.
        val known = launchedLately() || (before == null && launchLeftOpen)
        // The alert matters more than the audit row, so it goes out even if the row can't be written.
        attempt("auditing a stream") { audit.record(AuditType.REMOTE_STREAM_SEEN, Actor.SYSTEM, mapOf("launched" to "$known")) }
        if (known) {
            notifier.send(Notification("Remote desktop stream started", "A remote desktop stream from your PC is running.", Priority.HIGH, listOf("desktop_computer")))
        } else {
            // One alert an hour: a device on the network that plays with Sunshine's answers can't flood the phone.
            alerts.raise(
                "stream_without_launch", "$hour", AlertLevel.CRIT, "A remote desktop stream started without a launch",
                "Someone is streaming your PC, and it wasn't opened from Athena. If it isn't you, use the kill switch and shut the PC down.",
            )
        }
    }

    /** The stream belongs to the open launch if it starts soon after it, or soon after the PC that it woke is up. */
    private fun launchedLately(): Boolean {
        val launch = current.get() ?: return false
        val s = pc.current()
        val ready = if (launch.wokePc && s.state == PcPowerState.AWAKE) maxOf(launch.startedAt, s.stateSince) else launch.startedAt
        return clock.millis() - ready <= LAUNCH_WINDOW_MS
    }

    private fun underHourlyLimit(): Boolean {
        val h = clock.millis() / 1.hours.inWholeMilliseconds
        if (h != hour) {
            hour = h
            startsThisHour = 0
        }
        return ++startsThisHour <= MAX_STARTS_PER_HOUR
    }

    private companion object {
        /** The issue whose checklist the owner confirms in `ATHENA_REMOTE_CHECKLIST_ACK`. */
        const val CHECKLIST = "25"
        val WATCH_EVERY = 10.seconds
        const val RECHECK_TICKS = 3
        val CLOSE_WAIT = 10.seconds
        val HOOK_WAIT = 3.seconds
        val STALE_MS = 2.minutes.inWholeMilliseconds

        /** Two minutes, plus the time a stream can run before the two pollers between them notice it. */
        val LAUNCH_WINDOW_MS = (2.minutes + 20.seconds).inWholeMilliseconds
        const val MAX_STARTS_PER_HOUR = 20
    }
}
