package com.athena.server.connectors

import com.athena.server.config.PiholeConfig
import com.athena.server.plugins.Errors
import com.athena.server.services.ConnectorHealth
import com.athena.server.services.ConnectorStatus
import com.athena.server.services.ConnectorStatusSource
import com.athena.server.services.PiholeMonitor
import com.athena.server.services.PiholePoint
import com.athena.server.services.PiholeSnapshot
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.slf4j.LoggerFactory
import java.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

/**
 * Pi-hole v6 (`/api`). Pi-hole gives out only 16 sessions by default, each for 30 minutes, and hashing a password is
 * slow, so Athena keeps one session behind a mutex and signs in again only when Pi-hole answers 401. Failed sign-ins
 * back off, so a wrong password can't hammer Pi-hole or lock the owner out of its own page. The session id goes in a
 * header, never in a URL (URLs end up in logs).
 */
class PiholeClient(
    private val config: PiholeConfig?,
    private val http: HttpFetcher,
    private val clock: Clock,
) : PiholeMonitor, ConnectorStatusSource {
    /** [id] is null when Pi-hole has no password, so there is nothing to send. */
    private class Session(val id: String?)

    private sealed interface Reply {
        class Ok(val json: JsonObject) : Reply
        data object AuthFailed : Reply
        data object NoAnswer : Reply
    }

    private val log = LoggerFactory.getLogger(PiholeClient::class.java)
    private val poller = Poller("Pi-hole", { if (readable) 30.seconds else 10.seconds }, ::refresh)

    // Guarded by sessionLock: one request at a time, so two of them can never both sign in.
    private val sessionLock = Mutex()
    private var session: Session? = null
    private var closed = false
    private var failedSignIns = 0
    private var retryAt = 0L
    private var lastFailure: Reply = Reply.NoAnswer

    private val snapshotLock = Any()
    private var changes = 0 // guarded by snapshotLock
    @Volatile private var snapshot: PiholeSnapshot? = null
    @Volatile private var health: Pair<ConnectorHealth, String?> = ConnectorHealth.DEGRADED to "Not checked yet."
    private val readable: Boolean get() = snapshot?.blocking != null

    override val configured: Boolean get() = config != null

    override fun current(): PiholeSnapshot? = snapshot

    fun start(scope: CoroutineScope) {
        if (config != null) poller.start(scope)
    }

    override fun statuses(): List<ConnectorStatus> {
        if (config == null) return listOf(ConnectorStatus(ID, LABEL, ConnectorHealth.DISABLED, null, null))
        val (state, detail) = health
        return listOf(ConnectorStatus(ID, LABEL, state, detail, snapshot?.checkedAt))
    }

    /**
     * Turns blocking on, or off for [durationSeconds] ([MIN_PAUSE_SECONDS] to [MAX_PAUSE_SECONDS]) or until it is
     * turned on again (null). Returns the state read back from Pi-hole. A duration with [enabled] is refused: for
     * Pi-hole that means "turn blocking off when the timer ends".
     */
    suspend fun setBlocking(enabled: Boolean, durationSeconds: Long? = null): PiholeSnapshot {
        if (config == null) throw Errors.notConfigured("Pi-hole")
        if (durationSeconds != null && enabled) throw Errors.badRequest("Only a pause can have a duration.")
        if (durationSeconds != null && durationSeconds !in MIN_PAUSE_SECONDS..MAX_PAUSE_SECONDS) {
            throw Errors.badRequest("A pause can last from $MIN_PAUSE_SECONDS seconds to 24 hours.")
        }
        val body = buildJsonObject {
            put("blocking", enabled)
            put("timer", durationSeconds) // An explicit null also ends a timer that is still running.
        }
        val reply = when (val r = call("POST", "/api/dns/blocking", body)) {
            is Reply.Ok -> r.json
            Reply.AuthFailed -> throw Errors.upstream("Pi-hole refused Athena's password. Check it on the Pi.")
            Reply.NoAnswer -> {
                poller.kick() // It may have been made all the same, so look again now.
                throw Errors.upstream("Pi-hole didn't confirm the change.")
            }
        }
        val now = clock.millis()
        synchronized(snapshotLock) {
            changes++ // A background refresh that is under way read the old state, so its result is dropped.
            val old = snapshot ?: UNREAD
            snapshot = old.copy(blocking = blockingOf(reply), resumesAt = resumesAt(reply, now), checkedAt = now)
        }
        refresh()
        // The answer to the change is what counts. If only the refresh failed, the change was still made.
        if (blockingOf(reply) != enabled) throw Errors.upstream("Pi-hole didn't confirm the change.")
        return snapshot?.takeIf { it.blocking != null }
            ?: UNREAD.copy(blocking = enabled, resumesAt = resumesAt(reply, now), checkedAt = now)
    }

    /** Reads the state and the last 24 hours. */
    internal suspend fun refresh() {
        if (config == null) return
        val before = synchronized(snapshotLock) { changes }
        val state = call("GET", "/api/dns/blocking")
        var next = UNREAD.copy(checkedAt = clock.millis())
        val nextHealth = if (state is Reply.Ok) {
            val now = clock.millis()
            val totals = (call("GET", "/api/stats/summary") as? Reply.Ok)?.json?.obj("queries")
            val history = (call("GET", "/api/history") as? Reply.Ok)?.json
            next = PiholeSnapshot(
                blocking = blockingOf(state.json),
                resumesAt = resumesAt(state.json, now),
                queries24h = totals?.count("total"),
                blocked24h = totals?.count("blocked"),
                series = history?.let(::series).orEmpty(),
                checkedAt = now,
            )
            when {
                next.blocking == null -> ConnectorHealth.DEGRADED to "Pi-hole's DNS isn't running."
                totals == null || history == null -> ConnectorHealth.DEGRADED to "Pi-hole's numbers can't be read."
                else -> ConnectorHealth.OK to null
            }
        } else if (state is Reply.AuthFailed) {
            ConnectorHealth.AUTH_FAILED to "Pi-hole refused the password. Use an app password."
        } else {
            ConnectorHealth.DOWN to "Pi-hole doesn't answer."
        }
        synchronized(snapshotLock) {
            if (changes != before) return
            snapshot = next
            health = nextHealth
        }
    }

    /** Signs out, so a restart doesn't leave a session taken for 30 minutes. Nothing is sent after this. */
    suspend fun close() {
        sessionLock.withLock {
            closed = true
            if (session?.id != null) send("DELETE", "/api/auth", null)
            session = null
        }
    }

    private suspend fun call(method: String, path: String, body: JsonObject? = null): Reply = sessionLock.withLock {
        if (closed) return Reply.NoAnswer
        val hadSession = session != null
        if (!hadSession) signIn()?.let { return it }
        var res = send(method, path, body) ?: return Reply.NoAnswer
        if (res.status == 401 && hadSession) {
            session = null
            signIn()?.let { return it }
            res = send(method, path, body) ?: return Reply.NoAnswer
        }
        if (res.status == 401) {
            // A session made a moment ago is refused. Signing in on every poll would take a seat each time.
            session = null
            return signInFailed(Reply.AuthFailed)
        }
        // Only a session that works ends the back-off, not one that was merely handed out.
        failedSignIns = 0
        if (!res.ok) return Reply.NoAnswer
        (parseUpstreamJson(res.text()) as? JsonObject)?.let(Reply::Ok) ?: Reply.NoAnswer
    }

    /** Null when signed in, or why not. */
    private suspend fun signIn(): Reply? {
        // A wait longer than the longest one means the clock was set back since.
        if (retryAt - clock.millis() in 1..MAX_BACKOFF.inWholeMilliseconds) return lastFailure
        val password = requireNotNull(config).password.value
        val res = send("POST", "/api/auth", buildJsonObject { put("password", password) }, SIGN_IN_TIMEOUT)
        val answer = res?.takeIf { it.ok }?.let { (parseUpstreamJson(it.text()) as? JsonObject)?.obj("session") }
        val id = answer?.text("sid")
        if (answer?.text("valid") == "true" && (id == null || SESSION_ID.matches(id))) {
            session = Session(id)
            return null
        }
        // 400 is Pi-hole asking for a 2FA code, which only the normal password needs.
        return signInFailed(if (res != null && res.status in setOf(400, 401, 403)) Reply.AuthFailed else Reply.NoAnswer)
    }

    /**
     * Doubles the wait before the next sign-in, up to [MAX_BACKOFF] for a wrong password. When Pi-hole doesn't answer
     * the wait stays short, but isn't zero: a sign-in that timed out may still have taken a seat.
     */
    private fun signInFailed(reason: Reply): Reply {
        val longest = if (reason is Reply.AuthFailed) MAX_BACKOFF else MAX_NO_ANSWER_BACKOFF
        val wait = minOf(FIRST_BACKOFF * (1 shl failedSignIns.coerceAtMost(8)), longest)
        if (failedSignIns == 0) log.warn("Could not sign in to Pi-hole. Trying again less and less often")
        failedSignIns++
        retryAt = clock.millis() + wait.inWholeMilliseconds
        lastFailure = reason
        return reason
    }

    private suspend fun send(method: String, path: String, body: JsonObject?, timeout: Duration = 3.seconds): HttpFetcher.Response? {
        val headers = buildMap {
            put("Accept", "application/json")
            put("User-Agent", "athena") // Shown in Pi-hole's own list of sessions.
            if (body != null) put("Content-Type", "application/json")
            session?.id?.let { put("X-FTL-SID", it) }
        }
        val url = requireNotNull(config).baseUrl.resolve(path)
        return http.send(method, url, headers, body?.toString()?.toByteArray(Charsets.UTF_8), timeout, MAX_ANSWER)
    }

    companion object {
        const val MIN_PAUSE_SECONDS = 10L
        const val MAX_PAUSE_SECONDS = 24 * 3600L

        private const val ID = "pihole"
        private const val LABEL = "Pi-hole"
        private const val MAX_ANSWER = 512 * 1024
        private const val MAX_POINTS = 300

        /** Pi-hole hashes the password with a deliberately slow function, which takes a while on a Pi. */
        private val SIGN_IN_TIMEOUT = 10.seconds
        private val FIRST_BACKOFF = 30.seconds
        private val MAX_NO_ANSWER_BACKOFF = 5.minutes
        private val MAX_BACKOFF = 30.minutes
        private val SESSION_ID = Regex("^[A-Za-z0-9+/=_-]{8,128}$")
        private val UNREAD = PiholeSnapshot(null, null, null, null, emptyList(), 0)

        /** Null for `failed` and `unknown`, when Pi-hole itself isn't resolving. */
        private fun blockingOf(json: JsonObject): Boolean? = when (json.text("blocking")) {
            "enabled" -> true
            "disabled" -> false
            else -> null
        }

        private fun resumesAt(json: JsonObject, now: Long): Long? =
            json.number("timer")?.takeIf { blockingOf(json) == false && it in 0.0..1e8 }?.let { now + (it * 1000).toLong() }

        private fun JsonObject.count(key: String): Long? = number(key)?.takeIf { it in 0.0..1e15 }?.toLong()

        /** Pi-hole's 10-minute steps (about 145 of them), oldest first. */
        private fun series(json: JsonObject): List<PiholePoint> =
            (json["history"] as? JsonArray).orEmpty().asSequence().filterIsInstance<JsonObject>().mapNotNull { p ->
                val at = p.number("timestamp")?.takeIf { it in 1e9..1e11 } ?: return@mapNotNull null
                val total = p.count("total") ?: return@mapNotNull null
                PiholePoint((at * 1000).toLong(), total, (p.count("blocked") ?: 0).coerceAtMost(total))
            }.sortedBy { it.at }.toList().takeLast(MAX_POINTS)
    }
}
