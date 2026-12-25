package com.athena.server.audit

import com.athena.server.models.Actor
import com.athena.server.repository.Database
import com.athena.server.repository.update
import com.athena.server.services.AuditLog
import com.athena.server.services.AuditType
import com.athena.server.services.Notification
import com.athena.server.services.Notifier
import com.athena.server.services.Priority
import com.athena.server.util.IpAddresses
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.builtins.MapSerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.json.Json
import org.slf4j.LoggerFactory
import java.sql.Connection
import java.time.Clock
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

/**
 * The audit log: every entry stores the hash of the one before it, so nothing can be changed, removed or put in
 * between without breaking the chain (see [AuditVerifier]).
 *
 * The head is read and the new entry written in one immediate transaction, so the server and `athena-admin` can both
 * append without forking the chain. [record] never throws. An entry that can't be written goes to the error log and
 * the phone is told, and it is kept in memory and tried again.
 */
class ChainedAuditLog(
    private val db: Database,
    private val clock: Clock,
    private val notifier: Notifier,
) : AuditLog {
    private val log = LoggerFactory.getLogger(ChainedAuditLog::class.java)

    // Everything below is only touched while holding [lock].
    private val lock = Mutex()
    private val bursts = HashMap<String, Burst>()
    private val waiting = ArrayDeque<Event>()
    private var lost = 0
    private var alarmedAt: Long? = null

    override suspend fun record(type: AuditType, actor: Actor, detail: Map<String, String>) {
        // Not cancellable: a client that hangs up right after its request must not get an action without a trace.
        withContext(NonCancellable) {
            lock.withLock {
                val event = Event(clock.millis(), type, actor.cleaned(), clean(detail))
                val key = event.actor.ip?.let(::burstKey)
                when {
                    key == null -> write(listOf(event))
                    type == AuditType.SIGN_IN_FAILED -> coalesce(key, event)?.let { write(listOf(it)) }
                    // Whatever this address does next comes after the failures that led to it.
                    else -> write(listOfNotNull(bursts[key]?.take(), event))
                }
            }
        }
    }

    /**
     * Writes the counted sign-in failures whose minute is over ([all]: every one, for shutdown), and entries that
     * failed earlier. Never throws.
     */
    suspend fun flush(all: Boolean = false) {
        withContext(NonCancellable) {
            lock.withLock {
                val now = clock.millis()
                val due = ArrayList<Event>()
                val entries = bursts.entries.iterator()
                while (entries.hasNext()) {
                    val burst = entries.next().value
                    if (!all && burst.isOpen(now)) continue
                    val event = burst.take()
                    if (event != null) due += event
                    // The row just written opens a new minute. A quiet address is forgotten.
                    if (event == null || all) entries.remove() else burst.openedAt = now
                }
                write(due.sortedBy { it.at })
            }
        }
    }

    fun start(scope: CoroutineScope): Job = scope.launch {
        while (isActive) {
            delay(FLUSH_EVERY)
            flush()
        }
    }

    /** Counts repeats from one address. Returns what has to be written now, if anything. */
    private fun coalesce(key: String, event: Event): Event? {
        val now = event.at
        if (key !in bursts && bursts.size >= MAX_BURSTS) bursts.values.removeIf { !it.isOpen(now) && it.count == 0 }
        // Too many addresses at once: the rest share one entry, so neither memory nor the log grows with them.
        val slot = if (key in bursts || bursts.size < MAX_BURSTS) key else OVERFLOW
        val burst = bursts[slot]
        if (burst == null) {
            bursts[slot] = Burst(now, shared = slot == OVERFLOW)
            return event
        }
        burst.add(event)
        if (burst.isOpen(now)) return null
        burst.openedAt = now
        return burst.take()
    }

    private suspend fun write(events: List<Event>) {
        if (events.isEmpty() && waiting.isEmpty()) return
        events.forEach { event ->
            if (waiting.size == MAX_WAITING) {
                waiting.removeFirst()
                lost++
            }
            waiting += event
        }
        try {
            db.tx { c -> append(c, waiting, lost) }
            waiting.clear()
            lost = 0
        } catch (e: Exception) {
            // This also takes a CancellationException: the caller runs under NonCancellable, so it can only come from
            // a database that is already closed, never from our own coroutine being cancelled.
            failed(e, events)
        }
    }

    private fun append(c: Connection, events: List<Event>, lost: Int) {
        var head = AuditChain.head(c)
        events.forEachIndexed { i, e ->
            val detail = if (i == 0 && lost > 0) e.detail + ("lostBefore" to "$lost") else e.detail
            val row = AuditRow(
                id = head.sequence + 1,
                at = e.at,
                type = e.type.name,
                userId = e.actor.userId,
                sessionId = e.actor.sessionId,
                ip = e.actor.ip,
                ingress = e.actor.ingress?.name,
                detail = Json.encodeToString(DETAIL, detail.toSortedMap()),
            )
            val hash = AuditChain.hash(head.hash, row)
            c.update(
                "INSERT INTO audit_log(id, at, type, user_id, session_id, ip, ingress, detail, prev_hash, hash) " +
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                row.id, row.at, row.type, row.userId, row.sessionId, row.ip, row.ingress, row.detail, head.hash, hash,
            )
            head = AuditAnchor(row.id, hash)
        }
    }

    private fun failed(cause: Exception, events: List<Event>) {
        // The journal gets the entry in full, so it isn't lost even if Athena stops before the next try.
        events.forEach { log.error("Audit entry not written: {} at {} by {} {}", it.type, it.at, it.actor, it.detail) }
        val now = clock.millis()
        val last = alarmedAt
        if (last != null && now - last in 0 until ALARM_COOLDOWN_MS) return
        alarmedAt = now
        log.error("The audit log can't be written, {} entries are waiting", waiting.size, cause)
        try {
            notifier.send(
                Notification(
                    "The audit log can't be written",
                    "Athena can't save its security log. Check the SD card and the disk space.",
                    Priority.URGENT, listOf("warning"),
                ),
            )
        } catch (e: Exception) {
            log.error("The phone couldn't be told about it either", e)
        }
    }

    private fun Actor.cleaned() = copy(sessionId = sessionId?.let { cleanText(it, 64) }, ip = ip?.let { cleanText(it, 64) })

    private fun clean(detail: Map<String, String>): Map<String, String> =
        detail.entries.take(MAX_DETAILS).associate { (k, v) -> cleanText(k, MAX_TEXT) to cleanText(v, MAX_TEXT) }

    /** IPv6 by /64, like the sign-in limits: one household or server owns the whole range. */
    private fun burstKey(ip: String): String {
        val bytes = IpAddresses.parse(ip) ?: return ip
        return if (bytes.size == 16) IpAddresses.format(bytes.copyOf(8) + ByteArray(8)) else ip
    }

    private data class Event(val at: Long, val type: AuditType, val actor: Actor, val detail: Map<String, String>)

    /** Failed sign-ins from one address that are not written yet, in a minute that began with a written entry. */
    private class Burst(var openedAt: Long, private val shared: Boolean) {
        var count = 0
            private set
        private var merged: Event? = null

        fun isOpen(now: Long): Boolean = now - openedAt in 0 until WINDOW_MS

        fun add(event: Event) {
            count++
            val before = merged ?: event
            val detail = LinkedHashMap(before.detail)
            event.detail.forEach { (k, v) ->
                val seen = detail[k]
                if (seen == null) {
                    if (detail.size < MAX_DETAILS) detail[k] = v
                } else if (v !in seen.split(", ")) {
                    detail[k] = cleanText("$seen, $v", MAX_TEXT)
                }
            }
            val actor = event.actor.copy(
                userId = event.actor.userId.takeIf { it == before.actor.userId },
                ip = if (shared) null else event.actor.ip,
            )
            merged = event.copy(actor = actor, detail = detail)
        }

        /** The counted failures as one entry, or null if there are none. Starts counting again. */
        fun take(): Event? {
            val event = merged ?: return null
            val n = count
            merged = null
            count = 0
            return event.copy(detail = event.detail + ("count" to "$n") + if (shared) mapOf("from" to "many addresses") else emptyMap())
        }
    }

    private companion object {
        val DETAIL = MapSerializer(String.serializer(), String.serializer())
        val FLUSH_EVERY = 15.seconds
        val WINDOW_MS = 1.minutes.inWholeMilliseconds
        val ALARM_COOLDOWN_MS = 15.minutes.inWholeMilliseconds
        const val MAX_TEXT = 200
        const val MAX_DETAILS = 16
        const val MAX_BURSTS = 256
        const val MAX_WAITING = 256
        const val OVERFLOW = "*"
    }
}
