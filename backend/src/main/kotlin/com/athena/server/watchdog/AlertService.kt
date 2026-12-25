package com.athena.server.watchdog

import com.athena.server.metrics.Bounded
import com.athena.server.metrics.StorageHealth
import com.athena.server.services.AlertLevel
import com.athena.server.services.AlertSink
import com.athena.server.services.Notification
import com.athena.server.services.Notifier
import com.athena.server.services.Priority
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.slf4j.LoggerFactory
import java.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.seconds

/**
 * The alerts on the dashboard and on the phone. There are two kinds:
 *
 * - **Event** alerts ([raise]) are things that happened. They stay until the owner dismisses them.
 * - **Live** alerts ([openLive], [resolveLive]) follow a condition Watchdog checks. They go away by themselves and
 *   can't be dismissed. Their rule names are the ones in [WatchRules]; an event must not use the same name.
 *
 * Critical alerts go to the phone. What was sent, and alerts that couldn't be saved, are kept in memory, so a dead SD
 * card can neither hide a critical alert nor turn it into a flood.
 */
class AlertService(
    private val repo: AlertRepository,
    private val notifier: Notifier,
    private val clock: Clock,
    private val storage: StorageHealth,
    /** Where database calls run, so a hanging one can be left behind. */
    scope: CoroutineScope,
    private val dbTimeout: Duration = 5.seconds,
) : AlertSink {
    private class Held(val text: AlertText, val saved: Boolean, val at: Long)

    private val bounded = Bounded(scope)
    private val lock = Mutex()
    private var liveLoaded = false
    private val live = LinkedHashMap<AlertKey, Held>()
    private val unsavedEvents = LinkedHashMap<AlertKey, Held>()
    private val phoned = object : LinkedHashMap<AlertKey, Long>() {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<AlertKey, Long>?) = size > MAX_PHONED
    }

    /** Never throws, and finishes even if the request that raised it is cancelled. */
    override suspend fun raise(rule: String, subject: String, level: AlertLevel, title: String, detail: String, node: String?) {
        withContext(NonCancellable) {
            try {
                raiseEvent(key(rule, subject), text(level, title, detail, node))
            } catch (e: Throwable) {
                log.error("Could not raise the alert {}: {}", rule, e.javaClass.simpleName)
            }
        }
    }

    private suspend fun raiseEvent(key: AlertKey, text: AlertText) = lock.withLock {
        val now = clock.millis()
        val isNew = save { repo.open(key, text, live = false, now) }
        if (isNew == null) {
            unsavedEvents.remove(key)
            if (unsavedEvents.size >= MAX_UNSAVED) unsavedEvents.remove(unsavedEvents.keys.first())
            unsavedEvents[key] = Held(text, saved = false, at = now)
        } else {
            unsavedEvents.remove(key)
        }
        // The same event again, while its alert is still open, buzzes the phone at most once an hour.
        if (text.level == AlertLevel.CRIT) phone(key, text, now, atMostEvery = if (isNew == true) Duration.ZERO else REPEAT_AFTER)
    }

    /** The open alerts, critical first, including any that couldn't be saved. */
    suspend fun open(): List<OpenAlert> {
        val unsaved = lock.withLock {
            live.filterValues { !it.saved }.map { (key, a) -> OpenAlert(null, key, a.text, live = true, a.at) } +
                unsavedEvents.map { (key, a) -> OpenAlert(null, key, a.text, live = false, a.at) }
        }
        val saved = repo.open(MAX_LISTED)
        if (unsaved.isEmpty()) return saved
        val keys = unsaved.mapTo(HashSet()) { it.key }
        return (saved.filter { it.key !in keys } + unsaved)
            .sortedWith(compareByDescending<OpenAlert> { it.text.level }.thenByDescending { it.at })
            .take(MAX_LISTED)
    }

    /** Dismisses an event alert for good. The caller audits it. */
    suspend fun dismiss(id: Long): DismissResult = repo.dismiss(id, clock.millis())

    /** Deletes closed alerts after 90 days, and closes the oldest events when there are too many. Run hourly. */
    suspend fun purge(): Int {
        val now = clock.millis()
        repo.closeOldEvents(MAX_OPEN_EVENTS, now)
        return repo.deleteClosedBefore(now - KEEP_CLOSED.inWholeMilliseconds)
    }

    // --- For Watchdog ---

    /**
     * Once after a start: finds the live alerts that were open before it, so they are neither announced again nor
     * forgotten, and closes the ones no rule in [rules] looks after any more. False if the database didn't answer.
     */
    internal suspend fun loadLive(rules: Set<String>): Boolean = lock.withLock {
        if (liveLoaded) return true
        val now = clock.millis()
        save {
            val (known, orphans) = repo.openLive().partition { it.key.rule in rules }
            orphans.forEach { repo.resolve(it.key, now) }
            known
        }?.forEach { live.putIfAbsent(it.key, Held(it.text, saved = true, at = it.at)) } ?: return false
        liveLoaded = true
        true
    }

    /** The subjects with an open live alert of [rule]. */
    internal suspend fun liveSubjects(rule: String): Set<String> = lock.withLock {
        live.keys.filter { it.rule == rule }.mapTo(HashSet()) { it.subject }
    }

    /** Opens or updates a live alert. Costs nothing when it is already open and says the same. */
    internal suspend fun openLive(key: AlertKey, text: AlertText): Unit = lock.withLock {
        val held = live[key]
        if (held != null && held.saved && held.text == text) return
        val now = clock.millis()
        val isNew = save { repo.open(key, text, live = true, now) }
        live[key] = Held(text, saved = isNew != null, at = held?.at ?: now)
        if (text.level != AlertLevel.CRIT) return
        when {
            // The dashboard can't show it after a restart, so the phone is reminded now and then.
            isNew == null -> phone(key, text, now, UNSAVED_REPEAT)
            // The cooldown is for a condition that comes and goes.
            held?.text?.level != AlertLevel.CRIT && (isNew || held != null) -> phone(key, text, now, REPEAT_AFTER)
        }
    }

    /** Closes a live alert. If that can't be saved it stays open, and the next tick tries again. */
    internal suspend fun resolveLive(key: AlertKey): Unit = lock.withLock {
        if (key !in live) return
        val now = clock.millis()
        // An alert that wasn't saved is closed in the database too: a save that timed out may still have gone through.
        if (save { repo.resolve(key, now) } != null) live.remove(key)
    }

    /** Saves events that couldn't be saved when they happened. */
    internal suspend fun retryUnsaved(): Unit = lock.withLock {
        val waiting = unsavedEvents.toList()
        for ((key, a) in waiting) {
            save { repo.open(key, a.text, live = false, a.at) } ?: return
            unsavedEvents.remove(key)
        }
    }

    /** Runs a database call with a timeout. Null means it failed. */
    private suspend fun <T : Any> save(block: suspend () -> T): T? = try {
        bounded.run("alerts", dbTimeout, block).also { storage.saved(WRITER) }
    } catch (e: Exception) {
        // Only a cancellation of the caller ends it. At shutdown the call itself is cancelled, which is a failure.
        currentCoroutineContext().ensureActive()
        log.debug("Could not save an alert: {}", e.javaClass.simpleName)
        storage.failed(WRITER)
        null
    }

    private fun phone(key: AlertKey, text: AlertText, now: Long, atMostEvery: Duration) {
        val last = phoned[key]
        if (last != null && now - last in 0 until atMostEvery.inWholeMilliseconds) return
        phoned.remove(key)
        phoned[key] = now
        notifier.send(Notification(withoutAddresses(text.title), withoutAddresses(text.detail), Priority.HIGH, listOf("rotating_light")))
    }

    /** Phone alerts pass through other servers and the lock screen, so a stray IP address is taken out. */
    private fun withoutAddresses(s: String) = s.replace(IPV4, "[address]").replace(IPV6, "[address]")

    private fun key(rule: String, subject: String) = AlertKey(rule.take(64), subject.take(128))

    private fun text(level: AlertLevel, title: String, detail: String, node: String?) =
        AlertText(level, title.take(120), detail.take(600), node?.take(16))

    internal companion object {
        private val log = LoggerFactory.getLogger(AlertService::class.java)
        private const val WRITER = "alerts"
        const val MAX_LISTED = 100
        private const val MAX_UNSAVED = 50
        const val MAX_OPEN_EVENTS = 500
        private const val MAX_PHONED = 256
        private val REPEAT_AFTER = 1.hours
        private val UNSAVED_REPEAT = 6.hours
        private val KEEP_CLOSED = 90.days
        private val IPV4 = Regex("""\b\d{1,3}(\.\d{1,3}){3}\b""")
        private val IPV6 = Regex("""(?i)(?<![0-9a-z:])[0-9a-f]{0,4}(:[0-9a-f]{0,4}){3,7}(?![0-9a-z:])""")
    }
}
