package com.athena.server.watchdog

import com.athena.server.metrics.Bounded
import com.athena.server.metrics.Monitors
import com.athena.server.metrics.SdWearService
import com.athena.server.metrics.StorageHealth
import com.athena.server.metrics.launchLoop
import com.athena.server.repository.Database
import com.athena.server.services.AlertLevel
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import org.slf4j.LoggerFactory
import java.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

/** Work that Watchdog runs every hour. [name] is for the log. */
class NamedJob(val name: String, val run: suspend () -> Unit)

/**
 * Checks every live condition each 30 seconds and opens or closes its alert. A condition must hold for 2 checks in a
 * row before it alerts, and goes away at the first check that is fine. Every rule and job runs on its own, with a
 * timeout, so one that fails or hangs doesn't stop the others. [hourly] is housekeeping, such as deleting old rows.
 */
class Watchdog(
    monitors: Monitors,
    sd: SdWearService,
    private val alerts: AlertService,
    storage: StorageHealth,
    db: Database,
    private val clock: Clock,
    /** Where rules and jobs run, so a hanging one can be left behind. */
    scope: CoroutineScope,
    private val hourly: List<NamedJob> = emptyList(),
    private val ruleTimeout: Duration = 5.seconds,
) {
    /** How many checks in a row a condition held at this level. */
    private class Streak(val level: AlertLevel, val checks: Int)

    private val bounded = Bounded(scope)
    private val rules = WatchRules(monitors, sd, storage, db, bounded, clock, checkTimeout = ruleTimeout / 2).all
    private val ruleIds = rules.mapTo(HashSet()) { it.id }
    private val streaks = HashMap<AlertKey, Streak>()
    private val failing = HashSet<String>()
    private var lastHousekeeping: Long? = null

    fun start(scope: CoroutineScope) {
        scope.launchLoop("Watchdog", { TICK }, ::tick)
        // Its own loop, so slow housekeeping doesn't hold up the checks.
        scope.launchLoop("Housekeeping", { 1.minutes }, ::housekeeping)
    }

    /** One round of checks. */
    internal suspend fun tick() {
        alerts.loadLive(ruleIds)
        for (rule in rules) {
            val open = alerts.liveSubjects(rule.id)
            // A rule that failed says nothing: what is open stays open.
            val findings = attempt(rule.id, ruleTimeout) { rule.check(open::contains) } ?: continue
            findings.forEach { (subject, finding) -> apply(AlertKey(rule.id, subject), finding) }
            streaks.keys.removeIf { it.rule == rule.id && it.subject !in findings }
            (open - findings.keys).forEach { alerts.resolveLive(AlertKey(rule.id, it)) }
        }
        alerts.retryUnsaved()
    }

    /** Runs the hourly jobs when an hour has passed, and once after a start. */
    internal suspend fun housekeeping() {
        val now = clock.millis()
        val last = lastHousekeeping
        if (last != null && now - last in 0 until HOUR_MS) return
        lastHousekeeping = now
        for (job in hourly) attempt("hourly ${job.name}", JOB_TIMEOUT) { job.run() }
    }

    private suspend fun apply(key: AlertKey, finding: Finding) {
        when (finding) {
            Finding.Unknown -> Unit
            Finding.Fine -> {
                streaks.remove(key)
                alerts.resolveLive(key)
            }
            is Finding.Bad -> {
                val streak = streaks[key]?.takeIf { it.level == finding.text.level }
                val checks = minOf((streak?.checks ?: 0) + 1, CHECKS_BEFORE_ALERT)
                streaks[key] = Streak(finding.text.level, checks)
                if (checks == CHECKS_BEFORE_ALERT) alerts.openLive(key, finding.text)
            }
        }
    }

    /** Runs [block] with a timeout. Null means it failed. A streak of failures is logged once. */
    private suspend fun <T : Any> attempt(name: String, timeout: Duration, block: suspend () -> T): T? = try {
        bounded.run(name, timeout, block).also { synchronized(failing) { failing -= name } }
    } catch (e: Throwable) {
        currentCoroutineContext().ensureActive()
        if (synchronized(failing) { failing.add(name) }) log.warn("Watchdog: {} failed: {}", name, e.javaClass.simpleName)
        null
    }

    internal companion object {
        private val log = LoggerFactory.getLogger(Watchdog::class.java)
        private val TICK = 30.seconds
        private val JOB_TIMEOUT = 2.minutes
        private const val HOUR_MS = 3_600_000L
        const val CHECKS_BEFORE_ALERT = 2
    }
}
