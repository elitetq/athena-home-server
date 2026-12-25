package com.athena.server.watchdog

import com.athena.server.metrics.Bounded
import com.athena.server.metrics.StorageHealth
import com.athena.server.metrics.breakTable
import com.athena.server.metrics.repair
import com.athena.server.repository.Database
import com.athena.server.repository.query
import com.athena.server.repository.queryOne
import com.athena.server.services.AlertLevel
import com.athena.server.testing.MutableClock
import com.athena.server.testing.RecordingNotifier
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import java.util.concurrent.CountDownLatch
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

class AlertServiceTest {
    private val clock = MutableClock()
    private val db = Database.inMemory()
    private val notifier = RecordingNotifier()
    private val storage = StorageHealth()
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private var alerts = newService()

    private fun newService() = AlertService(AlertRepository(db), notifier, clock, storage, scope, dbTimeout = 200.milliseconds)
    private suspend fun crit(subject: String = "1", detail: String = "Change your password.") =
        alerts.raise("password_wrong_factor", subject, AlertLevel.CRIT, "Someone has your password", detail)

    private val hot = AlertKey("pi_hot", "")
    private val hotText = AlertText(AlertLevel.CRIT, "The Pi is too hot", "Check the fan.")
    private suspend fun rows() = db.read { c -> c.queryOne("SELECT count(*) FROM alerts") { it.getInt(1) } }

    @AfterTest
    fun close() {
        scope.cancel()
        db.close()
    }

    @Test
    fun `a repeated event is one alert, moved to its last time, and rings at most once an hour`() = runBlocking<Unit> {
        crit()
        repeat(5) {
            clock.advance(1.minutes)
            crit()
        }
        assertEquals(1, notifier.sent.size)
        assertEquals(clock.millis(), alerts.open().single().at)
        crit(subject = "2")
        assertEquals(2, notifier.sent.size)
        assertEquals(2, alerts.open().size)
        clock.advance(1.hours)
        crit()
        assertEquals(3, notifier.sent.size)
    }

    @Test
    fun `an event that comes back after it was dismissed is new and rings again`() = runBlocking<Unit> {
        crit()
        assertEquals(DismissResult.DISMISSED, alerts.dismiss(alerts.open().single().id!!))
        assertEquals(emptyList(), alerts.open())
        crit()
        assertEquals(1, alerts.open().size)
        assertEquals(2, notifier.sent.size)
    }

    @Test
    fun `only critical alerts go to the phone, without addresses`() = runBlocking<Unit> {
        alerts.raise("pc_wake_failed", "pc", AlertLevel.WARN, "The PC didn't wake", "Check it.")
        assertEquals(0, notifier.sent.size)
        crit(detail = "From 203.0.113.44 and 2001:db8::1:2, at 12:30.")
        assertEquals("From [address] and [address], at 12:30.", notifier.sent.single().message)
        assertEquals("From 203.0.113.44 and 2001:db8::1:2, at 12:30.", alerts.open().first().text.detail)
    }

    @Test
    fun `live alerts can't be dismissed and events can't be resolved`() = runBlocking<Unit> {
        alerts.openLive(hot, hotText)
        assertEquals(DismissResult.STILL_TRUE, alerts.dismiss(alerts.open().single().id!!))
        alerts.resolveLive(hot)
        assertEquals(emptyList(), alerts.open())
        assertEquals(DismissResult.NOT_FOUND, alerts.dismiss(1), "closed already")
        assertEquals(DismissResult.NOT_FOUND, alerts.dismiss(999))

        crit()
        AlertRepository(db).resolve(AlertKey("password_wrong_factor", "1"), clock.millis())
        assertEquals(1, alerts.open().size)
    }

    @Test
    fun `an open live alert is written once and rings once, also after a restart`() = runBlocking<Unit> {
        repeat(5) { alerts.openLive(hot, hotText) }
        alerts = newService()
        assertTrue(alerts.loadLive(setOf("pi_hot")))
        repeat(5) { alerts.openLive(hot, hotText) }
        assertEquals(1, rows())
        assertEquals(1, notifier.sent.size)
        assertEquals(setOf(""), alerts.liveSubjects("pi_hot"))
    }

    @Test
    fun `a live alert that gets critical rings, and one that comes and goes doesn't ring each time`() = runBlocking<Unit> {
        alerts.openLive(hot, hotText.copy(level = AlertLevel.WARN))
        assertEquals(0, notifier.sent.size)
        alerts.openLive(hot, hotText)
        assertEquals(1, notifier.sent.size)
        assertEquals(1, alerts.open().size)
        repeat(4) {
            alerts.resolveLive(hot)
            clock.advance(5.minutes)
            alerts.openLive(hot, hotText)
        }
        assertEquals(1, notifier.sent.size)
        alerts.resolveLive(hot)
        clock.advance(1.hours)
        alerts.openLive(hot, hotText)
        assertEquals(2, notifier.sent.size)
    }

    @Test
    fun `live alerts of a rule that no longer exists are closed at the start`() = runBlocking<Unit> {
        alerts.openLive(AlertKey("old_rule", ""), hotText)
        crit()
        alerts = newService()
        alerts.loadLive(setOf("pi_hot"))
        assertEquals("password_wrong_factor", alerts.open().single().key.rule)
    }

    @Test
    fun `when the database fails, raise doesn't throw, the phone still rings and the event is saved later`() = runBlocking<Unit> {
        db.breakTable("alerts")
        repeat(3) { crit() }
        assertEquals(1, notifier.sent.size)
        assertFalse(storage.ok)
        alerts.retryUnsaved()
        val raisedAt = clock.millis()

        db.repair("alerts")
        assertNull(alerts.open().single().id, "shown although it isn't saved")
        clock.advance(10.minutes)
        alerts.retryUnsaved()
        val saved = alerts.open().single()
        assertEquals(1, saved.id)
        assertEquals(raisedAt, saved.at)
        assertTrue(storage.ok)
        assertEquals(1, notifier.sent.size)
    }

    @Test
    fun `events that can't be saved don't pile up without end`() = runBlocking<Unit> {
        db.breakTable("alerts")
        repeat(200) { crit(subject = "$it") }
        db.repair("alerts")
        val open = alerts.open()
        assertEquals(50, open.size)
        assertTrue(open.any { it.key.subject == "199" })
    }

    @Test
    fun `a hanging database doesn't hang the alert`() = runBlocking<Unit> {
        val release = CountDownLatch(1)
        scope.launch { db.read { release.await() } }
        try {
            crit()
            crit(subject = "2") // refused at once: the first call never came back
            assertEquals(2, notifier.sent.size)
        } finally {
            release.countDown()
        }
    }

    @Test
    fun `an alert is raised even if the request that raised it is cancelled`() = runBlocking<Unit> {
        val job = launch(start = kotlinx.coroutines.CoroutineStart.UNDISPATCHED) {
            coroutineContext.cancel(CancellationException("the client went away"))
            crit()
        }
        job.join()
        assertEquals(1, alerts.open().size)
        assertEquals(1, notifier.sent.size)
    }

    @Test
    fun `long texts are cut and closed alerts are deleted after 90 days`() = runBlocking<Unit> {
        alerts.raise("r".repeat(500), "s".repeat(500), AlertLevel.INFO, "t".repeat(500), "d".repeat(5_000), "n".repeat(100))
        val a = alerts.open().single()
        assertEquals(120, a.text.title.length)
        assertEquals(600, a.text.detail.length)
        alerts.dismiss(a.id!!)
        crit()
        clock.advance(89.days)
        assertEquals(0, alerts.purge())
        clock.advance(2.days)
        assertEquals(1, alerts.purge())
        assertEquals(1, alerts.open().size, "an open one stays however old")
    }

    @Test
    fun `events nobody dismisses are capped, the oldest go first`() = runBlocking<Unit> {
        alerts.openLive(hot, hotText)
        repeat(AlertService.MAX_OPEN_EVENTS + 3) {
            clock.advance(1.minutes)
            alerts.raise("stream_without_launch", "$it", AlertLevel.WARN, "Stream", "")
        }
        alerts.purge()
        val open = db.read { c -> c.query("SELECT subject FROM alerts WHERE dismissed_at IS NULL AND live = 0 ORDER BY id") { it.getString(1) } }
        assertEquals(AlertService.MAX_OPEN_EVENTS, open.size)
        assertEquals("3", open.first())
        assertEquals(setOf(""), alerts.liveSubjects("pi_hot"))
        assertEquals("pi_hot", alerts.open().first().key.rule)
    }

    @Test
    fun `the same work can run again as soon as its result is there`() = runBlocking<Unit> {
        val bounded = Bounded(scope)
        repeat(20_000) { bounded.run("x", 5.seconds) { it } }
    }

    @Test
    fun `critical alerts come first`() = runBlocking<Unit> {
        crit()
        clock.advance(1.minutes)
        alerts.raise("a", "", AlertLevel.INFO, "Info", "")
        alerts.raise("b", "", AlertLevel.WARN, "Warn", "")
        assertEquals(listOf(AlertLevel.CRIT, AlertLevel.WARN, AlertLevel.INFO), alerts.open().map { it.text.level })
    }
}
