package com.athena.server.auth

import com.athena.server.models.ClientContext
import com.athena.server.models.Ingress
import com.athena.server.models.Place
import com.athena.server.repository.Database
import com.athena.server.testing.MutableClock
import com.athena.server.testing.RecordingAlerts
import com.athena.server.testing.RecordingAudit
import com.athena.server.testing.TestHosts
import com.athena.server.testing.testConfig
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.milliseconds

class SignInLimitsTest {
    private val clock = MutableClock()
    private val config = testConfig()
    private val db = Database.inMemory()
    private val limits = SignInLimits(db, clock, config.auth, RecordingAudit(), RecordingAlerts())
    private val max = config.auth.maxFailures

    private val userId = runBlocking {
        UserRepository(db, clock).create("owner", "Owner", "hash", null) { "wrap" }.id
    }

    @AfterTest
    fun close() = db.close()

    private fun client(ip: String, ingress: Ingress = Ingress.TUNNEL) = ClientContext(ip, ingress, Place.OUTSIDE, "UA", "CA", TestHosts.PUBLIC)

    @Test
    fun `tries sent at the same moment get no more checks than tries one by one`(): Unit = runBlocking {
        val checked = AtomicInteger()
        val tries = List(40) {
            async(Dispatchers.Default) {
                limits.attempt<Unit>(userId, client("203.0.113.$it"), FailureKind.SECOND_FACTOR) {
                    checked.incrementAndGet()
                    delay(50.milliseconds)
                    null
                }
            }
        }.awaitAll()
        assertTrue(checked.get() in 1..max, "${checked.get()} checks")
        assertTrue(tries.any { it.refused })
        repeat(max) { limits.attempt<Unit>(userId, client("203.0.113.7"), FailureKind.SECOND_FACTOR) { null } }
        assertTrue(limits.isBlocked(userId, Ingress.TUNNEL))
        assertFalse(limits.isBlocked(userId, Ingress.PRIVATE))
    }

    @Test
    fun `one slow try doesn't keep the owner out`(): Unit = runBlocking {
        val hold = CompletableDeferred<Unit>()
        val slow = async(Dispatchers.Default) { limits.attempt(userId, client("203.0.113.7"), FailureKind.MASTER) { hold.await() } }
        delay(50.milliseconds)
        assertEquals("ok", limits.attempt(userId, client("203.0.113.8"), FailureKind.MASTER) { "ok" }.value)
        hold.complete(Unit)
        assertFalse(slow.await().refused)
    }

    @Test
    fun `one address can't use up what all of the internet shares`() {
        repeat(200) { limits.takeStart(client("203.0.113.7")) }
        assertFalse(limits.takeStart(client("203.0.113.7")))
        assertTrue(limits.takeStart(client("198.51.100.4")))
    }

    @Test
    fun `an IPv6 customer is one address and a tailnet device is its own`() {
        assertEquals(SignInLimits.ipKey("2001:db8:1:2::1"), SignInLimits.ipKey("2001:db8:1:2:ffff::9"))
        assertNotEquals(SignInLimits.ipKey("2001:db8:1:2::1"), SignInLimits.ipKey("2001:db8:1:3::1"))
        assertNotEquals(SignInLimits.ipKey("fd7a:115c:a1e0::1"), SignInLimits.ipKey("fd7a:115c:a1e0::2"))
    }

    @Test
    fun `password changes run out and come back after an hour`() {
        repeat(max) { assertTrue(limits.takeSecretChange(1)) }
        assertFalse(limits.takeSecretChange(1))
        assertTrue(limits.takeSecretChange(2))
        clock.advance(1.hours)
        assertTrue(limits.takeSecretChange(1))
    }
}
