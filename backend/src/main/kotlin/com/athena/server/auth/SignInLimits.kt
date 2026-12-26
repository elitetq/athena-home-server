package com.athena.server.auth

import com.athena.server.config.AuthConfig
import com.athena.server.models.Actor
import com.athena.server.models.ClientContext
import com.athena.server.models.Ingress
import com.athena.server.repository.Database
import com.athena.server.repository.insert
import com.athena.server.repository.queryOne
import com.athena.server.repository.update
import com.athena.server.services.AlertLevel
import com.athena.server.services.AlertSink
import com.athena.server.services.AuditLog
import com.athena.server.services.AuditType
import com.athena.server.util.IpAddresses
import java.time.Clock
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.minutes

/** PASSWORD is a wrong current password from someone already signed in (a password change), never from sign-in. */
enum class FailureKind { SECOND_FACTOR, MASTER, PASSWORD }

/** How a try that counts toward the block went. [refused]: it wasn't even checked, because of a block. */
class Attempt<T : Any>(val value: T?, val refused: Boolean = false)

/**
 * Sign-in limits, built so nobody can lock the owner out by only knowing the username:
 *
 * - Wrong passwords only cost the client's IP (IPv6 by /64) and, on the tunnel, a shared budget. In memory.
 * - Failures after the right password (wrong second factor, wrong master password) count toward a block of the account
 *   **on that ingress only**, kept in the database. A block from the internet never stops a sign-in over Tailscale.
 *   `athena-admin user unblock` clears it. Failed step-ups count per session instead (see SessionService).
 */
class SignInLimits(
    private val db: Database,
    private val clock: Clock,
    private val config: AuthConfig,
    private val audit: AuditLog,
    private val alerts: AlertSink,
) {
    private class Bucket(var windowStart: Long, var count: Int)

    private val perIp = ConcurrentHashMap<String, Bucket>()
    private val tunnelWide = Bucket(0, 0)
    private val secretChanges = ConcurrentHashMap<Long, Bucket>()

    /** Tries that are being checked right now, per account and ingress. */
    private val inFlight = ConcurrentHashMap<String, AtomicInteger>()

    /** Takes one sign-in start from the client's budget. False when it is used up (answer with the generic 429). */
    fun takeStart(client: ClientContext): Boolean {
        val now = clock.millis()
        if (perIp.size > MAX_TRACKED) perIp.entries.removeIf { now - it.value.windowStart > WINDOW_MS }
        if (perIp.size > MAX_TRACKED) perIp.clear() // A flood of addresses: start over rather than grow without bound.
        // The shared budget comes second: an address that is over its own limit must not use up everyone else's.
        return take(perIp.computeIfAbsent(ipKey(client.ip)) { Bucket(now, 0) }, now, PER_IP_LIMIT, WINDOW_MS) &&
            (client.ingress != Ingress.TUNNEL || take(tunnelWide, now, TUNNEL_LIMIT, WINDOW_MS))
    }

    /**
     * Takes one password or master password change from [userId]'s budget. Both must differ from each other, and saying
     * that they don't confirms a guess. So changes are as limited as the tries that count toward a block.
     */
    fun takeSecretChange(userId: Long): Boolean {
        val now = clock.millis()
        return take(secretChanges.computeIfAbsent(userId) { Bucket(now, 0) }, now, config.maxFailures, 1.hours.inWholeMilliseconds)
    }

    private fun take(bucket: Bucket, now: Long, limit: Int, window: Long): Boolean = synchronized(bucket) {
        if (now - bucket.windowStart !in 0..<window) {
            bucket.windowStart = now
            bucket.count = 0
        }
        bucket.count++
        bucket.count <= limit
    }

    /**
     * Runs [check] unless the account is blocked on this ingress, and counts a null answer as a failure of [kind].
     * Always go through here: a check that is separate from the count would let many tries sent at the same moment all
     * pass before the first failure is saved. Tries that are still running count as failed ones until they are done.
     */
    suspend fun <T : Any> attempt(userId: Long, client: ClientContext, kind: FailureKind, check: suspend () -> T?): Attempt<T> {
        val running = inFlight.computeIfAbsent("$userId:${client.ingress}") { AtomicInteger() }
        val together = running.incrementAndGet()
        try {
            if (isBlocked(userId, client.ingress)) return Attempt(null, refused = true)
            if (together > 1 && recentFailures(userId, client.ingress) + together > config.maxFailures) return Attempt(null, refused = true)
            val value = check()
            if (value == null) recordFailure(userId, client, kind)
            return Attempt(value)
        } finally {
            running.decrementAndGet()
        }
    }

    private suspend fun recentFailures(userId: Long, ingress: Ingress): Int = db.read { c ->
        c.queryOne(
            "SELECT count(*) AS n FROM login_failures WHERE user_id = ? AND ingress = ? AND at > ?",
            userId, ingress, clock.millis() - 1.hours.inWholeMilliseconds,
        ) { it.getInt("n") } ?: 0
    }

    suspend fun isBlocked(userId: Long, ingress: Ingress): Boolean = db.read { c ->
        c.queryOne(
            "SELECT 1 FROM account_blocks WHERE user_id = ? AND ingress = ? AND blocked_until > ?",
            userId, ingress, clock.millis(),
        ) { true } ?: false
    }

    /** Records a failure after the right password. Returns true if the account is now blocked on this ingress. */
    suspend fun recordFailure(userId: Long, client: ClientContext, kind: FailureKind): Boolean {
        val now = clock.millis()
        val since = now - 1.hours.inWholeMilliseconds
        val count = db.tx { c ->
            c.insert(
                "INSERT INTO login_failures(user_id, ingress, ip, kind, at) VALUES (?, ?, ?, ?, ?)",
                userId, client.ingress, client.ip, kind, now,
            )
            c.queryOne(
                "SELECT count(*) AS n FROM login_failures WHERE user_id = ? AND ingress = ? AND at > ?",
                userId, client.ingress, since,
            ) { it.getInt("n") } ?: 0
        }
        if (count < config.maxFailures) return false
        val until = now + config.blockDuration.inWholeMilliseconds
        db.read { c ->
            c.update(
                "INSERT INTO account_blocks(user_id, ingress, blocked_until, reason) VALUES (?, ?, ?, ?) " +
                    "ON CONFLICT(user_id, ingress) DO UPDATE SET blocked_until = excluded.blocked_until, reason = excluded.reason",
                userId, client.ingress, until, kind.name,
            )
        }
        val actor = Actor(userId, null, client.ip, client.ingress)
        audit.record(AuditType.SIGN_IN_BLOCKED, actor, mapOf("kind" to kind.name, "ingress" to client.ingress.name))
        val where = if (client.ingress == Ingress.TUNNEL) "through the internet" else "over Tailscale"
        alerts.raise(
            "sign_in_blocked", "$userId:${client.ingress}", AlertLevel.CRIT, "Sign-in is blocked $where",
            "Too many wrong tries after the right password, so sign-in $where is blocked for an hour. " +
                "Someone may know your password: change it. To clear the block now, run athena-admin user unblock on the Pi.",
        )
        return true
    }

    /** After a full sign-in: earlier failures on this ingress no longer count. */
    suspend fun clearFailures(userId: Long, ingress: Ingress) {
        db.read { c -> c.update("DELETE FROM login_failures WHERE user_id = ? AND ingress = ?", userId, ingress) }
    }

    /** For the admin CLI. Returns how many blocks were lifted. */
    suspend fun unblock(userId: Long): Int = db.tx { c ->
        c.update("DELETE FROM login_failures WHERE user_id = ?", userId)
        c.update("DELETE FROM account_blocks WHERE user_id = ?", userId)
    }

    /** Drops failure rows older than a day. Run hourly. */
    suspend fun purge() {
        val before = clock.millis() - 24.hours.inWholeMilliseconds
        db.read { c ->
            c.update("DELETE FROM login_failures WHERE at < ?", before)
            c.update("DELETE FROM account_blocks WHERE blocked_until < ?", clock.millis())
        }
    }

    companion object {
        const val PER_IP_LIMIT = 10
        const val TUNNEL_LIMIT = 60
        private const val MAX_TRACKED = 10_000
        private val WINDOW_MS = 15.minutes.inWholeMilliseconds

        /** Tailscale gives each device one address out of this range, and many of them share a /64. */
        private val TAILNET_V6 = IpAddresses.parseCidr("fd7a:115c:a1e0::/48")!!

        /** IPv4 and Tailscale addresses as they are; other IPv6 by its /64, since one device can use a whole /64. */
        fun ipKey(ip: String): String {
            val b = IpAddresses.parse(ip) ?: return ip
            return if (b.size == 4 || TAILNET_V6.contains(b)) ip else IpAddresses.format(b.copyOf(8) + ByteArray(8)) + "/64"
        }
    }
}
