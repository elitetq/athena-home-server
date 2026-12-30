package com.athena.server.auth

import com.athena.server.config.AuthConfig
import com.athena.server.config.SessionLifetime
import com.athena.server.crypto.Hashes
import com.athena.server.crypto.Rand
import com.athena.server.models.Actor
import com.athena.server.models.ClientContext
import com.athena.server.models.Ingress
import com.athena.server.models.Place
import com.athena.server.models.UserPrincipal
import com.athena.server.plugins.SessionAuthenticator
import com.athena.server.repository.Database
import com.athena.server.repository.bool
import com.athena.server.repository.insert
import com.athena.server.repository.query
import com.athena.server.repository.queryOne
import com.athena.server.repository.update
import com.athena.server.services.AlertLevel
import com.athena.server.services.AlertSink
import com.athena.server.services.AuditLog
import com.athena.server.services.AuditType
import com.athena.server.services.Notifier
import com.athena.server.services.SessionRevoker
import java.sql.ResultSet
import java.time.Clock

data class SessionInfo(
    val publicId: String,
    val userId: Long,
    val createdAt: Long,
    val lastSeenAt: Long,
    val expiresAt: Long,
    val ingress: Ingress,
    val ip: String,
    val place: Place,
    val country: String?,
    val deviceLabel: String,
    val flagged: Boolean,
)

/**
 * Signed-in sessions. The cookie holds 256 random bits; only their SHA-256 is stored, so a copy of the database
 * can't be used to sign in. Lookups are by that hash, so timing reveals nothing about the token.
 *
 * A session is bound to the ingress, browser family and (on the tunnel) country it was made with. A request that
 * doesn't match is treated as a stolen cookie: the session is revoked, audited, alerted and sent to the phone.
 */
class SessionService(
    private val db: Database,
    private val clock: Clock,
    private val config: AuthConfig,
    private val audit: AuditLog,
    private val alerts: AlertSink,
    private val notifier: Notifier,
) : SessionAuthenticator, SessionRevoker {

    class Created(val token: String, val principal: UserPrincipal, val maxAgeSeconds: Long)

    private class Row(
        val id: Long,
        val publicId: String,
        val userId: Long,
        val username: String,
        val displayName: String,
        val csrf: String,
        val lastSeenAt: Long,
        val idleExpiresAt: Long,
        val expiresAt: Long,
        val elevatedUntil: Long,
        val ingress: Ingress,
        val country: String?,
        val uaFamily: String,
    )

    private fun lifetime(ingress: Ingress): SessionLifetime = when (ingress) {
        Ingress.TUNNEL -> config.tunnelSession
        Ingress.PRIVATE -> config.privateSession
    }

    suspend fun create(user: User, client: ClientContext, flagged: Boolean, elevatedUntil: Long = 0): Created {
        val now = clock.millis()
        val life = lifetime(client.ingress)
        val token = Rand.token()
        val publicId = Rand.token(12)
        val csrf = Rand.token()
        val expiresAt = now + life.absolute.inWholeMilliseconds
        db.read { c ->
            c.insert(
                "INSERT INTO sessions(public_id, token_hash, user_id, csrf_token, created_at, last_seen_at, idle_expires_at, " +
                    "expires_at, elevated_until, ingress, ip, place, country, user_agent, ua_family, device_label, flagged) " +
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                publicId, Hashes.sha256(token), user.id, csrf, now, now, minOf(now + life.idle.inWholeMilliseconds, expiresAt),
                expiresAt, elevatedUntil, client.ingress, client.ip, client.place, client.country, client.userAgent,
                UserAgents.family(client.userAgent), UserAgents.label(client.userAgent), flagged,
            )
        }
        val principal = UserPrincipal(user.id, user.username, user.displayName, publicId, csrf, elevatedUntil, client.ingress)
        return Created(token, principal, life.absolute.inWholeSeconds)
    }

    override suspend fun authenticate(token: String, client: ClientContext, interactive: Boolean): UserPrincipal? {
        val now = clock.millis()
        val row = db.read { c ->
            c.queryOne(
                "SELECT s.*, u.username, u.display_name FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?",
                Hashes.sha256(token), map = ::row,
            )
        } ?: return null
        if (now >= row.expiresAt || now >= row.idleExpiresAt) {
            db.read { c -> c.update("DELETE FROM sessions WHERE id = ?", row.id) }
            return null
        }
        val mismatch = when {
            row.ingress != client.ingress -> "ingress"
            row.uaFamily != UserAgents.family(client.userAgent) -> "browser"
            // A missing country counts as a different one: Cloudflare sends none only when something is off.
            row.ingress == Ingress.TUNNEL && (row.country == null || row.country != client.country) -> "country"
            else -> null
        }
        if (mismatch != null) {
            replayDetected(row, client, mismatch)
            return null
        }
        if (interactive && now - row.lastSeenAt >= config.lastSeenWriteInterval.inWholeMilliseconds) {
            val idle = lifetime(row.ingress).idle.inWholeMilliseconds
            db.read { c ->
                c.update(
                    "UPDATE sessions SET last_seen_at = ?, idle_expires_at = ?, ip = ?, place = ? WHERE id = ?",
                    now, minOf(now + idle, row.expiresAt), client.ip, client.place, row.id,
                )
            }
        }
        return UserPrincipal(row.userId, row.username, row.displayName, row.publicId, row.csrf, row.elevatedUntil, row.ingress)
    }

    private suspend fun replayDetected(row: Row, client: ClientContext, what: String) {
        db.read { c -> c.update("DELETE FROM sessions WHERE id = ?", row.id) }
        val actor = Actor(row.userId, row.publicId, client.ip, client.ingress)
        audit.record(AuditType.SESSION_REPLAY, actor, mapOf("mismatch" to what))
        alerts.raise(
            "session_replay", row.publicId, AlertLevel.CRIT, "A session was used from somewhere else",
            "A signed-in session showed up with a different $what, so it was signed out. If it wasn't you, change your password.",
        )
    }

    /**
     * Marks the session as freshly verified until [until] and gives it a new token (so a token seen before the
     * step-up is useless afterwards). Returns the new token, or null if the session is gone.
     */
    suspend fun elevate(publicId: String, until: Long): String? {
        val token = Rand.token()
        val changed = db.read { c ->
            c.update(
                "UPDATE sessions SET elevated_until = ?, step_up_failures = 0, token_hash = ? WHERE public_id = ?",
                until, Hashes.sha256(token), publicId,
            )
        }
        return token.takeIf { changed == 1 }
    }

    /**
     * Rotates the session's cookie token without changing its elevation (for credential or MFA changes, so any
     * previously captured cookie stops working immediately). Returns the new token, or null if the session is gone.
     */
    suspend fun rotateToken(publicId: String): String? {
        val token = Rand.token()
        val changed = db.read { c ->
            c.update("UPDATE sessions SET token_hash = ? WHERE public_id = ?", Hashes.sha256(token), publicId)
        }
        return token.takeIf { changed == 1 }
    }

    /** Counts one step-up try as failed until [elevate] says otherwise. False when the session has none left. */
    suspend fun takeStepUp(publicId: String): Boolean = db.read { c ->
        c.update(
            "UPDATE sessions SET step_up_failures = step_up_failures + 1 WHERE public_id = ? AND step_up_failures < ?",
            publicId, config.maxFailures,
        )
    } == 1

    /** After a failed step-up: at [AuthConfig.maxFailures] the session is revoked. Returns true then. */
    suspend fun endAfterFailedStepUps(publicId: String): Boolean {
        val failures = db.read { c ->
            c.queryOne("SELECT step_up_failures AS n FROM sessions WHERE public_id = ?", publicId) { it.getInt("n") }
        } ?: return true
        if (failures >= config.maxFailures) {
            revoke(publicId, "too many failed step-ups")
            return true
        }
        return false
    }

    suspend fun list(userId: Long): List<SessionInfo> = db.read { c ->
        c.query("SELECT * FROM sessions WHERE user_id = ? AND expires_at > ? ORDER BY last_seen_at DESC", userId, clock.millis()) { rs ->
            SessionInfo(
                publicId = rs.getString("public_id"),
                userId = rs.getLong("user_id"),
                createdAt = rs.getLong("created_at"),
                lastSeenAt = rs.getLong("last_seen_at"),
                expiresAt = rs.getLong("expires_at"),
                ingress = Ingress.valueOf(rs.getString("ingress")),
                ip = rs.getString("ip"),
                place = Place.valueOf(rs.getString("place")),
                country = rs.getString("country"),
                deviceLabel = rs.getString("device_label"),
                flagged = rs.bool("flagged"),
            )
        }
    }

    suspend fun count(userId: Long): Int = db.read { c ->
        c.queryOne("SELECT count(*) AS n FROM sessions WHERE user_id = ? AND expires_at > ?", userId, clock.millis()) { it.getInt("n") } ?: 0
    }

    /** Signs out one session of [userId]. False if it isn't theirs or doesn't exist (the same answer, on purpose). */
    suspend fun revokeOwn(userId: Long, publicId: String): Boolean =
        db.read { c -> c.update("DELETE FROM sessions WHERE public_id = ? AND user_id = ?", publicId, userId) } == 1

    suspend fun revoke(publicId: String, reason: String): Boolean {
        val userId = db.read { c -> c.queryOne("SELECT user_id FROM sessions WHERE public_id = ?", publicId) { it.getLong(1) } }
        val gone = db.read { c -> c.update("DELETE FROM sessions WHERE public_id = ?", publicId) } == 1
        if (gone) audit.record(AuditType.SESSION_REVOKED, Actor(userId, publicId, null, null), mapOf("reason" to reason))
        return gone
    }

    override suspend fun revokeAllOnIngress(ingress: Ingress, reason: String): Int {
        val n = db.read { c -> c.update("DELETE FROM sessions WHERE ingress = ?", ingress) }
        if (n > 0) audit.record(AuditType.SESSION_REVOKED, Actor.SYSTEM, mapOf("ingress" to ingress.name, "count" to "$n", "reason" to reason))
        return n
    }

    override suspend fun revokeAllForUser(userId: Long, exceptPublicId: String?, reason: String): Int {
        val n = db.read { c ->
            if (exceptPublicId == null) c.update("DELETE FROM sessions WHERE user_id = ?", userId)
            else c.update("DELETE FROM sessions WHERE user_id = ? AND public_id <> ?", userId, exceptPublicId)
        }
        if (n > 0) audit.record(AuditType.SESSION_REVOKED, Actor(userId, exceptPublicId, null, null), mapOf("count" to "$n", "reason" to reason))
        return n
    }

    /** Deletes expired sessions. Run hourly. */
    suspend fun purgeExpired(): Int {
        val now = clock.millis()
        return db.read { c -> c.update("DELETE FROM sessions WHERE expires_at <= ? OR idle_expires_at <= ?", now, now) }
    }

    private fun row(rs: ResultSet) = Row(
        id = rs.getLong("id"),
        publicId = rs.getString("public_id"),
        userId = rs.getLong("user_id"),
        username = rs.getString("username"),
        displayName = rs.getString("display_name"),
        csrf = rs.getString("csrf_token"),
        lastSeenAt = rs.getLong("last_seen_at"),
        idleExpiresAt = rs.getLong("idle_expires_at"),
        expiresAt = rs.getLong("expires_at"),
        elevatedUntil = rs.getLong("elevated_until"),
        ingress = Ingress.valueOf(rs.getString("ingress")),
        country = rs.getString("country"),
        uaFamily = rs.getString("ua_family"),
    )
}

/** Turns a User-Agent into a short label for the device list ("Chrome on Windows") and a family to bind to. */
object UserAgents {
    private val browsers = listOf(
        "Edg/" to "Edge", "OPR/" to "Opera", "SamsungBrowser/" to "Samsung Internet", "Firefox/" to "Firefox",
        "FxiOS/" to "Firefox", "CriOS/" to "Chrome", "Chrome/" to "Chrome", "Safari/" to "Safari",
    )
    private val systems = listOf(
        "Windows" to "Windows", "iPhone" to "iPhone", "iPad" to "iPad", "Android" to "Android", "CrOS" to "ChromeOS",
        "Mac OS X" to "macOS", "Linux" to "Linux",
    )

    fun browser(ua: String): String = browsers.firstOrNull { ua.contains(it.first) }?.second ?: "Browser"
    fun system(ua: String): String = systems.firstOrNull { ua.contains(it.first) }?.second ?: "unknown device"

    /** Stable across browser updates, so an update doesn't sign anyone out. */
    fun family(ua: String): String = "${browser(ua)}/${system(ua)}"

    fun label(ua: String): String = "${browser(ua)} on ${system(ua)}"
}
