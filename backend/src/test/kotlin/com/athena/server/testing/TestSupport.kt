package com.athena.server.testing

import com.athena.server.config.AppConfig
import com.athena.server.config.ConfigLoader
import com.athena.server.models.Actor
import com.athena.server.plugins.AccessTokenVerifier
import com.athena.server.plugins.ClientContextResolver
import com.athena.server.services.AlertLevel
import com.athena.server.services.AlertSink
import com.athena.server.services.AuditLog
import com.athena.server.services.AuditType
import com.athena.server.services.Notification
import com.athena.server.services.Notifier
import com.athena.server.services.ServiceControl
import io.ktor.client.request.HttpRequestBuilder
import io.ktor.client.request.header
import io.ktor.server.application.ApplicationCall
import java.time.Clock
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset
import java.util.Base64
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicLong
import kotlin.time.Duration

/** A clock tests move by hand. */
class MutableClock(start: Long = 1_798_000_000_000L) : Clock() {
    private val now = AtomicLong(start)
    override fun instant(): Instant = Instant.ofEpochMilli(now.get())
    override fun millis(): Long = now.get()
    override fun getZone(): ZoneId = ZoneOffset.UTC
    override fun withZone(zone: ZoneId?): Clock = this
    fun advance(d: Duration) { now.addAndGet(d.inWholeMilliseconds) }
    fun set(ms: Long) { now.set(ms) }
}

object TestHosts {
    const val PUBLIC = "athena.example.com"
    const val TAILNET = "athena.tail1234.ts.net"
    const val TUNNEL_PORT = 8080
    const val PRIVATE_PORT = 8081
    const val VALID_ACCESS_TOKEN = "valid-access-token"
}

/** A random 32-byte key, base64. */
fun randomKey(): String = Base64.getEncoder().encodeToString(ByteArray(32).also(java.security.SecureRandom()::nextBytes))

/**
 * The environment for a test config: both listeners, the floor Argon2 parameters (production code refuses anything
 * weaker), passkeys on both hosts. [overrides] replace or add variables; a null value removes one.
 */
fun testEnv(overrides: Map<String, String?> = emptyMap()): Map<String, String> {
    val base = mutableMapOf(
        "ATHENA_SECRET_KEY" to randomKey(),
        "ATHENA_ALLOWED_HOSTS" to "${TestHosts.PUBLIC},${TestHosts.TAILNET}",
        "ATHENA_HOME_CIDRS" to "192.168.1.0/24",
        "ATHENA_CF_ACCESS_TEAM_DOMAIN" to "example.cloudflareaccess.com",
        "ATHENA_CF_ACCESS_AUD" to "0123456789abcdef0123456789abcdef",
        "ATHENA_ARGON2_MEMORY_KIB" to "65536",
        "ATHENA_ARGON2_ITERATIONS" to "2",
        "ATHENA_WEBAUTHN_RP_IDS" to "${TestHosts.PUBLIC},${TestHosts.TAILNET}",
        "ATHENA_DATA_DIR" to System.getProperty("java.io.tmpdir") + "/athena-test",
        "ATHENA_TIMEZONE" to "America/Edmonton",
        "ATHENA_SYSTEMCTL" to "/bin/false",
    )
    overrides.forEach { (k, v) -> if (v == null) base.remove(k) else base[k] = v }
    return base
}

fun testConfig(overrides: Map<String, String?> = emptyMap()): AppConfig = ConfigLoader.load(testEnv(overrides))

/**
 * Lets tests pick the socket facts the real server gets from Netty: send [Socket.LOCAL_PORT_HEADER] and
 * [Socket.PEER_HEADER]. Only exists in tests.
 */
class TestResolver(config: AppConfig, tunnelOpen: () -> Boolean = { true }) :
    ClientContextResolver(config, AccessTokenVerifier { it == TestHosts.VALID_ACCESS_TOKEN }, tunnelOpen) {
    override fun socket(call: ApplicationCall): Socket = Socket(
        call.request.headers[LOCAL_PORT_HEADER]?.toInt() ?: TestHosts.PRIVATE_PORT,
        call.request.headers[PEER_HEADER] ?: "127.0.0.1",
    )

    companion object {
        const val LOCAL_PORT_HEADER = "X-Test-Local-Port"
        const val PEER_HEADER = "X-Test-Peer"
    }
}

/** A request as `tailscale serve` would send it from a tailnet device. */
fun HttpRequestBuilder.viaTailscale(clientIp: String = "100.100.1.2") {
    header("Host", TestHosts.TAILNET)
    header(TestResolver.LOCAL_PORT_HEADER, TestHosts.PRIVATE_PORT.toString())
    header(TestResolver.PEER_HEADER, "127.0.0.1")
    header("X-Forwarded-For", clientIp)
    header("Origin", "https://${TestHosts.TAILNET}")
}

/** A request as cloudflared would send it from the internet, with a valid Access token. */
fun HttpRequestBuilder.viaTunnel(clientIp: String = "203.0.113.7", country: String? = "CA") {
    header("Host", TestHosts.PUBLIC)
    header(TestResolver.LOCAL_PORT_HEADER, TestHosts.TUNNEL_PORT.toString())
    header(TestResolver.PEER_HEADER, "127.0.0.1")
    header("CF-Connecting-IP", clientIp)
    if (country != null) header("CF-IPCountry", country)
    header("Cf-Access-Jwt-Assertion", TestHosts.VALID_ACCESS_TOKEN)
    header("Origin", "https://${TestHosts.PUBLIC}")
}

class RecordingAudit : AuditLog {
    data class Entry(val type: AuditType, val actor: Actor, val detail: Map<String, String>)

    val entries = CopyOnWriteArrayList<Entry>()
    override suspend fun record(type: AuditType, actor: Actor, detail: Map<String, String>) {
        entries += Entry(type, actor, detail)
    }

    fun types(): List<AuditType> = entries.map { it.type }
}

class RecordingNotifier(override val configured: Boolean = true, private val confirm: Boolean = true) : Notifier {
    val sent = CopyOnWriteArrayList<Notification>()
    override fun send(notification: Notification) {
        sent += notification
    }

    override suspend fun sendAndConfirm(notification: Notification): Boolean {
        sent += notification
        return configured && confirm
    }
}

class RecordingAlerts : AlertSink {
    data class Raised(val rule: String, val subject: String, val level: AlertLevel, val title: String)

    val raised = CopyOnWriteArrayList<Raised>()
    override suspend fun raise(rule: String, subject: String, level: AlertLevel, title: String, detail: String, node: String?) {
        raised += Raised(rule, subject, level, title)
    }
}

/** systemd stand-in: units are active until stopped. */
class FakeServiceControl(active: Set<String> = emptySet()) : ServiceControl {
    val active = java.util.concurrent.ConcurrentHashMap.newKeySet<String>().apply { addAll(active) }
    val calls = CopyOnWriteArrayList<String>()
    var failStop = false

    override suspend fun start(unit: String): Boolean { calls += "start $unit"; active += unit; return true }
    override suspend fun stop(unit: String): Boolean {
        calls += "stop $unit"
        if (failStop) return false
        active -= unit
        return true
    }
    override suspend fun restart(unit: String): Boolean { calls += "restart $unit"; active += unit; return true }
    override suspend fun isActive(unit: String): Boolean? = unit in active
}
