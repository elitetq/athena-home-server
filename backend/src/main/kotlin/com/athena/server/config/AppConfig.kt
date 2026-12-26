package com.athena.server.config

import java.net.URI
import java.nio.file.Path
import kotlin.time.Duration
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.minutes

/**
 * Everything Athena needs to start, read once from the environment and checked before the server opens a port.
 * Secrets live here only in memory. They never go into the database, the logs or an API response.
 */
data class AppConfig(
    val dev: Boolean,
    val dataDir: Path,
    val frontendDir: Path?,
    val listeners: Listeners,
    val network: NetworkConfig,
    val cfAccess: CfAccessConfig?,
    val secretKey: SecretBytes,
    val auth: AuthConfig,
    val crypto: CryptoConfig,
    val pc: PcConfig?,
    val pihole: PiholeConfig?,
    val sunshine: SunshineConfig?,
    val remote: RemoteConfig,
    val ntfy: NtfyConfig?,
    val services: List<ManagedService>,
    /** Athena's own cloudflared unit, which the kill switch stops. Not in [services]. */
    val tunnelUnit: UnitRef?,
    val mailAccounts: List<String>,
    val system: SystemConfig,
    val backup: BackupConfig,
    val timezone: java.time.ZoneId,
    val heartbeatUrl: URI?,
    val metricsToken: SecretString?,
    /** Private tmpfs for backup snapshots (systemd RuntimeDirectory), never the SD card. */
    val runtimeDir: Path,
    /** Settings that work but are worth another look. Shown at start-up and by `athena-admin check-config`. */
    val warnings: List<String> = emptyList(),
) {
    val databasePath: Path get() = dataDir.resolve("athena.db")
}

/** What the kill switch needs when the other settings can't be read (see [ConfigLoader.emergency]). */
class EmergencyConfig(val dataDir: Path, val systemctl: Path, val tunnelUnits: List<String>)

/** A secret held as bytes. [toString] never prints it, so a stray log line can't leak it. */
class SecretBytes(private val bytes: ByteArray) {
    fun copy(): ByteArray = bytes.copyOf()
    val size: Int get() = bytes.size
    override fun toString(): String = "SecretBytes(****)"
}

/** A secret string (an API password or token). [toString] never prints it. */
class SecretString(val value: String) {
    override fun toString(): String = "SecretString(****)"
}

/**
 * The two ways in. Each is its own local port, so the ingress of a request is known from the socket and can never
 * be claimed by a header. A null listener is off.
 */
data class Listeners(
    val tunnel: Listener?,
    val private: Listener?,
)

data class Listener(val host: String, val port: Int)

data class NetworkConfig(
    /** Host headers the server answers to (without port). Anything else gets 421. */
    val allowedHosts: Set<String>,
    /** Origins allowed on unsafe requests, such as `https://athena.example.com`. */
    val allowedOrigins: Set<String>,
    /** Client addresses allowed on the private listener. */
    val privateAllowedCidrs: List<Cidr>,
    /** Addresses that count as the home network, for the device list and the unfamiliar sign-in alert. */
    val homeCidrs: List<Cidr>,
    /** Addresses that count as the tailnet. */
    val tailnetCidrs: List<Cidr>,
    /**
     * Trust `X-Forwarded-For` on the private listener when the socket is loopback (that is `tailscale serve`).
     * Never trusted on any other socket.
     */
    val trustLoopbackForwardedFor: Boolean,
    /**
     * If set, requests on the private listener that came through `tailscale serve` must carry this
     * `Tailscale-User-Login`. Defense in depth on top of the Tailscale ACLs.
     */
    val tailscaleOwner: String?,
)

data class CfAccessConfig(
    /** `<team>.cloudflareaccess.com`. The certificate URL is built from it, never taken from a request. */
    val teamDomain: String,
    /** The Access application's AUD tag. */
    val audience: String,
    /** If not empty, the Access token's email must be one of these (lowercase). */
    val allowedEmails: Set<String> = emptySet(),
) {
    val issuer: String get() = "https://$teamDomain"
    val certsUrl: String get() = "https://$teamDomain/cdn-cgi/access/certs"
}

enum class MfaPolicy {
    /** TOTP, a passkey or a recovery code, on either ingress. */
    ANY,

    /**
     * The default. On the tunnel, once the user has a passkey for that host, only a passkey is accepted (real-time
     * phishing proxies can relay TOTP codes, not passkeys). Over Tailscale, TOTP and recovery codes still work.
     */
    PASSKEY_OUTSIDE,

    /** Passkey only, everywhere, once one exists for the host. Recovery is the admin CLI on the Pi. */
    PASSKEY,
}

data class Argon2Params(val memoryKiB: Int, val iterations: Int, val parallelism: Int) {
    companion object {
        /** OWASP minimum is 19 MiB, t=2. Athena's floor is higher because the login can afford to be slow. */
        val FLOOR = Argon2Params(memoryKiB = 64 * 1024, iterations = 2, parallelism = 1)
        val DEFAULT = Argon2Params(memoryKiB = 128 * 1024, iterations = 3, parallelism = 1)
    }

    fun atLeast(other: Argon2Params): Boolean =
        memoryKiB >= other.memoryKiB && iterations >= other.iterations && parallelism >= other.parallelism
}

/**
 * Passkeys. A passkey is bound to one hostname (its relying party id), so each hostname Athena is reached by gets
 * its own entry, and the request's Host picks it.
 */
data class WebAuthnConfig(
    val rpName: String,
    /** RP id (bare hostname, such as `athena.example.com`) to the origin allowed to use it (`https://athena.example.com`). */
    val relyingParties: Map<String, String>,
)

data class SessionLifetime(val idle: Duration, val absolute: Duration)

data class AuthConfig(
    val argon2: Argon2Params,
    /** Stronger parameters for the vault key, derived only when Lockdown is turned off. */
    val vaultArgon2: Argon2Params,
    /** Most hashes waiting for a permit per ingress; more get 503 at once. */
    val argon2MaxWaiting: Int,
    val argon2QueueTimeout: Duration,
    val tunnelSession: SessionLifetime,
    val privateSession: SessionLifetime,
    val preAuthLifetime: Duration,
    val elevation: Duration,
    val lastSeenWriteInterval: Duration,
    val mfaPolicy: MfaPolicy,
    val maxFailures: Int,
    val blockDuration: Duration,
    val webAuthn: WebAuthnConfig?,
) {
    companion object {
        val DEFAULT_TUNNEL_SESSION = SessionLifetime(1.hours, 12.hours)
        val DEFAULT_PRIVATE_SESSION = SessionLifetime(12.hours, 7.days)
        val DEFAULT_PRE_AUTH = 2.minutes
        val DEFAULT_ELEVATION = 5.minutes
        val DEFAULT_LAST_SEEN_WRITE = 5.minutes
        val DEFAULT_BLOCK = 1.hours
        const val DEFAULT_MAX_FAILURES = 5
    }
}

enum class CryptoFloor { CLASSIC, HYBRID }

data class CryptoConfig(val floor: CryptoFloor, val tunnelPostQuantum: Boolean)

data class PcConfig(
    val mac: ByteArray,
    val broadcast: String,
    val wolPort: Int,
    /** The PC's LAN address, shown on the dashboard (hidden in Lockdown). */
    val displayAddress: String?,
    val lhmUrl: URI?,
    val lhmUser: String?,
    val lhmPassword: SecretString?,
    /** Watts added to the CPU and GPU package power to estimate the whole PC (LibreHardwareMonitor can't see the rest). */
    val baselineWatts: Double,
    /** Power supply efficiency (0.5 to 1.0), used to turn component power into wall power. */
    val psuEfficiency: Double,
    /** What the PC draws asleep or off. Issue 8: assume 0. */
    val standbyWatts: Double,
) {
    override fun equals(other: Any?): Boolean =
        other is PcConfig && mac.contentEquals(other.mac) && broadcast == other.broadcast && wolPort == other.wolPort &&
            displayAddress == other.displayAddress && lhmUrl == other.lhmUrl && lhmUser == other.lhmUser &&
            baselineWatts == other.baselineWatts

    override fun hashCode(): Int = mac.contentHashCode() * 31 + broadcast.hashCode()
}

data class PiholeConfig(val baseUrl: URI, val password: SecretString)

data class SunshineConfig(
    /** Sunshine's GameStream `serverinfo` URL, normally `http://<pc>:47989/serverinfo`. */
    val serverInfoUrl: URI,
    /** moonlight-web-stream's page, checked for an answer. */
    val moonlightWebUrl: URI?,
)

/** A systemd unit Athena starts or stops itself (never from a client request naming it). */
data class UnitRef(val unit: String)

data class RemoteConfig(
    val enabled: Boolean,
    /** Must be "25": the owner confirms the manual items of issue 25 are done. */
    val checklistAck: String?,
    val streamUrl: URI?,
    /** True when the stream URL is served through Cloudflare (so Cloudflare Access must be on here too). */
    val streamViaCloudflare: Boolean,
    /** The stream's own cloudflared unit: stopped by default, started by a launch, stopped by stop or the kill switch. */
    val streamTunnel: UnitRef?,
    /** Minutes without a running stream before the stream tunnel is closed again. */
    val idleMinutes: Int,
    /** Hours after which a launch ends whatever the PC says, because its answers can be faked on the home network. */
    val maxHours: Int = 4,
)

data class NtfyConfig(val topicUrl: URI, val token: SecretString?)

/** A systemd unit the dashboard may control. The client only ever names the [id]. */
data class ManagedService(val id: String, val unit: String, val label: String, val verbs: Set<ServiceVerb>)

enum class ServiceVerb { START, STOP, RESTART }

data class SystemConfig(
    val sdBlockDevice: String,
    val vcgencmd: Path?,
    val journalctl: Path?,
    val systemctl: Path,
    val thermalZone: Path,
    val procRoot: Path,
    val sysRoot: Path,
    /** `/run/systemd/timesync/synchronized` exists once NTP has set the clock. */
    val timeSyncFlag: Path,
    /** Static draw of the network gear for the power bar, if the owner knows it. */
    val networkWatts: Double?,
)

data class BackupConfig(val recipientFile: Path?, val dir: Path?, val keep: Int)

/** An IPv4 or IPv6 network, such as `192.168.1.0/24`. */
data class Cidr(val address: ByteArray, val prefix: Int, val text: String) {
    fun contains(ip: ByteArray): Boolean {
        if (ip.size != address.size) return false
        var bits = prefix
        for (i in address.indices) {
            if (bits <= 0) return true
            val mask = if (bits >= 8) 0xFF else (0xFF shl (8 - bits)) and 0xFF
            if ((ip[i].toInt() and mask) != (address[i].toInt() and mask)) return false
            bits -= 8
        }
        return true
    }

    override fun equals(other: Any?): Boolean = other is Cidr && other.text == text
    override fun hashCode(): Int = text.hashCode()
    override fun toString(): String = text
}
