package com.athena.server.config

import com.athena.server.util.IpAddresses
import java.net.URI
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermission
import java.util.Base64
import kotlin.io.path.exists
import kotlin.io.path.readLines
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

class ConfigException(val problems: List<String>) :
    RuntimeException("Athena can't start, the configuration has problems:\n" + problems.joinToString("\n") { " - $it" })

/**
 * Reads [AppConfig] from environment variables (all named `ATHENA_*`). Every problem is collected and reported at
 * once, and the server refuses to start while any remain. See `deploy/athena.env.example` for every variable.
 */
object ConfigLoader {
    private val SERVICE_ID = Regex("^[a-z][a-z0-9-]{0,31}$")
    private val UNIT_NAME = Regex("^[A-Za-z0-9][A-Za-z0-9@._-]{0,63}\\.service$")
    private val HOST_NAME = Regex("^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")
    private val MAC = Regex("^[0-9A-Fa-f]{2}([:-][0-9A-Fa-f]{2}){5}$")
    private val CF_TEAM = Regex("^[a-z0-9][a-z0-9-]{0,62}\\.cloudflareaccess\\.com$")
    private const val DATA_DIR = "/var/lib/athena"
    private const val SYSTEMCTL = "/usr/bin/systemctl"

    /** Ports below this can only be opened by root and by services that were given the right to. */
    private const val FIRST_OPEN_PORT = 1024
    private val DEFAULT_TAILNET = listOf("100.64.0.0/10", "fd7a:115c:a1e0::/48")

    /** With [forAdmin], a connector whose password isn't there counts as not set up: `athena-admin` doesn't use it. */
    fun fromEnvironment(forAdmin: Boolean = false): AppConfig {
        val base = System.getenv()
        val file = base["ATHENA_ENV_FILE"]?.takeIf { it.isNotBlank() }?.let { loadEnvFile(Path.of(it)) } ?: emptyMap()
        // Real environment variables win over the file, so systemd can override one value.
        return load(file + base, forAdmin)
    }

    fun load(env: Map<String, String>, forAdmin: Boolean = false): AppConfig = Reader(env, forAdmin).read()

    /** The little that `athena-admin kill` needs. Never fails: a wrong setting elsewhere must not keep the tunnel open. */
    fun emergency(env: Map<String, String> = System.getenv()): EmergencyConfig {
        val file = env["ATHENA_ENV_FILE"]?.let { runCatching { loadEnvFile(Path.of(it)) }.getOrNull() }.orEmpty()
        fun str(key: String) = (env[key] ?: file[key])?.trim()?.takeIf { it.isNotEmpty() }
        return EmergencyConfig(
            dataDir = Path.of(str("ATHENA_DATA_DIR") ?: DATA_DIR),
            systemctl = Path.of(str("ATHENA_SYSTEMCTL") ?: SYSTEMCTL),
            tunnelUnits = listOfNotNull(str("ATHENA_TUNNEL_UNIT"), str("ATHENA_STREAM_TUNNEL_UNIT")).filter(UNIT_NAME::matches),
        )
    }

    /**
     * A minimal `KEY=VALUE` file for development. It refuses a file that other users can read or write, because it
     * holds the root secret.
     */
    fun loadEnvFile(path: Path): Map<String, String> {
        if (!path.exists()) throw ConfigException(listOf("ATHENA_ENV_FILE $path does not exist"))
        runCatching { Files.getPosixFilePermissions(path) }.getOrNull()?.let { perms ->
            val loose = setOf(
                PosixFilePermission.OTHERS_READ, PosixFilePermission.OTHERS_WRITE, PosixFilePermission.GROUP_WRITE,
            )
            if (perms.any { it in loose }) {
                throw ConfigException(listOf("$path is readable or writable by other users. Run: chmod 600 $path"))
            }
        }
        val out = LinkedHashMap<String, String>()
        path.readLines().forEachIndexed { i, raw ->
            val line = raw.trim()
            if (line.isEmpty() || line.startsWith("#")) return@forEachIndexed
            val eq = line.indexOf('=')
            if (eq <= 0) throw ConfigException(listOf("$path line ${i + 1} is not KEY=VALUE"))
            val key = line.substring(0, eq).trim()
            var value = line.substring(eq + 1).trim()
            if (value.length >= 2 && value.first() == value.last() && (value.first() == '"' || value.first() == '\'')) {
                value = value.substring(1, value.length - 1)
            }
            out[key] = value
        }
        return out
    }

    private class Reader(private val env: Map<String, String>, private val forAdmin: Boolean) {
        private val problems = mutableListOf<String>()
        private val warnings = mutableListOf<String>()

        private fun str(key: String): String? = env[key]?.trim()?.takeIf { it.isNotEmpty() }

        /**
         * A secret: from systemd's `$CREDENTIALS_DIRECTORY` (LoadCredential=, preferred, never in the process
         * environment) or else from the environment variable [key]. The units in `deploy/` load the whole folder, and
         * systemd puts `athena_` before each file's name then.
         */
        private fun secret(key: String, credential: String): String? {
            val dir = str("CREDENTIALS_DIRECTORY")
            if (dir != null) {
                val f = listOf("athena_$credential", credential).map { Path.of(dir, it) }.firstOrNull { it.exists() }
                if (f != null) return runCatching { Files.readString(f).trim() }.getOrNull()?.takeIf { it.isNotEmpty() }
            }
            return str(key)
        }

        private fun bool(key: String, default: Boolean): Boolean = when (str(key)?.lowercase()) {
            null -> default
            "true", "1", "yes", "on" -> true
            "false", "0", "no", "off" -> false
            else -> default.also { problems += "$key must be true or false" }
        }

        private fun int(key: String, default: Int, range: IntRange): Int {
            val raw = str(key) ?: return default
            val v = raw.toIntOrNull()
            if (v == null || v !in range) {
                problems += "$key must be a whole number from ${range.first} to ${range.last}"
                return default
            }
            return v
        }

        private fun double(key: String, default: Double, range: ClosedFloatingPointRange<Double>): Double {
            val raw = str(key) ?: return default
            val v = raw.toDoubleOrNull()
            if (v == null || v !in range) {
                problems += "$key must be a number from ${range.start} to ${range.endInclusive}"
                return default
            }
            return v
        }

        private fun list(key: String): List<String> =
            str(key)?.split(',')?.map { it.trim() }?.filter { it.isNotEmpty() } ?: emptyList()

        private fun url(key: String, requireHttps: Boolean = false): URI? {
            val raw = str(key) ?: return null
            val uri = runCatching { URI(raw) }.getOrNull()
            if (uri == null || uri.scheme !in setOf("http", "https") || uri.host.isNullOrEmpty() || uri.rawUserInfo != null ||
                uri.rawFragment != null
            ) {
                problems += "$key must be an http or https URL with a host and no user name or password in it"
                return null
            }
            if (requireHttps && uri.scheme != "https") {
                problems += "$key must use https"
                return null
            }
            return uri
        }

        private fun unit(key: String): UnitRef? {
            val raw = str(key) ?: return null
            if (!UNIT_NAME.matches(raw)) {
                problems += "$key must be a .service unit name, such as cloudflared-athena.service"
                return null
            }
            return UnitRef(raw)
        }

        private fun cidrs(key: String, default: List<String>): List<Cidr> {
            val raw = if (env.containsKey(key)) list(key) else default
            return raw.mapNotNull { text ->
                IpAddresses.parseCidr(text) ?: null.also { problems += "$key: '$text' is not an IP network like 192.168.1.0/24" }
            }
        }

        private fun listener(key: String, default: String): Listener? {
            val raw = str(key) ?: default
            if (raw.equals("off", ignoreCase = true)) return null
            val colon = raw.lastIndexOf(':')
            val host = if (colon > 0) raw.substring(0, colon).removePrefix("[").removeSuffix("]") else ""
            val port = if (colon > 0) raw.substring(colon + 1).toIntOrNull() else null
            if (host.isEmpty() || port == null || port !in 1..65535 || IpAddresses.parse(host) == null) {
                problems += "$key must be an IP address and port like 127.0.0.1:880, or off"
                return null
            }
            if (port >= FIRST_OPEN_PORT && !bool("ATHENA_DEV", false)) {
                problems += "$key must use a port below $FIRST_OPEN_PORT. Any program on this Pi could take a higher one while " +
                    "Athena is down, and collect passwords there"
            }
            return Listener(host, port)
        }

        /** Notes a connector that is reached over the plain home network, where its password and answers can be read and faked. */
        private fun warnIfReadable(key: String, uri: URI?, tailnet: List<Cidr>) {
            if (uri == null || uri.scheme == "https") return
            val address = IpAddresses.parse(uri.host.removePrefix("[").removeSuffix("]"))
            val safe = uri.host == "localhost" || uri.host.endsWith(".ts.net") ||
                address != null && (IpAddresses.isLoopback(address) || tailnet.any { it.contains(address) })
            if (!safe) warnings += "$key is plain http over the home network. Use the machine's Tailscale address, so nobody there can read or fake it."
        }

        fun read(): AppConfig {
            val dev = bool("ATHENA_DEV", false)
            env.filter { (k, v) -> k.startsWith("ATHENA_") && "REPLACE_WITH" in v }.keys.sorted()
                .forEach { problems += "$it still has the placeholder from the example file" }

            val rawKey = secret("ATHENA_SECRET_KEY", "athena-secret-key")
            val secretKey = rawKey?.let { raw ->
                val bytes = runCatching { Base64.getDecoder().decode(raw) }.getOrNull()
                    ?: runCatching { Base64.getUrlDecoder().decode(raw) }.getOrNull()
                when {
                    bytes == null -> null.also { problems += "ATHENA_SECRET_KEY must be base64 (openssl rand -base64 32)" }
                    bytes.size < 32 -> null.also { problems += "ATHENA_SECRET_KEY must be at least 32 random bytes (openssl rand -base64 32)" }
                    // 32 random bytes almost always have 25 or more distinct values; a typed or example key doesn't.
                    bytes.toSet().size < 16 -> null.also { problems += "ATHENA_SECRET_KEY doesn't look random. Make one with openssl rand -base64 32" }
                    else -> SecretBytes(bytes)
                }
            } ?: null.also { if (rawKey == null) problems += "ATHENA_SECRET_KEY is required (openssl rand -base64 32)" }

            val tunnel = listener("ATHENA_TUNNEL_LISTEN", "127.0.0.1:880")
            val private = listener("ATHENA_PRIVATE_LISTEN", "127.0.0.1:881")
            if (tunnel == null && private == null) problems += "Both listeners are off, so nothing could reach Athena"
            if (tunnel != null && private != null && tunnel.port == private.port) {
                problems += "ATHENA_TUNNEL_LISTEN and ATHENA_PRIVATE_LISTEN must use different ports"
            }
            if (tunnel != null && IpAddresses.parse(tunnel.host)?.let(IpAddresses::isLoopback) != true) {
                problems += "ATHENA_TUNNEL_LISTEN must be a loopback address: only cloudflared on this Pi may connect to it"
            }
            if (private != null && IpAddresses.parse(private.host)?.let(IpAddresses::isLoopback) != true) {
                problems += "ATHENA_PRIVATE_LISTEN must be a loopback address. Reach it through tailscale serve (HTTPS)"
            }

            val hosts = list("ATHENA_ALLOWED_HOSTS").map { it.lowercase() }
            if (hosts.isEmpty()) problems += "ATHENA_ALLOWED_HOSTS is required (the host names Athena is reached by)"
            hosts.filter { !HOST_NAME.matches(it) && IpAddresses.parse(it) == null }
                .forEach { problems += "ATHENA_ALLOWED_HOSTS: '$it' is not a host name" }
            val origins = if (env.containsKey("ATHENA_ALLOWED_ORIGINS")) {
                list("ATHENA_ALLOWED_ORIGINS").map { it.lowercase().trimEnd('/') }
            } else {
                hosts.map { "https://$it" } + if (dev) hosts.filter { it == "localhost" || it == "127.0.0.1" }.flatMap { h ->
                    listOfNotNull(tunnel?.port, private?.port).map { "http://$h:$it" }
                } else emptyList()
            }
            origins.forEach { o ->
                val u = runCatching { URI(o) }.getOrNull()
                if (u == null || u.scheme !in setOf("http", "https") || u.host == null || (u.path ?: "").isNotEmpty()) {
                    problems += "ATHENA_ALLOWED_ORIGINS: '$o' must look like https://host"
                } else if (u.scheme == "http" && !dev) {
                    problems += "ATHENA_ALLOWED_ORIGINS: '$o' is plain http, which is only allowed with ATHENA_DEV=true"
                }
            }

            val home = cidrs("ATHENA_HOME_CIDRS", emptyList())
            val tailnet = cidrs("ATHENA_TAILNET_CIDRS", DEFAULT_TAILNET)
            val privateAllowed = cidrs("ATHENA_PRIVATE_ALLOWED_CIDRS", listOf("127.0.0.0/8", "::1/128")) + tailnet + home

            val cfTeam = str("ATHENA_CF_ACCESS_TEAM_DOMAIN")?.lowercase()
            val cfAud = str("ATHENA_CF_ACCESS_AUD")
            val cfAccess = when {
                cfTeam == null && cfAud == null -> null
                cfTeam == null || cfAud == null -> null.also { problems += "Set both ATHENA_CF_ACCESS_TEAM_DOMAIN and ATHENA_CF_ACCESS_AUD" }
                !CF_TEAM.matches(cfTeam) -> null.also { problems += "ATHENA_CF_ACCESS_TEAM_DOMAIN must look like <team>.cloudflareaccess.com" }
                cfAud.length !in 16..128 -> null.also { problems += "ATHENA_CF_ACCESS_AUD doesn't look like an Access AUD tag" }
                else -> CfAccessConfig(cfTeam, cfAud, list("ATHENA_CF_ACCESS_EMAILS").map { it.lowercase() }.toSet())
            }
            if (tunnel != null && cfAccess == null && cfTeam == null && cfAud == null) {
                problems += "The tunnel listener is on, so Cloudflare Access must be set up (ATHENA_CF_ACCESS_TEAM_DOMAIN and " +
                    "ATHENA_CF_ACCESS_AUD). Bible rule 2. Set ATHENA_TUNNEL_LISTEN=off to run without the tunnel."
            }
            if (tunnel != null && cfAccess != null && cfAccess.allowedEmails.isEmpty()) {
                warnings += "ATHENA_CF_ACCESS_EMAILS isn't set. Any identity allowed by your Cloudflare Access policy can reach the tunnel."
            }

            val argon2 = Argon2Params(
                memoryKiB = int("ATHENA_ARGON2_MEMORY_KIB", Argon2Params.DEFAULT.memoryKiB, 1024..1024 * 1024),
                iterations = int("ATHENA_ARGON2_ITERATIONS", Argon2Params.DEFAULT.iterations, 1..20),
                parallelism = int("ATHENA_ARGON2_PARALLELISM", Argon2Params.DEFAULT.parallelism, 1..8),
            )
            if (!argon2.atLeast(Argon2Params.FLOOR)) {
                problems += "Argon2 settings are below the floor (memory ${Argon2Params.FLOOR.memoryKiB} KiB, " +
                    "iterations ${Argon2Params.FLOOR.iterations})"
            }
            // One hash may run per ingress at once. Refuse settings the heap can't hold, rather than dying later.
            val heapMiB = Runtime.getRuntime().maxMemory() / (1024 * 1024)
            val needMiB = 2L * argon2.memoryKiB / 1024 + 160
            if (needMiB > heapMiB) {
                problems += "Argon2 memory ${argon2.memoryKiB} KiB needs about $needMiB MiB of heap, but the JVM has $heapMiB MiB. " +
                    "Raise -Xmx or lower ATHENA_ARGON2_MEMORY_KIB"
            }
            val mfaPolicy = when (str("ATHENA_MFA_POLICY")?.lowercase() ?: "passkey-outside") {
                "any" -> MfaPolicy.ANY
                "passkey-outside" -> MfaPolicy.PASSKEY_OUTSIDE
                "passkey" -> MfaPolicy.PASSKEY
                else -> MfaPolicy.PASSKEY_OUTSIDE.also { problems += "ATHENA_MFA_POLICY must be any, passkey-outside or passkey" }
            }
            val rpIds = list("ATHENA_WEBAUTHN_RP_IDS").map { it.lowercase() }
            val webAuthn = if (rpIds.isEmpty()) null else {
                val parties = rpIds.associateWith { id ->
                    if (!HOST_NAME.matches(id)) problems += "ATHENA_WEBAUTHN_RP_IDS: '$id' must be a host name"
                    if (id !in hosts) problems += "ATHENA_WEBAUTHN_RP_IDS: '$id' must also be in ATHENA_ALLOWED_HOSTS"
                    val origin = if (dev && (id == "localhost")) {
                        origins.firstOrNull { it.startsWith("http://localhost") } ?: "https://$id"
                    } else "https://$id"
                    origin
                }
                WebAuthnConfig(str("ATHENA_WEBAUTHN_RP_NAME") ?: "Athena", parties)
            }
            if (mfaPolicy == MfaPolicy.PASSKEY && webAuthn == null) {
                problems += "ATHENA_MFA_POLICY=passkey needs ATHENA_WEBAUTHN_RP_IDS"
            }
            val auth = AuthConfig(
                argon2 = argon2,
                // Same memory as the login hash (so two at once still fit the heap), one more pass.
                vaultArgon2 = Argon2Params(argon2.memoryKiB, maxOf(argon2.iterations + 1, 4), 1),
                argon2MaxWaiting = 4,
                argon2QueueTimeout = 10.seconds,
                tunnelSession = SessionLifetime(
                    int("ATHENA_TUNNEL_SESSION_IDLE_MINUTES", 60, 5..24 * 60).minutes,
                    int("ATHENA_TUNNEL_SESSION_MAX_HOURS", 12, 1..7 * 24).hours,
                ),
                privateSession = SessionLifetime(
                    int("ATHENA_PRIVATE_SESSION_IDLE_HOURS", 12, 1..72).hours,
                    int("ATHENA_PRIVATE_SESSION_MAX_DAYS", 7, 1..30).days,
                ),
                preAuthLifetime = AuthConfig.DEFAULT_PRE_AUTH,
                elevation = AuthConfig.DEFAULT_ELEVATION,
                lastSeenWriteInterval = AuthConfig.DEFAULT_LAST_SEEN_WRITE,
                mfaPolicy = mfaPolicy,
                maxFailures = AuthConfig.DEFAULT_MAX_FAILURES,
                blockDuration = AuthConfig.DEFAULT_BLOCK,
                webAuthn = webAuthn,
            )

            val floor = when (str("ATHENA_CRYPTO_FLOOR")?.lowercase() ?: "hybrid") {
                "hybrid" -> CryptoFloor.HYBRID
                "classic" -> CryptoFloor.CLASSIC
                else -> CryptoFloor.HYBRID.also { problems += "ATHENA_CRYPTO_FLOOR must be hybrid or classic" }
            }

            val pc = str("ATHENA_PC_MAC")?.let { mac ->
                if (!MAC.matches(mac)) {
                    problems += "ATHENA_PC_MAC must look like 00:11:22:33:44:55 (the wired Ethernet MAC)"
                    return@let null
                }
                val macBytes = mac.split(':', '-').map { it.toInt(16).toByte() }.toByteArray()
                val broadcast = str("ATHENA_PC_BROADCAST")
                if (broadcast == null || IpAddresses.parse(broadcast)?.size != 4) {
                    problems += "ATHENA_PC_BROADCAST must be the LAN's IPv4 broadcast address, such as 192.168.1.255"
                }
                val lhmPassword = secret("ATHENA_LHM_PASSWORD", "lhm-password")?.let(::SecretString)
                val lhmUser = str("ATHENA_LHM_USER").takeUnless { forAdmin && lhmPassword == null }
                if ((lhmUser == null) != (lhmPassword == null)) problems += "Set both ATHENA_LHM_USER and ATHENA_LHM_PASSWORD, or neither"
                PcConfig(
                    mac = macBytes,
                    broadcast = broadcast ?: "",
                    wolPort = int("ATHENA_PC_WOL_PORT", 9, 1..65535),
                    displayAddress = str("ATHENA_PC_ADDRESS"),
                    lhmUrl = url("ATHENA_LHM_URL"),
                    lhmUser = lhmUser,
                    lhmPassword = lhmPassword,
                    baselineWatts = double("ATHENA_PC_BASELINE_WATTS", 0.0, 0.0..500.0),
                    psuEfficiency = double("ATHENA_PC_PSU_EFFICIENCY", 0.9, 0.5..1.0),
                    standbyWatts = double("ATHENA_PC_STANDBY_WATTS", 0.0, 0.0..50.0),
                )
            }

            val pihole = url("ATHENA_PIHOLE_URL")?.let { u ->
                val pw = secret("ATHENA_PIHOLE_PASSWORD", "pihole-password")
                if (pw == null) null.also { if (!forAdmin) problems += "ATHENA_PIHOLE_PASSWORD is required with ATHENA_PIHOLE_URL (use a Pi-hole app password)" }
                else PiholeConfig(u, SecretString(pw))
            }

            val sunshine = url("ATHENA_SUNSHINE_URL")?.let { SunshineConfig(it, url("ATHENA_MOONLIGHT_WEB_URL")) }
            if (sunshine != null && str("ATHENA_PC_MAC") == null) {
                problems += "ATHENA_SUNSHINE_URL needs ATHENA_PC_MAC too: Sunshine is only checked as part of the PC"
            }

            warnIfReadable("ATHENA_LHM_URL", pc?.lhmUrl, tailnet)
            warnIfReadable("ATHENA_PIHOLE_URL", pihole?.baseUrl, tailnet)
            warnIfReadable("ATHENA_SUNSHINE_URL", sunshine?.serverInfoUrl, tailnet)

            val remote = RemoteConfig(
                enabled = bool("ATHENA_REMOTE_ENABLED", false),
                checklistAck = str("ATHENA_REMOTE_CHECKLIST_ACK"),
                streamUrl = url("ATHENA_STREAM_URL"),
                streamViaCloudflare = bool("ATHENA_STREAM_VIA_CLOUDFLARE", false),
                streamTunnel = unit("ATHENA_STREAM_TUNNEL_UNIT"),
                idleMinutes = int("ATHENA_REMOTE_IDLE_MINUTES", 10, 2..240),
                maxHours = int("ATHENA_REMOTE_MAX_HOURS", 4, 1..8),
            )
            if (remote.enabled && remote.streamUrl != null && !remote.streamViaCloudflare && remote.streamTunnel == null) {
                val streamHost = remote.streamUrl.host.lowercase().removePrefix("[").removeSuffix("]")
                val addr = IpAddresses.parse(streamHost)
                val onTailnet = streamHost.endsWith(".ts.net") ||
                    (addr != null && (tailnet.any { it.contains(addr) } || (dev && IpAddresses.isLoopback(addr))))
                if (!onTailnet) {
                    problems += "ATHENA_STREAM_URL points outside Tailscale, so set ATHENA_STREAM_VIA_CLOUDFLARE=true and " +
                        "ATHENA_STREAM_TUNNEL_UNIT (or use a .ts.net address)"
                }
            }

            val ntfy = url("ATHENA_NTFY_URL", requireHttps = !dev)?.let {
                NtfyConfig(it, secret("ATHENA_NTFY_TOKEN", "ntfy-token")?.let(::SecretString))
            }

            val services = (str("ATHENA_SERVICES") ?: "").split(';').map { it.trim() }.filter { it.isNotEmpty() }.mapNotNull { entry ->
                val parts = entry.split(':')
                if (parts.size != 4) {
                    problems += "ATHENA_SERVICES entry '$entry' must be id:unit:verbs:label, such as mail-mcp:gmail-mcp.service:start+stop+restart:Mail MCP"
                    return@mapNotNull null
                }
                val (id, unit, verbsRaw, label) = parts.map { it.trim() }
                val verbs = verbsRaw.split('+').mapNotNull { v ->
                    ServiceVerb.entries.firstOrNull { it.name.equals(v.trim(), ignoreCase = true) }
                        ?: null.also { problems += "ATHENA_SERVICES '$id': unknown action '$v' (use start, stop, restart)" }
                }.toSet()
                when {
                    !SERVICE_ID.matches(id) -> null.also { problems += "ATHENA_SERVICES: id '$id' must be lowercase letters, digits and dashes" }
                    !UNIT_NAME.matches(unit) -> null.also { problems += "ATHENA_SERVICES '$id': '$unit' is not a .service unit name" }
                    label.isEmpty() || label.length > 40 -> null.also { problems += "ATHENA_SERVICES '$id': the label must be 1 to 40 characters" }
                    else -> ManagedService(id, unit, label, verbs)
                }
            }
            if (services.map { it.id }.toSet().size != services.size) problems += "ATHENA_SERVICES has the same id twice"
            val tunnelUnit = unit("ATHENA_TUNNEL_UNIT")
            val tunnelUnits = listOfNotNull(tunnelUnit?.unit, remote.streamTunnel?.unit)
            services.filter { it.unit in tunnelUnits }.forEach {
                problems += "ATHENA_SERVICES '${it.id}': tunnel units are controlled only by the kill switch and remote desktop, not as a service"
            }

            val accounts = list("ATHENA_MAIL_ACCOUNTS")
            if (accounts.size > 8 || accounts.any { it.length > 32 }) problems += "ATHENA_MAIL_ACCOUNTS: at most 8 labels of up to 32 characters"

            val vcgencmd = (str("ATHENA_VCGENCMD") ?: "/usr/bin/vcgencmd").let(Path::of).takeIf { it.exists() }
            val journalErrors = bool("ATHENA_SD_ERRORS_FROM_JOURNAL", false)
            if (journalErrors) {
                warnings += "ATHENA_SD_ERRORS_FROM_JOURNAL is on, but athena.service disables journal access for tighter sandboxing. Set it to false unless you deliberately granted systemd-journal."
            }
            val journalctl = if (journalErrors) {
                (str("ATHENA_JOURNALCTL") ?: "/usr/bin/journalctl").let(Path::of).takeIf { it.exists() }
            } else null
            val system = SystemConfig(
                sdBlockDevice = (str("ATHENA_SD_DEVICE") ?: "mmcblk0").also {
                    if (!Regex("^[a-z0-9]{1,32}$").matches(it)) problems += "ATHENA_SD_DEVICE must be a block device name like mmcblk0"
                },
                vcgencmd = vcgencmd,
                journalctl = journalctl,
                systemctl = Path.of(str("ATHENA_SYSTEMCTL") ?: SYSTEMCTL),
                thermalZone = Path.of(str("ATHENA_THERMAL_ZONE") ?: "/sys/class/thermal/thermal_zone0/temp"),
                procRoot = Path.of(str("ATHENA_PROC_ROOT") ?: "/proc"),
                sysRoot = Path.of(str("ATHENA_SYS_ROOT") ?: "/sys"),
                timeSyncFlag = Path.of(str("ATHENA_TIMESYNC_FLAG") ?: "/run/systemd/timesync/synchronized"),
                networkWatts = str("ATHENA_NETWORK_WATTS")?.let { double("ATHENA_NETWORK_WATTS", 0.0, 0.0..200.0) },
            )
            val timezone = runCatching { java.time.ZoneId.of(str("ATHENA_TIMEZONE") ?: java.time.ZoneId.systemDefault().id) }
                .getOrElse { problems += "ATHENA_TIMEZONE must be a zone id like America/Edmonton"; java.time.ZoneOffset.UTC }
            val metricsToken = secret("ATHENA_METRICS_TOKEN", "metrics-token")?.let {
                if (it.length < 32) null.also { problems += "ATHENA_METRICS_TOKEN must be at least 32 characters (openssl rand -hex 32)" }
                else SecretString(it)
            }

            val backup = BackupConfig(
                recipientFile = str("ATHENA_BACKUP_RECIPIENT")?.let(Path::of),
                dir = str("ATHENA_BACKUP_DIR")?.let(Path::of),
                keep = int("ATHENA_BACKUP_KEEP", 14, 1..365),
            )

            val tailscaleOwner = str("ATHENA_TAILSCALE_OWNER")?.lowercase()
            if (private != null && tailscaleOwner == null) {
                warnings += "ATHENA_TAILSCALE_OWNER isn't set. Any Tailscale user allowed by your tailnet ACLs can reach the private listener."
            }

            if (problems.isNotEmpty() || secretKey == null) throw ConfigException(problems.ifEmpty { listOf("ATHENA_SECRET_KEY is missing") })
            return AppConfig(
                dev = dev,
                dataDir = Path.of(str("ATHENA_DATA_DIR") ?: DATA_DIR),
                frontendDir = str("ATHENA_FRONTEND_DIR")?.let(Path::of),
                listeners = Listeners(tunnel, private),
                network = NetworkConfig(
                    allowedHosts = hosts.toSet(),
                    allowedOrigins = origins.toSet(),
                    privateAllowedCidrs = privateAllowed,
                    homeCidrs = home,
                    tailnetCidrs = tailnet,
                    trustLoopbackForwardedFor = bool("ATHENA_TRUST_LOOPBACK_XFF", true),
                    tailscaleOwner = tailscaleOwner,
                ),
                cfAccess = cfAccess,
                secretKey = secretKey,
                auth = auth,
                crypto = CryptoConfig(floor, bool("ATHENA_TUNNEL_POST_QUANTUM", false)),
                pc = pc,
                pihole = pihole,
                sunshine = sunshine,
                remote = remote,
                ntfy = ntfy,
                services = services,
                tunnelUnit = tunnelUnit,
                mailAccounts = accounts,
                system = system,
                backup = backup,
                timezone = timezone,
                heartbeatUrl = url("ATHENA_HEARTBEAT_URL", requireHttps = !dev),
                metricsToken = metricsToken,
                runtimeDir = Path.of(str("ATHENA_RUNTIME_DIR") ?: str("RUNTIME_DIRECTORY") ?: "/run/athena"),
                warnings = warnings,
            )
        }
    }
}
