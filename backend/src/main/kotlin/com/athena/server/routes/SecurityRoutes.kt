package com.athena.server.routes

import com.athena.server.audit.AuditReader
import com.athena.server.auth.UserRepository
import com.athena.server.config.AppConfig
import com.athena.server.config.Argon2Params
import com.athena.server.crypto.CryptoChoice
import com.athena.server.crypto.CryptoSettingsService
import com.athena.server.crypto.KemAlgorithm
import com.athena.server.crypto.MasterKey
import com.athena.server.crypto.PasswordHasher
import com.athena.server.crypto.SignatureAlgorithm
import com.athena.server.crypto.allows
import com.athena.server.plugins.Errors
import com.athena.server.plugins.RateLimits
import com.athena.server.plugins.client
import com.athena.server.plugins.lockdownGuarded
import com.athena.server.plugins.requireElevated
import com.athena.server.plugins.user
import com.athena.server.services.BackupStatus
import com.athena.server.services.LockdownService
import io.ktor.server.plugins.ratelimit.rateLimit
import io.ktor.server.request.receive
import io.ktor.server.response.respond
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import io.ktor.server.routing.put
import kotlinx.serialization.Serializable
import java.time.Clock

@Serializable
data class CryptoOption(
    val id: String,
    val postQuantum: Boolean,
    /** False when ATHENA_CRYPTO_FLOOR rules it out. */
    val allowed: Boolean,
)

@Serializable
data class CryptoStatus(
    /** The weakest backup key that is accepted. */
    val kem: String,
    val signature: String,
    val floor: String,
    val kemOptions: List<CryptoOption>,
    val signatureOptions: List<CryptoOption>,
)

/** One place where cryptography is used. [quantumSafe] is `yes`, `no` or `depends`. */
@Serializable
data class CryptoUse(val id: String, val label: String, val algorithm: String, val quantumSafe: String, val note: String? = null)

@Serializable
data class TransportStatus(
    val tunnel: Boolean,
    val tailscale: Boolean,
    /** What ATHENA_TUNNEL_POST_QUANTUM says. cloudflared's own setting decides. */
    val tunnelPostQuantum: Boolean,
)

@Serializable
data class Argon2Status(val memoryMiB: Int, val iterations: Int, val parallelism: Int)

@Serializable
data class CheckpointStatus(val at: Long, val entry: Long, val algorithm: String)

@Serializable
data class BackupInfo(val configured: Boolean, val newestAt: Long?)

/** Everything but [lockdown] is hidden (null) while Lockdown is on. */
@Serializable
data class SecurityStatus(
    val lockdown: Boolean,
    val crypto: CryptoStatus? = null,
    val uses: List<CryptoUse>? = null,
    val transport: TransportStatus? = null,
    val mfaPolicy: String? = null,
    val cloudflareAccess: Boolean? = null,
    val passwordHash: Argon2Status? = null,
    val vaultHash: Argon2Status? = null,
    val lastCheckpoint: CheckpointStatus? = null,
    val backup: BackupInfo? = null,
)

@Serializable
data class CryptoChangeRequest(val kem: String? = null, val signature: String? = null, val masterPassword: String)

class SecurityRouteDeps(
    val clock: Clock,
    val config: AppConfig,
    val crypto: CryptoSettingsService,
    val audit: AuditReader,
    val backups: BackupStatus,
    val lockdown: LockdownService,
    val users: UserRepository,
)

/** `GET /security/status` and `PUT /security/crypto`. */
fun Route.securityRoutes(d: SecurityRouteDeps) {
    rateLimit(RateLimits.READ) {
        get("/security/status") {
            call.respond(if (d.lockdown.isOn()) SecurityStatus(lockdown = true) else status(d, call.user.userId))
        }
    }

    lockdownGuarded(d.lockdown) {
        rateLimit(RateLimits.SECOND_FACTOR) {
            put("/security/crypto") {
                call.requireElevated(d.clock)
                val body = call.receive<CryptoChangeRequest>()
                if (body.masterPassword.length !in 1..MasterKey.MAX_LENGTH) throw Errors.badRequest()
                val kem = body.kem?.let { KemAlgorithm.byId(it) ?: throw Errors.badRequest("That encryption option doesn't exist.") }
                val signature = body.signature?.let { SignatureAlgorithm.byId(it) ?: throw Errors.badRequest("That signature option doesn't exist.") }
                val now = d.crypto.change(call.user, call.client, kem, signature, body.masterPassword)
                call.respond(cryptoStatus(d.crypto, now))
            }
        }
    }
}

private suspend fun status(d: SecurityRouteDeps, userId: Long): SecurityStatus {
    val choice = d.crypto.current()
    val auth = d.config.auth
    val user = d.users.byId(userId)
    return SecurityStatus(
        lockdown = false,
        crypto = cryptoStatus(d.crypto, choice),
        uses = uses(d.config, choice),
        transport = TransportStatus(
            tunnel = d.config.listeners.tunnel != null,
            tailscale = d.config.listeners.private != null,
            tunnelPostQuantum = d.config.crypto.tunnelPostQuantum,
        ),
        mfaPolicy = auth.mfaPolicy.name.lowercase().replace('_', '-'),
        cloudflareAccess = d.config.cfAccess != null,
        // What the stored ones were really made with, not what the settings would give a new one.
        passwordHash = user?.let { PasswordHasher.paramsOf(it.passwordHash) }?.status(),
        vaultHash = user?.let { MasterKey.paramsOf(it.masterWrap) }?.status(),
        lastCheckpoint = d.audit.lastCheckpoint()?.let { CheckpointStatus(it.at, it.sequence, it.algorithm) },
        backup = BackupInfo(d.backups.configured, if (d.backups.configured) d.backups.newestAt() else null),
    )
}

private fun Argon2Params.status() = Argon2Status(memoryKiB / 1024, iterations, parallelism)

private fun cryptoStatus(service: CryptoSettingsService, choice: CryptoChoice) = CryptoStatus(
    kem = choice.kem.id,
    signature = choice.signature.id,
    floor = service.floor.name.lowercase(),
    kemOptions = KemAlgorithm.entries.map { CryptoOption(it.id, it.postQuantum, service.floor.allows(it.postQuantum)) },
    signatureOptions = SignatureAlgorithm.entries.map { CryptoOption(it.id, it.postQuantum, service.floor.allows(it.postQuantum)) },
)

/** What is and isn't safe from a future quantum computer, said plainly (DESIGN.md section 7). */
private fun uses(config: AppConfig, choice: CryptoChoice): List<CryptoUse> = buildList {
    add(CryptoUse("storage", "Vault, stored secrets and sessions", "AES-256-GCM, SHA-256, Argon2id", "yes"))
    add(CryptoUse("backups", "Backups", choice.kem.id, yesNo(choice.kem.postQuantum)))
    add(CryptoUse("audit", "Security log signatures", choice.signature.id, yesNo(choice.signature.postQuantum)))
    if (config.listeners.tunnel != null) {
        add(CryptoUse("browser", "Browser to Cloudflare", "TLS 1.3", "depends", "Safe in browsers that offer X25519MLKEM768."))
        add(
            CryptoUse(
                "tunnel", "Cloudflare to this Pi", if (config.crypto.tunnelPostQuantum) "X25519MLKEM768" else "TLS 1.3",
                yesNo(config.crypto.tunnelPostQuantum), "Cloudflare decrypts the traffic in between, whatever is set here.",
            ),
        )
    }
    if (config.listeners.private != null) {
        add(CryptoUse("tailscale", "Tailscale", "WireGuard (X25519)", "no", "Tailscale has no post-quantum option yet."))
    }
    if (config.auth.webAuthn != null) {
        add(CryptoUse("passkeys", "Passkeys", "ES256, RS256", "no", "Browsers have no post-quantum passkeys yet."))
    }
    if (config.cfAccess != null) {
        add(CryptoUse("access", "Cloudflare Access tokens", "RS256", "no", "Cloudflare has no post-quantum option yet."))
    }
}

private fun yesNo(value: Boolean) = if (value) "yes" else "no"
