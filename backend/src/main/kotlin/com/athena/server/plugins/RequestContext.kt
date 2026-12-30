package com.athena.server.plugins

import com.athena.server.config.AppConfig
import com.athena.server.models.ClientContext
import com.athena.server.models.Ingress
import com.athena.server.models.Place
import com.athena.server.services.AtMostEvery
import com.athena.server.util.IpAddresses
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.Application
import io.ktor.server.application.ApplicationCall
import io.ktor.server.application.createApplicationPlugin
import io.ktor.server.application.install
import io.ktor.util.AttributeKey
import org.slf4j.LoggerFactory
import java.time.Clock
import java.util.concurrent.ConcurrentHashMap
import kotlin.time.Duration.Companion.minutes

private val ClientContextKey = AttributeKey<ClientContext>("athena.client")
/** Two letters, or one of Cloudflare's own codes such as T1 for Tor. */
private val COUNTRY = Regex("^[A-Z][A-Z0-9]$")
private val MISDIRECTED = HttpStatusCode(421, "Misdirected Request")

/** The client of this call. Always set: a call without it never reaches a route. */
val ApplicationCall.client: ClientContext get() = attributes[ClientContextKey]

/** Checks a Cloudflare Access token. See [com.athena.server.services.CfAccessVerifier]. */
fun interface AccessTokenVerifier {
    /** True if [token] is a valid, unexpired Access JWT for this application. Must not throw. */
    suspend fun verify(token: String): Boolean
}

/**
 * Works out who is on the other end of a call. The socket facts (local port, peer address) come from
 * [socket]; tests replace it, nothing else does.
 */
open class ClientContextResolver(
    private val config: AppConfig,
    private val accessVerifier: AccessTokenVerifier?,
    /** False while the kill switch is engaged: the tunnel listener then refuses everything (bible rule 8). */
    private val tunnelOpen: () -> Boolean = { true },
    private val clock: Clock = Clock.systemUTC(),
) {
    private val log = LoggerFactory.getLogger(ClientContextResolver::class.java)
    private val warned = ConcurrentHashMap<String, AtMostEvery>()

    data class Socket(val localPort: Int, val remoteAddress: String)

    open fun socket(call: ApplicationCall): Socket = Socket(call.request.local.localPort, call.request.local.remoteAddress)

    /** Returns the context, or throws [ApiException] and the call is refused. */
    suspend fun resolve(call: ApplicationCall): ClientContext {
        val socket = socket(call)
        val ingress = when (socket.localPort) {
            config.listeners.tunnel?.port -> Ingress.TUNNEL
            config.listeners.private?.port -> Ingress.PRIVATE
            else -> throw ApiException(HttpStatusCode.NotFound, "not_found", "Not found.")
        }
        if (ingress == Ingress.TUNNEL && !tunnelOpen()) {
            // The kill switch is engaged. Whatever systemd says about cloudflared, nothing gets in this way.
            throw ApiException(HttpStatusCode.ServiceUnavailable, "kill_switch", "Athena is closed to the internet.")
        }
        val host = checkHost(call)
        val peer = IpAddresses.parse(socket.remoteAddress)
            ?: throw ApiException(HttpStatusCode.BadRequest, "bad_request", "The request is not valid.")
        val ipBytes = when (ingress) {
            Ingress.TUNNEL -> tunnelClient(call, peer)
            Ingress.PRIVATE -> privateClient(call, peer)
        }
        val ua = call.request.headers[HttpHeaders.UserAgent].orEmpty().take(256).filter { it >= ' ' && it != '\u007f' }
        val country = if (ingress == Ingress.TUNNEL) {
            call.request.headers["CF-IPCountry"]?.uppercase()?.takeIf { COUNTRY.matches(it) }
        } else null
        return ClientContext(IpAddresses.format(ipBytes), ingress, placeOf(ipBytes), ua, country, host)
    }

    private fun checkHost(call: ApplicationCall): String {
        val raw = call.request.headers[HttpHeaders.Host]?.lowercase()
            ?: throw ApiException(HttpStatusCode.BadRequest, "bad_request", "The request is not valid.")
        val host = if (raw.startsWith("[")) raw.substringBefore("]").removePrefix("[") else raw.substringBefore(':')
        if (host !in config.network.allowedHosts) {
            // 421: this server does not serve that name. Stops DNS rebinding on the private listener.
            throw ApiException(MISDIRECTED, "wrong_host", "Not found.")
        }
        return host
    }

    private suspend fun tunnelClient(call: ApplicationCall, peer: ByteArray): ByteArray {
        if (!IpAddresses.isLoopback(peer)) {
            // The tunnel listener binds to loopback, so only a process on this Pi can get here.
            warn("Refused a non-loopback peer on the tunnel listener")
            throw ApiException(HttpStatusCode.Forbidden, "forbidden", "That isn't allowed.")
        }
        val verifier = accessVerifier
            ?: throw ApiException(HttpStatusCode.Forbidden, "forbidden", "That isn't allowed.")
        val token = call.request.headers["Cf-Access-Jwt-Assertion"]
        if (token.isNullOrEmpty() || token.length > 8192 || !verifier.verify(token)) {
            // Cloudflare Access should have stopped this already. Getting here means Access is off or bypassed.
            warn("Refused a tunnel request without a valid Cloudflare Access token")
            throw ApiException(HttpStatusCode.Forbidden, "access_required", "That isn't allowed.")
        }
        return call.request.headers["CF-Connecting-IP"]?.let(IpAddresses::parse)
            ?: throw ApiException(HttpStatusCode.BadRequest, "bad_request", "The request is not valid.")
    }

    private fun privateClient(call: ApplicationCall, peer: ByteArray): ByteArray {
        // Cloudflare headers on the private listener mean a tunnel was pointed at the wrong port, which would skip
        // the Access check. Refuse rather than guess.
        if (call.request.headers.names().any { n -> n.lowercase().let { it == "cf-connecting-ip" || it == "cf-ray" || it.startsWith("cf-access-") } }) {
            warn("Refused a request with Cloudflare headers on the private listener. Check the cloudflared config.")
            throw ApiException(HttpStatusCode.Forbidden, "forbidden", "That isn't allowed.")
        }
        // Tailscale Funnel exposes a `tailscale serve` backend to the public internet. Refuse it explicitly.
        if (call.request.headers.names().any { it.equals("Tailscale-Funnel-Request", ignoreCase = true) }) {
            warn("Refused a Tailscale Funnel request on the private listener. Turn Funnel off for Athena.")
            throw ApiException(HttpStatusCode.Forbidden, "forbidden", "That isn't allowed.")
        }
        val forwarded = IpAddresses.isLoopback(peer) && config.network.trustLoopbackForwardedFor &&
            call.request.headers[HttpHeaders.XForwardedFor] != null
        val client = if (forwarded) {
            // `tailscale serve` connects from loopback and appends the real client to X-Forwarded-For. Only the last
            // entry was written by it; anything before came from the client and is ignored.
            call.request.headers.getAll(HttpHeaders.XForwardedFor)
                ?.flatMap { it.split(',') }?.lastOrNull()?.trim()?.takeIf { it.isNotEmpty() }
                ?.let(IpAddresses::parse)
                ?: throw ApiException(HttpStatusCode.BadRequest, "bad_request", "The request is not valid.")
        } else {
            peer
        }
        if (!IpAddresses.inAny(client, config.network.privateAllowedCidrs)) {
            throw ApiException(HttpStatusCode.Forbidden, "forbidden", "That isn't allowed.")
        }
        val owner = config.network.tailscaleOwner
        if (owner != null && forwarded) {
            val login = call.request.headers["Tailscale-User-Login"]?.lowercase()
            if (login == null || !com.athena.server.crypto.Hashes.equal(login, owner)) {
                warn("Refused a Tailscale request from a tailnet user that isn't the owner")
                throw ApiException(HttpStatusCode.Forbidden, "forbidden", "That isn't allowed.")
            }
        }
        return client
    }

    /** Each message at most once a minute, so that refused requests can't fill the log (and wear the SD card). */
    private fun warn(message: String) {
        if (warned.computeIfAbsent(message) { AtMostEvery(1.minutes, clock) }.take()) log.warn(message)
    }

    private fun placeOf(ip: ByteArray): Place = when {
        IpAddresses.isLoopback(ip) -> Place.LOCAL
        IpAddresses.inAny(ip, config.network.tailnetCidrs) -> Place.TAILNET
        IpAddresses.inAny(ip, config.network.homeCidrs) -> Place.HOME
        else -> Place.OUTSIDE
    }
}

fun Application.configureRequestContext(resolver: ClientContextResolver) {
    install(
        createApplicationPlugin("RequestContext") {
            onCall { call -> call.attributes.put(ClientContextKey, resolver.resolve(call)) }
        },
    )
}
