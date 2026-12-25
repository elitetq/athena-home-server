package com.athena.server.models

import kotlinx.serialization.Serializable

/** Which listener a request came in on. Decided by the local port, never by a header. */
enum class Ingress { TUNNEL, PRIVATE }

/** Where a client is, for the device list and the unfamiliar sign-in alert. */
enum class Place(val label: String) {
    HOME("Home network"),
    TAILNET("Tailscale"),
    LOCAL("This Pi"),
    OUTSIDE("Outside your network"),
}

/** What the server knows about the client of one request. Set by the RequestContext plugin on every call. */
data class ClientContext(
    val ip: String,
    val ingress: Ingress,
    val place: Place,
    /** The User-Agent header, cut to 256 characters. Shown to the owner, never trusted. */
    val userAgent: String,
    /** Two-letter country from Cloudflare (`CF-IPCountry`), tunnel requests only. */
    val country: String? = null,
    /** The Host the request was sent to (already checked against the allowed hosts), without the port. */
    val host: String = "",
)

/** The signed-in user of a request (the Ktor principal). */
data class UserPrincipal(
    val userId: Long,
    val username: String,
    val displayName: String,
    val sessionId: String,
    val csrfToken: String,
    /** Epoch ms until which the session counts as freshly re-verified (step-up). 0 if never. */
    val elevatedUntil: Long,
    val ingress: Ingress,
)

/** Who did something, for the audit log. */
data class Actor(
    val userId: Long?,
    val sessionId: String?,
    val ip: String?,
    val ingress: Ingress?,
) {
    companion object {
        val SYSTEM = Actor(null, null, null, null)
        fun of(principal: UserPrincipal?, client: ClientContext?) =
            Actor(principal?.userId, principal?.sessionId, client?.ip, client?.ingress)
    }
}

@Serializable
data class ErrorBody(val error: ErrorDetail)

@Serializable
data class ErrorDetail(val code: String, val message: String, val requestId: String? = null)

@Serializable
data class OkResponse(val ok: Boolean = true)
