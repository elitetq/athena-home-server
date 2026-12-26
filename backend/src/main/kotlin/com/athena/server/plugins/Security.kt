package com.athena.server.plugins

import com.athena.server.crypto.Hashes
import com.athena.server.models.Actor
import com.athena.server.models.ClientContext
import com.athena.server.models.UserPrincipal
import com.athena.server.services.LockdownService
import io.ktor.http.HttpMethod
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.Application
import io.ktor.server.application.ApplicationCall
import io.ktor.server.application.createApplicationPlugin
import io.ktor.server.application.createRouteScopedPlugin
import io.ktor.server.application.install
import io.ktor.server.auth.Authentication
import io.ktor.server.auth.AuthenticationChecked
import io.ktor.server.auth.AuthenticationFailedCause
import io.ktor.server.auth.principal
import io.ktor.server.request.httpMethod
import java.time.Clock

const val SESSION_COOKIE = "__Host-athena_sid"
const val PRE_AUTH_COOKIE = "__Host-athena_pre"
const val CSRF_HEADER = "X-CSRF-Token"
const val AUTH_SESSION = "session"

/** Looks a session token up. Implemented by the session service. */
fun interface SessionAuthenticator {
    /**
     * The principal for a live session token, or null. Looks the token up by its SHA-256, so timing says nothing
     * about the token. [interactive] is true for user actions (unsafe methods, or reads sent with
     * [INTERACTIVE_HEADER]); only those extend the idle timeout, so a page left open and polling doesn't keep a
     * session alive forever.
     */
    suspend fun authenticate(token: String, client: ClientContext, interactive: Boolean): UserPrincipal?
}

/** Sent by the page on reads the user asked for (opening a view), as opposed to background polling. */
const val INTERACTIVE_HEADER = "X-Athena-Interactive"

private val UNSAFE = setOf(HttpMethod.Post, HttpMethod.Put, HttpMethod.Patch, HttpMethod.Delete)

fun ApplicationCall.isUnsafeMethod(): Boolean = request.httpMethod in UNSAFE

/** The signed-in user. Only call it inside `authenticate(AUTH_SESSION)`. */
val ApplicationCall.user: UserPrincipal get() = principal<UserPrincipal>() ?: throw Errors.unauthorized()

fun ApplicationCall.actor(): Actor = Actor.of(principal<UserPrincipal>(), client)

/** Throws unless the session re-verified with a second factor (TOTP or passkey) within the last few minutes. */
fun ApplicationCall.requireElevated(clock: Clock) {
    if (user.elevatedUntil <= clock.millis()) throw Errors.stepUpRequired()
}

fun Application.configureAuthentication(sessions: SessionAuthenticator) {
    install(Authentication) {
        provider(AUTH_SESSION) {
            authenticate { context ->
                val token = context.call.request.cookies[SESSION_COOKIE]
                val principal = token
                    ?.takeIf { it.length in 40..64 }
                    ?.let {
                        val interactive = context.call.isUnsafeMethod() || context.call.request.headers[INTERACTIVE_HEADER] == "1"
                        sessions.authenticate(it, context.call.client, interactive)
                    }
                if (principal != null) {
                    context.principal(principal)
                } else {
                    val cause = if (token == null) AuthenticationFailedCause.NoCredentials else AuthenticationFailedCause.InvalidCredentials
                    context.challenge("session", cause) { challenge, call ->
                        call.respondError(HttpStatusCode.Unauthorized, "unauthorized", "Sign in first.")
                        challenge.complete()
                    }
                }
            }
        }
    }
}

/**
 * Cross-site request checks for every unsafe request, signed in or not and whatever its path. The router also accepts
 * other spellings of a path (`//api/...`, `/%61pi/...`), so a check that looked at the path could be walked around:
 * the `Origin` must be one of ours, and the browser must not label it cross-site.
 * The session cookie is also `SameSite=Strict`, so this is the second of three layers (the CSRF token is the third).
 */
fun Application.configureOriginCheck(allowedOrigins: Set<String>) {
    install(
        createApplicationPlugin("OriginCheck") {
            onCall { call ->
                if (!call.isUnsafeMethod()) return@onCall
                val origin = call.request.headers["Origin"]?.lowercase()?.trimEnd('/')
                if (origin == null || origin !in allowedOrigins) {
                    throw ApiException(HttpStatusCode.Forbidden, "bad_origin", "That isn't allowed.")
                }
                if (call.request.headers["Sec-Fetch-Site"]?.lowercase() == "cross-site") {
                    throw ApiException(HttpStatusCode.Forbidden, "bad_origin", "That isn't allowed.")
                }
            }
        },
    )
}

/**
 * Install inside `authenticate(AUTH_SESSION)`. Unsafe requests must echo the session's CSRF token in [CSRF_HEADER].
 */
val CsrfProtection = createRouteScopedPlugin("CsrfProtection") {
    on(AuthenticationChecked) { call ->
        if (!call.isUnsafeMethod()) return@on
        val principal = call.principal<UserPrincipal>() ?: return@on
        val sent = call.request.headers[CSRF_HEADER]
        if (sent == null || !Hashes.equal(sent, principal.csrfToken)) {
            throw ApiException(HttpStatusCode.Forbidden, "bad_csrf", "The page is out of date. Reload it and try again.")
        }
    }
}

class LockdownGuardConfig {
    lateinit var lockdown: LockdownService
}

/** Install inside `authenticate(AUTH_SESSION)` around action routes: unsafe requests get 423 while Lockdown is on. */
val LockdownGuard = createRouteScopedPlugin("LockdownGuard", ::LockdownGuardConfig) {
    val lockdown = pluginConfig.lockdown
    on(AuthenticationChecked) { call ->
        // This also runs for a call without a valid session, which gets its 401 and learns nothing about Lockdown.
        if (call.principal<UserPrincipal>() == null) return@on
        if (call.isUnsafeMethod() && lockdown.isOn()) throw Errors.lockdown()
    }
}
