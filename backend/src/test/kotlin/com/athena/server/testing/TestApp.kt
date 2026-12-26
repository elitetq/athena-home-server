package com.athena.server.testing

import com.athena.server.config.AppConfig
import com.athena.server.crypto.Rand
import com.athena.server.models.ClientContext
import com.athena.server.models.Ingress
import com.athena.server.models.UserPrincipal
import com.athena.server.plugins.AUTH_SESSION
import com.athena.server.plugins.CSRF_HEADER
import com.athena.server.plugins.CsrfProtection
import com.athena.server.plugins.SESSION_COOKIE
import com.athena.server.plugins.SessionAuthenticator
import com.athena.server.plugins.configureAuthentication
import com.athena.server.plugins.configureBodyLimit
import com.athena.server.plugins.configureErrors
import com.athena.server.plugins.configureOriginCheck
import com.athena.server.plugins.configureRateLimits
import com.athena.server.plugins.configureRequestContext
import com.athena.server.plugins.configureSerialization
import com.athena.server.plugins.configureUninterruptedChanges
import io.ktor.client.request.HttpRequestBuilder
import io.ktor.client.request.cookie
import io.ktor.client.request.header
import io.ktor.server.application.Application
import io.ktor.server.application.install
import io.ktor.server.auth.authenticate
import io.ktor.server.routing.Route
import java.time.Clock
import java.util.concurrent.ConcurrentHashMap

/** Signed-in sessions for route tests, without the real session service. */
class FakeSessions(private val clock: Clock = Clock.systemUTC()) : SessionAuthenticator {
    data class Signed(val token: String, val principal: UserPrincipal)

    private val sessions = ConcurrentHashMap<String, UserPrincipal>()

    fun signIn(
        userId: Long = 1,
        username: String = "owner",
        elevated: Boolean = false,
        ingress: Ingress = Ingress.PRIVATE,
    ): Signed {
        val token = Rand.token()
        val principal = UserPrincipal(
            userId = userId,
            username = username,
            displayName = "Owner",
            sessionId = Rand.token(12),
            csrfToken = Rand.token(),
            elevatedUntil = if (elevated) clock.millis() + 300_000 else 0,
            ingress = ingress,
        )
        sessions[token] = principal
        return Signed(token, principal)
    }

    fun signOutAll() = sessions.clear()

    override suspend fun authenticate(token: String, client: ClientContext, interactive: Boolean): UserPrincipal? =
        sessions[token]?.takeIf { it.ingress == client.ingress }
}

/**
 * The plugins every API route runs behind, in production order, with the test resolver. Mount routes with
 * `routing { route("/api") { signedIn { myRoutes(...) } } }`.
 */
fun Application.installTestPlugins(config: AppConfig, sessions: SessionAuthenticator, tunnelOpen: () -> Boolean = { true }) {
    configureSerialization()
    configureErrors()
    configureRequestContext(TestResolver(config, tunnelOpen))
    configureUninterruptedChanges()
    configureBodyLimit()
    configureOriginCheck(config.network.allowedOrigins)
    configureRateLimits()
    configureAuthentication(sessions)
}

/** Signed-in routes with the CSRF check, as in production. */
fun Route.signedIn(build: Route.() -> Unit) {
    authenticate(AUTH_SESSION) {
        install(CsrfProtection)
        build()
    }
}

/** Sends the session cookie and the CSRF token of [signed]. */
fun HttpRequestBuilder.session(signed: FakeSessions.Signed) {
    cookie(SESSION_COOKIE, signed.token)
    header(CSRF_HEADER, signed.principal.csrfToken)
}
