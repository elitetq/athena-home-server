package com.athena.server.routes

import com.athena.server.auth.Factor
import com.athena.server.auth.LoginService
import com.athena.server.auth.PasskeyService
import com.athena.server.auth.RecoveryCodeService
import com.athena.server.auth.SessionService
import com.athena.server.auth.StepUpService
import com.athena.server.auth.UserRepository
import com.athena.server.models.OkResponse
import com.athena.server.plugins.ApiJson
import com.athena.server.plugins.Errors
import com.athena.server.plugins.PRE_AUTH_COOKIE
import com.athena.server.plugins.RateLimits
import com.athena.server.plugins.SESSION_COOKIE
import com.athena.server.plugins.actor
import com.athena.server.plugins.client
import com.athena.server.plugins.user
import com.athena.server.repository.SettingKeys
import com.athena.server.repository.SettingsRepository
import com.athena.server.services.AuditLog
import com.athena.server.services.AuditType
import com.athena.server.services.KillSwitchFlag
import com.athena.server.services.LockdownService
import com.athena.server.services.MasterPasswordCheck
import io.ktor.http.Cookie
import io.ktor.util.date.GMTDate
import io.ktor.server.application.ApplicationCall
import io.ktor.server.plugins.ratelimit.rateLimit
import io.ktor.server.request.receive
import io.ktor.server.response.respond
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.route
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonObject

@Serializable
data class LoginRequest(val username: String, val password: String)

@Serializable
data class LoginStarted(val next: List<String>, val passkey: JsonObject? = null)

@Serializable
data class CodeRequest(val code: String)

@Serializable
data class PasskeyRequest(val credential: JsonObject)

@Serializable
data class MasterRequest(val masterPassword: String)

@Serializable
data class StepUpRequest(val factor: String, val code: String? = null, val credential: JsonObject? = null)

@Serializable
data class SignInResult(val status: String, val next: List<String> = emptyList(), val session: SessionResponse? = null)

@Serializable
data class SessionUser(val username: String, val displayName: String)

@Serializable
data class SessionResponse(
    val user: SessionUser,
    val csrfToken: String,
    val elevatedUntil: Long,
    val ingress: String,
    val place: String,
    val lockdown: Boolean,
    val killSwitch: Boolean,
    val siteName: String?,
    val theme: String?,
    val remoteEnabled: Boolean,
)

@Serializable
data class PasskeyOptions(val passkey: JsonObject)

@Serializable
data class ElevatedResponse(val elevatedUntil: Long)

@Serializable
data class LockdownResponse(val lockdown: Boolean)

/** Everything the auth routes need, so the wiring stays in one place. */
class AuthRouteDeps(
    val login: LoginService,
    val stepUp: StepUpService,
    val sessions: SessionService,
    val users: UserRepository,
    val passkeys: PasskeyService?,
    val recovery: RecoveryCodeService,
    val master: MasterPasswordCheck,
    val lockdown: LockdownService,
    val killSwitch: KillSwitchFlag,
    val settings: SettingsRepository,
    val audit: AuditLog,
    val remoteEnabled: Boolean,
)

/** Sign-in steps. Mounted under `/api` outside `authenticate`. */
fun Route.authPublicRoutes(d: AuthRouteDeps) {
    route("/auth/login") {
        rateLimit(RateLimits.LOGIN) {
            post {
                val body = call.receive<LoginRequest>()
                if (body.username.length > 64 || body.password.length > 256) throw Errors.badRequest()
                val started = d.login.start(body.username, body.password, call.client)
                call.setPreAuthCookie(started.preAuthToken)
                call.respond(LoginStarted(started.factors.map { it.wire }, started.passkeyOptionsJson?.let(::jsonObject)))
            }
        }
        rateLimit(RateLimits.SECOND_FACTOR) {
            post("/totp") { call.factorStep(d, Factor.TOTP, call.receive<CodeRequest>().code) }
            post("/recovery") { call.factorStep(d, Factor.RECOVERY, call.receive<CodeRequest>().code) }
            post("/passkey") { call.factorStep(d, Factor.PASSKEY, call.receive<PasskeyRequest>().credential.toString()) }
            post("/master") {
                val body = call.receive<MasterRequest>()
                val result = d.login.master(call.request.cookies[PRE_AUTH_COOKIE], body.masterPassword, call.client)
                call.signedIn(d, result)
            }
        }
    }
}

/** Signed-in auth routes. Mounted under `/api` inside `authenticate(AUTH_SESSION)` with the CSRF check. */
fun Route.authSessionRoutes(d: AuthRouteDeps) {
    get("/session") { call.respond(call.sessionResponse(d)) }

    // Allowed in Lockdown: signing this device out must always work.
    post("/auth/logout") {
        val principal = call.user
        d.sessions.revokeOwn(principal.userId, principal.sessionId)
        d.audit.record(AuditType.SIGN_OUT, call.actor())
        call.expireCookie(SESSION_COOKIE)
        call.respond(OkResponse())
    }

    rateLimit(RateLimits.SECOND_FACTOR) {
        post("/auth/step-up/passkey/options") {
            call.respond(PasskeyOptions(jsonObject(d.stepUp.passkeyOptions(call.user, call.client))))
        }
        post("/auth/step-up") {
            val body = call.receive<StepUpRequest>()
            val factor = when (body.factor) {
                Factor.TOTP.wire -> Factor.TOTP
                Factor.PASSKEY.wire -> Factor.PASSKEY
                else -> throw Errors.badRequest("Use a code from your app or a passkey.")
            }
            val value = when (factor) {
                Factor.PASSKEY -> body.credential?.toString()
                else -> body.code
            } ?: throw Errors.badRequest()
            val elevated = d.stepUp.stepUp(call.user, call.client, factor, value)
            call.setSessionCookie(elevated.token)
            call.respond(ElevatedResponse(elevated.until))
        }

        // Turning Lockdown on needs nothing; turning it off needs the master password.
        post("/lockdown") {
            d.lockdown.turnOn(call.actor(), "button")
            call.respond(LockdownResponse(true))
        }
        post("/lockdown/off") {
            val body = call.receive<MasterRequest>()
            if (!d.master.check(call.user, call.client, body.masterPassword)) throw Errors.signInFailed()
            d.lockdown.turnOffVerified(call.actor())
            call.respond(LockdownResponse(false))
        }
    }
}

private suspend fun ApplicationCall.factorStep(d: AuthRouteDeps, factor: Factor, value: String) {
    if (value.length > LoginService.MAX_PASSKEY_JSON) throw Errors.badRequest()
    when (val outcome = d.login.secondFactor(request.cookies[PRE_AUTH_COOKIE], factor, value, client)) {
        is LoginService.Outcome.NeedsMaster -> respond(SignInResult("master_required", listOf(Factor.MASTER.wire)))
        is LoginService.Outcome.SignedIn -> signedIn(d, outcome)
    }
}

private suspend fun ApplicationCall.signedIn(d: AuthRouteDeps, outcome: LoginService.Outcome.SignedIn) {
    expireCookie(PRE_AUTH_COOKIE)
    setSessionCookie(outcome.session.token)
    val p = outcome.session.principal
    respond(
        SignInResult(
            status = "signed_in",
            session = SessionResponse(
                user = SessionUser(p.username, p.displayName),
                csrfToken = p.csrfToken,
                elevatedUntil = p.elevatedUntil,
                ingress = client.ingress.name,
                place = client.place.label,
                lockdown = d.lockdown.isOn(),
                killSwitch = d.killSwitch.engaged,
                siteName = d.settings.get(SettingKeys.SITE_NAME),
                theme = d.settings.get(SettingKeys.THEME),
                remoteEnabled = d.remoteEnabled,
            ),
        ),
    )
}

private suspend fun ApplicationCall.sessionResponse(d: AuthRouteDeps): SessionResponse {
    val p = user
    return SessionResponse(
        user = SessionUser(p.username, p.displayName),
        csrfToken = p.csrfToken,
        elevatedUntil = p.elevatedUntil,
        ingress = client.ingress.name,
        place = client.place.label,
        lockdown = d.lockdown.isOn(),
        killSwitch = d.killSwitch.engaged,
        siteName = d.settings.get(SettingKeys.SITE_NAME),
        theme = d.settings.get(SettingKeys.THEME),
        remoteEnabled = d.remoteEnabled,
    )
}

private fun jsonObject(json: String): JsonObject = ApiJson.parseToJsonElement(json) as JsonObject

private fun ApplicationCall.setPreAuthCookie(token: String) =
    response.cookies.append(hostCookie(PRE_AUTH_COOKIE, token, maxAgeSeconds = 120))

/**
 * The session cookie has no Max-Age: the browser drops it when it closes, and the server enforces the idle and
 * absolute limits either way.
 */
fun ApplicationCall.setSessionCookie(token: String) = response.cookies.append(hostCookie(SESSION_COOKIE, token, maxAgeSeconds = null))

fun ApplicationCall.expireCookie(name: String) =
    response.cookies.append(hostCookie(name, "", maxAgeSeconds = 0, expires = GMTDate.START))

/** `__Host-` cookies: Secure, Path=/, no Domain, so no other site or subdomain can set or read them. */
private fun hostCookie(name: String, value: String, maxAgeSeconds: Int?, expires: GMTDate? = null) = Cookie(
    name = name,
    value = value,
    maxAge = maxAgeSeconds,
    expires = expires,
    path = "/",
    secure = true,
    httpOnly = true,
    extensions = mapOf("SameSite" to "Strict"),
)
