package com.athena.server.plugins

import com.athena.server.auth.SignInLimits
import com.athena.server.crypto.Hashes
import com.athena.server.crypto.Rand
import com.athena.server.models.ClientContext
import com.athena.server.models.UserPrincipal
import io.ktor.http.HttpMethod
import io.ktor.http.HttpStatusCode
import io.ktor.serialization.kotlinx.json.json
import io.ktor.server.application.Application
import io.ktor.server.application.ApplicationCall
import io.ktor.server.application.ApplicationCallPipeline
import io.ktor.server.application.call
import io.ktor.server.application.install
import io.ktor.server.auth.principal
import io.ktor.server.plugins.bodylimit.RequestBodyLimit
import io.ktor.server.plugins.callid.CallId
import io.ktor.server.plugins.callid.callId
import io.ktor.server.plugins.calllogging.CallLogging
import io.ktor.server.plugins.contentnegotiation.ContentNegotiation
import io.ktor.server.plugins.ratelimit.RateLimit
import io.ktor.server.plugins.ratelimit.RateLimitConfig
import io.ktor.server.plugins.ratelimit.RateLimitName
import io.ktor.server.request.httpMethod
import io.ktor.server.request.path
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import org.slf4j.event.Level
import java.nio.ByteBuffer
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes

/**
 * JSON for the API. Unknown fields are refused, so a client can't set a field a route doesn't expect (no mass
 * assignment), and every request body is an explicit DTO.
 */
val ApiJson = Json {
    ignoreUnknownKeys = false
    explicitNulls = false
    encodeDefaults = true
    isLenient = false
    allowSpecialFloatingPointValues = false
}

fun Application.configureSerialization() {
    install(ContentNegotiation) { json(ApiJson) }
}

private val READS = setOf(HttpMethod.Get, HttpMethod.Head)

fun Application.configureMonitoring() {
    install(CallId) {
        // Always our own id: a client-sent X-Request-Id would let anyone write into the logs.
        generate { Rand.token(9) }
        // Ktor's own check only knows lower-case ids and would drop ours.
        verify { it.isNotEmpty() }
        replyToHeader("X-Request-Id")
    }
    install(CallLogging) {
        level = Level.INFO
        mdc("requestId") { it.callId }
        // Path only: no query string, no headers, no cookies, no body and no address. Who did what is in the audit log.
        format { call: ApplicationCall ->
            val status = call.response.status() ?: HttpStatusCode.NotFound
            "${status.value} ${call.request.httpMethod.value} ${call.request.path()} id=${call.callId}"
        }
        // Not the page asking for news all day: that would only wear the SD card.
        filter { call -> call.request.httpMethod !in READS || (call.response.status()?.value ?: 404) >= 400 }
    }
}

/** Named rate limits. Routes pick one with `rateLimit(RateLimits.LOGIN) { ... }`. */
object RateLimits {
    val LOGIN = RateLimitName("login")
    val SECOND_FACTOR = RateLimitName("second-factor")
    val ACTION = RateLimitName("action")
    val WAKE = RateLimitName("wake")
    val READ = RateLimitName("read")

    /** Its own limit, because anyone can ask for that page and must not use up the dashboard's. */
    val METRICS = RateLimitName("metrics")

    /** Static dashboard files and health probes, separate from API reads. */
    val STATIC = RateLimitName("static")

    /** Lockdown and kill switch: separate from all other buckets so an action flood can never block an emergency. */
    val EMERGENCY = RateLimitName("emergency")

    private const val SLOTS = 8192L
    private val slotKey = Rand.bytes(32)

    /**
     * Who a request counts for: the session once signed in, before that the client's IP that RequestContext worked out
     * (IPv6 by /64). Ktor remembers every key until its limit refills, so there is a fixed number of them: a flood of
     * addresses can't fill the memory. Nobody outside can tell which addresses share one. Sessions and each way in have
     * their own, so nobody on the internet can use up the owner's limit over Tailscale.
     */
    internal fun slot(session: String?, client: ClientContext): Long {
        val kind = if (session != null) 0 else 1 + client.ingress.ordinal
        val who = session ?: SignInLimits.ipKey(client.ip)
        return kind * SLOTS + ByteBuffer.wrap(Hashes.hmacSha256(slotKey, who.toByteArray(Charsets.UTF_8))).getLong().mod(SLOTS)
    }
}

fun Application.configureRateLimits() {
    install(RateLimit) {
        limit(RateLimits.LOGIN, 10, 15.minutes)
        limit(RateLimits.SECOND_FACTOR, 10, 5.minutes)
        limit(RateLimits.ACTION, 30, 1.minutes)
        limit(RateLimits.WAKE, 3, 1.minutes)
        limit(RateLimits.READ, 240, 1.minutes)
        limit(RateLimits.METRICS, 60, 1.minutes)
        limit(RateLimits.STATIC, 240, 1.minutes)
        limit(RateLimits.EMERGENCY, 10, 1.minutes)
    }
}

private fun RateLimitConfig.limit(name: RateLimitName, requests: Int, per: Duration) = register(name) {
    rateLimiter(limit = requests, refillPeriod = per)
    requestKey { call -> RateLimits.slot(call.principal<UserPrincipal>()?.sessionId, call.client) }
}

/**
 * Finishes every request that changes something, even if the client hangs up half-way. Otherwise a change could be
 * made and its audit entry, or the second half of the change, be lost.
 */
fun Application.configureUninterruptedChanges() {
    intercept(ApplicationCallPipeline.Setup) {
        if (call.isUnsafeMethod()) withContext(NonCancellable) { proceed() }
    }
}

const val MAX_BODY_BYTES = 16 * 1024L

/**
 * Refuses request bodies over 16 KiB both at the header layer (early rejection) and at the stream layer via Ktor's
 * [RequestBodyLimit], so framing tricks or missing Content-Length can never bypass the cap.
 */
fun Application.configureBodyLimit() {
    install(RequestBodyLimit) {
        bodyLimit { MAX_BODY_BYTES }
    }
    install(
        io.ktor.server.application.createApplicationPlugin("BodyLimit") {
            onCall { call ->
                if (call.request.headers.getAll("Transfer-Encoding") != null) {
                    throw ApiException(HttpStatusCode.PayloadTooLarge, "too_large", "The request is too large.")
                }
                val lengths = call.request.headers.getAll("Content-Length")
                if (lengths != null) {
                    if (lengths.size != 1) {
                        throw ApiException(HttpStatusCode.BadRequest, "bad_request", "The request is not valid.")
                    }
                    val length = lengths.single().trim().toLongOrNull()
                    if (length == null || length < 0) {
                        throw ApiException(HttpStatusCode.BadRequest, "bad_request", "The request is not valid.")
                    }
                    if (length > MAX_BODY_BYTES || (length > 0 && !call.isUnsafeMethod())) {
                        throw ApiException(HttpStatusCode.PayloadTooLarge, "too_large", "The request is too large.")
                    }
                }
            }
        },
    )
}
