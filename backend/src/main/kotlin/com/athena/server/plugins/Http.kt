package com.athena.server.plugins

import com.athena.server.crypto.Rand
import io.ktor.http.HttpStatusCode
import io.ktor.serialization.kotlinx.json.json
import io.ktor.server.application.Application
import io.ktor.server.application.ApplicationCall
import io.ktor.server.application.ApplicationCallPipeline
import io.ktor.server.application.call
import io.ktor.server.application.install
import io.ktor.server.plugins.callid.CallId
import io.ktor.server.plugins.callid.callId
import io.ktor.server.plugins.calllogging.CallLogging
import io.ktor.server.plugins.contentnegotiation.ContentNegotiation
import io.ktor.server.plugins.ratelimit.RateLimit
import io.ktor.server.plugins.ratelimit.RateLimitName
import io.ktor.server.request.httpMethod
import io.ktor.server.request.path
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import org.slf4j.event.Level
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
        filter { call -> call.request.path() != "/healthz" }
    }
}

/** Named rate limits. Routes pick one with `rateLimit(RateLimits.LOGIN) { ... }`. */
object RateLimits {
    val LOGIN = RateLimitName("login")
    val SECOND_FACTOR = RateLimitName("second-factor")
    val ACTION = RateLimitName("action")
    val WAKE = RateLimitName("wake")
    val READ = RateLimitName("read")
}

fun Application.configureRateLimits() {
    install(RateLimit) {
        // Keyed by the client IP that RequestContext worked out (the real one, not the proxy's).
        register(RateLimits.LOGIN) {
            rateLimiter(limit = 10, refillPeriod = 15.minutes)
            requestKey { call -> call.client.ip }
        }
        register(RateLimits.SECOND_FACTOR) {
            rateLimiter(limit = 10, refillPeriod = 5.minutes)
            requestKey { call -> call.client.ip }
        }
        register(RateLimits.ACTION) {
            rateLimiter(limit = 30, refillPeriod = 1.minutes)
            requestKey { call -> call.client.ip }
        }
        register(RateLimits.WAKE) {
            rateLimiter(limit = 3, refillPeriod = 1.minutes)
            requestKey { call -> call.client.ip }
        }
        register(RateLimits.READ) {
            rateLimiter(limit = 240, refillPeriod = 1.minutes)
            requestKey { call -> call.client.ip }
        }
    }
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

/** Refuses request bodies over 16 KiB before they are read. Nothing in the API needs more. */
fun Application.configureBodyLimit() {
    install(
        io.ktor.server.application.createApplicationPlugin("BodyLimit") {
            onCall { call ->
                val length = call.request.headers["Content-Length"]?.toLongOrNull()
                val chunked = call.request.headers["Transfer-Encoding"] != null
                if ((length != null && length > MAX_BODY_BYTES) || (chunked && call.isUnsafeMethod())) {
                    throw ApiException(HttpStatusCode.PayloadTooLarge, "too_large", "The request is too large.")
                }
            }
        },
    )
}
