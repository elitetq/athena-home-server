package com.athena.server.plugins

import com.athena.server.models.ErrorBody
import com.athena.server.models.ErrorDetail
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.Application
import io.ktor.server.application.ApplicationCall
import io.ktor.server.application.install
import io.ktor.server.plugins.BadRequestException
import io.ktor.server.plugins.ContentTransformationException
import io.ktor.server.plugins.NotFoundException
import io.ktor.server.plugins.PayloadTooLargeException
import io.ktor.server.plugins.callid.callId
import io.ktor.server.plugins.statuspages.StatusPages
import io.ktor.server.response.respond
import kotlinx.serialization.SerializationException
import org.slf4j.LoggerFactory

/**
 * An error the client is allowed to see. [code] is stable and machine-readable; [message] is short and plain and
 * never contains internal detail (paths, SQL, stack traces, secrets).
 */
open class ApiException(val status: HttpStatusCode, val code: String, override val message: String) : RuntimeException(message)

object Errors {
    fun badRequest(message: String = "The request is not valid.", code: String = "bad_request") =
        ApiException(HttpStatusCode.BadRequest, code, message)

    fun unauthorized() = ApiException(HttpStatusCode.Unauthorized, "unauthorized", "Sign in first.")

    /** The one answer for every failed sign-in step, so it never says which part was wrong. */
    fun signInFailed() = ApiException(HttpStatusCode.Unauthorized, "sign_in_failed", "Sign-in failed.")

    fun forbidden(message: String = "That isn't allowed.", code: String = "forbidden") =
        ApiException(HttpStatusCode.Forbidden, code, message)

    fun notFound(message: String = "Not found.") = ApiException(HttpStatusCode.NotFound, "not_found", message)

    fun conflict(message: String, code: String = "conflict") = ApiException(HttpStatusCode.Conflict, code, message)

    fun lockdown() = ApiException(HttpStatusCode.Locked, "lockdown", "Lockdown is on. Turn it off with the master password first.")

    fun stepUpRequired() =
        ApiException(HttpStatusCode.Forbidden, "step_up_required", "Confirm it's you again with a code or a passkey.")

    fun vaultLocked() =
        ApiException(HttpStatusCode.Locked, "vault_locked", "The vault is locked. Turn Lockdown off with the master password first.")

    fun privateOnly() =
        ApiException(HttpStatusCode.Forbidden, "private_only", "This can only be done over Tailscale or on the Pi.")

    fun blocked() =
        ApiException(HttpStatusCode.TooManyRequests, "sign_in_blocked", "Too many wrong tries. Sign-in is blocked for a while.")

    fun tooManyRequests() = ApiException(HttpStatusCode.TooManyRequests, "rate_limited", "Too many requests. Wait a moment.")

    fun busy() = ApiException(HttpStatusCode.ServiceUnavailable, "busy", "The Pi is busy. Try again in a few seconds.")

    fun unavailable(message: String) = ApiException(HttpStatusCode.ServiceUnavailable, "unavailable", message)

    fun upstream(message: String) = ApiException(HttpStatusCode.BadGateway, "upstream_failed", message)

    fun notConfigured(what: String) =
        ApiException(HttpStatusCode.ServiceUnavailable, "not_configured", "$what isn't set up on this Pi.")
}

private val log = LoggerFactory.getLogger("com.athena.server.Errors")

suspend fun ApplicationCall.respondError(status: HttpStatusCode, code: String, message: String) {
    respond(status, ErrorBody(ErrorDetail(code, message, callId)))
}

fun Application.configureErrors() {
    install(StatusPages) {
        exception<ApiException> { call, e -> call.respondError(e.status, e.code, e.message) }
        exception<PayloadTooLargeException> { call, _ ->
            call.respondError(HttpStatusCode.PayloadTooLarge, "too_large", "The request is too large.")
        }
        exception<BadRequestException> { call, e ->
            if (e.hasPayloadTooLargeCause()) {
                call.respondError(HttpStatusCode.PayloadTooLarge, "too_large", "The request is too large.")
                return@exception
            }
            // Ktor wraps body-parsing failures here. The cause may quote the input, so it is logged, not returned.
            log.debug("Bad request: {}", e.cause?.message ?: e.message)
            call.respondError(HttpStatusCode.BadRequest, "bad_request", "The request is not valid.")
        }
        exception<ContentTransformationException> { call, e ->
            if (e.hasPayloadTooLargeCause()) {
                call.respondError(HttpStatusCode.PayloadTooLarge, "too_large", "The request is too large.")
                return@exception
            }
            call.respondError(HttpStatusCode.UnsupportedMediaType, "unsupported_media_type", "Send JSON.")
        }
        exception<SerializationException> { call, _ ->
            call.respondError(HttpStatusCode.BadRequest, "bad_request", "The request is not valid.")
        }
        exception<NotFoundException> { call, _ -> call.respondError(HttpStatusCode.NotFound, "not_found", "Not found.") }
        exception<com.athena.server.repository.StorageException> { call, e ->
            log.error("Storage failure on {}: {}", call.callId, e.message)
            call.respondError(HttpStatusCode.ServiceUnavailable, "storage_unavailable", "The Pi can't read or write its storage right now.")
        }
        exception<java.sql.SQLException> { call, e ->
            // Fail closed: nothing is allowed when the database can't be read or written.
            log.error("Database error on {}", call.callId, e)
            call.respondError(HttpStatusCode.ServiceUnavailable, "storage_unavailable", "The Pi can't read or write its storage right now.")
        }
        exception<Throwable> { call, e ->
            log.error("Unhandled error on {}", call.callId, e)
            call.respondError(HttpStatusCode.InternalServerError, "internal", "Something went wrong on the Pi.")
        }
        status(HttpStatusCode.NotFound) { call, status ->
            call.respondError(status, "not_found", "Not found.")
        }
        status(HttpStatusCode.MethodNotAllowed) { call, status ->
            call.respondError(status, "method_not_allowed", "That method isn't allowed here.")
        }
        status(HttpStatusCode.PayloadTooLarge) { call, status ->
            call.respondError(status, "too_large", "The request is too large.")
        }
        status(HttpStatusCode.TooManyRequests) { call, status ->
            call.respondError(status, "rate_limited", "Too many requests. Wait a moment.")
        }
    }
}

private fun Throwable.hasPayloadTooLargeCause(): Boolean {
    var cur: Throwable? = this
    var depth = 0
    while (cur != null && depth++ < 10) {
        if (cur is PayloadTooLargeException) return true
        cur = cur.cause
    }
    return false
}
