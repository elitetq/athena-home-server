package com.athena.server.routes

import com.athena.server.metrics.HistoryRange
import com.athena.server.metrics.HistoryService
import com.athena.server.plugins.Errors
import com.athena.server.plugins.RateLimits
import com.athena.server.services.LockdownService
import io.ktor.http.ContentDisposition
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.withCharset
import io.ktor.server.application.ApplicationCall
import io.ktor.server.plugins.ratelimit.rateLimit
import io.ktor.server.response.header
import io.ktor.server.response.respond
import io.ktor.server.response.respondBytesWriter
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import io.ktor.utils.io.writeStringUtf8
import kotlinx.coroutines.withTimeoutOrNull
import java.io.IOException
import kotlin.time.Duration.Companion.minutes

/**
 * Power and temperature history. `from` and `to` are epoch milliseconds. It shows when someone is home, so all of it is
 * refused in Lockdown, although these are reads.
 */
fun Route.historyRoutes(history: HistoryService, lockdown: LockdownService) {
    rateLimit(RateLimits.READ) {
        get("/history") {
            if (lockdown.isOn()) throw Errors.lockdown()
            val range = call.historyRange()
            history.limited { call.respond(history.series(range)) }
        }
        get("/history/summary") {
            if (lockdown.isOn()) throw Errors.lockdown()
            val range = call.historyRange()
            history.limited { call.respond(history.summary(range)) }
        }
        get("/history.csv") {
            if (lockdown.isOn()) throw Errors.lockdown()
            val range = call.historyRange()
            history.limitedExport {
                call.response.header(
                    HttpHeaders.ContentDisposition,
                    ContentDisposition.Attachment.withParameter(ContentDisposition.Parameters.FileName, "athena-history.csv").toString(),
                )
                call.respondBytesWriter(ContentType.Text.CSV.withCharset(Charsets.UTF_8)) {
                    val finished = withTimeoutOrNull(EXPORT_TIMEOUT) {
                        history.csv(range).collect { piece ->
                            if (lockdown.isOn()) throw IOException("Lockdown was turned on during an export")
                            writeStringUtf8(piece)
                            flush()
                        }
                        true
                    }
                    // Breaking the connection makes the browser say the download failed, instead of keeping half a file.
                    if (finished == null) throw IOException("A history export took too long")
                }
            }
        }
    }
}

private val EXPORT_TIMEOUT = 2.minutes

private fun ApplicationCall.historyRange(): HistoryRange {
    fun time(name: String): Long = request.queryParameters[name]?.takeIf { it.length <= 16 }?.toLongOrNull()
        ?: throw Errors.badRequest("from and to must be times in milliseconds.")
    return HistoryRange.of(time("from"), time("to"))
}
