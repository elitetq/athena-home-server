package com.athena.server.routes

import com.athena.server.crypto.Hashes
import com.athena.server.plugins.RateLimits
import com.athena.server.plugins.SESSION_COOKIE
import com.athena.server.plugins.SessionAuthenticator
import com.athena.server.plugins.client
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.server.http.content.LocalPathContent
import io.ktor.server.application.ApplicationCall
import io.ktor.server.plugins.ratelimit.rateLimit
import io.ktor.server.response.header
import io.ktor.server.response.respond
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import org.slf4j.LoggerFactory
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.util.Base64
import kotlin.io.path.extension
import kotlin.io.path.isRegularFile
import kotlin.io.path.readText

/**
 * The dashboard's files, served by Athena itself so the same headers (CSP, nosniff, framing) cover them.
 *
 * At start-up every `.html` file is read once and the SHA-256 of each inline `<script>` is taken for the CSP, so the
 * page's own scripts run and nothing else inline can. Only known file types are served, from inside [root] only,
 * never through a symlink that leaves it, and never a dot-file.
 *
 * Files the dashboard only needs after sign-in ([PRIVATE_PATHS], anything under `app/`) answer 404 without a live
 * session, the same as a file that doesn't exist.
 */
class FrontendAssets private constructor(
    private val root: Path,
    val scriptHashes: Set<String>,
) {
    /** The served file for a request path, or null. Never leaves [root]. */
    fun resolve(requestPath: String): Path? {
        val rel = requestPath.removePrefix("/").ifEmpty { "index.html" }
        if (rel.length > 256) return null
        val segments = rel.split('/')
        if (segments.any { it.isEmpty() || it.startsWith(".") || it.contains('\\') || it.contains('\u0000') || it.contains(':') }) return null
        // Some names can't be a path at all, for example letters the system's encoding doesn't have.
        val candidate = runCatching { root.resolve(rel).normalize() }.getOrNull() ?: return null
        if (!candidate.startsWith(root)) return null
        if (!candidate.isRegularFile(LinkOption.NOFOLLOW_LINKS)) return null
        if (candidate.extension.lowercase() !in TYPES) return null
        // A symlinked folder on the way could still point outside the root.
        val real = runCatching { candidate.toRealPath() }.getOrNull() ?: return null
        if (!real.startsWith(root)) return null
        return real
    }

    fun isPrivate(requestPath: String): Boolean {
        val rel = requestPath.removePrefix("/").lowercase()
        return rel in PRIVATE_PATHS || rel.startsWith("app/")
    }

    /** Checks the resolved canonical file path against [PRIVATE_PATHS] and `app/`. */
    fun isPrivateFile(file: Path): Boolean {
        val rel = root.relativize(file).toString().replace('\\', '/').lowercase()
        return rel in PRIVATE_PATHS || rel.startsWith("app/")
    }

    companion object {
        private val log = LoggerFactory.getLogger(FrontendAssets::class.java)

        /** Files with data the page loads after sign-in. Add new ones here or put them under `app/`. */
        val PRIVATE_PATHS = setOf("assets/pi5-model.json")

        val TYPES: Map<String, ContentType> = mapOf(
            "html" to ContentType.Text.Html.withParameter("charset", "utf-8"),
            "js" to ContentType.Application.JavaScript.withParameter("charset", "utf-8"),
            "css" to ContentType.Text.CSS.withParameter("charset", "utf-8"),
            "json" to ContentType.Application.Json,
            "png" to ContentType.Image.PNG,
            "jpg" to ContentType.Image.JPEG,
            "webp" to ContentType("image", "webp"),
            "svg" to ContentType.Image.SVG,
            "ico" to ContentType("image", "x-icon"),
            "woff2" to ContentType("font", "woff2"),
            "webmanifest" to ContentType("application", "manifest+json"),
            "txt" to ContentType.Text.Plain.withParameter("charset", "utf-8"),
        )

        private val INLINE_SCRIPT = Regex("""<script(?![^>]*\bsrc\s*=)[^>]*>([\s\S]*?)</script>""", RegexOption.IGNORE_CASE)

        /** Hashes (base64 SHA-256, the CSP form) of the inline scripts in [html]. */
        fun inlineScriptHashes(html: String): Set<String> =
            INLINE_SCRIPT.findAll(html).map { m ->
                Base64.getEncoder().encodeToString(Hashes.sha256(m.groupValues[1].toByteArray(Charsets.UTF_8)))
            }.toSet()

        fun load(dir: Path): FrontendAssets {
            val root = dir.toRealPath()
            val hashes = Files.walk(root).use { paths ->
                paths.filter { it.isRegularFile(LinkOption.NOFOLLOW_LINKS) && it.extension.lowercase() == "html" }
                    .toList()
                    .flatMap { inlineScriptHashes(it.readText()) }
                    .toSet()
            }
            log.info("Serving the dashboard from {} ({} inline scripts allowed by hash)", root, hashes.size)
            return FrontendAssets(root, hashes)
        }
    }
}

fun Route.frontendRoutes(assets: FrontendAssets, sessions: SessionAuthenticator) {
    rateLimit(RateLimits.STATIC) {
        get("/{path...}") {
            val path = call.parameters.getAll("path").orEmpty().joinToString("/")
            if (path.startsWith("api/") || path == "api") {
                call.respond(HttpStatusCode.NotFound)
                return@get
            }
            val file = assets.resolve(path)
            if (file == null) {
                call.respond(HttpStatusCode.NotFound)
                return@get
            }
            val private = assets.isPrivateFile(file)
            if (private && !call.hasLiveSession(sessions)) {
                // The same answer as a missing file, so the list of private files isn't visible either.
                call.respond(HttpStatusCode.NotFound)
                return@get
            }
            val type = FrontendAssets.TYPES.getValue(file.extension.lowercase())
            // Never cache HTML or post-auth files on disk (protects shared/school/work browsers after sign-out).
            val cache = when {
                private || type.match(ContentType.Text.Html) -> "no-store"
                else -> "public, max-age=3600"
            }
            call.response.header(HttpHeaders.CacheControl, cache)
            call.respond(LocalPathContent(file, type))
        }
    }
}

private suspend fun ApplicationCall.hasLiveSession(sessions: SessionAuthenticator): Boolean {
    val token = request.cookies[SESSION_COOKIE]?.takeIf { it.length in 40..64 } ?: return false
    return sessions.authenticate(token, client, interactive = false) != null
}
