package com.athena.server.plugins

import io.ktor.server.application.Application
import io.ktor.server.application.createApplicationPlugin
import io.ktor.server.application.install

/**
 * Headers on every response. The page's inline scripts are allowed by their SHA-256 hash (computed when the
 * front end is loaded), so `'unsafe-inline'` is never needed for scripts.
 */
data class SecurityHeadersConfig(
    val scriptHashes: Set<String>,
    /** Origins the page may frame (the remote desktop stream, only when that feature is on). */
    val frameSources: Set<String>,
    val hsts: Boolean,
)

fun buildCsp(config: SecurityHeadersConfig): String {
    val scripts = (listOf("'self'") + config.scriptHashes.sorted().map { "'sha256-$it'" }).joinToString(" ")
    val frames = if (config.frameSources.isEmpty()) "'none'" else config.frameSources.sorted().joinToString(" ")
    return listOf(
        "default-src 'none'",
        "script-src $scripts",
        // Inline style attributes are used by the page's renderer. CSS can't run script, so this stays.
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
        "font-src https://fonts.gstatic.com",
        "img-src 'self' data:",
        "connect-src 'self'",
        "manifest-src 'self'",
        "frame-src $frames",
        "frame-ancestors 'none'",
        "base-uri 'none'",
        "form-action 'self'",
        "object-src 'none'",
    ).joinToString("; ")
}

fun Application.configureSecurityHeaders(config: SecurityHeadersConfig) {
    val csp = buildCsp(config)
    install(
        createApplicationPlugin("SecurityHeaders") {
            onCall { call ->
                val h = call.response.headers
                h.append("Content-Security-Policy", csp, safeOnly = false)
                h.append("X-Content-Type-Options", "nosniff", safeOnly = false)
                h.append("X-Frame-Options", "DENY", safeOnly = false)
                h.append("Referrer-Policy", "no-referrer", safeOnly = false)
                h.append("Cross-Origin-Opener-Policy", "same-origin", safeOnly = false)
                h.append("Cross-Origin-Resource-Policy", "same-origin", safeOnly = false)
                h.append(
                    "Permissions-Policy",
                    "camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), bluetooth=(), " +
                        "publickey-credentials-get=(self), publickey-credentials-create=(self)",
                    safeOnly = false,
                )
                if (config.hsts) h.append("Strict-Transport-Security", "max-age=31536000; includeSubDomains", safeOnly = false)
            }
            onCallRespond { call, _ ->
                // Everything but the dashboard's own files, which say how long they may be kept.
                val h = call.response.headers
                if (h["Cache-Control"] == null) h.append("Cache-Control", "no-store", safeOnly = false)
            }
        },
    )
}
