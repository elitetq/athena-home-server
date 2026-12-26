package com.athena.server

import com.athena.server.config.AppConfig
import com.athena.server.config.ConfigException
import com.athena.server.config.ConfigLoader
import com.athena.server.config.Listener
import com.athena.server.plugins.AUTH_SESSION
import com.athena.server.plugins.ClientContextResolver
import com.athena.server.plugins.CsrfProtection
import com.athena.server.plugins.SecurityHeadersConfig
import com.athena.server.plugins.configureAuthentication
import com.athena.server.plugins.configureBodyLimit
import com.athena.server.plugins.configureErrors
import com.athena.server.plugins.configureMonitoring
import com.athena.server.plugins.configureOriginCheck
import com.athena.server.plugins.configureRateLimits
import com.athena.server.plugins.configureRequestContext
import com.athena.server.plugins.configureSecurityHeaders
import com.athena.server.plugins.configureSerialization
import com.athena.server.plugins.configureUninterruptedChanges
import com.athena.server.repository.Database
import com.athena.server.repository.StorageException
import com.athena.server.routes.AccountRouteDeps
import com.athena.server.routes.AuthRouteDeps
import com.athena.server.routes.FrontendAssets
import com.athena.server.routes.SecurityRouteDeps
import com.athena.server.routes.StateRouteDeps
import com.athena.server.routes.accountRoutes
import com.athena.server.routes.alertRoutes
import com.athena.server.routes.auditRoutes
import com.athena.server.routes.authPublicRoutes
import com.athena.server.routes.authSessionRoutes
import com.athena.server.routes.connectorRoutes
import com.athena.server.routes.frontendRoutes
import com.athena.server.routes.healthRoutes
import com.athena.server.routes.historyRoutes
import com.athena.server.routes.killSwitchRoutes
import com.athena.server.routes.metricsRoutes
import com.athena.server.routes.networkRoutes
import com.athena.server.routes.pcRoutes
import com.athena.server.routes.remoteRoutes
import com.athena.server.routes.sdRoutes
import com.athena.server.routes.securityRoutes
import com.athena.server.routes.serviceRoutes
import com.athena.server.routes.sessionRoutes
import com.athena.server.routes.settingsRoutes
import com.athena.server.routes.stateRoutes
import com.athena.server.routes.systemRoutes
import com.athena.server.routes.vaultRoutes
import com.athena.server.services.CfAccessVerifier
import io.ktor.server.application.Application
import io.ktor.server.application.ApplicationStopped
import io.ktor.server.auth.authenticate
import io.ktor.server.engine.EngineConnectorBuilder
import io.ktor.server.engine.applicationEnvironment
import io.ktor.server.engine.embeddedServer
import io.ktor.server.netty.Netty
import io.ktor.server.routing.Route
import io.ktor.server.routing.route
import io.ktor.server.routing.routing
import kotlinx.coroutines.runBlocking
import org.slf4j.LoggerFactory
import java.net.URI
import java.time.Clock
import kotlin.system.exitProcess

/** `EX_CONFIG`: something the owner has to fix. The systemd unit doesn't restart Athena after it. */
private const val EXIT_SETUP = 78

fun main() {
    val app = try {
        val config = ConfigLoader.fromEnvironment()
        val db = Database.open(config.databasePath, create = config.dev)
        AppComponents(Core(config, db, Clock.systemUTC())).also { runBlocking { it.prepare() } }
    } catch (e: ConfigException) {
        stopBefore(e)
    } catch (e: StorageException) {
        stopBefore(e)
    }
    serve(app)
}

private fun stopBefore(problem: Exception): Nothing {
    System.err.println(problem.message)
    exitProcess(EXIT_SETUP)
}

/** Opens both listeners and blocks until the process is told to stop. */
private fun serve(app: AppComponents) {
    val log = LoggerFactory.getLogger("com.athena.server.Application")
    val listeners = app.core.config.listeners
    val server = embeddedServer(
        Netty,
        applicationEnvironment { this.log = log },
        configure = {
            listOfNotNull(listeners.tunnel, listeners.private).forEach { connectors.add(it.connector()) }
            shutdownGracePeriod = 1_000
            shutdownTimeout = 5_000
            // Longer than cloudflared and Tailscale keep an unused connection (90 s), so it only ever ends one that hangs.
            requestReadTimeoutSeconds = 180
        },
    ) { athena(app) }
    // Ktor's own shutdown hook stops the listeners first and raises this last, so nothing comes in while Athena closes.
    app.core.config.warnings.forEach(log::warn)
    server.monitor.subscribe(ApplicationStopped) { runBlocking { app.stop() } }
    server.start(wait = false)
    app.start()
    log.info("Athena is up")
    Thread.currentThread().join()
}

private fun Listener.connector() = EngineConnectorBuilder().also {
    it.host = host
    it.port = port
}

/** The whole HTTP side: the checks every request goes through, in order, and the routes behind them. */
fun Application.athena(
    app: AppComponents,
    resolver: ClientContextResolver = ClientContextResolver(
        app.core.config, app.core.config.cfAccess?.let { CfAccessVerifier(it) }, tunnelOpen = { !app.core.killSwitchFlag.engaged }, app.core.clock,
    ),
) {
    val core = app.core
    val config = core.config
    val frontend = config.frontendDir?.let(FrontendAssets::load)

    configureMonitoring()
    configureSecurityHeaders(SecurityHeadersConfig(frontend?.scriptHashes.orEmpty(), frameSources(config), hsts = !config.dev))
    configureSerialization()
    configureErrors()
    configureRequestContext(resolver)
    configureUninterruptedChanges()
    configureBodyLimit()
    configureOriginCheck(config.network.allowedOrigins)
    configureRateLimits()
    configureAuthentication(core.sessions)

    routing {
        healthRoutes(core.db)
        metricsRoutes(app.exporter, config.metricsToken)
        route("/api") {
            val auth = authDeps(app)
            authPublicRoutes(auth)
            authenticate(AUTH_SESSION) {
                install(CsrfProtection)
                authSessionRoutes(auth)
                signedInRoutes(app)
            }
        }
        if (frontend != null) frontendRoutes(frontend, core.sessions)
    }
}

private fun Route.signedInRoutes(app: AppComponents) {
    val core = app.core
    val config = core.config
    val lockdown = core.lockdown
    val audit = core.audit

    stateRoutes(
        StateRouteDeps(
            core.clock, lockdown, core.killSwitch, app.siteSettings, app.pc, config.pc?.displayAddress, app.pihole, app.pi,
            config.system.networkWatts, app.sd, app.services, core.alerts, app.connectors, app.remote, config.remote.enabled,
            config.mailAccounts, app.history,
        ),
    )
    sessionRoutes(core.sessions, lockdown, audit)
    accountRoutes(
        AccountRouteDeps(
            core.clock, core.users, core.sessions, core.hasher, core.masterKey, core.totp, core.recovery, core.passkeys,
            core.master, lockdown, audit, core.notifier, config.auth.mfaPolicy, core.limits,
        ),
    )
    killSwitchRoutes(core.killSwitch, lockdown, core.master, core.clock)
    vaultRoutes(app.vault, lockdown, core.clock)
    securityRoutes(SecurityRouteDeps(core.clock, config, core.crypto, app.auditReader, core.backups, lockdown, core.users))
    auditRoutes(app.auditReader, lockdown)
    settingsRoutes(app.siteSettings, lockdown, audit)

    pcRoutes(app.pc, config.pc?.displayAddress, lockdown, audit, core.notifier, core.clock)
    remoteRoutes(app.remote, lockdown, core.clock)
    networkRoutes(app.pihole, lockdown, audit)
    serviceRoutes(app.services, lockdown, audit)
    systemRoutes(app.pi, config.system.networkWatts, lockdown)
    sdRoutes(app.sd, lockdown, audit)
    connectorRoutes(app.connectors, lockdown)

    alertRoutes(core.alerts, lockdown, audit)
    historyRoutes(app.history, lockdown)
}

private fun authDeps(app: AppComponents): AuthRouteDeps {
    val core = app.core
    return AuthRouteDeps(
        app.login, app.stepUp, core.sessions, core.users, core.passkeys, core.recovery, core.master, core.lockdown,
        core.killSwitchFlag, core.settings, core.audit, core.config.remote.enabled,
    )
}

/** The page may only frame the stream, and only while remote desktop is on. */
private fun frameSources(config: AppConfig): Set<String> =
    setOfNotNull(config.remote.streamUrl?.takeIf { config.remote.enabled }?.let(::originOf))

private fun originOf(uri: URI): String = "${uri.scheme}://${uri.host}" + if (uri.port == -1) "" else ":${uri.port}"
