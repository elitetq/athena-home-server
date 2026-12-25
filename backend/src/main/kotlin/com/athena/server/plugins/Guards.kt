package com.athena.server.plugins

import com.athena.server.models.Ingress
import com.athena.server.services.LockdownService
import io.ktor.server.application.ApplicationCall
import io.ktor.server.routing.Route
import io.ktor.server.routing.RouteSelector
import io.ktor.server.routing.RouteSelectorEvaluation
import io.ktor.server.routing.RoutingResolveContext

/** A class, not an object: Ktor gives two groups with equal selectors the same child route, and it can't take the guard twice. */
private class LockdownGuardSelector : RouteSelector() {
    override suspend fun evaluate(context: RoutingResolveContext, segmentIndex: Int): RouteSelectorEvaluation =
        RouteSelectorEvaluation.Transparent

    override fun toString(): String = "(lockdown guard)"
}

/**
 * Groups action routes that Lockdown blocks: every unsafe request inside [build] gets `423 lockdown` while it is on.
 * Use inside `authenticate(AUTH_SESSION)`. Reads (GET) still work, and are redacted by the state service.
 */
fun Route.lockdownGuarded(lockdown: LockdownService, build: Route.() -> Unit): Route {
    val child = createChild(LockdownGuardSelector())
    child.install(LockdownGuard) { this.lockdown = lockdown }
    child.build()
    return child
}

/** Throws unless the request came in on the private listener (Tailscale or the Pi itself). */
fun ApplicationCall.requirePrivateIngress() {
    if (client.ingress != Ingress.PRIVATE) throw Errors.privateOnly()
}
