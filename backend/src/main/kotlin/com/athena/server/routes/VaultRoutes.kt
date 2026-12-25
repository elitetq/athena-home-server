package com.athena.server.routes

import com.athena.server.models.OkResponse
import com.athena.server.plugins.Errors
import com.athena.server.plugins.RateLimits
import com.athena.server.plugins.actor
import com.athena.server.plugins.requireElevated
import com.athena.server.plugins.user
import com.athena.server.services.LockdownService
import com.athena.server.vault.VaultService
import io.ktor.server.application.ApplicationCall
import io.ktor.server.plugins.ratelimit.rateLimit
import io.ktor.server.request.receive
import io.ktor.server.response.respond
import io.ktor.server.routing.Route
import io.ktor.server.routing.delete
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.put
import io.ktor.server.routing.route
import kotlinx.serialization.Serializable
import java.time.Clock

/** [title] is null for an item that can't be decrypted any more. */
@Serializable
data class VaultTitleItem(val id: Long, val title: String?, val createdAt: Long, val updatedAt: Long)

@Serializable
data class VaultList(val items: List<VaultTitleItem>)

@Serializable
data class VaultItemResponse(val id: Long, val title: String, val body: String, val createdAt: Long, val updatedAt: Long)

@Serializable
data class VaultWrite(val title: String, val body: String)

/**
 * The vault (DESIGN.md §6). Reads are as sensitive as writes here, so every route needs a fresh second factor, is
 * refused in Lockdown and counts against the action limit, which also slows down copying the whole vault.
 */
fun Route.vaultRoutes(vault: VaultService, lockdown: LockdownService, clock: Clock) {
    // Not lockdownGuarded: that lets reads through, and there is nothing to redact a vault item to.
    suspend fun ApplicationCall.requireVaultAccess() {
        if (lockdown.isOn()) throw Errors.lockdown()
        requireElevated(clock)
    }

    rateLimit(RateLimits.ACTION) {
        route("/vault") {
            get {
                call.requireVaultAccess()
                val items = vault.list(call.user.userId, call.actor())
                call.respond(VaultList(items.map { VaultTitleItem(it.id, it.title, it.createdAt, it.updatedAt) }))
            }
            get("/{id}") {
                call.requireVaultAccess()
                val item = vault.get(call.user.userId, call.itemId(), call.actor())
                call.respond(VaultItemResponse(item.id, item.title, item.body, item.createdAt, item.updatedAt))
            }
            post {
                call.requireVaultAccess()
                val body = call.receive<VaultWrite>()
                val item = vault.create(call.user.userId, body.title, body.body, call.actor())
                call.respond(VaultTitleItem(item.id, item.title, item.createdAt, item.updatedAt))
            }
            put("/{id}") {
                call.requireVaultAccess()
                val body = call.receive<VaultWrite>()
                vault.replace(call.user.userId, call.itemId(), body.title, body.body, call.actor())
                call.respond(OkResponse())
            }
            delete("/{id}") {
                call.requireVaultAccess()
                vault.delete(call.user.userId, call.itemId(), call.actor())
                call.respond(OkResponse())
            }
        }
    }
}

private fun ApplicationCall.itemId(): Long = parameters["id"]?.toLongOrNull() ?: throw Errors.notFound()
