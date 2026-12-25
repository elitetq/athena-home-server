package com.athena.server.vault

import com.athena.server.crypto.SecretBox
import com.athena.server.crypto.SecretBoxException
import com.athena.server.models.Actor
import com.athena.server.plugins.ApiException
import com.athena.server.plugins.Errors
import com.athena.server.repository.Database
import com.athena.server.repository.insert
import com.athena.server.repository.query
import com.athena.server.repository.queryOne
import com.athena.server.repository.update
import com.athena.server.services.AuditLog
import com.athena.server.services.AuditType
import com.athena.server.services.LockdownService
import com.athena.server.services.VaultKeyHolder
import io.ktor.http.HttpStatusCode
import org.slf4j.LoggerFactory
import java.time.Clock

/** [title] is null when the stored item can't be decrypted (damaged or tampered with). */
class VaultTitle(val id: Long, val title: String?, val createdAt: Long, val updatedAt: Long)

class VaultItem(val id: Long, val title: String, val body: String, val createdAt: Long, val updatedAt: Long)

/**
 * The owner's sensitive notes (DESIGN.md §6). Title and body are encrypted with the vault key, which is in memory
 * only while Lockdown is off, so without it every call answers `423 vault_locked`.
 *
 * Each ciphertext is bound to its row, its user and its field, so an item can't be moved to another account and a
 * body can't be passed off as a title by someone who can write to the database. Every query is scoped to the user.
 * The audit log gets item ids only, never a title or a length.
 */
class VaultService(
    private val db: Database,
    private val clock: Clock,
    private val keys: VaultKeyHolder,
    private val audit: AuditLog,
    lockdown: LockdownService,
) {
    private val log = LoggerFactory.getLogger(VaultService::class.java)

    private class Row(val id: Long, val title: ByteArray, val body: ByteArray?, val createdAt: Long, val updatedAt: Long)

    init {
        lockdown.onLock { keys.wipeAll() }
    }

    suspend fun list(userId: Long, actor: Actor): List<VaultTitle> {
        val box = open(userId)
        val rows = db.read { c ->
            c.query("SELECT id, title_enc, created_at, updated_at FROM vault_items WHERE user_id = ? ORDER BY updated_at DESC, id DESC LIMIT $MAX_ITEMS", userId) {
                Row(it.getLong("id"), it.getBytes("title_enc"), null, it.getLong("created_at"), it.getLong("updated_at"))
            }
        }
        // One damaged item must not hide the others.
        val titles = rows.map { VaultTitle(it.id, decrypt(box, it.title, aad(userId, it.id, TITLE)), it.createdAt, it.updatedAt) }
        audit.record(AuditType.VAULT_ITEM_READ, actor, mapOf("item" to "titles"))
        return titles
    }

    suspend fun get(userId: Long, id: Long, actor: Actor): VaultItem {
        val box = open(userId)
        val row = db.read { c ->
            c.queryOne("SELECT id, title_enc, body_enc, created_at, updated_at FROM vault_items WHERE id = ? AND user_id = ?", id, userId) {
                Row(it.getLong("id"), it.getBytes("title_enc"), it.getBytes("body_enc"), it.getLong("created_at"), it.getLong("updated_at"))
            }
        } ?: throw Errors.notFound()
        val title = decrypt(box, row.title, aad(userId, id, TITLE)) ?: throw damaged()
        val body = decrypt(box, row.body!!, aad(userId, id, BODY)) ?: throw damaged()
        // Before the answer: what was read is always on record, even if the client never gets it.
        audit.record(AuditType.VAULT_ITEM_READ, actor, mapOf("item" to "$id"))
        return VaultItem(id, title, body, row.createdAt, row.updatedAt)
    }

    suspend fun create(userId: Long, title: String, body: String, actor: Actor): VaultTitle {
        val cleanTitle = checkTitle(title)
        checkBody(body)
        val box = open(userId)
        val now = clock.millis()
        val id = db.tx { c ->
            val count = c.queryOne("SELECT count(*) AS n FROM vault_items WHERE user_id = ?", userId) { it.getInt("n") } ?: 0
            if (count >= MAX_ITEMS) throw Errors.conflict("The vault is full ($MAX_ITEMS items). Delete one first.", "vault_full")
            // The ciphertext is bound to the row id, so the row has to exist first. Nobody sees it half-made: it is one transaction.
            val id = c.insert(
                "INSERT INTO vault_items(user_id, title_enc, body_enc, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
                userId, ByteArray(0), ByteArray(0), now, now,
            )
            c.update(
                "UPDATE vault_items SET title_enc = ?, body_enc = ? WHERE id = ?",
                encrypt(box, cleanTitle, aad(userId, id, TITLE)), encrypt(box, body, aad(userId, id, BODY)), id,
            )
            id
        }
        audit.record(AuditType.VAULT_ITEM_CREATED, actor, mapOf("item" to "$id"))
        return VaultTitle(id, cleanTitle, now, now)
    }

    /** Replaces title and body. 404 if the item isn't [userId]'s, the same as if it didn't exist. */
    suspend fun replace(userId: Long, id: Long, title: String, body: String, actor: Actor) {
        val cleanTitle = checkTitle(title)
        checkBody(body)
        val box = open(userId)
        val titleEnc = encrypt(box, cleanTitle, aad(userId, id, TITLE))
        val bodyEnc = encrypt(box, body, aad(userId, id, BODY))
        val changed = db.read { c ->
            c.update(
                "UPDATE vault_items SET title_enc = ?, body_enc = ?, updated_at = ? WHERE id = ? AND user_id = ?",
                titleEnc, bodyEnc, clock.millis(), id, userId,
            )
        }
        if (changed != 1) throw Errors.notFound()
        audit.record(AuditType.VAULT_ITEM_CHANGED, actor, mapOf("item" to "$id"))
    }

    suspend fun delete(userId: Long, id: Long, actor: Actor) {
        // Deleting needs no key, but a locked vault answers the same to everything.
        if (!keys.isUnlocked(userId)) throw Errors.vaultLocked()
        val gone = db.read { c -> c.update("DELETE FROM vault_items WHERE id = ? AND user_id = ?", id, userId) }
        if (gone != 1) throw Errors.notFound()
        audit.record(AuditType.VAULT_ITEM_DELETED, actor, mapOf("item" to "$id"))
    }

    /** The cipher for [userId]'s vault. The copy of the key made for it is wiped at once. */
    private fun open(userId: Long): SecretBox {
        val key = keys.get(userId) ?: throw Errors.vaultLocked()
        try {
            return SecretBox(key)
        } finally {
            key.fill(0)
        }
    }

    private fun encrypt(box: SecretBox, text: String, aad: String): ByteArray {
        val plain = text.toByteArray(Charsets.UTF_8)
        try {
            return box.seal(plain, aad)
        } finally {
            plain.fill(0)
        }
    }

    private fun decrypt(box: SecretBox, sealed: ByteArray, aad: String): String? {
        val plain = try {
            box.open(sealed, aad)
        } catch (e: SecretBoxException) {
            log.error("A vault item could not be decrypted ({})", aad)
            return null
        }
        try {
            return String(plain, Charsets.UTF_8)
        } finally {
            plain.fill(0)
        }
    }

    private fun aad(userId: Long, id: Long, field: String) = "athena/vault/v1/user:$userId/item:$id/$field"

    private fun damaged() = ApiException(
        HttpStatusCode.InternalServerError, "vault_item_damaged", "This item can't be decrypted. Restore it from a backup.",
    )

    private fun checkTitle(raw: String): String {
        val title = raw.filter { it >= ' ' && it != '\u007f' }.trim()
        if (title.isEmpty() || title.length > MAX_TITLE) throw Errors.badRequest("Use a title of 1 to $MAX_TITLE characters.")
        return title
    }

    private fun checkBody(body: String) {
        if (body.length > MAX_BODY) throw Errors.badRequest("Use at most $MAX_BODY characters.")
    }

    companion object {
        const val MAX_ITEMS = 500
        const val MAX_TITLE = 200

        /** The 16 KiB limit on request bodies is the real ceiling. This leaves room for the title and JSON escapes. */
        const val MAX_BODY = 12_000
        private const val TITLE = "title"
        private const val BODY = "body"
    }
}
