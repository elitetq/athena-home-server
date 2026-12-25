package com.athena.server.vault

import com.athena.server.crypto.Rand
import com.athena.server.models.Actor
import com.athena.server.models.Ingress
import com.athena.server.plugins.ApiException
import com.athena.server.repository.Database
import com.athena.server.repository.SettingsRepository
import com.athena.server.repository.insert
import com.athena.server.repository.query
import com.athena.server.repository.queryOne
import com.athena.server.repository.update
import com.athena.server.services.AuditType
import com.athena.server.services.LockdownService
import com.athena.server.services.VaultKeyHolder
import com.athena.server.testing.MutableClock
import com.athena.server.testing.RecordingAudit
import com.athena.server.testing.RecordingNotifier
import kotlinx.coroutines.runBlocking
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.minutes

class VaultServiceTest {
    private val clock = MutableClock()
    private val db = Database.inMemory()
    private val audit = RecordingAudit()
    private val keys = VaultKeyHolder()
    private val lockdown = LockdownService(SettingsRepository(db, clock), audit, RecordingNotifier())
    private val vault = VaultService(db, clock, keys, audit, lockdown)
    private val key = Rand.bytes(32)

    init {
        runBlocking {
            db.tx { c ->
                for (id in listOf(OWNER, OTHER)) {
                    c.insert(
                        "INSERT INTO users(id, username, display_name, password_hash, master_wrap, webauthn_handle, created_at, password_changed_at) " +
                            "VALUES (?, ?, 'x', '', '', ?, 0, 0)", id, "user$id", ByteArray(32) { id.toByte() },
                    )
                }
            }
        }
        keys.put(OWNER, key)
        keys.put(OTHER, Rand.bytes(32))
    }

    @AfterTest
    fun close() = db.close()

    private suspend fun code(block: suspend () -> Unit) = assertFailsWith<ApiException> { block() }.code

    @Test
    fun `items come back as they were written and newest first`(): Unit = runBlocking {
        val first = vault.create(OWNER, "  Router\u0000 login ", "admin / hunter2 \uD83D\uDD11", ACTOR)
        clock.advance(1.minutes)
        val second = vault.create(OWNER, "Safe", "12-34-56", ACTOR)
        assertEquals("Router login", first.title)
        assertEquals("admin / hunter2 \uD83D\uDD11", vault.get(OWNER, first.id, ACTOR).body)
        assertEquals(listOf(second.id, first.id), vault.list(OWNER, ACTOR).map { it.id })

        clock.advance(1.minutes)
        vault.replace(OWNER, first.id, "Router", "new", ACTOR)
        val changed = vault.get(OWNER, first.id, ACTOR)
        assertEquals("Router" to "new", changed.title to changed.body)
        assertTrue(changed.updatedAt > changed.createdAt)
        vault.delete(OWNER, first.id, ACTOR)
        assertEquals("not_found", code { vault.get(OWNER, first.id, ACTOR) })
    }

    @Test
    fun `nothing readable reaches the database or the audit log`(): Unit = runBlocking {
        val item = vault.create(OWNER, "Bank of Examples", "PIN 4929", ACTOR)
        vault.get(OWNER, item.id, ACTOR)
        vault.replace(OWNER, item.id, "Bank of Examples", "PIN 4930", ACTOR)
        vault.list(OWNER, ACTOR)
        vault.delete(OWNER, item.id, ACTOR)
        assertEquals(
            listOf(AuditType.VAULT_ITEM_CREATED, AuditType.VAULT_ITEM_READ, AuditType.VAULT_ITEM_CHANGED, AuditType.VAULT_ITEM_READ, AuditType.VAULT_ITEM_DELETED),
            audit.types(),
        )
        assertFalse(audit.entries.any { e -> e.detail.values.any { "Bank" in it || "PIN" in it } })

        val again = vault.create(OWNER, "Bank of Examples", "PIN 4929", ACTOR)
        val raw = db.read { c -> c.queryOne("SELECT title_enc, body_enc FROM vault_items WHERE id = ?", again.id) { it.getBytes(1) + it.getBytes(2) } }!!
        val text = String(raw, Charsets.ISO_8859_1)
        assertFalse("Bank" in text || "4929" in text)
    }

    @Test
    fun `another user's item doesn't exist for you`(): Unit = runBlocking {
        val theirs = vault.create(OTHER, "Theirs", "secret", ACTOR)
        assertEquals("not_found", code { vault.get(OWNER, theirs.id, ACTOR) })
        assertEquals("not_found", code { vault.replace(OWNER, theirs.id, "Mine now", "x", ACTOR) })
        assertEquals("not_found", code { vault.delete(OWNER, theirs.id, ACTOR) })
        assertEquals(emptyList(), vault.list(OWNER, ACTOR))
        assertEquals("secret", vault.get(OTHER, theirs.id, ACTOR).body)
    }

    @Test
    fun `ciphertexts can't be moved to another row, field or user`(): Unit = runBlocking {
        keys.put(OTHER, key) // Even with the same key, the binding has to hold.
        val a = vault.create(OWNER, "A", "body A", ACTOR)
        val b = vault.create(OWNER, "B", "body B", ACTOR)
        val c1 = vault.create(OTHER, "C", "body C", ACTOR)

        db.read { c -> c.update("UPDATE vault_items SET body_enc = (SELECT body_enc FROM vault_items WHERE id = ?) WHERE id = ?", a.id, b.id) }
        assertEquals("vault_item_damaged", code { vault.get(OWNER, b.id, ACTOR) })

        db.read { c -> c.update("UPDATE vault_items SET title_enc = body_enc WHERE id = ?", a.id) }
        val titles = vault.list(OWNER, ACTOR).associate { it.id to it.title }
        assertNull(titles.getValue(a.id), "a body must not show up as a title")
        assertEquals("B", titles.getValue(b.id), "one damaged item doesn't hide the others")

        db.read { c -> c.update("UPDATE vault_items SET user_id = ? WHERE id = ?", OWNER, c1.id) }
        assertEquals("vault_item_damaged", code { vault.get(OWNER, c1.id, ACTOR) })
    }

    @Test
    fun `without the key every call says the vault is locked and Lockdown takes the key away`(): Unit = runBlocking {
        val item = vault.create(OWNER, "A", "a", ACTOR)
        lockdown.turnOn(ACTOR, "test")
        assertFalse(keys.isUnlocked(OWNER))
        assertEquals("vault_locked", code { vault.list(OWNER, ACTOR) })
        assertEquals("vault_locked", code { vault.get(OWNER, item.id, ACTOR) })
        assertEquals("vault_locked", code { vault.create(OWNER, "B", "b", ACTOR) })
        assertEquals("vault_locked", code { vault.replace(OWNER, item.id, "B", "b", ACTOR) })
        assertEquals("vault_locked", code { vault.delete(OWNER, item.id, ACTOR) })
        assertEquals(1, db.read { c -> c.query("SELECT id FROM vault_items") { it.getLong(1) } }.size)
    }

    @Test
    fun `sizes and the number of items are limited`(): Unit = runBlocking {
        assertEquals("bad_request", code { vault.create(OWNER, " \u0007 ", "x", ACTOR) })
        assertEquals("bad_request", code { vault.create(OWNER, "t".repeat(VaultService.MAX_TITLE + 1), "x", ACTOR) })
        assertEquals("bad_request", code { vault.create(OWNER, "t", "x".repeat(VaultService.MAX_BODY + 1), ACTOR) })
        db.tx { c ->
            repeat(VaultService.MAX_ITEMS) {
                c.insert("INSERT INTO vault_items(user_id, title_enc, body_enc, created_at, updated_at) VALUES (?, ?, ?, 0, 0)", OWNER, ByteArray(1), ByteArray(1))
            }
        }
        assertEquals("vault_full", code { vault.create(OWNER, "one more", "x", ACTOR) })
        vault.create(OTHER, "their own limit", "x", ACTOR)
        assertEquals(VaultService.MAX_ITEMS, vault.list(OWNER, ACTOR).size)
    }

    private companion object {
        const val OWNER = 1L
        const val OTHER = 2L
        val ACTOR = Actor(OWNER, "session", "100.100.1.2", Ingress.PRIVATE)
    }
}
