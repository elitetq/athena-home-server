package com.athena.server.audit

import com.athena.server.repository.Database
import com.athena.server.repository.query
import com.athena.server.repository.queryOne
import kotlinx.serialization.json.Json

/** One page, newest first. [nextBefore] continues with the next older page, null at the end. */
class AuditPage(val entries: List<AuditEntry>, val nextBefore: Long?)

class AuditEntry(
    val id: Long,
    val at: Long,
    val type: String,
    val userId: Long?,
    val sessionId: String?,
    val ip: String?,
    val ingress: String?,
    val detail: Map<String, String>,
)

class CheckpointInfo(val at: Long, val sequence: Long, val algorithm: String)

/** Reads the audit log for the dashboard. */
class AuditReader(private val db: Database) {

    /** Entries older than [before] (null: from the newest). Pages by id, so new entries never shift a page. */
    suspend fun page(before: Long?, limit: Int): AuditPage {
        require(limit in 1..MAX_LIMIT)
        val rows = db.read { c ->
            c.query("SELECT * FROM audit_log WHERE id < ? ORDER BY id DESC LIMIT ?", before ?: Long.MAX_VALUE, limit + 1) { AuditChain.row(it) }
        }
        val shown = rows.take(limit)
        return AuditPage(shown.map(::entry), if (rows.size > limit) shown.last().id else null)
    }

    suspend fun lastCheckpoint(): CheckpointInfo? = db.read { c ->
        c.queryOne("SELECT at, last_audit_id, algorithm FROM audit_checkpoints ORDER BY id DESC LIMIT 1") {
            CheckpointInfo(it.getLong("at"), it.getLong("last_audit_id"), it.getString("algorithm"))
        }
    }

    private fun entry(row: AuditRow) = AuditEntry(row.id, row.at, row.type, row.userId, row.sessionId, row.ip, row.ingress, details(row.detail))

    private fun details(stored: String): Map<String, String> = try {
        Json.decodeFromString<Map<String, String>>(stored)
    } catch (e: IllegalArgumentException) {
        // Only possible if someone edited the database. Show it as it is instead of hiding the entry.
        mapOf("raw" to cleanText(stored, 200))
    }

    companion object {
        const val MAX_LIMIT = 100
    }
}
