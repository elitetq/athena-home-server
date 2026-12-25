package com.athena.server.watchdog

import com.athena.server.repository.Database
import com.athena.server.repository.bool
import com.athena.server.repository.query
import com.athena.server.repository.queryOne
import com.athena.server.repository.update
import com.athena.server.services.AlertLevel

/** What an alert is about. There is at most one open alert per key. */
data class AlertKey(val rule: String, val subject: String)

/** What an alert says. [node] is the part of the dashboard it belongs to (`pc`, `mcp`, `hole`, `sd`), if any. */
data class AlertText(val level: AlertLevel, val title: String, val detail: String, val node: String? = null)

/** An open alert. [id] is null while it could not be saved yet. */
data class OpenAlert(val id: Long?, val key: AlertKey, val text: AlertText, val live: Boolean, val at: Long)

enum class DismissResult { DISMISSED, NOT_FOUND, STILL_TRUE }

/** The `alerts` table. */
class AlertRepository(private val db: Database) {
    /**
     * Opens an alert, or refreshes the one already open for [key]. An event that happens again moves to the time it
     * last happened; a live alert keeps the time it started. Returns true if a new alert was opened.
     */
    suspend fun open(key: AlertKey, text: AlertText, live: Boolean, now: Long): Boolean = db.tx { c ->
        val refreshed = c.update(
            "UPDATE alerts SET level = ?, title = ?, detail = ?, node = ?, created_at = CASE live WHEN 1 THEN created_at ELSE ? END " +
                "WHERE rule = ? AND subject = ? AND resolved_at IS NULL AND dismissed_at IS NULL",
            text.level, text.title, text.detail, text.node, now, key.rule, key.subject,
        )
        if (refreshed == 0) {
            c.update(
                "INSERT INTO alerts(rule, subject, level, live, title, detail, node, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                key.rule, key.subject, text.level, live, text.title, text.detail, text.node, now,
            )
        }
        refreshed == 0
    }

    suspend fun resolve(key: AlertKey, now: Long) {
        db.read { c ->
            c.update(
                "UPDATE alerts SET resolved_at = ? WHERE rule = ? AND subject = ? AND live = 1 AND resolved_at IS NULL AND dismissed_at IS NULL",
                now, key.rule, key.subject,
            )
        }
    }

    suspend fun dismiss(id: Long, now: Long): DismissResult = db.tx { c ->
        val live = c.queryOne("SELECT live FROM alerts WHERE id = ? AND resolved_at IS NULL AND dismissed_at IS NULL", id) { it.bool("live") }
        when (live) {
            null -> DismissResult.NOT_FOUND
            true -> DismissResult.STILL_TRUE
            false -> {
                c.update("UPDATE alerts SET dismissed_at = ? WHERE id = ?", now, id)
                DismissResult.DISMISSED
            }
        }
    }

    /** The open alerts, critical first, then newest first. */
    suspend fun open(limit: Int): List<OpenAlert> = db.read { c ->
        c.query(
            "SELECT id, rule, subject, level, live, title, detail, node, created_at FROM alerts " +
                "WHERE resolved_at IS NULL AND dismissed_at IS NULL " +
                "ORDER BY CASE level WHEN 'CRIT' THEN 0 WHEN 'WARN' THEN 1 ELSE 2 END, created_at DESC, id DESC LIMIT ?",
            limit, map = ::alert,
        )
    }

    suspend fun openLive(): List<OpenAlert> = db.read { c ->
        c.query(
            "SELECT id, rule, subject, level, live, title, detail, node, created_at FROM alerts " +
                "WHERE live = 1 AND resolved_at IS NULL AND dismissed_at IS NULL ORDER BY id LIMIT 1000",
            map = ::alert,
        )
    }

    /** Deletes alerts that were closed before [cutoff]. Open ones stay, however old. */
    suspend fun deleteClosedBefore(cutoff: Long): Int = db.read { c ->
        c.update(
            "DELETE FROM alerts WHERE id IN (SELECT id FROM alerts WHERE coalesce(dismissed_at, resolved_at) < ? LIMIT 1000)",
            cutoff,
        )
    }

    /** Closes the oldest open events until at most [keep] are left, so a repeating one can't fill the card. */
    suspend fun closeOldEvents(keep: Int, now: Long): Int = db.read { c ->
        c.update(
            "UPDATE alerts SET dismissed_at = ? WHERE id IN (SELECT id FROM alerts WHERE live = 0 AND resolved_at IS NULL " +
                "AND dismissed_at IS NULL ORDER BY created_at DESC, id DESC LIMIT -1 OFFSET ?)",
            now, keep,
        )
    }

    private fun alert(rs: java.sql.ResultSet) = OpenAlert(
        id = rs.getLong("id"),
        key = AlertKey(rs.getString("rule"), rs.getString("subject")),
        text = AlertText(AlertLevel.valueOf(rs.getString("level")), rs.getString("title"), rs.getString("detail"), rs.getString("node")),
        live = rs.bool("live"),
        at = rs.getLong("created_at"),
    )
}
