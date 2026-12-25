package com.athena.server.audit

import com.athena.server.crypto.FieldWriter
import com.athena.server.crypto.Hashes
import com.athena.server.repository.longOrNull
import com.athena.server.repository.queryOne
import java.sql.Connection
import java.sql.ResultSet

/** One stored event. [detail] is the JSON text exactly as stored, because that text is what the hash covers. */
class AuditRow(
    val id: Long,
    val at: Long,
    val type: String,
    val userId: Long?,
    val sessionId: String?,
    val ip: String?,
    val ingress: String?,
    val detail: String,
)

/**
 * A point in the log: the entry number and the hash that covers it and everything before it. Written as
 * `<sequence>:<hash in hex>`, which is what the phone gets and what `athena-admin audit verify` takes.
 */
class AuditAnchor(val sequence: Long, val hash: ByteArray) {
    init {
        require(sequence >= 0 && hash.size == 32)
    }

    fun matches(other: AuditAnchor): Boolean = sequence == other.sequence && Hashes.equal(hash, other.hash)

    override fun toString(): String = "$sequence:${Hashes.hex(hash)}"

    companion object {
        private val TEXT = Regex("^([0-9]{1,18}):([0-9a-f]{64})$")

        /** The state before the first entry. */
        val EMPTY = AuditAnchor(0, ByteArray(32))

        fun parse(text: String): AuditAnchor? {
            val (sequence, hash) = TEXT.matchEntire(text.trim().lowercase())?.destructured ?: return null
            return AuditAnchor(sequence.toLong(), ByteArray(32) { hash.substring(it * 2, it * 2 + 2).toInt(16).toByte() })
        }
    }
}

internal object AuditChain {
    /**
     * The hash of [row] on top of [previous]. Each field is length-prefixed and null differs from empty, so an edit
     * can't move text from one column to the next and keep the hash.
     */
    fun hash(previous: ByteArray, row: AuditRow): ByteArray = Hashes.sha256(
        FieldWriter("athena/audit/v1")
            .bytes(previous)
            .long(row.id)
            .long(row.at)
            .text(row.type)
            .optionalLong(row.userId)
            .optionalText(row.sessionId)
            .optionalText(row.ip)
            .optionalText(row.ingress)
            .text(row.detail)
            .toByteArray(),
    )

    /** The newest entry, or [AuditAnchor.EMPTY] for an empty log. */
    fun head(c: Connection): AuditAnchor =
        c.queryOne("SELECT id, hash FROM audit_log ORDER BY id DESC LIMIT 1") { AuditAnchor(it.getLong("id"), it.getBytes("hash")) }
            ?: AuditAnchor.EMPTY

    fun row(rs: ResultSet) = AuditRow(
        id = rs.getLong("id"),
        at = rs.getLong("at"),
        type = rs.getString("type"),
        userId = rs.longOrNull("user_id"),
        sessionId = rs.getString("session_id"),
        ip = rs.getString("ip"),
        ingress = rs.getString("ingress"),
        detail = rs.getString("detail"),
    )
}

/**
 * Cuts [raw] to [max] characters and drops what could disturb a log or a terminal: control characters, line
 * separators, invisible formatting (such as text direction overrides) and broken surrogates.
 */
internal fun cleanText(raw: String, max: Int): String {
    val out = StringBuilder(minOf(raw.length, max))
    var i = 0
    while (i < raw.length) {
        val cp = raw.codePointAt(i)
        val n = Character.charCount(cp)
        i += n
        when (Character.getType(cp).toByte()) {
            Character.CONTROL, Character.FORMAT, Character.SURROGATE,
            Character.LINE_SEPARATOR, Character.PARAGRAPH_SEPARATOR,
            -> continue
        }
        if (out.length + n > max) break
        out.appendCodePoint(cp)
    }
    return out.toString()
}
