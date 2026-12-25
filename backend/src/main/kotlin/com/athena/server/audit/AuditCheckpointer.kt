package com.athena.server.audit

import com.athena.server.crypto.HybridSignature
import com.athena.server.crypto.SignatureAlgorithm
import com.athena.server.crypto.SigningKeyStore
import com.athena.server.models.Actor
import com.athena.server.repository.Database
import com.athena.server.repository.insert
import com.athena.server.repository.queryOne
import com.athena.server.services.AlertLevel
import com.athena.server.services.AlertSink
import com.athena.server.services.AuditType
import com.athena.server.services.Notification
import com.athena.server.services.Notifier
import com.athena.server.services.Priority
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.slf4j.LoggerFactory
import java.time.Clock
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.minutes

/**
 * Signs the head of the audit log every hour and at shutdown. Once a day it checks the whole log and sends the head to
 * the phone: that copy is what an intruder on the Pi can't take back (see [AuditVerifier]).
 *
 * Before each signature it checks everything added since the last one. A log that doesn't add up is never signed: it
 * raises a critical alert instead.
 */
class AuditCheckpointer(
    private val db: Database,
    private val clock: Clock,
    private val audit: ChainedAuditLog,
    private val keys: SigningKeyStore,
    private val verifier: AuditVerifier,
    private val algorithm: suspend () -> SignatureAlgorithm,
    private val alerts: AlertSink,
    private val notifier: Notifier,
) {
    private val log = LoggerFactory.getLogger(AuditCheckpointer::class.java)

    // Everything below is only touched while holding [lock].
    private val lock = Mutex()
    private var remembered: AuditAnchor? = null
    private var checkedAt: Long? = null
    private var dailyAt: Long? = null

    fun start(scope: CoroutineScope): Job = scope.launch {
        while (isActive) {
            try {
                tick()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                log.error("The audit checkpoint loop failed once", e)
            }
            delay(TICK)
        }
    }

    /** Signs if the last time was an hour ago, and then does the daily check and anchor if they are due. */
    suspend fun tick() {
        lock.withLock {
            val now = clock.millis()
            if (within(checkedAt, now, CHECKPOINT_EVERY_MS)) return
            if (sign()) daily(now)
        }
    }

    /** Signs the log now if anything was added. False if it couldn't, or if the log doesn't add up. Never throws. */
    suspend fun checkpoint(): Boolean = lock.withLock { sign() }

    /** For a clean stop: writes what is still counted in memory and signs the end. Call it before closing the database. */
    suspend fun shutdown() {
        audit.flush(all = true)
        checkpoint()
    }

    private suspend fun sign(): Boolean = withContext(Dispatchers.Default) {
        checkedAt = clock.millis()
        try {
            val state = verifier.sinceCheckpoint(remembered)
            if (state.problem != null) {
                tampered(state.problem)
                return@withContext false
            }
            if (state.head.sequence == 0L) return@withContext true
            val key = keys.current(algorithm())
            val previous = state.checkpoint
            if (previous == null || previous.sequence != state.head.sequence || previous.keyId != key.publicKey.fingerprint) {
                val at = clock.millis()
                val signature = HybridSignature.sign(key, Checkpoint.DOMAIN, Checkpoint.message(at, state.head.sequence, state.head.hash))
                db.tx { c ->
                    c.insert(
                        "INSERT INTO audit_checkpoints(at, last_audit_id, head_hash, algorithm, key_id, signature) VALUES (?, ?, ?, ?, ?, ?)",
                        at, state.head.sequence, state.head.hash, key.algorithm.id, key.publicKey.fingerprint, signature,
                    )
                }
            }
            remembered = state.head
            true
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            log.error("The audit log couldn't be signed", e)
            alerts.raise(
                "audit_not_signed", "audit", AlertLevel.WARN, "The security log couldn't be signed",
                "Athena couldn't sign its security log. The reason is in the system log on the Pi.",
            )
            false
        }
    }

    private suspend fun tampered(problem: String) {
        log.error("The audit log doesn't add up: {}", problem)
        alerts.raise(
            "audit_tampered", "audit", AlertLevel.CRIT, "The security log was changed",
            "Entries in Athena's security log were changed or removed. Run athena-admin audit verify on the Pi.",
        )
    }

    private suspend fun daily(now: Long) {
        val last = dailyAt ?: db.read { c ->
            c.queryOne("SELECT at FROM audit_log WHERE type = ? ORDER BY id DESC LIMIT 1", AuditType.AUDIT_ANCHORED.name) { it.getLong("at") }
        }
        dailyAt = last
        val head = remembered ?: return
        if (within(last, now, DAY_MS)) return

        // The hourly check only looks at new entries. This one also finds an old entry that was changed later.
        verifier.verify().problems.firstOrNull()?.let {
            dailyAt = now
            return tampered(it)
        }
        if (!notifier.configured) {
            dailyAt = now
            return
        }
        val sent = notifier.sendAndConfirm(
            Notification("Security log anchor", "Keep this message. It proves the log wasn't rewritten: $head", Priority.LOW, listOf("anchor")),
        )
        if (!sent) return // Tried again with the next hourly signature.
        dailyAt = now
        audit.record(AuditType.AUDIT_ANCHORED, Actor.SYSTEM, mapOf("anchor" to "$head"))
    }

    /** False when [at] is unknown or in the future, so a clock that jumped back can't stop the work for long. */
    private fun within(at: Long?, now: Long, period: Long): Boolean = at != null && now - at in 0 until period

    private companion object {
        val TICK = 5.minutes
        val CHECKPOINT_EVERY_MS = 1.hours.inWholeMilliseconds
        val DAY_MS = 24.hours.inWholeMilliseconds
    }
}
