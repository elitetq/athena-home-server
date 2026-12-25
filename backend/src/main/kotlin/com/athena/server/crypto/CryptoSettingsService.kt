package com.athena.server.crypto

import com.athena.server.config.CryptoConfig
import com.athena.server.config.CryptoFloor
import com.athena.server.models.Actor
import com.athena.server.models.ClientContext
import com.athena.server.models.UserPrincipal
import com.athena.server.plugins.Errors
import com.athena.server.repository.SettingKeys
import com.athena.server.repository.SettingsRepository
import com.athena.server.services.AlertLevel
import com.athena.server.services.AlertSink
import com.athena.server.services.AuditLog
import com.athena.server.services.AuditType
import com.athena.server.services.MasterPasswordCheck
import com.athena.server.services.Notification
import com.athena.server.services.Notifier
import com.athena.server.services.Priority
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.slf4j.LoggerFactory
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList

/** The algorithms in use. [kem] is the weakest backup key that is still accepted. */
data class CryptoChoice(val kem: KemAlgorithm, val signature: SignatureAlgorithm)

/** True if this floor allows an algorithm that is or isn't post-quantum. */
fun CryptoFloor.allows(postQuantum: Boolean): Boolean = this == CryptoFloor.CLASSIC || postQuantum

/**
 * The two post-quantum toggles. The floor comes from the environment, so nothing that can only write the database
 * (or only hold a session) can take the post-quantum half away: a stored value below the floor, or one that isn't
 * known, is ignored and the default is used.
 */
class CryptoSettingsService(
    private val settings: SettingsRepository,
    private val config: CryptoConfig,
    private val master: MasterPasswordCheck,
    private val audit: AuditLog,
    private val alerts: AlertSink,
    private val notifier: Notifier,
    /** The algorithm of the backup key on the Pi, or null without one. Stops a change that would end all backups. */
    private val recipientKem: suspend () -> KemAlgorithm? = { null },
) {
    private val log = LoggerFactory.getLogger(CryptoSettingsService::class.java)
    private val changing = Mutex()
    private val changeHooks = CopyOnWriteArrayList<suspend () -> Unit>()
    private val warned = ConcurrentHashMap.newKeySet<String>()

    val floor: CryptoFloor get() = config.floor

    /** Registers work to run after a change, such as signing the audit log with the new algorithm at once. */
    fun onChange(hook: suspend () -> Unit) {
        changeHooks += hook
    }

    suspend fun current(): CryptoChoice {
        val kem = settings.get(SettingKeys.CRYPTO_KEM)
        val signature = settings.get(SettingKeys.CRYPTO_SIGNATURE)
        return CryptoChoice(
            kem = kem?.let(KemAlgorithm::byId)?.takeIf { config.floor.allows(it.postQuantum) }
                ?: DEFAULT.kem.also { if (kem != null) warnIgnored(SettingKeys.CRYPTO_KEM) },
            signature = signature?.let(SignatureAlgorithm::byId)?.takeIf { config.floor.allows(it.postQuantum) }
                ?: DEFAULT.signature.also { if (signature != null) warnIgnored(SettingKeys.CRYPTO_SIGNATURE) },
        )
    }

    /**
     * Changes one or both toggles. The caller has checked the session, its step-up and Lockdown. The cheap checks come
     * first, so a refused value never costs a master password try.
     */
    suspend fun change(
        user: UserPrincipal,
        client: ClientContext,
        kem: KemAlgorithm?,
        signature: SignatureAlgorithm?,
        masterPassword: String,
    ): CryptoChoice {
        if (kem == null && signature == null) throw Errors.badRequest("Choose what to change.")
        if ((kem != null && !config.floor.allows(kem.postQuantum)) || (signature != null && !config.floor.allows(signature.postQuantum))) {
            throw Errors.conflict("This Pi only allows hybrid post-quantum options.", "below_floor")
        }
        if (kem != null) {
            val recipient = recipientKem()
            if (recipient != null && !recipient.atLeast(kem)) {
                throw Errors.conflict("Your backup key is ${recipient.id}. Make a stronger one first, or backups would stop.", "backup_key_too_weak")
            }
        }
        if (!master.check(user, client, masterPassword)) throw Errors.signInFailed()

        return changing.withLock {
            val before = current()
            val after = CryptoChoice(kem ?: before.kem, signature ?: before.signature)
            // A client that hangs up now must not get the change without the audit row and the alert.
            withContext(NonCancellable) { apply(before, after, Actor.of(user, client)) }
            after
        }
    }

    private suspend fun apply(before: CryptoChoice, after: CryptoChoice, actor: Actor) {
        settings.putAll(mapOf(SettingKeys.CRYPTO_KEM to after.kem.id, SettingKeys.CRYPTO_SIGNATURE to after.signature.id))
        if (before == after) return
        audit.record(
            AuditType.CRYPTO_CHANGED, actor,
            buildMap {
                if (before.kem != after.kem) put("kem", "${before.kem.id} to ${after.kem.id}")
                if (before.signature != after.signature) put("signature", "${before.signature.id} to ${after.signature.id}")
            },
        )
        notifier.send(Notification("Encryption settings changed", "The encryption settings of Athena were changed.", Priority.HIGH, listOf("lock")))
        if (after.kem < before.kem || after.signature < before.signature) {
            alerts.raise(
                "crypto_downgraded", "crypto", AlertLevel.CRIT, "Encryption was made weaker",
                "A weaker option was chosen for backups or the audit log. If it wasn't you, change it back and change your master password.",
            )
        }
        changeHooks.forEach { hook ->
            try {
                hook()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                log.error("Work after a crypto change failed", e)
            }
        }
    }

    private fun warnIgnored(key: String) {
        if (warned.add(key)) log.warn("The stored {} is unknown or below ATHENA_CRYPTO_FLOOR. Using the default instead.", key)
    }

    companion object {
        val DEFAULT = CryptoChoice(KemAlgorithm.X25519_MLKEM768, SignatureAlgorithm.ED25519_MLDSA65)
    }
}
