package com.athena.server.services

import com.athena.server.models.Actor
import com.athena.server.repository.SettingKeys
import com.athena.server.repository.SettingsRepository
import org.slf4j.LoggerFactory
import java.util.concurrent.CopyOnWriteArrayList

/**
 * Lockdown, kept on the server so the page can't skip it. A fresh install starts locked (the safe side), so the
 * first sign-in needs the master password.
 *
 * Turning it on is always allowed and runs every [onLock] hook (wipe the vault key, close the remote desktop
 * tunnel). Turning it off is only done by the sign-in and lockdown routes after the master password was checked.
 * The kill switch is separate (see KillSwitchService) and is never released by turning Lockdown off.
 */
class LockdownService(
    private val settings: SettingsRepository,
    private val audit: AuditLog,
    private val notifier: Notifier,
) {
    private val log = LoggerFactory.getLogger(LockdownService::class.java)
    private val lockHooks = CopyOnWriteArrayList<suspend () -> Unit>()

    /** Registers work that must happen every time Lockdown turns on. Hooks must not throw; failures are logged. */
    fun onLock(hook: suspend () -> Unit) {
        lockHooks += hook
    }

    suspend fun isOn(): Boolean = settings.getOr(SettingKeys.LOCKDOWN, "true") == "true"

    suspend fun turnOn(actor: Actor, reason: String) {
        val wasOn = isOn()
        if (!wasOn) settings.put(SettingKeys.LOCKDOWN, "true")
        // Hooks run even if Lockdown was already on, so a second press still wipes anything left in memory.
        lockHooks.forEach { hook -> runCatching { hook() }.onFailure { log.error("A Lockdown hook failed", it) } }
        if (!wasOn) audit.record(AuditType.LOCKDOWN_ON, actor, mapOf("reason" to reason))
    }

    /** Call only after the master password was verified for [actor]. */
    suspend fun turnOffVerified(actor: Actor) {
        if (!isOn()) return
        settings.put(SettingKeys.LOCKDOWN, "false")
        audit.record(AuditType.LOCKDOWN_OFF, actor)
        notifier.send(Notification("Lockdown is off", "The master password was used to unlock Athena.", Priority.HIGH, listOf("unlock")))
    }
}
