package com.athena.server.services

import com.athena.server.models.Actor
import com.athena.server.plugins.Errors
import com.athena.server.repository.SettingKeys
import com.athena.server.repository.SettingsRepository
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.slf4j.LoggerFactory
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicLong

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

    /** Held while Lockdown changes, so turning it on and off at the same moment can't end half-way. */
    private val changing = Mutex()

    /** On, but not saved. It counts as on, so an SD card that can't be written doesn't keep Lockdown from working. */
    @Volatile private var unsaved = false

    private val turnedOn = AtomicLong()

    /** How often Lockdown was turned on: in this process ([here]), and [saved] by any process. */
    data class Times(val here: Long, val saved: String?)

    /** For [turnOffVerified]. Read it before checking the password. */
    suspend fun timesTurnedOn() = Times(turnedOn.get(), settings.stored(SettingKeys.LOCKDOWN_TIMES))

    /** Registers work that must happen every time Lockdown turns on. Hooks must not throw; failures are logged. */
    fun onLock(hook: suspend () -> Unit) {
        lockHooks += hook
    }

    suspend fun isOn(): Boolean = unsaved || savedOn()

    /**
     * Turns Lockdown on and does everything that belongs to it before saving it. Throws if it couldn't be saved: it is
     * on all the same, until Athena restarts, and [sync] keeps trying to save it.
     */
    suspend fun turnOn(actor: Actor, reason: String) = withContext(NonCancellable) {
        turnedOn.incrementAndGet()
        val wasUnsaved = unsaved
        unsaved = true
        if (!changing.tryLock()) {
            // Something else is changing it, perhaps held up by a dying SD card. What is in memory must not wait for that.
            runHooks()
            changing.lock()
        }
        try {
            val wasOn = wasUnsaved || savedOn()
            unsaved = true
            // Hooks run even if Lockdown was already on, so a second press still wipes anything left in memory.
            runHooks()
            val failure = runCatching { save() }.exceptionOrNull()
            if (!wasOn) audit.record(AuditType.LOCKDOWN_ON, actor, mapOf("reason" to reason))
            if (failure != null) {
                log.error("Lockdown is on, but it couldn't be saved", failure)
                throw Errors.unavailable("Lockdown is on, but it couldn't be saved. If Athena restarts now, it could be off again.")
            }
        } finally {
            changing.unlock()
        }
    }

    /**
     * Call only after the master password was verified for [actor]. [opened] runs once Lockdown is surely off, also when
     * it already was. It is the place to keep the vault key: Lockdown can't turn on in between and miss it.
     *
     * With [asOf], the [timesTurnedOn] from before that check, nothing happens if Lockdown was turned on since, here or
     * by `athena-admin`: whoever did that didn't mean it to end a second later.
     */
    suspend fun turnOffVerified(actor: Actor, asOf: Times? = null, opened: () -> Unit = {}) = withContext(NonCancellable) {
        changing.withLock {
            val wasOn = isOn()
            val stillMeant = when {
                asOf == null -> true.also { if (wasOn) settings.put(SettingKeys.LOCKDOWN, "false") }
                asOf.here != turnedOn.get() -> false
                wasOn -> settings.putUnlessChanged(SettingKeys.LOCKDOWN, "false", SettingKeys.LOCKDOWN_TIMES, asOf.saved)
                else -> settings.stored(SettingKeys.LOCKDOWN_TIMES) == asOf.saved
            }
            if (!stillMeant) throw Errors.lockdown()
            opened()
            // Last: a Lockdown that was turned on meanwhile sees this undone, and wipes what [opened] kept.
            unsaved = false
            if (!wasOn) return@withLock
            audit.record(AuditType.LOCKDOWN_OFF, actor)
            notifier.send(Notification("Lockdown is off", "The master password was used to unlock Athena.", Priority.HIGH, listOf("unlock")))
        }
    }

    /**
     * Run every few seconds. Saves a Lockdown that couldn't be saved before, and notices one that `athena-admin` turned
     * on from its own process, which can't wipe what is in this one's memory.
     */
    suspend fun sync() = changing.withLock {
        if (unsaved) save()
        val wasOn = savedOn()
        settings.refresh()
        if (!wasOn && savedOn()) {
            log.warn("Lockdown was turned on from another process")
            runHooks()
        }
    }

    private suspend fun savedOn(): Boolean = settings.getOr(SettingKeys.LOCKDOWN, "true") == "true"

    private suspend fun save() {
        val already = savedOn()
        try {
            settings.putCounting(SettingKeys.LOCKDOWN, "true", SettingKeys.LOCKDOWN_TIMES)
        } catch (e: Exception) {
            if (!already) throw e
        }
        unsaved = false
    }

    private suspend fun runHooks() =
        lockHooks.forEach { hook -> runCatching { hook() }.onFailure { log.error("A Lockdown hook failed", it) } }
}
