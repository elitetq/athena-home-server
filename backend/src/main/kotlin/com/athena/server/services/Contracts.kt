package com.athena.server.services

import com.athena.server.models.Actor
import com.athena.server.models.ClientContext
import com.athena.server.models.Ingress
import com.athena.server.models.UserPrincipal

/*
 * The seams between parts of the back end. Each feature depends on these interfaces, not on another feature's
 * classes, so features can be built and tested on their own and are wired together in AppComponents.
 */

// ---------------------------------------------------------------------------------------------------------------
// Audit, alerts, notifications

/** Security events. Every type here is written to the hash-chained audit log. */
enum class AuditType {
    SIGN_IN,
    SIGN_IN_FAILED,
    SIGN_IN_BLOCKED,
    SIGN_OUT,
    SESSION_REVOKED,
    SESSION_REPLAY,
    STEP_UP,
    STEP_UP_FAILED,
    PASSWORD_CHANGED,
    MASTER_PASSWORD_CHANGED,
    PASSKEY_ADDED,
    PASSKEY_REMOVED,
    TOTP_ENROLLED,
    RECOVERY_CODES_RESET,
    RECOVERY_CODE_USED,
    ENROL_TOKEN_CREATED,
    USER_CREATED,
    USER_CHANGED,
    ACCOUNT_UNBLOCKED,
    LOCKDOWN_ON,
    LOCKDOWN_OFF,
    MASTER_FAILED,
    KILL_SWITCH_ON,
    KILL_SWITCH_OFF,
    VAULT_ITEM_READ,
    VAULT_ITEM_CREATED,
    VAULT_ITEM_CHANGED,
    VAULT_ITEM_DELETED,
    PC_WAKE,
    PIHOLE_CHANGED,
    SERVICE_ACTION,
    SETTINGS_CHANGED,
    CRYPTO_CHANGED,
    SD_RESET,
    SD_RESET_UNDONE,
    SD_ENDURANCE_CHANGED,
    REMOTE_LAUNCH,
    REMOTE_STOP,
    REMOTE_STREAM_SEEN,
    ALERT_DISMISSED,
    BACKUP_CREATED,
    BACKUP_FAILED,
    AUDIT_ANCHORED,
    SERVER_STARTED,
    SERVER_STOPPED,
}

interface AuditLog {
    /**
     * Records an event. [detail] holds short, non-secret facts (never a password, code, token, cookie or vault
     * content). Keys and values are cut to 200 characters.
     */
    suspend fun record(type: AuditType, actor: Actor, detail: Map<String, String> = emptyMap())
}

enum class Priority { LOW, DEFAULT, HIGH, URGENT }

/**
 * A phone alert. Keep [title] and [message] generic: they pass through the ntfy server and the phone's lock screen,
 * so no IP addresses, usernames, codes or vault content.
 */
data class Notification(
    val title: String,
    val message: String,
    val priority: Priority = Priority.DEFAULT,
    val tags: List<String> = emptyList(),
)

/** Phone alerts. [send] never blocks and never throws: a dead notifier must not break the action that sent it. */
interface Notifier {
    val configured: Boolean
    fun send(notification: Notification)

    /**
     * Sends and waits (up to a few seconds) for the server to accept it. For the cases where the action must not
     * go ahead unless the owner was told (a remote desktop launch). Returns false when not configured or on failure.
     */
    suspend fun sendAndConfirm(notification: Notification): Boolean
}

enum class AlertLevel { INFO, WARN, CRIT }

/**
 * Event alerts for Watchdog (for example an unfamiliar sign-in). Live alerts that follow a condition are made by
 * Watchdog's own rules instead. Implementations notify the phone for CRIT and never throw.
 */
interface AlertSink {
    suspend fun raise(rule: String, subject: String, level: AlertLevel, title: String, detail: String, node: String? = null)
}

// ---------------------------------------------------------------------------------------------------------------
// Auth seams

/** Ends sessions. Implemented by the session service; used by the kill switch and account changes. */
interface SessionRevoker {
    /** Revokes every session made on [ingress]. Returns how many. */
    suspend fun revokeAllOnIngress(ingress: Ingress, reason: String): Int

    /** Revokes every session of [userId] except [exceptPublicId] (null revokes all). Returns how many. */
    suspend fun revokeAllForUser(userId: Long, exceptPublicId: String?, reason: String): Int
}

/**
 * Checks the master password of a signed-in user. Implemented by the auth module: it counts a wrong password
 * toward the sign-in block (like a wrong second factor) and audits it. The vault stays as it was: only turning
 * Lockdown off opens it.
 */
interface MasterPasswordCheck {
    suspend fun check(user: UserPrincipal, client: ClientContext, password: String): Boolean
}

// ---------------------------------------------------------------------------------------------------------------
// System control

/** systemd units, through `systemctl` and the polkit rule in deploy/. Never throws; false or null on failure. */
interface ServiceControl {
    suspend fun start(unit: String): Boolean
    suspend fun stop(unit: String): Boolean
    suspend fun restart(unit: String): Boolean

    /** True if active, false if inactive or failed, null if systemctl couldn't say. */
    suspend fun isActive(unit: String): Boolean?
}

// ---------------------------------------------------------------------------------------------------------------
// Readings from the connectors, cached by their pollers. Readers never wait on the network.

enum class PcPowerState { ASLEEP, WAKING, AWAKE }

data class PcSnapshot(
    val state: PcPowerState,
    /**
     * Wall power estimate in watts. Null when it isn't known, never 0: while waking, before the first check, and awake
     * without a CPU power reading from LibreHardwareMonitor.
     */
    val watts: Double?,
    /** True when [watts] is computed from CPU and GPU package power plus the configured baseline. */
    val wattsEstimated: Boolean,
    val cpuWatts: Double?,
    val gpuWatts: Double?,
    val cpuTempC: Double?,
    val gpuTempC: Double?,
    /** Sunshine answered the last probe. */
    val sunshineUp: Boolean,
    /** LibreHardwareMonitor answered the last probe. */
    val lhmUp: Boolean,
    /** A remote desktop stream is running, from Sunshine's serverinfo. Null when it can't be told. */
    val streaming: Boolean?,
    /** When [state] last changed (epoch ms). */
    val stateSince: Long,
    /** When the PC was last checked (epoch ms). */
    val checkedAt: Long,
)

interface PcMonitor {
    val configured: Boolean
    fun current(): PcSnapshot

    /** Sends the Wake-on-LAN packet (3 times) and moves the state to WAKING. Audited and rate-limited by the caller. */
    suspend fun wake(actor: Actor): PcSnapshot
}

data class SdRaw(
    /** Sectors (512 bytes) written since boot, from /sys/block/<dev>/stat. */
    val sectorsWritten: Long,
    /** /proc/sys/kernel/random/boot_id, so a reboot (counter reset) can be told from a wrap. */
    val bootId: String,
    /** Kernel I/O errors for the card seen since boot (journal), or null when not read. */
    val errors: Int?,
    /** False when the root filesystem is mounted read-only (a dying card often flips to read-only). */
    val writable: Boolean,
)

data class PiSnapshot(
    val cpuTempC: Double?,
    val load1: Double?,
    val memUsedPercent: Double?,
    val diskUsedPercent: Double?,
    /** vcgencmd get_throttled: currently throttled, or under-voltage now / since boot. Null when unknown. */
    val throttledNow: Boolean?,
    val underVoltageNow: Boolean?,
    val underVoltageSinceBoot: Boolean?,
    /** Estimated draw of the Pi itself in watts. */
    val watts: Double?,
    /** NTP has set the clock (the Pi has no RTC battery by default). */
    val clockSynced: Boolean,
    val sd: SdRaw?,
    val checkedAt: Long,
)

interface PiMonitor {
    /** The latest reading, or null before the first one. */
    fun current(): PiSnapshot?
}

enum class ConnectorHealth { OK, DEGRADED, DOWN, DISABLED, AUTH_FAILED }

data class ConnectorStatus(
    val id: String,
    val label: String,
    val health: ConnectorHealth,
    /** Short and plain, safe to show (no URLs, addresses or upstream error text). */
    val detail: String?,
    val checkedAt: Long?,
)

interface ConnectorStatusSource {
    fun statuses(): List<ConnectorStatus>
}

// ---------------------------------------------------------------------------------------------------------------
// More readings and states that Watchdog, the state endpoint and /metrics share

data class PiholeSnapshot(
    /** DNS blocking is on. Null when Pi-hole can't be read. */
    val blocking: Boolean?,
    /** When a timed pause ends (epoch ms), or null. */
    val resumesAt: Long?,
    val queries24h: Long?,
    val blocked24h: Long?,
    /** Last 24 h in equal steps, oldest first: start time (epoch ms), all queries, blocked queries. */
    val series: List<PiholePoint>,
    val checkedAt: Long,
)

data class PiholePoint(val at: Long, val total: Long, val blocked: Long)

interface PiholeMonitor {
    val configured: Boolean

    /** The latest reading, or null before the first one. */
    fun current(): PiholeSnapshot?
}

/** One of the units in ATHENA_SERVICES. [active] is null when systemctl couldn't say. */
data class ServiceState(val id: String, val label: String, val active: Boolean?, val checkedAt: Long)

interface ServiceMonitor {
    fun current(): List<ServiceState>
}

interface BackupStatus {
    /** A recipient key and a backup directory are set. */
    val configured: Boolean

    /** When the newest finished backup was made (epoch ms), or null if there is none. */
    suspend fun newestAt(): Long?
}

interface KillSwitchStatus {
    val engaged: Boolean

    /** Engaged, but a tunnel unit was still up at the last check. */
    val tunnelStillUp: Boolean
}
