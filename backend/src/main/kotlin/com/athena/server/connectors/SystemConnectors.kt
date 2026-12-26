package com.athena.server.connectors

import com.athena.server.config.NtfyConfig
import com.athena.server.services.ConnectorHealth
import com.athena.server.services.ConnectorStatus
import com.athena.server.services.ConnectorStatusSource
import com.athena.server.services.Notification
import com.athena.server.services.Notifier
import com.athena.server.services.Priority
import com.athena.server.services.ServiceControl
import com.athena.server.util.IpAddresses
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.slf4j.LoggerFactory
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.nio.file.Path
import java.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

/** Starts with a letter or digit, so a unit name can never be read as an option by systemctl. */
private val UNIT = Regex("^[A-Za-z0-9][A-Za-z0-9@._-]{0,63}\\.service$")

/**
 * systemd through `systemctl`. The polkit rule in `deploy/` lets the athena user start and stop only the listed
 * units, so even a bug here can't touch anything else. `--no-ask-password` makes a missing rule fail at once
 * instead of waiting for a password prompt.
 */
class Systemctl(private val systemctl: Path, private val runner: ProcessRunner) : ServiceControl {
    private suspend fun verb(verb: String, unit: String): Boolean {
        if (!valid(unit)) return false
        val r = runner.run(listOf(systemctl.toString(), "--no-ask-password", verb, "--", unit), 30.seconds) ?: return false
        if (r.exitCode != 0) log.warn("systemctl {} {} failed with exit {}", verb, unit, r.exitCode)
        return r.exitCode == 0
    }

    override suspend fun start(unit: String) = verb("start", unit)
    override suspend fun stop(unit: String) = verb("stop", unit)
    override suspend fun restart(unit: String) = verb("restart", unit)

    override suspend fun isActive(unit: String): Boolean? {
        if (!valid(unit)) return null
        // Not `is-active`: that says "inactive" for a unit that doesn't exist, so a mistyped name would count as stopped.
        val r = runner.run(listOf(systemctl.toString(), "show", "--property=LoadState,ActiveState", "--", unit), 10.seconds) ?: return null
        val said = r.stdout.lines().associate { it.substringBefore('=') to it.substringAfter('=').trim() }
        if (said["LoadState"] !in LOADED) return null
        return when (said["ActiveState"]) {
            // Still running in some form. For the kill switch, anything short of stopped counts as up.
            "active", "reloading", "refreshing", "activating", "deactivating" -> true
            "inactive", "failed" -> false
            else -> null
        }
    }

    private fun valid(unit: String): Boolean = UNIT.matches(unit).also { if (!it) log.error("Refused a bad systemd unit name") }

    private companion object {
        /** A masked unit can't be started, but one that was masked while it ran is still up. */
        val LOADED = setOf("loaded", "masked")
        val log = LoggerFactory.getLogger(Systemctl::class.java)
    }
}

/** Wake-on-LAN: the magic packet (6 × 0xFF, then the MAC 16 times) to the LAN broadcast address. */
object WakeOnLan {
    fun packet(mac: ByteArray): ByteArray {
        require(mac.size == 6) { "A MAC address has 6 bytes" }
        return ByteArray(6) { 0xFF.toByte() } + ByteArray(16 * 6) { mac[it % 6] }
    }

    /** Sends the packet [times] times, [gap] apart (one UDP packet can be lost). Throws if it can't be sent. */
    suspend fun send(mac: ByteArray, broadcast: String, port: Int, times: Int = 3, gap: Duration = 200.milliseconds) =
        withContext(Dispatchers.IO) {
            val bytes = packet(mac)
            val address = InetAddress.getByAddress(requireNotNull(IpAddresses.parse(broadcast)) { "Not an IP address" })
            DatagramSocket().use { socket ->
                socket.broadcast = true
                repeat(times) { i ->
                    if (i > 0) delay(gap)
                    socket.send(DatagramPacket(bytes, bytes.size, address, port))
                }
            }
        }
}

/**
 * Phone alerts through ntfy. [send] queues and returns at once; one worker posts them, important ones first. While the ntfy
 * server can't be reached the alert is retried for about ten minutes, so a short outage doesn't lose it; one the
 * server refuses is dropped at once. The queue is bounded: under a flood the oldest unsent alerts go, the
 * unimportant ones before all others.
 */
class NtfyNotifier(
    private val config: NtfyConfig?,
    private val http: HttpFetcher,
    private val clock: Clock,
    private val retryDelays: List<Duration> = listOf(2.seconds, 10.seconds, 30.seconds, 2.minutes, 7.minutes),
) : Notifier, ConnectorStatusSource {
    private enum class Outcome { SENT, REFUSED, UNREACHABLE }

    /** Guarded by itself. */
    private val queue = ArrayDeque<Notification>()
    private val arrived = Channel<Unit>(Channel.CONFLATED)

    @Volatile private var status = if (config == null) {
        ConnectorStatus(ID, LABEL, ConnectorHealth.DISABLED, null, null)
    } else {
        ConnectorStatus(ID, LABEL, ConnectorHealth.OK, "No alert sent since the server started.", null)
    }

    override val configured: Boolean get() = config != null

    override fun statuses(): List<ConnectorStatus> = listOf(status)

    /** Starts the worker. Alerts sent before this wait in the queue. */
    fun start(scope: CoroutineScope): Job = scope.launch {
        for (signal in arrived) {
            while (true) {
                val n = next() ?: break
                try {
                    deliverWithRetries(n)
                } catch (e: Exception) {
                    currentCoroutineContext().ensureActive()
                    log.warn("Could not deliver a phone alert: {}", e.javaClass.simpleName)
                }
            }
        }
    }

    override fun send(notification: Notification) {
        if (config == null) return
        synchronized(queue) {
            queue.addLast(notification)
            if (queue.size > QUEUE_SIZE) queue.removeAt(queue.indexOfFirst { !it.important }.coerceAtLeast(0))
        }
        arrived.trySend(Unit)
    }

    private fun next(): Notification? = synchronized(queue) {
        if (queue.isEmpty()) null else queue.removeAt(queue.indexOfFirst { it.important }.coerceAtLeast(0))
    }

    private val Notification.important: Boolean get() = priority >= Priority.HIGH

    /** Skips the queue, so a backlog can't make this time out. */
    override suspend fun sendAndConfirm(notification: Notification): Boolean {
        val c = config ?: return false
        return withTimeoutOrNull(CONFIRM_TIMEOUT) {
            var outcome = post(c, notification)
            if (outcome == Outcome.UNREACHABLE) {
                delay(minOf(retryDelays.firstOrNull() ?: Duration.ZERO, 500.milliseconds))
                outcome = post(c, notification)
            }
            outcome == Outcome.SENT
        } ?: false
    }

    private suspend fun deliverWithRetries(n: Notification) {
        val c = config ?: return
        for (wait in retryDelays + null) {
            if (post(c, n) != Outcome.UNREACHABLE) return
            if (wait != null) delay(wait)
        }
        log.warn("Gave up on a phone alert: the ntfy server can't be reached")
    }

    private suspend fun post(c: NtfyConfig, n: Notification): Outcome {
        val headers = buildMap {
            headerText(n.title).takeIf { it.isNotEmpty() }?.let { put("Title", it) }
            put("Priority", n.priority.name.lowercase()) // low, default, high, urgent: all ntfy names
            n.tags.filter(TAG::matches).take(5).takeIf { it.isNotEmpty() }?.let { put("Tags", it.joinToString(",")) }
            c.token?.let { put("Authorization", "Bearer ${it.value}") }
            put("Content-Type", "text/plain; charset=utf-8")
        }
        val res = http.send("POST", c.topicUrl, headers, n.message.take(1000).toByteArray(Charsets.UTF_8), maxBody = 64 * 1024)
        val (outcome, health, detail) = when {
            res == null -> Triple(Outcome.UNREACHABLE, ConnectorHealth.DOWN, "The ntfy server can't be reached.")
            res.ok -> Triple(Outcome.SENT, ConnectorHealth.OK, null)
            res.status == 401 || res.status == 403 ->
                Triple(Outcome.REFUSED, ConnectorHealth.AUTH_FAILED, "The ntfy server refused the token.")
            res.status == 408 || res.status == 429 || res.status >= 500 ->
                Triple(Outcome.UNREACHABLE, ConnectorHealth.DOWN, "The ntfy server is busy or broken.")
            else -> Triple(Outcome.REFUSED, ConnectorHealth.DOWN, "The ntfy server refused an alert.")
        }
        if (outcome == Outcome.REFUSED) log.warn("The ntfy server refused a phone alert with status {}", res?.status)
        status = ConnectorStatus(ID, LABEL, health, detail, clock.millis())
        return outcome
    }

    /** HTTP header values must be plain text: no line breaks (header injection) and nothing outside ASCII. */
    private fun headerText(s: String) = s.filter { it in ' '..'~' }.trim().take(200)

    private companion object {
        val log = LoggerFactory.getLogger(NtfyNotifier::class.java)
        val TAG = Regex("^[A-Za-z0-9_+-]{1,40}$")
        val CONFIRM_TIMEOUT = 8.seconds
        const val QUEUE_SIZE = 64
        const val ID = "ntfy"
        const val LABEL = "Phone alerts"
    }
}
