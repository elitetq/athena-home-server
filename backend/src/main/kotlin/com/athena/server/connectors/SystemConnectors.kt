package com.athena.server.connectors

import com.athena.server.config.NtfyConfig
import com.athena.server.services.Notification
import com.athena.server.services.Notifier
import com.athena.server.services.ServiceControl
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.slf4j.LoggerFactory
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.nio.file.Path
import kotlin.time.Duration.Companion.seconds

private val UNIT = Regex("^[A-Za-z0-9@._-]{1,64}\\.service$")

/**
 * systemd through `systemctl`. The polkit rule in `deploy/` lets the athena user start and stop only the listed
 * units, so even a bug here can't touch anything else. `--no-ask-password` makes a missing rule fail at once
 * instead of waiting for a password prompt.
 */
class Systemctl(private val systemctl: Path, private val runner: ProcessRunner) : ServiceControl {
    private suspend fun verb(verb: String, unit: String): Boolean {
        require(UNIT.matches(unit)) { "Not a unit name" }
        val r = runner.run(listOf(systemctl.toString(), "--no-ask-password", verb, unit), 30.seconds) ?: return false
        if (r.exitCode != 0) log.warn("systemctl {} {} failed with exit {}", verb, unit, r.exitCode)
        return r.exitCode == 0
    }

    override suspend fun start(unit: String) = verb("start", unit)
    override suspend fun stop(unit: String) = verb("stop", unit)
    override suspend fun restart(unit: String) = verb("restart", unit)

    override suspend fun isActive(unit: String): Boolean? {
        require(UNIT.matches(unit)) { "Not a unit name" }
        val r = runner.run(listOf(systemctl.toString(), "is-active", unit), 10.seconds) ?: return null
        return when (r.stdout.trim()) {
            // Still running in some form. For the kill switch, anything short of stopped counts as up.
            "active", "reloading", "activating", "deactivating" -> true
            "inactive", "failed" -> false
            else -> null
        }
    }

    private companion object {
        val log = LoggerFactory.getLogger(Systemctl::class.java)
    }
}

/** Wake-on-LAN: the magic packet (6 × 0xFF, then the MAC 16 times) to the LAN broadcast address. */
object WakeOnLan {
    fun packet(mac: ByteArray): ByteArray {
        require(mac.size == 6)
        return ByteArray(6) { 0xFF.toByte() } + ByteArray(16 * 6) { mac[it % 6] }
    }

    /** Sends the packet [times] times, 200 ms apart (one UDP packet can be lost). */
    suspend fun send(mac: ByteArray, broadcast: String, port: Int, times: Int = 3) = withContext(Dispatchers.IO) {
        val bytes = packet(mac)
        val address = InetAddress.getByAddress(com.athena.server.util.IpAddresses.parse(broadcast) ?: error("Not an IP address"))
        DatagramSocket().use { socket ->
            socket.broadcast = true
            repeat(times) { i ->
                socket.send(DatagramPacket(bytes, bytes.size, address, port))
                if (i < times - 1) delay(200)
            }
        }
    }
}

/**
 * Phone alerts through ntfy. [send] queues and returns at once; a worker posts with retries, so a slow or dead
 * ntfy server never holds up a request. The queue is bounded: under a flood the oldest unsent alerts are dropped,
 * never the server's memory.
 */
class NtfyNotifier(
    private val config: NtfyConfig?,
    private val http: HttpFetcher,
    scope: CoroutineScope,
) : Notifier {
    private class Job(val n: Notification, val done: CompletableDeferred<Boolean>?)

    private val queue = Channel<Job>(capacity = 64, onBufferOverflow = kotlinx.coroutines.channels.BufferOverflow.DROP_OLDEST)

    override val configured: Boolean get() = config != null

    init {
        if (config != null) {
            scope.launch {
                for (job in queue) {
                    val ok = deliver(job.n)
                    job.done?.complete(ok)
                }
            }
        }
    }

    override fun send(notification: Notification) {
        if (config == null) return
        queue.trySend(Job(notification, null))
    }

    override suspend fun sendAndConfirm(notification: Notification): Boolean {
        if (config == null) return false
        val done = CompletableDeferred<Boolean>()
        queue.trySend(Job(notification, done))
        return withTimeoutOrNull(10.seconds) { done.await() } ?: false
    }

    private suspend fun deliver(n: Notification): Boolean {
        val c = config ?: return false
        val headers = buildMap {
            put("Title", ascii(n.title))
            put("Priority", n.priority.name.lowercase()) // low, default, high, urgent: all ntfy names
            if (n.tags.isNotEmpty()) put("Tags", n.tags.joinToString(",") { ascii(it) })
            c.token?.let { put("Authorization", "Bearer ${it.value}") }
            put("Content-Type", "text/plain; charset=utf-8")
        }
        repeat(3) { attempt ->
            val res = http.send("POST", c.topicUrl, headers, n.message.take(1000).toByteArray(Charsets.UTF_8))
            if (res != null && res.ok) return true
            delay((attempt + 1) * 2.seconds)
        }
        log.warn("Could not deliver a phone alert")
        return false
    }

    /** HTTP header values must be plain text: no line breaks (header injection) and nothing outside ASCII. */
    private fun ascii(s: String) = s.filter { it in ' '..'~' }.take(200)

    private companion object {
        val log = LoggerFactory.getLogger(NtfyNotifier::class.java)
    }
}
