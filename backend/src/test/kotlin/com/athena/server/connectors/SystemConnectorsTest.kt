package com.athena.server.connectors

import com.athena.server.config.NtfyConfig
import com.athena.server.config.SecretString
import com.athena.server.services.ConnectorHealth
import com.athena.server.services.Notification
import com.athena.server.services.Priority
import com.athena.server.testing.MutableClock
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.jupiter.api.io.TempDir
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

class SystemConnectorsTest {
    @TempDir
    lateinit var dir: Path

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    @AfterTest
    fun stop() = scope.cancel()

    // ----- systemctl

    private fun systemctl(output: String = "active", exit: Int = 0): Systemctl {
        val tool = script(dir, "systemctl", "echo \"\$*\" >> '$dir/calls'\necho '$output'\nexit $exit")
        return Systemctl(tool, ProcessRunner())
    }

    private fun calls(): List<String> = dir.resolve("calls").let { if (Files.exists(it)) Files.readAllLines(it) else emptyList() }

    @Test
    fun `units are passed after a double dash and without a password prompt`() = runBlocking {
        val s = systemctl()
        assertTrue(s.start("gmail-mcp.service"))
        assertTrue(s.stop("cloudflared@athena.service"))
        assertTrue(s.restart("gmail-mcp.service"))
        s.isActive("gmail-mcp.service")
        assertEquals(
            listOf(
                "--no-ask-password start -- gmail-mcp.service",
                "--no-ask-password stop -- cloudflared@athena.service",
                "--no-ask-password restart -- gmail-mcp.service",
                "show --property=LoadState,ActiveState -- gmail-mcp.service",
            ),
            calls(),
        )
    }

    @Test
    fun `a unit that systemd doesn't know is unknown, not stopped`() = runBlocking {
        suspend fun state(said: String) = systemctl(said).isActive("cloudflared-athena.service")
        assertEquals(true, state("LoadState=loaded\nActiveState=active"))
        assertEquals(true, state("ActiveState=deactivating\nLoadState=loaded"), "still up while it stops")
        assertEquals(false, state("LoadState=loaded\nActiveState=inactive"))
        assertEquals(false, state("LoadState=loaded\nActiveState=failed"))
        assertEquals(false, state("LoadState=masked\nActiveState=inactive"))
        assertEquals(null, state("LoadState=not-found\nActiveState=inactive"))
        assertEquals(null, state(""))
    }

    @Test
    fun `anything that isn't a plain service name is refused before systemctl runs`() = runBlocking {
        val s = systemctl()
        val bad = listOf(
            "", ".service", "-H.service", "--host=evil.service", "a b.service", "a.service\nb.service", "../a.service", "a.service;id",
            "sshd.socket", "multi-user.target", "a".repeat(80) + ".service", "*.service",
        )
        for (unit in bad) {
            assertFalse(s.start(unit), unit)
            assertFalse(s.stop(unit), unit)
            assertNull(s.isActive(unit), unit)
        }
        assertEquals(emptyList(), calls())
    }

    @Test
    fun `a failed action is false, and no answer is unknown`() = runBlocking {
        assertFalse(systemctl(exit = 1).stop("a.service"))
        assertNull(systemctl("", 1).isActive("a.service"))
        assertNull(systemctl("Failed to connect to bus").isActive("a.service"))
        assertNull(Systemctl(dir.resolve("missing"), ProcessRunner()).isActive("a.service"))
    }

    // ----- Wake-on-LAN

    private val mac = byteArrayOf(0x00, 0x11, 0x22, 0x33, 0x44, 0xFF.toByte())

    @Test
    fun `the magic packet is 6 times FF and the MAC 16 times, sent three times`() = runBlocking {
        val packet = WakeOnLan.packet(mac)
        assertEquals(102, packet.size)
        assertTrue(packet.take(6).all { it == 0xFF.toByte() })
        for (i in 0 until 16) assertContentEquals(mac, packet.copyOfRange(6 + i * 6, 12 + i * 6))
        assertFailsWith<IllegalArgumentException> { WakeOnLan.packet(ByteArray(5)) }

        DatagramSocket(0, InetAddress.getLoopbackAddress()).use { listener ->
            listener.soTimeout = 2000
            WakeOnLan.send(mac, "127.0.0.1", listener.localPort, gap = Duration.ZERO)
            repeat(3) {
                val received = DatagramPacket(ByteArray(200), 200)
                listener.receive(received)
                assertContentEquals(packet, received.data.copyOf(received.length))
            }
        }
    }

    // ----- ntfy

    private val noDelays = List(3) { 1.milliseconds }

    private fun ntfy(server: Loopback, token: String? = "tk_test", delays: List<Duration> = noDelays) =
        NtfyNotifier(NtfyConfig(server.url("/topic-secret"), token?.let(::SecretString)), HttpFetcher(), MutableClock(), delays)

    private suspend fun until(condition: () -> Boolean) = withTimeout(5.seconds) { while (!condition()) delay(1) }

    @Test
    fun `an alert can't add headers, and its text arrives whole`() = runBlocking {
        Loopback { Loopback.Answer(200, "{}") }.use { server ->
            val n = Notification("Wake\r\nX-Evil: 1 é", "Line one\nüñí", Priority.HIGH, listOf("computer", "a,b", "x\r\ny"))
            assertTrue(ntfy(server).sendAndConfirm(n))
            val r = server.requests.single()
            assertEquals("POST", r.method)
            assertEquals("WakeX-Evil: 1", r.header("Title"))
            assertNull(r.header("X-Evil"))
            assertEquals("high", r.header("Priority"))
            assertEquals("computer", r.header("Tags"))
            assertEquals("Bearer tk_test", r.header("Authorization"))
            assertEquals("Line one\nüñí", r.body)
        }
    }

    @Test
    fun `an alert is retried while the server is broken and not lost`() = runBlocking {
        val hits = AtomicInteger()
        Loopback { Loopback.Answer(if (hits.incrementAndGet() < 3) 503 else 200) }.use { server ->
            val notifier = ntfy(server)
            notifier.start(scope)
            notifier.send(Notification("One", "first"))
            notifier.send(Notification("Two", "second"))
            until { server.requests.size == 4 }
            assertEquals(listOf("first", "first", "first", "second"), server.requests.map { it.body })
            until { notifier.statuses().single().let { it.health == ConnectorHealth.OK && it.checkedAt != null } }
        }
    }

    @Test
    fun `a refused alert is not retried and the token problem shows`() = runBlocking {
        Loopback { Loopback.Answer(403) }.use { server ->
            val notifier = ntfy(server)
            assertFalse(notifier.sendAndConfirm(Notification("One", "first")))
            assertEquals(1, server.requests.size)
            val status = notifier.statuses().single()
            assertEquals(ConnectorHealth.AUTH_FAILED, status.health)
            assertFalse("topic-secret" in status.detail.orEmpty())
        }
    }

    @Test
    fun `giving up on one alert doesn't stop the next one`() = runBlocking {
        val broken = java.util.concurrent.atomic.AtomicBoolean(true)
        Loopback { r -> Loopback.Answer(if (broken.get() && r.body == "first") 500 else 200) }.use { server ->
            val notifier = ntfy(server)
            notifier.start(scope)
            notifier.send(Notification("One", "first"))
            notifier.send(Notification("Two", "second"))
            until { server.requests.any { it.body == "second" } }
            assertEquals(noDelays.size + 1, server.requests.count { it.body == "first" })
        }
    }

    @Test
    fun `a flood drops the oldest alerts, and a confirmed one doesn't wait behind it`() = runBlocking {
        Loopback { Loopback.Answer(200) }.use { server ->
            val notifier = ntfy(server)
            repeat(200) { notifier.send(Notification("Flood", "$it")) }
            assertTrue(notifier.sendAndConfirm(Notification("Remote", "confirmed")))
            assertEquals(listOf("confirmed"), server.requests.map { it.body }, "the worker hasn't started")
            notifier.start(scope)
            until { server.requests.size == 65 }
            assertEquals((136..199).map { "$it" }, server.requests.drop(1).map { it.body })
        }
    }

    @Test
    fun `important alerts survive a flood of unimportant ones and go first`() = runBlocking {
        Loopback { Loopback.Answer(200) }.use { server ->
            val notifier = ntfy(server)
            notifier.send(Notification("Wake", "0"))
            notifier.send(Notification("Stolen", "important", Priority.HIGH))
            repeat(100) { notifier.send(Notification("Wake", "${it + 1}")) }
            notifier.start(scope)
            until { server.requests.size == 64 }
            assertEquals(listOf("important") + (38..100).map { "$it" }, server.requests.map { it.body })
        }
    }

    @Test
    fun `without a server nothing is confirmed`() = runBlocking {
        val off = NtfyNotifier(null, HttpFetcher(), MutableClock())
        off.send(Notification("One", "first"))
        assertFalse(off.configured)
        assertFalse(off.sendAndConfirm(Notification("One", "first")))
        assertEquals(ConnectorHealth.DISABLED, off.statuses().single().health)
    }
}
