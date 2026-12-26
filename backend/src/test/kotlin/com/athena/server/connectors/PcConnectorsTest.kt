package com.athena.server.connectors

import com.athena.server.config.PcConfig
import com.athena.server.config.SecretString
import com.athena.server.config.SunshineConfig
import com.athena.server.models.Actor
import com.athena.server.plugins.ApiException
import com.athena.server.services.ConnectorHealth
import com.athena.server.services.PcPowerState
import com.athena.server.testing.MutableClock
import com.athena.server.testing.RecordingAlerts
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.assertTimeoutPreemptively
import java.net.ServerSocket
import java.net.URI
import java.util.Base64
import kotlin.concurrent.thread
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

class PcConnectorsTest {
    private fun lhm(json: String): LhmReading = LhmClient.parse(assertNotNull(parseUpstreamJson(json)))

    private fun pcConfig(lhmUrl: URI? = URI("http://192.0.2.1:8085"), password: String? = null) = PcConfig(
        mac = ByteArray(6), broadcast = "127.0.0.1", wolPort = 9, displayAddress = "192.168.1.20",
        lhmUrl = lhmUrl, lhmUser = password?.let { "athena" }, lhmPassword = password?.let(::SecretString),
        baselineWatts = 40.0, psuEfficiency = 0.8, standbyWatts = 2.0,
    )

    // ----- LibreHardwareMonitor

    @Test
    fun `reads a newer Intel and NVIDIA tree, without the mainboard's or the built-in graphics' numbers`() {
        assertEquals(LhmReading(65.3, 31.5, 58.0, 44.0), lhm(LhmFixtures.INTEL_NVIDIA))
    }

    @Test
    fun `reads an older all-AMD tree with comma decimals, and the card instead of the CPU's own graphics`() {
        assertEquals(LhmReading(45.5, 18.0, 52.3, 41.0), lhm(LhmFixtures.AMD_NAMES_ONLY))
    }

    @Test
    fun `sensor ids are enough when the icons change`() {
        val json = LhmFixtures.INTEL_NVIDIA.replace("images_icon/", "icons/v2/").replace(".png", ".svg")
        assertEquals(LhmReading(65.3, 31.5, 58.0, 44.0), lhm(json))
    }

    @Test
    fun `only built-in graphics means no separate GPU power, because the CPU package includes it`() {
        val json = """{"Text":"PC","Children":[
            {"Text":"AMD Ryzen 5 8600G","ImageURL":"images_icon/cpu.png","Children":[{"Text":"Package","Value":"30.0 W"}]},
            {"Text":"AMD Radeon 760M Graphics","ImageURL":"images_icon/amd.png","Children":[
              {"Text":"GPU Package","Value":"12.0 W"},{"Text":"GPU Core","Value":"50.0 °C"}]}]}"""
        assertEquals(LhmReading(30.0, null, null, 50.0), lhm(json))
    }

    @Test
    fun `0 W for the CPU means the sensor driver isn't loaded, not that the PC draws nothing`() {
        assertNull(lhm(LhmFixtures.INTEL_NVIDIA.replace("65.3 W", "0.0 W")).cpuWatts)
        assertNull(lhm(LhmFixtures.INTEL_NVIDIA.replace("65.3 W", "")).cpuWatts)
        assertNull(lhm(LhmFixtures.INTEL_NVIDIA.replace("65.3 W", "-")).cpuWatts)
    }

    @Test
    fun `temperatures in Fahrenheit are converted`() {
        val r = lhm(LhmFixtures.INTEL_NVIDIA.replace("58.0 °C", "140.0 °F"))
        assertEquals(60.0, assertNotNull(r.cpuTempC), 0.001)
    }

    @Test
    fun `nonsense from the network is ignored, never an exception`() {
        val empty = LhmReading(null, null, null, null)
        for (json in listOf("[]", "1", "null", "{}", """{"Children":{"a":1}}""", """{"Text":{"x":1},"Value":[1],"ImageURL":null,"Children":[1,null,[]]}""")) {
            assertEquals(empty, lhm(json), json)
        }
        val absurd = LhmFixtures.INTEL_NVIDIA.replace("65.3 W", "999999.0 W").replace("31.5 W", "-5.0 W").replace("44.0 °C", "1e9 °C")
        assertEquals(LhmReading(null, null, 58.0, 52.0), lhm(absurd), "falls back to the hot spot")
    }

    @Test
    fun `an endless name doesn't keep the check busy`() {
        assertTimeoutPreemptively(java.time.Duration.ofSeconds(3)) {
            LhmClient.parse(parseUpstreamJson("""{"Children":[{"ImageURL":"a/intel.png","Text":"${"Arc ".repeat(200_000)}"}]}""")!!)
        }
    }

    @Test
    fun `a made-up pile of graphics cards doesn't add up to a power reading`() {
        val card = """{"Text":"Card","ImageURL":"nvidia.png","Children":[{"Text":"GPU Package","Value":"2999.0 W"}]}"""
        assertNull(lhm("""{"Children":[${List(50) { card }.joinToString(",")}]}""").gpuWatts)
    }

    @Test
    fun `the LibreHardwareMonitor client signs in and tells a refusal from silence`() = runBlocking {
        val expected = "Basic " + Base64.getEncoder().encodeToString("athena:pw".toByteArray())
        Loopback { r ->
            if (r.header("Authorization") == expected && r.path == "/data.json") Loopback.Answer(200, LhmFixtures.INTEL_NVIDIA) else Loopback.Answer(401)
        }.use { server ->
            assertEquals(65.3, LhmClient(pcConfig(server.url(), "pw"), HttpFetcher()).read().reading?.cpuWatts)
            assertEquals(LhmResult(answered = true, authFailed = true, reading = null), LhmClient(pcConfig(server.url(), "no"), HttpFetcher()).read())
        }
        Loopback { Loopback.Answer(200, "[".repeat(100_000)) }.use { server ->
            assertEquals(LhmResult(answered = true, authFailed = false, reading = null), LhmClient(pcConfig(server.url()), HttpFetcher()).read())
        }
        assertEquals(LhmResult.DOWN, LhmClient(pcConfig(URI("http://127.0.0.1:${closedPort()}")), HttpFetcher()).read())
    }

    // ----- Sunshine

    private fun serverInfo(game: Int, state: String?) = """<?xml version="1.0" encoding="utf-8"?>
        <root status_code="200"><hostname>PC</hostname><appversion>7.1.431.-1</appversion><HttpsPort>47984</HttpsPort>
        <mac>00:00:00:00:00:00</mac><PairStatus>0</PairStatus><currentgame>$game</currentgame>${state?.let { "<state>$it</state>" }.orEmpty()}</root>"""

    private fun streaming(xml: String) = SunshineClient.parseStreaming(xml.toByteArray())

    @Test
    fun `serverinfo tells whether an app is running`() {
        assertEquals(false, streaming(serverInfo(0, "SUNSHINE_SERVER_FREE")))
        assertEquals(true, streaming(serverInfo(881448767, "SUNSHINE_SERVER_BUSY")))
        assertEquals(true, streaming(serverInfo(1, null)))
        assertNull(streaming(serverInfo(0, null)), "no state means it can't be told")
        assertNull(streaming("<root><hostname><state>SUNSHINE_SERVER_BUSY</state></hostname></root>"), "only the top-level field counts")
        assertNull(streaming("<html><body>hi"))
        assertNull(streaming(""))
    }

    @Test
    fun `a hostile serverinfo can't read files, make requests or use up memory`() = runBlocking {
        Loopback { Loopback.Answer(200, "SUNSHINE_SERVER_BUSY") }.use { server ->
            val external = listOf("file:///etc/hostname", server.url("/x").toString()).map { target ->
                """<?xml version="1.0"?><!DOCTYPE root [<!ENTITY x SYSTEM "$target">]><root><state>&x;SUNSHINE_SERVER_BUSY</state></root>"""
            }
            val externalDtd = """<!DOCTYPE root SYSTEM "${server.url("/evil.dtd")}"><root><state>SUNSHINE_SERVER_BUSY</state></root>"""
            val parameter = """<!DOCTYPE root [<!ENTITY % p SYSTEM "${server.url("/p")}"> %p;]><root><state>SUNSHINE_SERVER_BUSY</state></root>"""
            for (xml in external + externalDtd + parameter) assertNull(streaming(xml), xml)
            assertNull(SunshineClient.parseStreaming(external[1].toByteArray(Charsets.UTF_16)))
            assertEquals(0, server.requests.size)
        }
        val laughs = (1..9).joinToString("") { "<!ENTITY l$it \"${"&l${it - 1};".repeat(10)}\">" }
        assertNull(streaming("""<!DOCTYPE root [<!ENTITY l0 "BUSY">$laughs]><root><state>&l9;</state></root>"""))
        assertNull(streaming("<a>".repeat(15_000)))
    }

    @Test
    fun `any answer on Sunshine's port means it is up`() = runBlocking {
        fun client(port: Int) = SunshineClient(SunshineConfig(URI("http://127.0.0.1:$port/serverinfo"), null), HttpFetcher(1.seconds))
        Loopback { Loopback.Answer(200, serverInfo(5, "SUNSHINE_SERVER_BUSY")) }.use {
            assertEquals(SunshineInfo(up = true, streaming = true), client(it.port).read())
        }
        Loopback { Loopback.Answer(404) }.use { assertEquals(SunshineInfo(up = true, streaming = null), client(it.port).read()) }
        ServerSocket(0).use { socket ->
            thread(isDaemon = true) { runCatching { while (true) socket.accept().close() } }
            assertEquals(SunshineInfo(up = true, streaming = null), client(socket.localPort).read(), "not HTTP, but the port is open")
        }
        assertEquals(SunshineInfo(up = false, streaming = null), client(closedPort()).read())
    }

    @Test
    fun `the stream page is up when it asks for a login, down when it is broken`() = runBlocking {
        fun client(url: URI?) = SunshineClient(SunshineConfig(URI("http://127.0.0.1:1/serverinfo"), url), HttpFetcher())
        Loopback { r -> Loopback.Answer(r.path.removePrefix("/").toInt()) }.use { server ->
            assertEquals(true, client(server.url("/200")).moonlightWebUp())
            assertEquals(true, client(server.url("/401")).moonlightWebUp())
            assertEquals(false, client(server.url("/502")).moonlightWebUp())
        }
        assertEquals(false, client(URI("http://127.0.0.1:${closedPort()}")).moonlightWebUp())
        assertNull(client(null).moonlightWebUp())
    }

    // ----- the power state

    private class Pc {
        var sunshine = false
        var streaming: Boolean? = null
        var sensors: LhmResult = LhmResult.DOWN
        var page: Boolean? = null

        val asLhm = LhmSource { sensors }
        val asSunshine = object : SunshineSource {
            override val streamPageSet get() = page != null
            override suspend fun read() = SunshineInfo(sunshine, streaming)
            override suspend fun moonlightWebUp() = page
        }

        fun on(cpu: Double? = 60.0, gpu: Double? = 20.0) {
            sunshine = true
            sensors = LhmResult(true, false, LhmReading(cpu, gpu, 50.0, 40.0))
        }

        fun off() {
            sunshine = false
            sensors = LhmResult.DOWN
        }
    }

    private val clock = MutableClock()
    private val alerts = RecordingAlerts()
    private val pc = Pc()
    private var packets = 0
    private fun monitor(send: suspend (PcConfig) -> Unit = { packets++ }) =
        PcMonitorService(pcConfig(), pc.asLhm, pc.asSunshine, clock, alerts, send)

    @Test
    fun `a wake goes to waking, then awake when the PC answers`() = runBlocking {
        val m = monitor()
        m.poll()
        assertEquals(PcPowerState.ASLEEP, m.current().state)
        clock.advance(5.seconds)
        val woken = m.wake(Actor.SYSTEM)
        assertEquals(PcPowerState.WAKING, woken.state)
        assertEquals(clock.millis(), woken.stateSince)
        assertNull(woken.watts, "unknown while it starts")
        assertEquals(1, packets)
        clock.advance(179.seconds)
        m.poll()
        assertEquals(PcPowerState.WAKING, m.current().state)
        pc.on()
        m.poll()
        assertEquals(PcPowerState.AWAKE, m.current().state)
        assertEquals(0, alerts.raised.size)
    }

    @Test
    fun `a PC that doesn't answer in 180 seconds is asleep again, with one alert`() = runBlocking {
        val m = monitor()
        m.poll()
        m.wake(Actor.SYSTEM)
        clock.advance(180.seconds)
        m.poll()
        m.poll()
        assertEquals(PcPowerState.ASLEEP, m.current().state)
        assertEquals(listOf("pc_wake_failed"), alerts.raised.map { it.rule })
    }

    @Test
    fun `pressing wake again starts the 180 seconds again`() = runBlocking {
        val m = monitor()
        m.wake(Actor.SYSTEM)
        val since = m.current().stateSince
        clock.advance(100.seconds)
        m.wake(Actor.SYSTEM)
        clock.advance(100.seconds)
        m.poll()
        assertEquals(PcPowerState.WAKING, m.current().state)
        assertEquals(since, m.current().stateSince)
    }

    @Test
    fun `awake turns to asleep only after three misses 30 seconds apart`() = runBlocking {
        val m = monitor()
        pc.on()
        m.poll()
        pc.off()
        repeat(10) { m.poll() }
        assertEquals(PcPowerState.AWAKE, m.current().state, "ten quick misses count as one")
        assertNull(m.current().watts, "unknown, not 0")
        clock.advance(30.seconds)
        m.poll()
        assertEquals(PcPowerState.AWAKE, m.current().state)
        clock.advance(30.seconds)
        m.poll()
        assertEquals(PcPowerState.ASLEEP, m.current().state)
        assertEquals(2.0, m.current().watts)
        assertFalse(m.current().wattsEstimated)
    }

    @Test
    fun `one answer resets the misses`() = runBlocking {
        val m = monitor()
        pc.on()
        m.poll()
        repeat(4) {
            pc.off()
            repeat(2) { clock.advance(30.seconds); m.poll() }
            pc.on()
            clock.advance(30.seconds)
            m.poll()
        }
        assertEquals(PcPowerState.AWAKE, m.current().state)
    }

    @Test
    fun `waking a PC that just went quiet counts as a wake`() = runBlocking {
        val m = monitor()
        pc.on()
        m.poll()
        assertEquals(PcPowerState.AWAKE, m.wake(Actor.SYSTEM).state, "it is up, nothing to do")
        pc.off()
        m.poll()
        assertEquals(PcPowerState.WAKING, m.wake(Actor.SYSTEM).state)
        clock.advance(200.seconds)
        m.poll()
        assertEquals(1, alerts.raised.size)
    }

    @Test
    fun `watts are the parts plus the baseline over the efficiency, or unknown`() = runBlocking {
        val m = monitor()
        assertNull(m.current().watts, "unknown before the first check")
        pc.on(cpu = 60.0, gpu = 20.0)
        m.poll()
        assertEquals((60.0 + 20.0 + 40.0) / 0.8, m.current().watts)
        assertTrue(m.current().wattsEstimated)
        pc.on(cpu = 60.0, gpu = null)
        m.poll()
        assertEquals(125.0, m.current().watts)
        pc.on(cpu = null, gpu = 20.0)
        m.poll()
        assertNull(m.current().watts, "a total without the CPU would be far too low")
        assertFalse(m.current().wattsEstimated)
        pc.sensors = LhmResult.DOWN
        m.poll()
        assertEquals(PcPowerState.AWAKE, m.current().state)
        assertNull(m.current().watts)
        assertFalse(m.current().lhmUp)
    }

    @Test
    fun `either program answering means awake, even one that refuses the password`() = runBlocking {
        val m = monitor()
        pc.sensors = LhmResult(answered = true, authFailed = true, reading = null)
        m.poll()
        assertEquals(PcPowerState.AWAKE, m.current().state)
        assertFalse(m.current().lhmUp)
        assertEquals(ConnectorHealth.AUTH_FAILED, m.statuses().first { it.id == "lhm" }.health)
    }

    @Test
    fun `streaming is unknown when Sunshine doesn't say, and false when the PC is off`() = runBlocking {
        val m = monitor()
        m.poll()
        assertEquals(false, m.current().streaming)
        pc.on()
        m.poll()
        assertNull(m.current().streaming)
        pc.streaming = true
        m.poll()
        assertEquals(true, m.current().streaming)
    }

    @Test
    fun `a packet that can't be sent is an error and doesn't change the state`() = runBlocking {
        val m = monitor { throw java.net.NoRouteToHostException("192.168.1.255") }
        val e = assertFailsWith<ApiException> { m.wake(Actor.SYSTEM) }
        assertFalse("192.168" in e.message)
        assertEquals(PcPowerState.ASLEEP, m.current().state)
        assertEquals(ConnectorHealth.DOWN, m.statuses().first { it.id == "wol" }.health)
        assertFailsWith<ApiException> { PcMonitorService(null, null, null, clock, alerts).wake(Actor.SYSTEM) }
        Unit
    }

    @Test
    fun `without a way to check the PC a wake never claims it failed`() = runBlocking {
        val m = PcMonitorService(pcConfig(lhmUrl = null), null, null, clock, alerts) { }
        m.wake(Actor.SYSTEM)
        clock.advance(200.seconds)
        m.poll()
        assertEquals(PcPowerState.ASLEEP, m.current().state)
        assertEquals(0, alerts.raised.size)
    }

    @Test
    fun `a sleeping PC is not a broken connector, but a missing program on a running PC is`() = runBlocking {
        val m = monitor()
        pc.page = false
        fun health(id: String) = m.statuses().first { it.id == id }.health
        m.poll()
        for (id in listOf("wol", "lhm", "sunshine", "moonlight-web")) assertEquals(ConnectorHealth.OK, health(id), id)
        pc.on()
        pc.sensors = LhmResult.DOWN
        m.poll()
        assertEquals(ConnectorHealth.OK, health("sunshine"))
        assertEquals(ConnectorHealth.DOWN, health("lhm"))
        assertEquals(ConnectorHealth.DOWN, health("moonlight-web"))
        pc.off()
        m.poll()
        assertEquals(ConnectorHealth.DEGRADED, health("lhm"), "it may only be falling asleep")
    }
}
