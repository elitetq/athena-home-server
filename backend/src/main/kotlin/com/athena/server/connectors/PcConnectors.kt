package com.athena.server.connectors

import com.athena.server.config.PcConfig
import com.athena.server.config.SunshineConfig
import com.athena.server.models.Actor
import com.athena.server.plugins.Errors
import com.athena.server.services.AlertLevel
import com.athena.server.services.AlertSink
import com.athena.server.services.ConnectorHealth
import com.athena.server.services.ConnectorStatus
import com.athena.server.services.ConnectorStatusSource
import com.athena.server.services.PcMonitor
import com.athena.server.services.PcPowerState
import com.athena.server.services.PcSnapshot
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import org.slf4j.LoggerFactory
import java.io.ByteArrayInputStream
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Socket
import java.time.Clock
import java.util.Base64
import javax.xml.XMLConstants
import javax.xml.stream.XMLInputFactory
import javax.xml.stream.XMLStreamConstants
import javax.xml.stream.XMLStreamException
import kotlin.time.Duration.Companion.seconds

/**
 * CPU and GPU readings from LibreHardwareMonitor. [gpuWatts] leaves out graphics built into the CPU, whose power is
 * already in [cpuWatts].
 */
data class LhmReading(val cpuWatts: Double?, val gpuWatts: Double?, val cpuTempC: Double?, val gpuTempC: Double?)

/** One try at LibreHardwareMonitor. [answered] is true for any HTTP answer (so the PC is on), even a refusal. */
data class LhmResult(val answered: Boolean, val authFailed: Boolean, val reading: LhmReading?) {
    companion object {
        val DOWN = LhmResult(answered = false, authFailed = false, reading = null)
    }
}

fun interface LhmSource {
    suspend fun read(): LhmResult
}

/** LibreHardwareMonitor's web server (`/data.json`) on the PC. */
class LhmClient(private val config: PcConfig, private val http: HttpFetcher) : LhmSource {
    override suspend fun read(): LhmResult {
        val url = config.lhmUrl ?: return LhmResult.DOWN
        val headers = if (config.lhmUser != null && config.lhmPassword != null) {
            val basic = Base64.getEncoder().encodeToString("${config.lhmUser}:${config.lhmPassword.value}".toByteArray())
            mapOf("Authorization" to "Basic $basic")
        } else emptyMap()
        val res = http.get(url.resolve("/data.json"), headers, MAX_BODY) ?: return LhmResult.DOWN
        val reading = if (res.ok) parseUpstreamJson(res.text())?.let(::parse) else null
        return LhmResult(answered = true, authFailed = res.status == 401 || res.status == 403, reading = reading)
    }

    companion object {
        /** A real answer is around 100 KB. */
        private const val MAX_BODY = 1024 * 1024

        private const val MAX_NAME = 200

        /** More than any PC draws. Anything above it is a broken or hostile answer. */
        private const val MAX_WATTS = 3000.0

        private enum class Kind { CPU, GPU, INTEGRATED_GPU, OTHER }

        private class Hardware(val kind: Kind) {
            val watts = HashMap<String, Double>()
            val temps = HashMap<String, Double>()
            fun wattsBy(names: List<String>): Double? = names.firstNotNullOfOrNull(watts::get)
            fun tempBy(names: List<String>): Double? = names.firstNotNullOfOrNull(temps::get)
        }

        // Best name first. AMD CPUs call the package sensor just "Package".
        private val CPU_WATTS = listOf("cpu package", "package")
        private val CPU_TEMPS = listOf("cpu package", "core (tctl/tdie)", "core (tctl)", "core (tdie)", "package", "core max", "cpu cores")
        private val GPU_WATTS = listOf("gpu package", "gpu board power", "gpu power", "gpu ppt", "gpu core")
        private val GPU_TEMPS = listOf("gpu core", "gpu hot spot")

        /**
         * Walks the sensor tree. Newer versions tag sensors with `SensorId` (`/amdcpu/0/power/0`), which decides what
         * a sensor belongs to; older ones only have names and icons. Values look like `"65.3 W"` or `"45,0 °C"`.
         */
        fun parse(root: JsonElement): LhmReading {
            val found = mutableListOf<Hardware>()
            val byIdOnly = HashMap<String, Hardware>()

            fun walk(node: JsonObject, parent: Hardware) {
                // Cut before anything is matched: a name of a megabyte would keep a pattern busy for minutes.
                val name = node.text("Text").orEmpty().take(MAX_NAME)
                val byIcon = kindByIcon(node.text("ImageURL").orEmpty(), name)
                val id = (node.text("SensorId") ?: node.text("HardwareId")).orEmpty().lowercase()
                val byId = kindById(id)
                val own = when {
                    byIcon != null -> Hardware(byId ?: byIcon).also(found::add)
                    // The id says this sensor is from something else than the tree does. Believe the id.
                    byId != null && byId != parent.kind ->
                        byIdOnly.getOrPut(id.split('/').take(3).joinToString("/")) { Hardware(byId).also(found::add) }
                    else -> parent
                }
                node.text("Value")?.let(::reading)?.let { r ->
                    val into = if (r.unit == 'W') own.watts else own.temps
                    into.putIfAbsent(name.trim().lowercase(), r.value)
                }
                (node["Children"] as? JsonArray)?.forEach { child -> if (child is JsonObject) walk(child, own) }
            }
            if (root is JsonObject) walk(root, Hardware(Kind.OTHER))

            val cpus = found.filter { it.kind == Kind.CPU }
            val gpus = found.filter { it.kind == Kind.GPU }
            return LhmReading(
                // 0 W means the driver that reads the sensor isn't loaded: a running CPU always draws something.
                cpuWatts = cpus.mapNotNull { it.wattsBy(CPU_WATTS) }.sumOrNull()?.takeIf { it > 0 },
                gpuWatts = gpus.mapNotNull { it.wattsBy(GPU_WATTS) }.sumOrNull(),
                cpuTempC = cpus.mapNotNull { it.tempBy(CPU_TEMPS) }.maxOrNull(),
                gpuTempC = gpus.mapNotNull { it.tempBy(GPU_TEMPS) }.maxOrNull()
                    ?: found.filter { it.kind == Kind.INTEGRATED_GPU }.mapNotNull { it.tempBy(GPU_TEMPS) }.maxOrNull(),
            )
        }

        private fun List<Double>.sumOrNull(): Double? = if (isEmpty()) null else sum().takeIf { it <= MAX_WATTS }

        /** What a hardware node is, from its icon. Null for sensors and sensor groups, which belong to their parent. */
        private fun kindByIcon(url: String, name: String): Kind? = when (url.substringAfterLast('/').lowercase()) {
            "cpu.png" -> Kind.CPU
            "nvidia.png" -> Kind.GPU
            // Radeon graphics inside a Ryzen are named "... Graphics"; cards have a model name or number at the end.
            "ati.png", "amd.png" -> if (name.trim().endsWith("Graphics", ignoreCase = true)) Kind.INTEGRATED_GPU else Kind.GPU
            "intel.png" -> if (INTEL_CARD.containsMatchIn(name)) Kind.GPU else Kind.INTEGRATED_GPU
            "mainboard.png", "chip.png", "ram.png", "hdd.png", "nic.png", "power-supply.png", "battery.png" -> Kind.OTHER
            else -> null
        }

        private val INTEL_CARD = Regex("""\bArc\b.*\b[AB]\d{3}""", RegexOption.IGNORE_CASE)

        private fun kindById(id: String): Kind? = when {
            id.isEmpty() -> null
            listOf("/amdcpu", "/intelcpu", "/cpu", "/genericcpu").any(id::startsWith) -> Kind.CPU
            id.startsWith("/gpu-intel-integrated") -> Kind.INTEGRATED_GPU
            // AMD ids are the same for cards and built-in graphics, so the hardware's name decides (see kindByIcon).
            id.startsWith("/gpu-amd") || id.startsWith("/atigpu") -> null
            id.startsWith("/gpu") || id.startsWith("/nvidiagpu") -> Kind.GPU
            else -> Kind.OTHER
        }

        private class Reading(val value: Double, val unit: Char)

        private val VALUE = Regex("""^\s*(-?\d{1,6}(?:[.,]\d{1,6})?)\s*(\S{1,3})\s*$""")

        /** Power in watts or a temperature in °C; null for any other unit and for values that make no sense. */
        private fun reading(text: String): Reading? {
            val m = VALUE.matchEntire(text) ?: return null
            val value = m.groupValues[1].replace(',', '.').toDouble()
            val unit = m.groupValues[2]
            return when {
                unit == "W" -> Reading(value, 'W').takeIf { value in 0.0..MAX_WATTS }
                unit == "°C" -> Reading(value, 'C').takeIf { value in -50.0..150.0 }
                unit == "°F" -> ((value - 32) / 1.8).let { c -> Reading(c, 'C').takeIf { c in -50.0..150.0 } }
                else -> null
            }
        }
    }
}

/** What Sunshine's GameStream `serverinfo` says. [streaming] is null when Sunshine doesn't say (see DESIGN.md §11). */
data class SunshineInfo(val up: Boolean, val streaming: Boolean?)

interface SunshineSource {
    /** The address of moonlight-web-stream's page is set. */
    val streamPageSet: Boolean

    suspend fun read(): SunshineInfo

    /** Whether moonlight-web-stream's page answers, or null when its address isn't set. */
    suspend fun moonlightWebUp(): Boolean?
}

class SunshineClient(private val config: SunshineConfig, private val http: HttpFetcher) : SunshineSource {
    override val streamPageSet: Boolean get() = config.moonlightWebUrl != null

    override suspend fun read(): SunshineInfo {
        val res = http.get(config.serverInfoUrl, maxBody = MAX_XML)
        if (res == null || !res.ok) return SunshineInfo(up = res != null || portOpen(), streaming = null)
        return SunshineInfo(up = true, streaming = parseStreaming(res.body))
    }

    override suspend fun moonlightWebUp(): Boolean? {
        val url = config.moonlightWebUrl ?: return null
        // Its own login or a redirect to one still means it is running.
        return http.get(url)?.let { it.status < 500 } ?: false
    }

    /** Sunshine runs as a service at the Windows login screen, so its port answering means the PC is awake. */
    private suspend fun portOpen(): Boolean = withContext(Dispatchers.IO) {
        val url = config.serverInfoUrl
        val port = url.port.takeIf { it > 0 } ?: if (url.scheme == "https") 443 else 80
        try {
            Socket().use { it.connect(InetSocketAddress(url.host, port), 2000) }
            true
        } catch (e: IOException) {
            false
        }
    }

    companion object {
        private const val MAX_XML = 64 * 1024
        private const val MAX_DEPTH = 8

        /**
         * True while an app is running in Sunshine, false when it is free, null when the answer doesn't say or isn't
         * plain XML. DTDs and entities are off, so a hostile answer can't read files, make requests or blow up in
         * memory, and it is read as a stream, never as a tree.
         */
        fun parseStreaming(xml: ByteArray): Boolean? {
            var state: String? = null
            var game: String? = null
            try {
                val reader = parserFactory().createXMLStreamReader(ByteArrayInputStream(xml))
                var depth = 0
                var field: String? = null
                val text = StringBuilder()
                while (reader.hasNext()) {
                    when (reader.next()) {
                        XMLStreamConstants.DTD, XMLStreamConstants.ENTITY_REFERENCE -> return null
                        XMLStreamConstants.START_ELEMENT -> {
                            if (++depth > MAX_DEPTH) return null
                            field = reader.localName.takeIf { depth == 2 }
                            text.clear()
                        }
                        XMLStreamConstants.CHARACTERS, XMLStreamConstants.CDATA ->
                            if (field != null && text.length < 64) text.append(reader.text.take(64))
                        XMLStreamConstants.END_ELEMENT -> {
                            depth--
                            when (field) {
                                "state" -> state = state ?: text.trim().toString()
                                "currentgame" -> game = game ?: text.trim().toString()
                            }
                            field = null
                        }
                    }
                }
            } catch (e: XMLStreamException) {
                return null
            }
            val app = game?.toLongOrNull()
            return when {
                state?.contains("BUSY", ignoreCase = true) == true -> true
                app != null && app != 0L -> true
                state?.contains("FREE", ignoreCase = true) == true -> false
                else -> null
            }
        }

        private fun parserFactory(): XMLInputFactory = XMLInputFactory.newDefaultFactory().apply {
            setProperty(XMLInputFactory.SUPPORT_DTD, false)
            setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, false)
            setProperty(XMLInputFactory.IS_REPLACING_ENTITY_REFERENCES, false)
            setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, "")
        }
    }
}

/**
 * The PC's power state (issue 10) from Sunshine and LibreHardwareMonitor, polled in the background:
 * asleep → waking on a wake; waking → awake when either answers, or back to asleep with "The PC didn't wake" after
 * [WAKE_TIMEOUT_MS]; awake → asleep after [MISSES_TO_SLEEP] failed probes [MISS_SPACING_MS] apart.
 *
 * Watts follow issue 8: asleep is the standby draw (0 by default). Awake without a CPU reading, waking, and before
 * the first check are unknown (null), never 0.
 */
class PcMonitorService(
    private val config: PcConfig?,
    private val lhm: LhmSource?,
    private val sunshine: SunshineSource?,
    private val clock: Clock,
    private val alerts: AlertSink,
    private val sendWakePacket: suspend (PcConfig) -> Unit = { WakeOnLan.send(it.mac, it.broadcast, it.wolPort) },
) : PcMonitor, ConnectorStatusSource {
    private class Probe(val lhm: LhmResult?, val sunshine: SunshineInfo?, val streamPage: Boolean?) {
        val answered: Boolean get() = lhm?.answered == true || sunshine?.up == true
    }

    private val log = LoggerFactory.getLogger(PcMonitorService::class.java)
    private val lock = Any()
    private val poller = Poller("PC", ::interval, ::poll)

    @Volatile private var snapshot = PcSnapshot(
        PcPowerState.ASLEEP, null, false, null, null, null, null, false, false, null, clock.millis(), 0,
    )
    @Volatile private var lastProbe: Probe? = null
    @Volatile private var wakeStatus: Pair<ConnectorHealth, Long?> =
        (if (config == null) ConnectorHealth.DISABLED else ConnectorHealth.OK) to null

    // Guarded by lock.
    private var misses = 0
    private var lastMissAt = 0L
    private var wakeSentAt = 0L

    override val configured: Boolean get() = config != null

    override fun current(): PcSnapshot = snapshot

    fun start(scope: CoroutineScope) {
        if (config != null) poller.start(scope)
    }

    override suspend fun wake(actor: Actor): PcSnapshot {
        val pc = config ?: throw Errors.notConfigured("Wake-on-LAN")
        try {
            sendWakePacket(pc)
        } catch (e: IOException) {
            log.warn("Could not send the wake packet: {}", e.javaClass.simpleName)
            wakeStatus = ConnectorHealth.DOWN to clock.millis()
            throw Errors.unavailable("The Pi couldn't send the wake packet. Check its network connection.")
        }
        val now = clock.millis()
        wakeStatus = ConnectorHealth.OK to now
        val result = synchronized(lock) {
            wakeSentAt = now
            // A PC that stopped answering has probably just gone to sleep, whatever the state still says.
            if (snapshot.state == PcPowerState.ASLEEP || snapshot.state == PcPowerState.AWAKE && misses > 0) {
                snapshot = snapshot.copy(state = PcPowerState.WAKING, watts = null, wattsEstimated = false, streaming = false, stateSince = now)
            }
            snapshot
        }
        poller.kick()
        return result
    }

    private fun interval() = when (snapshot.state) {
        PcPowerState.WAKING -> 3.seconds
        PcPowerState.AWAKE -> 10.seconds
        PcPowerState.ASLEEP -> 30.seconds
    }

    internal suspend fun poll() {
        val pc = config ?: return
        val probe = coroutineScope {
            val sun = async { sunshine?.read() }
            val sensors = async { if (pc.lhmUrl != null) lhm?.read() else null }
            val page = async { sunshine?.moonlightWebUp() }
            Probe(sensors.await(), sun.await(), page.await())
        }
        val wakeFailed = synchronized(lock) { apply(pc, probe, clock.millis()) }
        // Without a probe there is no way to tell, so there is nothing to warn about.
        if (wakeFailed && (probe.lhm != null || probe.sunshine != null)) {
            alerts.raise(
                "pc_wake_failed", "pc", AlertLevel.WARN, "The PC didn't wake",
                "The wake packet was sent but the PC didn't answer within 3 minutes. Check that it is plugged in by " +
                    "Ethernet and that Wake-on-LAN is on in its BIOS and network adapter settings.",
            )
        }
    }

    /** Moves the state machine on one step. Returns true when a wake just failed. */
    private fun apply(pc: PcConfig, probe: Probe, now: Long): Boolean {
        val prev = snapshot
        var wakeFailed = false
        val state = when {
            probe.answered -> PcPowerState.AWAKE
            prev.state == PcPowerState.WAKING -> {
                wakeFailed = now - wakeSentAt >= WAKE_TIMEOUT_MS
                if (wakeFailed) PcPowerState.ASLEEP else PcPowerState.WAKING
            }
            prev.state == PcPowerState.AWAKE -> {
                if (misses == 0 || now - lastMissAt >= MISS_SPACING_MS) {
                    misses++
                    lastMissAt = now
                }
                if (misses >= MISSES_TO_SLEEP) PcPowerState.ASLEEP else PcPowerState.AWAKE
            }
            else -> PcPowerState.ASLEEP
        }
        if (state != PcPowerState.AWAKE || probe.answered) misses = 0
        val reading = probe.lhm?.reading
        val watts = when (state) {
            PcPowerState.AWAKE -> reading?.cpuWatts?.let { (it + (reading.gpuWatts ?: 0.0) + pc.baselineWatts) / pc.psuEfficiency }
            PcPowerState.WAKING -> null
            PcPowerState.ASLEEP -> pc.standbyWatts
        }
        lastProbe = probe
        snapshot = PcSnapshot(
            state = state,
            watts = watts,
            wattsEstimated = state == PcPowerState.AWAKE && watts != null,
            cpuWatts = reading?.cpuWatts,
            gpuWatts = reading?.gpuWatts,
            cpuTempC = reading?.cpuTempC,
            gpuTempC = reading?.gpuTempC,
            sunshineUp = probe.sunshine?.up == true,
            lhmUp = reading != null,
            streaming = if (state == PcPowerState.AWAKE) probe.sunshine?.streaming else false,
            stateSince = if (state != prev.state) now else prev.stateSince,
            checkedAt = now,
        )
        return wakeFailed
    }

    override fun statuses(): List<ConnectorStatus> {
        val (snap, probe) = synchronized(lock) { snapshot to lastProbe }
        val (wolHealth, wolAt) = wakeStatus
        return listOf(
            ConnectorStatus(
                "wol", "Wake-on-LAN", wolHealth,
                if (wolHealth == ConnectorHealth.DOWN) "The last wake packet couldn't be sent." else null, wolAt,
            ),
            onPc("lhm", "PC sensors (LibreHardwareMonitor)", config?.lhmUrl != null && lhm != null, snap, probe) {
                when {
                    it.lhm?.authFailed == true -> ConnectorHealth.AUTH_FAILED to "It refused the user name or password."
                    it.lhm?.reading == null && it.lhm?.answered == true -> ConnectorHealth.DEGRADED to "Its answer couldn't be read."
                    it.lhm?.reading == null -> null
                    it.lhm.reading.cpuWatts == null -> ConnectorHealth.DEGRADED to "It doesn't report CPU power. Run it as administrator."
                    else -> ConnectorHealth.OK to null
                }
            },
            onPc("sunshine", "Sunshine", config != null && sunshine != null, snap, probe) {
                if (it.sunshine?.up == true) ConnectorHealth.OK to null else null
            },
            onPc("moonlight-web", "Browser stream", config != null && sunshine?.streamPageSet == true, snap, probe) {
                if (it.streamPage == true) ConnectorHealth.OK to null else null
            },
        )
    }

    /**
     * The status of a program on the PC. [read] gives null when it didn't answer, which is only a fault while
     * something else shows that the PC is up: a sleeping PC must not raise "a connector is down" every night.
     */
    private fun onPc(
        id: String, label: String, set: Boolean, snap: PcSnapshot, probe: Probe?, read: (Probe) -> Pair<ConnectorHealth, String?>?,
    ): ConnectorStatus {
        if (!set) return ConnectorStatus(id, label, ConnectorHealth.DISABLED, null, null)
        if (probe == null) return ConnectorStatus(id, label, ConnectorHealth.DEGRADED, "Not checked yet.", null)
        val (health, detail) = read(probe) ?: when {
            probe.answered -> ConnectorHealth.DOWN to "The PC is on but this doesn't answer."
            snap.state == PcPowerState.AWAKE -> ConnectorHealth.DEGRADED to "The PC stopped answering."
            snap.state == PcPowerState.WAKING -> ConnectorHealth.OK to "The PC is starting."
            else -> ConnectorHealth.OK to "The PC is asleep."
        }
        return ConnectorStatus(id, label, health, detail, snap.checkedAt)
    }

    companion object {
        const val WAKE_TIMEOUT_MS = 180_000L
        const val MISS_SPACING_MS = 30_000L
        const val MISSES_TO_SLEEP = 3
    }
}
