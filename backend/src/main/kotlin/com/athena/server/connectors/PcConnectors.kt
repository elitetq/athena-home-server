package com.athena.server.connectors

import com.athena.server.config.PcConfig
import com.athena.server.config.SunshineConfig
import com.athena.server.models.Actor
import com.athena.server.services.AlertLevel
import com.athena.server.services.AlertSink
import com.athena.server.services.AuditLog
import com.athena.server.services.AuditType
import com.athena.server.services.PcMonitor
import com.athena.server.services.PcPowerState
import com.athena.server.services.PcSnapshot
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.slf4j.LoggerFactory
import org.w3c.dom.Document
import java.io.ByteArrayInputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.time.Clock
import java.util.Base64
import javax.xml.XMLConstants
import javax.xml.parsers.DocumentBuilderFactory
import kotlin.time.Duration.Companion.seconds

/** CPU and GPU readings from LibreHardwareMonitor's web server (`/data.json`) on the PC. */
data class LhmReading(val cpuWatts: Double?, val gpuWatts: Double?, val cpuTempC: Double?, val gpuTempC: Double?)

class LhmClient(private val config: PcConfig, private val http: HttpFetcher) {
    suspend fun read(): LhmReading? {
        val url = config.lhmUrl ?: return null
        val headers = if (config.lhmUser != null && config.lhmPassword != null) {
            mapOf("Authorization" to "Basic " + Base64.getEncoder().encodeToString("${config.lhmUser}:${config.lhmPassword.value}".toByteArray()))
        } else emptyMap()
        val res = http.get(url.resolve("/data.json"), headers) ?: return null
        if (!res.ok) return null
        return runCatching { parse(Json.parseToJsonElement(res.text())) }.getOrNull()
    }

    companion object {
        /**
         * Walks the sensor tree. Newer versions tag sensors with `SensorId` (`/amdcpu/0/power/0`, `/gpu-nvidia/0/...`);
         * older ones only have names, so both are understood. Values look like `"65.3 W"` or `"45,0 °C"`.
         */
        fun parse(root: JsonElement): LhmReading {
            var cpuW: Double? = null
            var gpuW: Double? = null
            var cpuT: Double? = null
            var gpuT: Double? = null

            fun walk(node: JsonObject, hardware: String) {
                val text = node["Text"]?.jsonPrimitive?.content.orEmpty()
                val image = node["ImageURL"]?.jsonPrimitive?.content.orEmpty().lowercase()
                val id = node["SensorId"]?.jsonPrimitive?.content.orEmpty().lowercase()
                val kind = when {
                    "cpu" in image || id.startsWith("/amdcpu") || id.startsWith("/intelcpu") -> "cpu"
                    "nvidia" in image || "ati" in image || "amd" in image && "cpu" !in image || id.startsWith("/gpu") -> "gpu"
                    else -> hardware
                }
                val value = node["Value"]?.jsonPrimitive?.content?.let(::number)
                val unitW = node["Value"]?.jsonPrimitive?.content?.trim()?.endsWith("W") == true
                val unitC = node["Value"]?.jsonPrimitive?.content?.contains("°C") == true
                if (value != null) {
                    when {
                        kind == "cpu" && unitW && text.equals("CPU Package", true) -> cpuW = cpuW ?: value
                        kind == "cpu" && unitC && (text.equals("CPU Package", true) || text.startsWith("Core (Tctl", true)) -> cpuT = cpuT ?: value
                        kind == "gpu" && unitW && (text.contains("Package", true) || text.contains("Board", true) || text.equals("GPU Power", true)) ->
                            gpuW = gpuW ?: value
                        kind == "gpu" && unitC && text.equals("GPU Core", true) -> gpuT = gpuT ?: value
                    }
                }
                (node["Children"] as? JsonArray)?.forEach { child -> (child as? JsonObject)?.let { walk(it, kind) } }
            }
            (root as? JsonObject)?.let { walk(it, "") }
            return LhmReading(cpuW, gpuW, cpuT, gpuT)
        }

        private val NUMBER = Regex("""-?\d+(?:[.,]\d+)?""")

        fun number(s: String): Double? = NUMBER.find(s)?.value?.replace(',', '.')?.toDoubleOrNull()
    }
}

/** What Sunshine's GameStream `serverinfo` says. [streaming] is null when Sunshine doesn't say (see DESIGN.md §11). */
data class SunshineInfo(val up: Boolean, val streaming: Boolean?)

class SunshineClient(private val config: SunshineConfig, private val http: HttpFetcher) {
    suspend fun read(): SunshineInfo {
        val res = http.get(config.serverInfoUrl)
        if (res == null || !res.ok) return SunshineInfo(up = tcpOpen(), streaming = null)
        return parse(res.body)
    }

    suspend fun moonlightWebUp(): Boolean? {
        val url = config.moonlightWebUrl ?: return null
        val res = http.get(url) ?: return false
        return res.status in 200..399
    }

    /** Sunshine runs as a service at the Windows login screen, so its port answering means the PC is awake. */
    private suspend fun tcpOpen(): Boolean = withContext(Dispatchers.IO) {
        val host = config.serverInfoUrl.host
        val port = config.serverInfoUrl.port.takeIf { it > 0 } ?: 47989
        runCatching { Socket().use { it.connect(InetSocketAddress(host, port), 2000); true } }.getOrDefault(false)
    }

    companion object {
        /** XML with DTDs and external entities turned off, so a hostile answer can't read files or make requests. */
        fun parse(xml: ByteArray): SunshineInfo {
            val doc = runCatching { secureParser().parse(ByteArrayInputStream(xml)) }.getOrNull() ?: return SunshineInfo(true, null)
            val state = text(doc, "state")
            val game = text(doc, "currentgame")?.toLongOrNull()
            val streaming = when {
                state?.contains("BUSY", ignoreCase = true) == true -> true
                game != null && game != 0L -> true
                state?.contains("FREE", ignoreCase = true) == true -> false
                else -> null
            }
            return SunshineInfo(true, streaming)
        }

        private fun text(doc: Document, tag: String): String? =
            doc.getElementsByTagName(tag).takeIf { it.length > 0 }?.item(0)?.textContent?.trim()

        private fun secureParser() = DocumentBuilderFactory.newInstance().apply {
            setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)
            setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
            setFeature("http://xml.org/sax/features/external-general-entities", false)
            setFeature("http://xml.org/sax/features/external-parameter-entities", false)
            isXIncludeAware = false
            isExpandEntityReferences = false
        }.newDocumentBuilder()
    }
}

/**
 * The PC's power state (issue 10) from Sunshine and LibreHardwareMonitor, polled in the background:
 * asleep → waking on a wake; waking → awake when either answers, or back to asleep with "The PC didn't wake" after
 * [WAKE_TIMEOUT_MS]; awake → asleep after three failed probes. Watts follow issue 8: asleep is the standby draw
 * (0 by default), awake without LibreHardwareMonitor is unknown (null), never 0.
 */
class PcMonitorService(
    private val config: PcConfig?,
    private val lhm: LhmClient?,
    private val sunshine: SunshineClient?,
    private val clock: Clock,
    private val audit: AuditLog,
    private val alerts: AlertSink,
) : PcMonitor {
    private val log = LoggerFactory.getLogger(PcMonitorService::class.java)

    @Volatile private var snapshot = PcSnapshot(
        PcPowerState.ASLEEP, config?.standbyWatts, false, null, null, null, null, false, false, null, clock.millis(), 0,
    )
    @Volatile private var misses = 0
    @Volatile private var wakeSentAt = 0L

    override val configured: Boolean get() = config != null

    override fun current(): PcSnapshot = snapshot

    override suspend fun wake(actor: Actor): PcSnapshot {
        val pc = config ?: throw com.athena.server.plugins.Errors.notConfigured("Wake-on-LAN")
        WakeOnLan.send(pc.mac, pc.broadcast, pc.wolPort)
        audit.record(AuditType.PC_WAKE, actor)
        val now = clock.millis()
        wakeSentAt = now
        if (snapshot.state == PcPowerState.ASLEEP) snapshot = snapshot.copy(state = PcPowerState.WAKING, stateSince = now)
        return snapshot
    }

    fun start(scope: CoroutineScope) {
        if (config == null) return
        scope.launch {
            while (isActive) {
                runCatching { poll() }.onFailure { log.warn("PC check failed: {}", it.javaClass.simpleName) }
                delay(if (snapshot.state == PcPowerState.WAKING) 3.seconds else 10.seconds)
            }
        }
    }

    internal suspend fun poll() {
        val pc = config ?: return
        val now = clock.millis()
        val sun = sunshine?.read()
        val reading = lhm?.read()
        val up = sun?.up == true || reading != null
        val prev = snapshot
        val state = when {
            up -> PcPowerState.AWAKE
            prev.state == PcPowerState.WAKING && now - wakeSentAt < WAKE_TIMEOUT_MS -> PcPowerState.WAKING
            prev.state == PcPowerState.WAKING -> {
                alerts.raise("pc_wake_failed", "pc", AlertLevel.WARN, "The PC didn't wake",
                    "The wake packet was sent but the PC didn't answer within 3 minutes. Check that it is plugged in by Ethernet and that Wake-on-LAN is on in its BIOS and network adapter settings.")
                PcPowerState.ASLEEP
            }
            prev.state == PcPowerState.AWAKE && ++misses < 3 -> PcPowerState.AWAKE
            else -> PcPowerState.ASLEEP
        }
        if (up) misses = 0
        val watts = when (state) {
            PcPowerState.AWAKE -> reading?.let { r ->
                if (r.cpuWatts == null && r.gpuWatts == null) null
                else ((r.cpuWatts ?: 0.0) + (r.gpuWatts ?: 0.0) + pc.baselineWatts) / pc.psuEfficiency
            }
            else -> pc.standbyWatts
        }
        snapshot = PcSnapshot(
            state = state,
            watts = watts,
            wattsEstimated = state == PcPowerState.AWAKE && watts != null,
            cpuWatts = reading?.cpuWatts,
            gpuWatts = reading?.gpuWatts,
            cpuTempC = reading?.cpuTempC,
            gpuTempC = reading?.gpuTempC,
            sunshineUp = sun?.up == true,
            lhmUp = reading != null,
            streaming = if (state == PcPowerState.AWAKE) sun?.streaming else false,
            stateSince = if (state != prev.state) now else prev.stateSince,
            checkedAt = now,
        )
    }

    companion object {
        const val WAKE_TIMEOUT_MS = 180_000L
    }
}
