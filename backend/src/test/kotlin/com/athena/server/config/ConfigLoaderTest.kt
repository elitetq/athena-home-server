package com.athena.server.config

import com.athena.server.testing.randomKey
import com.athena.server.testing.testEnv
import java.nio.file.Files
import kotlin.io.path.ExperimentalPathApi
import kotlin.io.path.deleteRecursively
import kotlin.io.path.writeText
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ConfigLoaderTest {
    private val dir = Files.createTempDirectory("athena-config")

    @OptIn(ExperimentalPathApi::class)
    @AfterTest
    fun clean() = dir.deleteRecursively()

    private fun load(vararg env: Pair<String, String?>, forAdmin: Boolean = false) = ConfigLoader.load(testEnv(env.toMap()), forAdmin)
    private fun problems(vararg env: Pair<String, String?>) = assertFailsWith<ConfigException> { load(*env) }.problems

    @Test
    fun `the ports are ones that no ordinary program can take`() {
        val listeners = load().listeners
        assertEquals(listOf(880, 881), listOf(listeners.tunnel?.port, listeners.private?.port))
        val said = problems("ATHENA_TUNNEL_LISTEN" to "127.0.0.1:8080", "ATHENA_PRIVATE_LISTEN" to "127.0.0.1:1024")
        assertEquals(2, said.count { "below 1024" in it }, "$said")
        assertEquals(8080, load("ATHENA_TUNNEL_LISTEN" to "127.0.0.1:8080", "ATHENA_DEV" to "true").listeners.tunnel?.port)
    }

    @Test
    fun `the admin tool works without the connectors' passwords, the server doesn't`() {
        val env = arrayOf<Pair<String, String?>>(
            "ATHENA_PIHOLE_URL" to "http://127.0.0.1:8053", "ATHENA_LHM_URL" to "http://100.64.0.9:8085", "ATHENA_LHM_USER" to "athena",
            "ATHENA_PC_MAC" to "00:11:22:33:44:55", "ATHENA_PC_BROADCAST" to "192.168.1.255",
        )
        assertEquals(2, problems(*env).size)
        val config = load(*env, forAdmin = true)
        assertNull(config.pihole)
        assertNull(config.pc?.lhmUser)
        assertNotNull(load(*env, "ATHENA_PIHOLE_PASSWORD" to "x", "ATHENA_LHM_PASSWORD" to "y").pihole)
    }

    @Test
    fun `secrets come from systemd, one by one or as a whole folder`() {
        val single = randomKey()
        val folder = randomKey()
        dir.resolve("athena-secret-key").writeText("$single\n")
        fun key() = java.util.Base64.getEncoder().encodeToString(load("CREDENTIALS_DIRECTORY" to "$dir").secretKey.copy())
        assertEquals(single, key())
        dir.resolve("athena_athena-secret-key").writeText("$folder\n")
        assertEquals(folder, key())
    }

    @Test
    fun `a placeholder that was left in is named`() {
        val said = problems("ATHENA_NTFY_URL" to "https://ntfy.sh/REPLACE_WITH_A_LONG_RANDOM_TOPIC")
        assertTrue(said.single().startsWith("ATHENA_NTFY_URL still has the placeholder"), "$said")
    }

    @Test
    fun `plain http over the home network is pointed out, not over Tailscale or on the Pi`() {
        fun warnings(host: String) = load(
            "ATHENA_LHM_URL" to "http://$host:8085", "ATHENA_PC_MAC" to "00:11:22:33:44:55", "ATHENA_PC_BROADCAST" to "192.168.1.255",
            "ATHENA_CF_ACCESS_EMAILS" to "owner@example.com", "ATHENA_TAILSCALE_OWNER" to "owner@example.com",
        ).warnings
        assertEquals(1, warnings("192.168.1.10").size)
        for (safe in listOf("127.0.0.1", "100.64.0.9", "pc.tail1234.ts.net", "[fd7a:115c:a1e0::9]")) assertEquals(emptyList(), warnings(safe), safe)
    }

    @Test
    fun `missing Cloudflare email allowlist or Tailscale owner produces startup warnings`() {
        val warnings = load().warnings
        assertTrue(warnings.any { "ATHENA_CF_ACCESS_EMAILS" in it }, "$warnings")
        assertTrue(warnings.any { "ATHENA_TAILSCALE_OWNER" in it }, "$warnings")
        assertEquals(emptyList(), load("ATHENA_CF_ACCESS_EMAILS" to "owner@example.com", "ATHENA_TAILSCALE_OWNER" to "owner@example.com").warnings)
    }

    @Test
    fun `journalctl SD error reading is off by default and warns when enabled`() {
        assertNull(load().system.journalctl)
        val warned = load(
            "ATHENA_CF_ACCESS_EMAILS" to "owner@example.com",
            "ATHENA_TAILSCALE_OWNER" to "owner@example.com",
            "ATHENA_SD_ERRORS_FROM_JOURNAL" to "true",
        )
        assertTrue(warned.warnings.any { "ATHENA_SD_ERRORS_FROM_JOURNAL" in it }, "${warned.warnings}")
    }

    @Test
    fun `remote desktop without Cloudflare Access requires a Tailscale stream URL`() {
        val bad = problems(
            "ATHENA_REMOTE_ENABLED" to "true",
            "ATHENA_STREAM_URL" to "https://stream.example.com/",
            "ATHENA_STREAM_VIA_CLOUDFLARE" to "false",
            "ATHENA_PC_MAC" to "00:11:22:33:44:55",
            "ATHENA_PC_BROADCAST" to "192.168.1.255",
        )
        assertTrue(bad.any { "ATHENA_STREAM_URL" in it && "Tailscale" in it }, "$bad")
        val ts = load(
            "ATHENA_REMOTE_ENABLED" to "true",
            "ATHENA_STREAM_URL" to "https://pi.tail1234.ts.net/",
            "ATHENA_STREAM_VIA_CLOUDFLARE" to "false",
            "ATHENA_PC_MAC" to "00:11:22:33:44:55",
            "ATHENA_PC_BROADCAST" to "192.168.1.255",
        )
        assertEquals("https://pi.tail1234.ts.net/", ts.remote.streamUrl.toString())
    }

    @Test
    fun `the kill switch gets what it needs from settings that are wrong`() {
        val config = ConfigLoader.emergency(
            mapOf(
                "ATHENA_DATA_DIR" to "$dir", "ATHENA_TUNNEL_UNIT" to "cloudflared-athena.service", "ATHENA_STREAM_TUNNEL_UNIT" to "--host=evil",
                "ATHENA_SECRET_KEY" to "nonsense", "ATHENA_ENV_FILE" to "$dir/missing",
            ),
        )
        assertEquals(dir, config.dataDir)
        assertEquals(listOf("cloudflared-athena.service"), config.tunnelUnits)
    }
}
