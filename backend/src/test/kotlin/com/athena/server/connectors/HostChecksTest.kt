package com.athena.server.connectors

import com.athena.server.config.Listener
import com.athena.server.testing.testConfig
import kotlinx.coroutines.runBlocking
import java.net.InetAddress
import java.net.ServerSocket
import java.nio.file.Files
import kotlin.io.path.ExperimentalPathApi
import kotlin.io.path.createDirectories
import kotlin.io.path.deleteRecursively
import kotlin.io.path.writeText
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals

class HostChecksTest {
    private val dir = Files.createTempDirectory("athena-host")
    private val system = testConfig().system.copy(procRoot = dir.resolve("proc"), sysRoot = dir.resolve("sys"))

    @OptIn(ExperimentalPathApi::class)
    @AfterTest
    fun clean() = dir.deleteRecursively()

    private fun file(path: String, text: String) = dir.resolve(path).also { it.parent.createDirectories() }.writeText(text)
    private fun swaps(vararg devices: String) =
        file("proc/swaps", "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n" + devices.joinToString("") { "$it    file\t\t524284\t\t0\t\t-2\n" })

    private fun swapsToDisk() = runBlocking { HostChecks(system, emptyList()).swapsToDisk() }

    @Test
    fun `swap on the SD card counts unless Athena's own limit is really there`() {
        assertEquals(null, swapsToDisk(), "it can't be read")
        swaps()
        assertEquals(false, swapsToDisk())
        swaps("/var/swap")
        assertEquals(true, swapsToDisk(), "the memory controller is off, so there is no limit to read")
        file("proc/self/cgroup", "0::/system.slice/athena.service\n")
        file("sys/fs/cgroup/system.slice/athena.service/memory.swap.max", "max\n")
        assertEquals(true, swapsToDisk())
        file("sys/fs/cgroup/system.slice/athena.service/memory.swap.max", "0\n")
        assertEquals(false, swapsToDisk())
    }

    @Test
    fun `compressed memory is not a disk, unless it has one behind it`() {
        swaps("/dev/zram0")
        assertEquals(false, swapsToDisk())
        file("sys/block/zram0/backing_dev", "none\n")
        assertEquals(false, swapsToDisk())
        file("sys/block/zram0/backing_dev", "/dev/loop0\n")
        assertEquals(true, swapsToDisk())
    }

    @Test
    fun `a port that Athena's own user can connect to is open to everyone`(): Unit = runBlocking {
        val open = ServerSocket(0, 5, InetAddress.getByName("127.0.0.1"))
        val closed = ServerSocket(0, 5, InetAddress.getByName("127.0.0.1")).use { it.localPort }
        open.use {
            assertEquals(false, HostChecks(system, listOf(Listener("127.0.0.1", closed))).portsOpen())
            assertEquals(true, HostChecks(system, listOf(Listener("127.0.0.1", closed), Listener("127.0.0.1", open.localPort))).portsOpen())
        }
    }
}
