package com.athena.server.connectors

import com.athena.server.config.Listener
import com.athena.server.config.SystemConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.IOException
import java.net.ConnectException
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.file.Files
import java.nio.file.Path

/** What `deploy/` sets up on the Pi around Athena. Null when it can't be told. */
interface HostProtection {
    /** Memory with keys in it could be written to the SD card. */
    suspend fun swapsToDisk(): Boolean?

    /** Any program on the Pi could connect to Athena's ports, and pose as one of the owner's devices. */
    suspend fun portsOpen(): Boolean?
}

/** Looks whether that protection really works, because parts of it can be missing or get lost without an error. */
class HostChecks(private val config: SystemConfig, private val listeners: List<Listener>) : HostProtection {
    override suspend fun swapsToDisk(): Boolean? = withContext(Dispatchers.IO) {
        val devices = read(config.procRoot.resolve("swaps"))?.lines()?.drop(1)?.map { it.substringBefore(' ').substringBefore('\t') }
            ?.filter { it.isNotEmpty() } ?: return@withContext null
        // Athena's own limit, `MemorySwapMax=0`. It isn't there while the Pi's memory controller is off.
        devices.any(::isOnDisk) && ownLimit() != "0"
    }

    /** Compressed memory (zram) is not a disk, unless it was given a file to move old pages to. */
    private fun isOnDisk(device: String): Boolean {
        val name = device.removePrefix("/dev/")
        if (!name.startsWith("zram")) return true
        return read(config.sysRoot.resolve("block/$name/backing_dev"))?.trim().let { it != null && it != "none" }
    }

    private fun ownLimit(): String? {
        val group = read(config.procRoot.resolve("self/cgroup"))?.lines()?.firstOrNull { it.startsWith("0::/") } ?: return null
        return read(config.sysRoot.resolve("fs/cgroup").resolve(group.removePrefix("0::/")).resolve("memory.swap.max"))?.trim()
    }

    /** Tries it. The rules in `deploy/nftables` don't let Athena's own user in either. */
    override suspend fun portsOpen(): Boolean? = withContext(Dispatchers.IO) {
        val answers = listeners.map(::connects)
        if (true in answers) true else if (null in answers) null else false
    }

    private fun connects(to: Listener): Boolean? = try {
        Socket().use { it.connect(InetSocketAddress(to.host, to.port), CONNECT_MS) }
        true
    } catch (e: ConnectException) {
        false
    } catch (e: IOException) {
        null
    }

    private fun read(path: Path): String? = try {
        Files.readString(path)
    } catch (e: IOException) {
        null
    }

    private companion object {
        const val CONNECT_MS = 1000
    }
}
