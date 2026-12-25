package com.athena.server.util

import com.athena.server.config.Cidr
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress

/** IP literals only. Nothing here ever does a DNS lookup, so a hostile header can't make the server resolve names. */
object IpAddresses {
    private val IPV4 = Regex("""^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$""")
    private val IPV6_CHARS = Regex("""^[0-9A-Fa-f:.]+$""")

    /** The bytes of an IPv4 or IPv6 literal, or null if [text] is not one. IPv4-mapped IPv6 becomes IPv4. */
    fun parse(text: String): ByteArray? {
        val s = text.trim().removePrefix("[").removeSuffix("]")
        if (s.isEmpty() || s.length > 45) return null
        IPV4.matchEntire(s)?.let { m ->
            val parts = m.groupValues.drop(1).map { it.toInt() }
            if (parts.any { it > 255 }) return null
            return ByteArray(4) { parts[it].toByte() }
        }
        if (!s.contains(':') || !IPV6_CHARS.matches(s)) return null
        // A string of only hex digits, colons and dots is never resolved through DNS by InetAddress.
        val addr = runCatching { InetAddress.getByName(s) }.getOrNull() ?: return null
        return when (addr) {
            is Inet4Address -> addr.address
            is Inet6Address -> addr.address.let { b -> if (isV4Mapped(b)) b.copyOfRange(12, 16) else b }
            else -> null
        }
    }

    /** Canonical text for an address (IPv6 compressed by the JDK), used for storage and display. */
    fun format(bytes: ByteArray): String = InetAddress.getByAddress(bytes).hostAddress

    fun normalize(text: String): String? = parse(text)?.let(::format)

    fun isLoopback(bytes: ByteArray): Boolean =
        (bytes.size == 4 && bytes[0] == 127.toByte()) ||
            (bytes.size == 16 && bytes.sliceArray(0 until 15).all { it == 0.toByte() } && bytes[15] == 1.toByte())

    fun parseCidr(text: String): Cidr? {
        val t = text.trim()
        val slash = t.indexOf('/')
        val addrPart = if (slash < 0) t else t.substring(0, slash)
        val bytes = parse(addrPart) ?: return null
        val max = bytes.size * 8
        val prefix = if (slash < 0) max else t.substring(slash + 1).toIntOrNull() ?: return null
        if (prefix !in 0..max) return null
        return Cidr(bytes, prefix, "${format(bytes)}/$prefix")
    }

    fun inAny(ip: ByteArray, cidrs: List<Cidr>): Boolean = cidrs.any { it.contains(ip) }

    private fun isV4Mapped(b: ByteArray): Boolean =
        b.size == 16 && (0 until 10).all { b[it] == 0.toByte() } && b[10] == 0xFF.toByte() && b[11] == 0xFF.toByte()
}
