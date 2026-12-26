package com.athena.server.plugins

import com.athena.server.models.ClientContext
import com.athena.server.models.Ingress
import com.athena.server.models.Place
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class RateLimitSlotTest {
    private fun client(ip: String, ingress: Ingress) = ClientContext(ip, ingress, Place.OUTSIDE, "", null, "")

    @Test
    fun `the internet, Tailscale and sessions never share a limit, and there is a fixed number of them`() {
        val internet = (0 until 60_000).mapTo(HashSet()) { RateLimits.slot(null, client("2001:db8:${it.toString(16)}::1", Ingress.TUNNEL)) }
        val private = (0 until 60_000).mapTo(HashSet()) { RateLimits.slot(null, client("100.64.${it / 256}.${it % 256}", Ingress.PRIVATE)) }
        val sessions = (0 until 60_000).mapTo(HashSet()) { RateLimits.slot("session-$it", client("100.64.0.1", Ingress.PRIVATE)) }
        assertTrue(listOf(internet, private, sessions).all { it.size in 8000..8192 })
        assertEquals(internet.size + private.size + sessions.size, (internet + private + sessions).size)
        assertEquals(RateLimits.slot(null, client("2001:db8::1", Ingress.TUNNEL)), RateLimits.slot(null, client("2001:db8::2", Ingress.TUNNEL)))
    }
}
