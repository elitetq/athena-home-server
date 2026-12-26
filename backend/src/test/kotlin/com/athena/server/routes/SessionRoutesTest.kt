package com.athena.server.routes

import com.athena.server.services.AuditType
import com.athena.server.testing.viaTailscale
import com.athena.server.testing.viaTunnel
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class SessionRoutesTest {
    private val stack = AuthStack()

    @AfterTest
    fun close() = stack.close()

    private suspend fun Browser.devices(): List<JsonObject> = get("/sessions").json.getValue("sessions").jsonArray.map { it.jsonObject }
    private fun JsonObject.text(key: String): String? = this[key]?.takeIf { it != JsonNull }?.jsonPrimitive?.content
    private suspend fun Browser.ownId(): String = devices().single { it.text("current") == "true" }.text("id")!!

    @Test
    fun `the list shows only the user's own devices and never a token`() = stack.run {
        val owner = stack.createUser()
        val stranger = stack.createUser("stranger")
        stack.unlock()
        signIn(owner)
        val outside = another { viaTunnel() }.signIn(owner)
        another { viaTailscale("100.100.9.9") }.signIn(stranger)

        val devices = devices()
        assertEquals(2, devices.size)
        assertEquals(setOf("100.100.1.2", "203.0.113.7"), devices.map { it.text("ip") }.toSet())
        assertEquals(1, devices.count { it.text("current") == "true" })
        assertTrue(devices.single { it.text("ip") == "203.0.113.7" }.text("flagged") == "true", "the first sign-in from a new place")
        val raw = get("/sessions").text
        assertFalse(session!! in raw || outside.session!! in raw || csrf!! in raw)
    }

    @Test
    fun `another user's session is not found, and stays signed in`() = stack.run {
        val owner = stack.createUser()
        val stranger = stack.createUser("stranger")
        stack.unlock()
        signIn(owner)
        val theirs = another { viaTailscale("100.100.9.9") }.signIn(stranger)
        val refused = send("DELETE", "/sessions/${theirs.ownId()}")
        assertEquals(404, refused.status)
        assertEquals(refused.text, send("DELETE", "/sessions/AAAAAAAAAAAAAAAA").text, "the same answer as for one that doesn't exist")
        assertEquals(200, theirs.get("/session").status)
        assertFalse(AuditType.SESSION_REVOKED in stack.audit.types())
    }

    @Test
    fun `one device or all the others can be signed out`() = stack.run {
        val owner = stack.createUser()
        val stranger = stack.createUser("stranger")
        stack.unlock()
        signIn(owner)
        val a = another().signIn(owner)
        val b = another().signIn(owner)
        val theirs = another { viaTailscale("100.100.9.9") }.signIn(stranger)
        assertEquals(200, send("DELETE", "/sessions/${a.ownId()}").status)
        assertEquals(401, a.get("/session").status)
        assertEquals(200, b.get("/session").status)
        assertEquals("1", post("/sessions/sign-out-others").json.text("signedOut"))
        assertEquals(401, b.get("/session").status)
        assertEquals(200, get("/session").status)
        assertEquals(200, theirs.get("/session").status)

        assertEquals(200, send("DELETE", "/sessions/${ownId()}").status)
        assertNull(session, "signing this device out from the list also clears its cookie")
    }

    @Test
    fun `Lockdown hides addresses and stops sign-outs`() = stack.run {
        val owner = stack.createUser()
        stack.unlock()
        signIn(owner)
        val other = another().signIn(owner)
        val id = other.ownId()
        post("/lockdown")
        devices().forEach {
            assertNull(it.text("ip"))
            assertNull(it.text("country"))
            assertEquals("Tailscale", it.text("place"))
            assertEquals(setOf("name", "place", "current"), it.filterValues { v -> v != JsonNull }.keys)
        }
        assertEquals("lockdown", send("DELETE", "/sessions/$id").error)
        assertEquals("lockdown", post("/sessions/sign-out-others").error)
        assertEquals(200, other.get("/session").status)
    }
}
