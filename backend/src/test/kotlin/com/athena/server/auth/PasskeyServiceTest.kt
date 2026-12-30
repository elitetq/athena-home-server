package com.athena.server.auth

import com.athena.server.crypto.Hashes
import com.athena.server.crypto.Rand
import com.athena.server.repository.Database
import com.athena.server.repository.queryOne
import com.athena.server.testing.MutableClock
import com.athena.server.testing.TestHosts
import com.athena.server.testing.testConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonObject
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.nio.ByteBuffer
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.minutes

/**
 * A passkey authenticator and the browser around it, in software: a P-256 key, CBOR attestation and ES256 signatures
 * made as the WebAuthn standard says. The settings that tests change are what an attacker could get wrong or forge.
 */
class SoftAuthenticator(private val rpId: String = TestHosts.PUBLIC, private val origin: String = "https://$rpId") {
    private val keys = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    private val credentialId = Rand.bytes(32)
    private var userHandle: ByteArray? = null
    var counter = 0L

    /** Answers `navigator.credentials.create()` for the options the server sent. */
    fun register(optionsJson: String, origin: String = this.origin, rpId: String = this.rpId, userVerified: Boolean = true): String {
        val options = Json.parseToJsonElement(optionsJson).jsonObject.getValue("publicKey").jsonObject
        userHandle = unb64(options.getValue("user").jsonObject.getValue("id").jsonPrimitive.content)
        val public = keys.public as ECPublicKey
        val cose = cbor(mapOf(1 to 2, 3 to -7, -1 to 1, -2 to coordinate(public.w.affineX), -3 to coordinate(public.w.affineY)))
        val credential = ByteArray(16) + ByteBuffer.allocate(2).putShort(credentialId.size.toShort()).array() + credentialId + cose
        val authData = authData(rpId, userVerified, ATTESTED) + credential
        return json {
            put("clientDataJSON", b64(clientData("webauthn.create", options, origin)))
            put("attestationObject", b64(cbor(mapOf("fmt" to "none", "attStmt" to emptyMap<String, Any>(), "authData" to authData))))
        }
    }

    /** Answers `navigator.credentials.get()`. */
    fun signIn(optionsJson: String, origin: String = this.origin, rpId: String = this.rpId, userVerified: Boolean = true): String {
        val options = Json.parseToJsonElement(optionsJson).jsonObject.getValue("publicKey").jsonObject
        counter++
        val authData = authData(rpId, userVerified, 0)
        val client = clientData("webauthn.get", options, origin)
        val signature = Signature.getInstance("SHA256withECDSA").run {
            initSign(keys.private)
            update(authData + Hashes.sha256(client))
            sign()
        }
        return json {
            put("clientDataJSON", b64(client))
            put("authenticatorData", b64(authData))
            put("signature", b64(signature))
            put("userHandle", b64(userHandle!!))
        }
    }

    private fun json(response: kotlinx.serialization.json.JsonObjectBuilder.() -> Unit): String = buildJsonObject {
        put("id", b64(credentialId))
        put("rawId", b64(credentialId))
        put("type", "public-key")
        putJsonObject("response", response)
        putJsonObject("clientExtensionResults") {}
    }.toString()

    private fun clientData(type: String, options: JsonObject, origin: String) = buildJsonObject {
        put("type", type)
        put("challenge", options.getValue("challenge").jsonPrimitive.content)
        put("origin", origin)
        put("crossOrigin", false)
    }.toString().toByteArray()

    private fun authData(rpId: String, userVerified: Boolean, more: Int): ByteArray {
        val flags = 0x01 or (if (userVerified) 0x04 else 0) or more
        return Hashes.sha256(rpId) + flags.toByte() + ByteBuffer.allocate(4).putInt(counter.toInt()).array()
    }

    private fun coordinate(n: BigInteger): ByteArray = n.toByteArray().let { b ->
        if (b.size >= 32) b.copyOfRange(b.size - 32, b.size) else ByteArray(32 - b.size) + b
    }

    private companion object {
        const val ATTESTED = 0x40
        fun b64(b: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(b)
        fun unb64(s: String): ByteArray = Base64.getUrlDecoder().decode(s)

        /** The part of CBOR (RFC 8949) that attestation uses: integers, byte and text strings, and maps. */
        fun cbor(value: Any): ByteArray = ByteArrayOutputStream().also { write(it, value) }.toByteArray()

        private fun write(out: ByteArrayOutputStream, value: Any) {
            when (value) {
                is Int -> if (value >= 0) head(out, 0, value) else head(out, 1, -1 - value)
                is ByteArray -> { head(out, 2, value.size); out.write(value) }
                is String -> { head(out, 3, value.length); out.write(value.toByteArray()) }
                is Map<*, *> -> { head(out, 5, value.size); value.forEach { (k, v) -> write(out, k!!); write(out, v!!) } }
                else -> error("no CBOR for ${value::class}")
            }
        }

        private fun head(out: ByteArrayOutputStream, major: Int, n: Int) {
            val m = major shl 5
            when {
                n < 24 -> out.write(m or n)
                n < 256 -> { out.write(m or 24); out.write(n) }
                else -> { out.write(m or 25); out.write(n shr 8); out.write(n and 0xff) }
            }
        }
    }
}

class PasskeyServiceTest {
    private val clock = MutableClock()
    private val db = Database.inMemory()
    private val users = UserRepository(db, clock)
    private val service = PasskeyService(db, clock, testConfig().auth.webAuthn!!, users)

    @AfterTest
    fun close() = db.close()

    private suspend fun user(name: String = "owner") = users.create(name, name, "hash", null) { "wrap" }

    private suspend fun enrol(user: User, key: SoftAuthenticator, rpId: String = TestHosts.PUBLIC): Long =
        assertNotNull(service.finishRegistration("s", user.id, key.register(service.startRegistration("s", user, rpId)), "Laptop"))

    @Test
    fun `a passkey can be registered and signs its user in`(): Unit = runBlocking {
        val owner = user()
        val key = SoftAuthenticator()
        val id = enrol(owner, key)
        assertTrue(service.hasPasskeys(owner.id, TestHosts.PUBLIC))
        assertFalse(service.hasPasskeys(owner.id, TestHosts.TAILNET), "a passkey belongs to one host name")
        assertEquals("Laptop", service.list(owner.id).single { it.id == id }.label)

        val challenge = service.startLogin(TestHosts.PUBLIC)
        assertFalse("allowCredentials\":[{" in challenge.optionsJson, "the options never say which passkeys exist")
        assertEquals(owner.id, service.finishLogin(challenge, key.signIn(challenge.optionsJson)))
        assertNotNull(service.list(owner.id).single().lastUsedAt)
    }

    @Test
    fun `each passkey opens only its own user`(): Unit = runBlocking {
        val owner = user()
        val other = user("other")
        enrol(owner, SoftAuthenticator())
        val key = SoftAuthenticator()
        enrol(other, key)
        val challenge = service.startLogin(TestHosts.PUBLIC)
        assertEquals(other.id, service.finishLogin(challenge, key.signIn(challenge.optionsJson)))
    }

    @Test
    fun `a sign-in for another site is refused`(): Unit = runBlocking {
        val key = SoftAuthenticator()
        enrol(user(), key)
        suspend fun attempt(respond: (String) -> String): Long? {
            val challenge = service.startLogin(TestHosts.PUBLIC)
            return service.finishLogin(challenge, respond(challenge.optionsJson))
        }
        assertNull(attempt { key.signIn(it, origin = "https://athena.example.com.evil.test") }, "wrong origin")
        assertNull(attempt { key.signIn(it, origin = "https://evil.athena.example.com") }, "a subdomain")
        assertNull(attempt { key.signIn(it, origin = "http://athena.example.com") }, "plain http")
        assertNull(attempt { key.signIn(it, rpId = "evil.test") }, "wrong RP id")
        assertNull(attempt { key.signIn(it, userVerified = false) }, "no PIN or fingerprint")
        assertNull(attempt { "{}" }, "not a response at all")
        assertNotNull(attempt { key.signIn(it) })
    }

    @Test
    fun `a passkey for one host does not work on the other`(): Unit = runBlocking {
        val key = SoftAuthenticator()
        enrol(user(), key)
        val challenge = service.startLogin(TestHosts.TAILNET)
        assertNull(service.finishLogin(challenge, key.signIn(challenge.optionsJson, origin = "https://${TestHosts.TAILNET}", rpId = TestHosts.TAILNET)))
    }

    @Test
    fun `an answer to an earlier challenge is refused`(): Unit = runBlocking {
        val key = SoftAuthenticator()
        enrol(user(), key)
        val first = service.startLogin(TestHosts.PUBLIC)
        val answer = key.signIn(first.optionsJson)
        assertNull(service.finishLogin(service.startLogin(TestHosts.PUBLIC), answer))
        assertNotNull(service.finishLogin(first, answer))
        assertNull(service.finishLogin(first, answer), "nor can the same answer be used twice: its counter was already seen")
    }

    @Test
    fun `a copied passkey shows up through its counter`(): Unit = runBlocking {
        val owner = user()
        val key = SoftAuthenticator()
        enrol(owner, key)
        suspend fun signIn(): Long? = service.startLogin(TestHosts.PUBLIC).let { service.finishLogin(it, key.signIn(it.optionsJson)) }
        repeat(3) { assertEquals(owner.id, signIn()) }
        key.counter = 1 // The copy was made earlier, so it counts from there.
        assertNull(signIn())
        val stored = db.read { c -> c.queryOne("SELECT signature_count FROM passkeys") { it.getLong(1) } }
        assertEquals(3, stored, "a refused answer changes nothing")
    }

    @Test
    fun `concurrent passkey assertions with the same counter accept at most one`(): Unit = runBlocking {
        val owner = user()
        val key = SoftAuthenticator()
        enrol(owner, key)
        // Advance stored counter to 1 first.
        val first = service.startLogin(TestHosts.PUBLIC)
        assertEquals(owner.id, service.finishLogin(first, key.signIn(first.optionsJson)))

        // Prepare two distinct challenges signed with the exact same next counter (2).
        val c1 = service.startLogin(TestHosts.PUBLIC)
        val c2 = service.startLogin(TestHosts.PUBLIC)
        val a1 = key.signIn(c1.optionsJson)
        key.counter = 1 // Force the second assertion to reuse counter 2.
        val a2 = key.signIn(c2.optionsJson)

        val results = listOf(c1 to a1, c2 to a2)
            .map { (ch, ans) -> async(Dispatchers.Default) { service.finishLogin(ch, ans) } }
            .awaitAll()
        assertEquals(1, results.count { it == owner.id }, "at most one assertion may win for counter=2: $results")
        val stored = db.read { c -> c.queryOne("SELECT signature_count FROM passkeys") { it.getLong(1) } }
        assertEquals(2, stored)
    }

    @Test
    fun `synced passkeys that keep a zero counter continue to work`(): Unit = runBlocking {
        val owner = user()
        val key = SoftAuthenticator()
        enrol(owner, key)
        repeat(2) {
            key.counter = -1 // signIn increments once to 0.
            val ch = service.startLogin(TestHosts.PUBLIC)
            assertEquals(owner.id, service.finishLogin(ch, key.signIn(ch.optionsJson)))
        }
        val stored = db.read { c -> c.queryOne("SELECT signature_count FROM passkeys") { it.getLong(1) } }
        assertEquals(0, stored)
    }

    @Test
    fun `a registration from another site or without user verification is refused`(): Unit = runBlocking {
        val owner = user()
        suspend fun attempt(respond: (SoftAuthenticator, String) -> String): Long? {
            val options = service.startRegistration("s", owner, TestHosts.PUBLIC)
            return service.finishRegistration("s", owner.id, respond(SoftAuthenticator(), options), "x")
        }
        assertNull(attempt { k, o -> k.register(o, origin = "https://evil.test") })
        assertNull(attempt { k, o -> k.register(o, rpId = "evil.test") })
        assertNull(attempt { k, o -> k.register(o, userVerified = false) })
        assertNull(attempt { _, _ -> "not json" })
        assertEquals(0, service.list(owner.id).count { it.rpId == TestHosts.PUBLIC })
    }

    @Test
    fun `a registration belongs to one session and user, works once and runs out`(): Unit = runBlocking {
        val owner = user()
        val other = user("other")
        val key = SoftAuthenticator()
        suspend fun answer() = key.register(service.startRegistration("s", owner, TestHosts.PUBLIC))

        assertNull(service.finishRegistration("another session", owner.id, answer(), "x"))
        assertNull(service.finishRegistration("s", other.id, answer(), "x"))
        val late = answer()
        clock.advance(6.minutes)
        assertNull(service.finishRegistration("s", owner.id, late, "x"))
        val good = answer()
        assertNotNull(service.finishRegistration("s", owner.id, good, "x"))
        assertNull(service.finishRegistration("s", owner.id, good, "x"))
        assertEquals(1, service.list(owner.id).count { it.rpId == TestHosts.PUBLIC })
    }

    @Test
    fun `two removals at the same moment leave one passkey`(): Unit = runBlocking {
        val owner = user()
        val ids = List(2) { enrol(owner, SoftAuthenticator()) }
        val gone = ids.map { id -> async(Dispatchers.Default) { service.deleteUnlessLast(owner.id, TestHosts.PUBLIC, id) } }.awaitAll()
        assertEquals(1, gone.count { it })
        assertEquals(1, service.list(owner.id).size)
    }

    @Test
    fun `only the owner of a passkey can delete it`(): Unit = runBlocking {
        val owner = user()
        val other = user("other")
        val id = enrol(owner, SoftAuthenticator())
        assertFalse(service.delete(other.id, id))
        assertNull(service.rpIdOf(other.id, id))
        assertTrue(service.delete(owner.id, id))
    }
}
