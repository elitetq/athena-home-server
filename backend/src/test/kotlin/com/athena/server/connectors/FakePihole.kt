package com.athena.server.connectors

import com.athena.server.config.PiholeConfig
import com.athena.server.config.SecretString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/** A Pi-hole v6 as its OpenAPI files describe it: sessions, the blocking switch and the numbers. */
class FakePihole(private val password: String? = "app-password") : AutoCloseable {
    val sessions: MutableSet<String> = java.util.concurrent.ConcurrentHashMap.newKeySet()
    @Volatile var blocking = "enabled"
    @Volatile var timer: Double? = null
    @Volatile var down = false
    /** Hands out sessions that it then refuses. */
    @Volatile var forgetful = false
    @Volatile var numbersBroken = false
    @Volatile var history = """{"history":[
        {"timestamp":1798000600,"total":50,"cached":5,"blocked":20,"forwarded":25},
        {"timestamp":1798000000,"total":40,"cached":5,"blocked":10,"forwarded":25}],"took":0.001}"""
    /** Runs while a request is being answered, before the answer is worked out. */
    @Volatile var before: (Loopback.Request) -> Unit = {}
    /** Runs after the answer is worked out and before it is sent. */
    @Volatile var after: (Loopback.Request) -> Unit = {}
    private var made = 0

    private val server = Loopback { r ->
        before(r)
        answer(r).also { after(r) }
    }

    val requests get() = server.requests
    val signIns: Int get() = requests.count { it.method == "POST" && it.path == "/api/auth" }

    fun config(password: String = "app-password") = PiholeConfig(server.url(), SecretString(password))

    private fun json(status: Int, body: String) = Loopback.Answer(status, body, mapOf("Content-Type" to "application/json"))

    @Synchronized
    private fun answer(r: Loopback.Request): Loopback.Answer {
        if (down) return Loopback.Answer(503)
        if (r.path == "/api/auth" && r.method == "POST") {
            if (password == null) return json(200, """{"session":{"valid":true,"totp":false,"sid":null,"validity":-1,"message":"no password set"},"took":0.03}""")
            val sent = Json.parseToJsonElement(r.body).jsonObject["password"]?.jsonPrimitive?.content
            if (sent != password) {
                return json(401, """{"session":{"valid":false,"totp":false,"sid":null,"validity":-1,"message":"password incorrect"},"took":0.03}""")
            }
            val sid = "vFA+EP4MQ5JJvJg+3Q2Jn/${++made}="
            if (!forgetful) sessions += sid
            return json(200, """{"session":{"valid":true,"totp":false,"sid":"$sid","csrf":"Ux87YTIiMOf/GKCefVIOMw=","validity":1800,"message":"app-password correct"},"took":0.03}""")
        }
        val sid = r.header("X-FTL-SID")
        if (password != null && sid !in sessions) {
            return json(401, """{"error":{"key":"unauthorized","message":"Unauthorized","hint":null},"took":0.003}""")
        }
        return when (r.method to r.path) {
            "DELETE" to "/api/auth" -> { sessions -= sid.orEmpty(); Loopback.Answer(204) }
            "GET" to "/api/dns/blocking" -> state()
            "POST" to "/api/dns/blocking" -> {
                val body: JsonObject = Json.parseToJsonElement(r.body).jsonObject
                blocking = if (body.getValue("blocking").jsonPrimitive.boolean) "enabled" else "disabled"
                timer = (body["timer"] as? JsonPrimitive)?.doubleOrNull?.takeIf { it > 0 }
                state()
            }
            "GET" to "/api/stats/summary" ->
                if (numbersBroken) Loopback.Answer(500) else json(200, """{"queries":{"total":7497,"blocked":3465,"percent_blocked":46.2},"clients":{"active":10},"took":0.003}""")
            "GET" to "/api/history" -> if (numbersBroken) Loopback.Answer(500) else json(200, history)
            else -> Loopback.Answer(404)
        }
    }

    private fun state() = json(200, """{"blocking":"$blocking","timer":${timer ?: "null"},"took":0.003}""")

    override fun close() = server.close()
}
