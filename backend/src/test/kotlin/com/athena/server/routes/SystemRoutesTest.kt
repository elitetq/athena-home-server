package com.athena.server.routes

import com.athena.server.models.Actor
import com.athena.server.services.PiMonitor
import com.athena.server.services.PiSnapshot
import com.athena.server.services.SdRaw
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpMethod
import io.ktor.http.HttpStatusCode
import io.ktor.server.testing.ApplicationTestBuilder
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals

class SystemRoutesTest {
    private val setup = ConnectorRouteSetup()

    @AfterTest
    fun close() = setup.close()

    private var reading: PiSnapshot? = PiSnapshot(
        cpuTempC = 48.87, load1 = 0.42, memUsedPercent = 25.04, diskUsedPercent = null, throttledNow = false, underVoltageNow = false,
        underVoltageSinceBoot = true, watts = 3.214, clockSynced = true, sd = SdRaw(1, "0f1e2d3c", null, true), checkedAt = 5000,
    )
    private val pi = object : PiMonitor {
        override fun current() = reading
    }

    private fun test(block: suspend ApplicationTestBuilder.() -> Unit) = setup.test({ systemRoutes(pi, 12.5, setup.lockdown) }, block)

    @Test
    fun `shows the readings, and leaves out what couldn't be read`() = test {
        with(setup) {
            assertEquals(
                """{"lockdown":false,"sdWritable":true,"cpuTempC":48.9,"load1":0.42,"memUsedPercent":25.0,"throttled":false,"underVoltage":false,""" +
                    """"underVoltageSinceBoot":true,"watts":3.2,"networkWatts":12.5,"clockSynced":true,"checkedAt":5000}""",
                call(HttpMethod.Get, "/system").bodyAsText(),
            )
            reading = null
            assertEquals("""{"lockdown":false,"networkWatts":12.5}""", call(HttpMethod.Get, "/system").bodyAsText())
        }
    }

    @Test
    fun `Lockdown leaves only whether the card takes writes`() = test {
        with(setup) {
            lockdown.turnOn(Actor.SYSTEM, "test")
            assertEquals("""{"lockdown":true,"sdWritable":true}""", call(HttpMethod.Get, "/system").bodyAsText())
        }
    }

    @Test
    fun `it needs a session`() = test {
        with(setup) {
            assertEquals(HttpStatusCode.Unauthorized, call(HttpMethod.Get, "/system") {}.status)
        }
    }
}
