package com.athena.server.plugins

import io.ktor.client.request.get
import io.ktor.client.request.post
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import io.ktor.server.testing.testApplication
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

class UninterruptedChangesTest {
    private val started = CompletableDeferred<Unit>()
    private val ended = CompletableDeferred<String>()

    private suspend fun work() {
        started.complete(Unit)
        try {
            delay(300.milliseconds)
            ended.complete("finished")
        } finally {
            ended.complete("cut off")
        }
    }

    /** Calls the route, hangs up in the middle, and returns how the work ended. */
    private fun hangUp(route: Route.() -> Unit, change: Boolean) = testApplication {
        application {
            configureUninterruptedChanges()
            routing(route)
        }
        startApplication()
        val visitor = CoroutineScope(Dispatchers.Default).launch { if (change) client.post("/x") else client.get("/x") }
        withTimeout(5.seconds) { started.await() }
        visitor.cancelAndJoin()
        assertEquals(if (change) "finished" else "cut off", withTimeout(5.seconds) { ended.await() })
    }

    @Test
    fun `a change is finished even when the visitor hangs up half-way`() = hangUp({ post("/x") { work() } }, change = true)

    @Test
    fun `reading stops when the visitor hangs up`() = hangUp({ get("/x") { work() } }, change = false)
}
