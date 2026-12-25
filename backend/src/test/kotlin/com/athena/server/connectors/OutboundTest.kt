package com.athena.server.connectors

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import java.io.IOException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.time.measureTime

class OutboundTest {
    private val http = HttpFetcher()

    @Test
    fun `a redirect is returned, never followed`() = runBlocking {
        Loopback { r ->
            if (r.path == "/start") Loopback.Answer(302, headers = mapOf("Location" to "/elsewhere")) else Loopback.Answer(200, "secret")
        }.use { server ->
            val res = assertNotNull(http.get(server.url("/start")))
            assertEquals(302, res.status)
            assertEquals(listOf("/start"), server.requests.map { it.path })
        }
    }

    @Test
    fun `an answer over the cap is dropped, with or without a declared length`() = runBlocking {
        val big = "x".repeat(5000)
        Loopback { r ->
            if (r.path == "/declared") Loopback.Answer(200, big)
            else Loopback.Answer(200, stream = { x -> x.responseBody.write(big.toByteArray()) })
        }.use { server ->
            assertNull(http.get(server.url("/declared"), maxBody = 4999))
            assertNull(http.get(server.url("/chunked"), maxBody = 4999))
            assertEquals(5000, http.get(server.url("/declared"), maxBody = 5000)?.body?.size)
        }
    }

    @Test
    fun `a body that trickles in is cut off by the timeout, and the connection is closed`() {
        val disconnected = CountDownLatch(1)
        Loopback {
            Loopback.Answer(200, stream = { x ->
                try {
                    while (true) {
                        x.responseBody.write(1)
                        x.responseBody.flush()
                        Thread.sleep(5)
                    }
                } catch (e: IOException) {
                    disconnected.countDown()
                }
            })
        }.use { server ->
            val took = measureTime { runBlocking { assertNull(http.send("GET", server.url(), timeout = 150.milliseconds)) } }
            assertTrue(took < 2.seconds, "took $took")
            assertTrue(disconnected.await(5, TimeUnit.SECONDS), "the connection must not stay open")
        }
    }

    @Test
    fun `a refused connection or a header that isn't allowed gives null`() = runBlocking {
        assertNull(http.get(java.net.URI("http://127.0.0.1:${closedPort()}/")))
        Loopback { Loopback.Answer(200, "ok") }.use { server ->
            assertNull(http.get(server.url(), mapOf("Authorization" to "Bearer a\r\nX-Injected: 1")))
            assertEquals(0, server.requests.size)
        }
    }

    @Test
    fun `cancelling the caller is not mistaken for a network failure`() = runBlocking {
        val asked = CompletableFuture<Unit>()
        val release = CountDownLatch(1)
        Loopback { asked.complete(Unit); release.await(5, TimeUnit.SECONDS); Loopback.Answer() }.use { server ->
            val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
            val call = scope.async { http.get(server.url()) }
            asked.get(5, TimeUnit.SECONDS)
            scope.cancel()
            assertFailsWith<CancellationException> { call.await() }
            release.countDown()
        }
    }

    // ----- child processes

    private val runner = ProcessRunner()

    @Test
    fun `a child gets an empty environment`() = runBlocking {
        val r = assertNotNull(runner.run(listOf("/usr/bin/env")))
        assertEquals(0, r.exitCode)
        assertEquals("", r.stdout)
    }

    @Test
    fun `exit code, output and errors are kept apart`() = runBlocking {
        val r = assertNotNull(runner.run(listOf("/bin/sh", "-c", "echo out; echo err >&2; exit 3")))
        assertEquals(ProcessRunner.Result(3, "out\n", "err\n"), r)
    }

    @Test
    fun `arguments are never read by a shell`() = runBlocking {
        val r = assertNotNull(runner.run(listOf("/bin/echo", "a; id", "\$(id)", "*")))
        assertEquals("a; id \$(id) *\n", r.stdout)
    }

    @Test
    fun `output is capped and a chatty child still finishes`() = runBlocking {
        val r = assertNotNull(runner.run(listOf("/usr/bin/head", "-c", "3000000", "/dev/zero")))
        assertEquals(0, r.exitCode)
        assertEquals(ProcessRunner.MAX_OUTPUT, r.stdout.length)
    }

    @Test
    fun `a child that hangs is killed, with its own children`() = runBlocking<Unit> {
        val took = measureTime {
            assertNull(runner.run(listOf("/bin/sh", "-c", "sleep 31.7 & sleep 31.7"), 200.milliseconds))
        }
        assertTrue(took < 5.seconds, "took $took")
        withTimeout(5.seconds) {
            while (ProcessHandle.allProcesses().anyMatch { it.info().commandLine().orElse("").contains("sleep 31.7") }) kotlinx.coroutines.delay(10)
        }
    }

    @Test
    fun `a leftover grandchild that keeps the pipe open can't hold up the caller`() = runBlocking {
        // Whether the exit code still gets through depends on which thread is first; not waiting for the pipe is the point.
        val took = measureTime { runner.run(listOf("/bin/sh", "-c", "sleep 3 & exit 0"), 200.milliseconds) }
        assertTrue(took < 2.seconds, "took $took")
    }

    @Test
    fun `programs only run by absolute path, and a missing one gives null`() = runBlocking {
        assertFailsWith<IllegalArgumentException> { runner.run(listOf("echo", "hi")) }
        assertNull(runner.run(listOf("/nonexistent/tool")))
    }

    // ----- polling

    @Test
    fun `a poller survives failures and stray cancellations, runs on a kick, and stops with its scope`() = runBlocking {
        val ticks = AtomicInteger()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val poller = Poller("Test", { 1.hours }) {
            when (ticks.incrementAndGet()) {
                1 -> throw IllegalStateException("boom")
                2 -> throw CancellationException("not ours")
                3 -> throw StackOverflowError()
            }
        }
        val job = poller.start(scope)
        withTimeout(5.seconds) {
            for (n in 1..4) {
                while (ticks.get() < n) kotlinx.coroutines.delay(1)
                poller.kick()
            }
            while (ticks.get() < 5) kotlinx.coroutines.delay(1)
            assertTrue(job.isActive)
            scope.cancel()
            job.join()
        }
        assertTrue(job.isCancelled)
    }

    @Test
    fun `upstream JSON that is broken or absurdly deep is refused`() {
        assertNull(parseUpstreamJson("{"))
        assertNull(parseUpstreamJson("[".repeat(200_000)))
        assertNull(parseUpstreamJson("{\"a\":".repeat(100_000)))
        assertNotNull(parseUpstreamJson("""{"a":"[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[\"[["}"""))
    }
}
