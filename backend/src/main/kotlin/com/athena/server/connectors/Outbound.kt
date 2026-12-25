package com.athena.server.connectors

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.future.await
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.slf4j.LoggerFactory
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.ByteBuffer
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CompletionStage
import java.util.concurrent.Flow
import java.util.concurrent.TimeUnit
import kotlin.time.Duration as KDuration
import kotlin.time.Duration.Companion.seconds
import kotlin.time.toKotlinDuration

/**
 * Every outbound HTTP call (Pi-hole, LibreHardwareMonitor, Sunshine, ntfy, heartbeat). URLs only come from the
 * environment, redirects are never followed (a hijacked upstream can't bounce Athena somewhere else), every call
 * has a short timeout, and responses are capped at [MAX_BODY] so a hostile upstream can't fill the heap.
 */
class HttpFetcher(private val timeout: Duration = Duration.ofSeconds(5)) {
    class Response(val status: Int, val body: ByteArray, val headers: Map<String, List<String>>) {
        val ok: Boolean get() = status in 200..299
        fun text(): String = body.toString(Charsets.UTF_8)
    }

    private val client: HttpClient = HttpClient.newBuilder()
        .followRedirects(HttpClient.Redirect.NEVER)
        .connectTimeout(Duration.ofSeconds(3))
        .version(HttpClient.Version.HTTP_1_1)
        .build()

    /** Null on any network failure (refused, timed out, too large). Never throws for the network. */
    suspend fun send(method: String, uri: URI, headers: Map<String, String> = emptyMap(), body: ByteArray? = null): Response? {
        val builder = HttpRequest.newBuilder(uri).timeout(timeout)
        headers.forEach { (k, v) -> builder.header(k, v) }
        builder.method(method, body?.let { HttpRequest.BodyPublishers.ofByteArray(it) } ?: HttpRequest.BodyPublishers.noBody())
        return try {
            // The JDK's own timeout only covers the headers, so the whole exchange gets one here. Cancelling the
            // future closes the connection.
            val res = withTimeoutOrNull(timeout.toKotlinDuration()) {
                client.sendAsync(builder.build()) { CappedBody(MAX_BODY) }.await()
            }
            val bytes = res?.body() ?: return null
            Response(res.statusCode(), bytes, res.headers().map())
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            log.debug("{} {} failed: {}", method, uri.host, e.javaClass.simpleName)
            null
        }
    }

    suspend fun get(uri: URI, headers: Map<String, String> = emptyMap()) = send("GET", uri, headers)

    /** Collects a body up to [max] bytes. A longer one is dropped as it arrives and gives null. */
    private class CappedBody(private val max: Int) : HttpResponse.BodySubscriber<ByteArray?> {
        private val result = CompletableFuture<ByteArray?>()
        private val out = ByteArrayOutputStream()
        private lateinit var subscription: Flow.Subscription

        override fun getBody(): CompletionStage<ByteArray?> = result

        override fun onSubscribe(subscription: Flow.Subscription) {
            this.subscription = subscription
            subscription.request(Long.MAX_VALUE)
        }

        override fun onNext(item: List<ByteBuffer>) {
            if (result.isDone) return
            for (buffer in item) {
                if (out.size() + buffer.remaining() > max) {
                    subscription.cancel()
                    result.complete(null)
                    return
                }
                val chunk = ByteArray(buffer.remaining())
                buffer.get(chunk)
                out.write(chunk)
            }
        }

        override fun onError(throwable: Throwable) {
            result.completeExceptionally(throwable)
        }

        override fun onComplete() {
            result.complete(out.toByteArray())
        }
    }

    companion object {
        private val log = LoggerFactory.getLogger(HttpFetcher::class.java)
        const val MAX_BODY = 2 * 1024 * 1024
    }
}

/**
 * Child processes (systemctl, vcgencmd, journalctl). A fixed argv, never a shell, an almost empty environment (so
 * no secret from Athena's environment reaches a child), a timeout after which the process is killed, and capped
 * output.
 */
class ProcessRunner(private val defaultTimeout: KDuration = 10.seconds) {
    data class Result(val exitCode: Int, val stdout: String, val stderr: String)

    /** Null if the program couldn't start or ran past its timeout. */
    suspend fun run(argv: List<String>, timeout: KDuration = defaultTimeout): Result? = withContext(Dispatchers.IO) {
        require(argv.isNotEmpty() && Path.of(argv[0]).isAbsolute) { "Programs are run by absolute path" }
        val pb = ProcessBuilder(argv).redirectInput(ProcessBuilder.Redirect.from(java.io.File("/dev/null")))
        pb.environment().clear()
        pb.environment()["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
        pb.environment()["LANG"] = "C.UTF-8"
        val process = try {
            pb.start()
        } catch (e: java.io.IOException) {
            log.warn("Could not start {}: {}", argv[0], e.message)
            return@withContext null
        }
        try {
            val stdout = async(Dispatchers.IO) { process.inputStream.use { readCapped(it) } }
            val stderr = async(Dispatchers.IO) { process.errorStream.use { readCapped(it) } }
            val finished = withTimeoutOrNull(timeout) {
                while (!process.waitFor(50, TimeUnit.MILLISECONDS)) { kotlinx.coroutines.yield() }
                true
            }
            if (finished == null) {
                process.destroyForcibly()
                log.warn("{} took longer than {} and was stopped", argv[0], timeout)
                return@withContext null
            }
            Result(process.exitValue(), stdout.await(), stderr.await())
        } finally {
            if (process.isAlive) process.destroyForcibly()
        }
    }

    private fun readCapped(input: InputStream): String {
        val bytes = input.readNBytes(MAX_OUTPUT)
        input.transferTo(java.io.OutputStream.nullOutputStream())
        return bytes.toString(Charsets.UTF_8)
    }

    companion object {
        private val log = LoggerFactory.getLogger(ProcessRunner::class.java)
        const val MAX_OUTPUT = 64 * 1024
    }
}
