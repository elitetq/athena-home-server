package com.athena.server.connectors

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.future.await
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.slf4j.LoggerFactory
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.ByteBuffer
import java.nio.file.Path
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CompletionException
import java.util.concurrent.CompletionStage
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Flow
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds
import kotlin.time.toJavaDuration

/**
 * Every outbound HTTP call (Pi-hole, LibreHardwareMonitor, Sunshine, ntfy, heartbeat). URLs only come from the
 * environment, redirects are never followed (a hijacked upstream can't bounce Athena somewhere else), no proxy is
 * used, every call has a short timeout that covers the body too, and responses are capped so a hostile upstream
 * can't fill the heap.
 */
class HttpFetcher(private val timeout: Duration = 3.seconds) {
    class Response(
        val status: Int,
        val body: ByteArray,
        /** The `Location` header. Redirects are never followed. */
        val location: String? = null,
    ) {
        val ok: Boolean get() = status in 200..299
        fun text(): String = body.toString(Charsets.UTF_8)
    }

    private val client: HttpClient = HttpClient.newBuilder()
        .followRedirects(HttpClient.Redirect.NEVER)
        .proxy(HttpClient.Builder.NO_PROXY)
        .connectTimeout(minOf(timeout, 3.seconds).toJavaDuration())
        .version(HttpClient.Version.HTTP_1_1)
        .build()

    /**
     * Null on any failure (refused, timed out, longer than [maxBody], a header value that isn't allowed). Never
     * throws except for cancellation, and never logs the URL, which can hold a secret (an ntfy topic, a heartbeat id).
     */
    suspend fun send(
        method: String,
        uri: URI,
        headers: Map<String, String> = emptyMap(),
        body: ByteArray? = null,
        timeout: Duration = this.timeout,
        maxBody: Int = MAX_BODY,
    ): Response? = try {
        val builder = HttpRequest.newBuilder(uri).timeout(timeout.toJavaDuration())
        headers.forEach { (k, v) -> builder.header(k, v) }
        builder.method(method, body?.let { HttpRequest.BodyPublishers.ofByteArray(it) } ?: HttpRequest.BodyPublishers.noBody())
        // The JDK's own timeout only covers the headers, so the whole exchange gets one here.
        val res = withTimeoutOrNull(timeout) { client.sendAsync(builder.build()) { CappedBody(maxBody) }.awaitOrAbort() }
        res?.body()?.let { Response(res.statusCode(), it, res.headers().firstValue("Location").orElse(null)) }
    } catch (e: Exception) {
        // Rethrows if this coroutine was cancelled. A CancellationException from the JDK is just a failed call.
        currentCoroutineContext().ensureActive()
        log.debug("{} {} failed: {}", method, uri.host, e.javaClass.simpleName)
        null
    }

    suspend fun get(uri: URI, headers: Map<String, String> = emptyMap(), maxBody: Int = MAX_BODY) =
        send("GET", uri, headers, maxBody = maxBody)

    /**
     * Unlike the library's `await`, this cancels with `cancel(true)`, the only form that makes the JDK close the
     * connection. Without it an upstream that trickles its answer would keep one open per poll, forever.
     */
    private suspend fun <T> CompletableFuture<T>.awaitOrAbort(): T = suspendCancellableCoroutine { cont ->
        whenComplete { value, error ->
            if (error == null) cont.resume(value) else cont.resumeWithException((error as? CompletionException)?.cause ?: error)
        }
        cont.invokeOnCancellation { cancel(true) }
    }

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
 * Child processes (systemctl, vcgencmd, journalctl). A fixed argv, never a shell, an empty environment (so no secret
 * from Athena's environment reaches a child), a timeout after which the process and its children are killed, and
 * capped output.
 */
class ProcessRunner(private val defaultTimeout: Duration = 10.seconds) {
    data class Result(val exitCode: Int, val stdout: String, val stderr: String)

    /**
     * Pipe reads can't be interrupted, so they run outside the caller's scope: a grandchild that keeps a pipe open
     * after the timeout ties up one of these readers, never the caller.
     */
    private val readers = CoroutineScope(SupervisorJob() + Dispatchers.IO.limitedParallelism(MAX_READERS))

    /** Programs that failed the last time. Pollers run the same few over and over, so each fault is only logged once. */
    private val failing = ConcurrentHashMap.newKeySet<String>()

    /** Null if the program couldn't start or ran past its timeout. */
    suspend fun run(argv: List<String>, timeout: Duration = defaultTimeout): Result? = withContext(Dispatchers.IO) {
        require(argv.isNotEmpty() && Path.of(argv[0]).isAbsolute) { "Programs are run by absolute path" }
        val builder = ProcessBuilder(argv).redirectInput(ProcessBuilder.Redirect.from(File("/dev/null")))
        builder.environment().clear()
        val process = try {
            builder.start()
        } catch (e: IOException) {
            if (failing.add(argv[0])) log.warn("Could not start {}", argv[0])
            return@withContext null
        }
        val stdout = readers.async { process.inputStream.use(::readCapped) }
        val stderr = readers.async { process.errorStream.use(::readCapped) }
        try {
            val result = withTimeoutOrNull(timeout) {
                process.onExit().await()
                Result(process.exitValue(), stdout.await(), stderr.await())
            }
            if (result != null) failing.remove(argv[0])
            else if (failing.add(argv[0])) log.warn("{} took longer than {} and was stopped", argv[0], timeout)
            result
        } catch (e: IOException) {
            if (failing.add(argv[0])) log.warn("Could not read the output of {}", argv[0])
            null
        } finally {
            if (process.isAlive) {
                process.descendants().forEach { it.destroyForcibly() }
                process.destroyForcibly()
            }
            stdout.cancel()
            stderr.cancel()
        }
    }

    /** Keeps the first [MAX_OUTPUT] bytes and drains the rest, so a chatty child never blocks on a full pipe. */
    private fun readCapped(input: InputStream): String {
        val bytes = input.readNBytes(MAX_OUTPUT)
        input.transferTo(OutputStream.nullOutputStream())
        return bytes.toString(Charsets.UTF_8)
    }

    companion object {
        private val log = LoggerFactory.getLogger(ProcessRunner::class.java)
        const val MAX_OUTPUT = 64 * 1024
        private const val MAX_READERS = 32
    }
}
