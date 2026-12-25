package com.athena.server.connectors

import kotlinx.coroutines.Dispatchers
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
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.TimeUnit
import kotlin.time.Duration as KDuration
import kotlin.time.Duration.Companion.seconds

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
            val res = client.sendAsync(builder.build(), HttpResponse.BodyHandlers.ofInputStream()).await()
            val bytes = withContext(Dispatchers.IO) { res.body().use { readCapped(it) } } ?: return null
            Response(res.statusCode(), bytes, res.headers().map())
        } catch (e: Exception) {
            if (e is kotlinx.coroutines.CancellationException) throw e
            log.debug("{} {} failed: {}", method, uri.host, e.javaClass.simpleName)
            null
        }
    }

    suspend fun get(uri: URI, headers: Map<String, String> = emptyMap()) = send("GET", uri, headers)

    private fun readCapped(input: InputStream): ByteArray? {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(8192)
        while (true) {
            val n = input.read(buf)
            if (n < 0) return out.toByteArray()
            if (out.size() + n > MAX_BODY) return null
            out.write(buf, 0, n)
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
            val stdout = async { process.inputStream.use { readCapped(it) } }
            val stderr = async { process.errorStream.use { readCapped(it) } }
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

    private fun <T> kotlinx.coroutines.CoroutineScope.async(block: () -> T) =
        kotlinx.coroutines.async(Dispatchers.IO) { block() }

    companion object {
        private val log = LoggerFactory.getLogger(ProcessRunner::class.java)
        const val MAX_OUTPUT = 64 * 1024
    }
}
