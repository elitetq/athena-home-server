package com.athena.server.connectors

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import java.net.InetSocketAddress
import java.net.URI
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executors

/** An upstream on 127.0.0.1 for connector tests. It records every request and answers with [handler]. */
class Loopback(private val handler: (Request) -> Answer) : AutoCloseable {
    class Request(val method: String, val uri: URI, val headers: Map<String, List<String>>, val body: String) {
        val path: String get() = uri.path
        fun header(name: String): String? = headers.entries.firstOrNull { it.key.equals(name, true) }?.value?.firstOrNull()
    }

    class Answer(
        val status: Int = 200,
        val body: String = "",
        val headers: Map<String, String> = emptyMap(),
        /** Writes the body itself (chunked), for a slow or endless upstream. */
        val stream: ((HttpExchange) -> Unit)? = null,
    )

    val requests = CopyOnWriteArrayList<Request>()
    private val threads = Executors.newCachedThreadPool { r -> Thread(r).apply { isDaemon = true } }
    private val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
        executor = threads
        createContext("/") { x ->
            val request = Request(x.requestMethod, x.requestURI, x.requestHeaders.toMap(), x.requestBody.readBytes().toString(Charsets.UTF_8))
            requests += request
            val answer = handler(request)
            answer.headers.forEach { (k, v) -> x.responseHeaders.add(k, v) }
            if (answer.stream != null) {
                x.sendResponseHeaders(answer.status, 0)
                answer.stream.invoke(x)
            } else {
                val bytes = answer.body.toByteArray(Charsets.UTF_8)
                x.sendResponseHeaders(answer.status, if (bytes.isEmpty()) -1 else bytes.size.toLong())
                if (bytes.isNotEmpty()) x.responseBody.write(bytes)
            }
            x.close()
        }
        start()
    }

    val port: Int get() = server.address.port
    fun url(path: String = "/"): URI = URI("http://127.0.0.1:$port$path")

    override fun close() {
        server.stop(0)
        threads.shutdownNow()
    }
}

/** A port nothing listens on. */
fun closedPort(): Int = java.net.ServerSocket(0).use { it.localPort }

/** An executable shell script, standing in for systemctl, vcgencmd or journalctl. */
fun script(dir: Path, name: String, body: String): Path {
    val file = dir.resolve(name)
    Files.writeString(file, "#!/bin/sh\n$body\n")
    Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rwx------"))
    return file
}
