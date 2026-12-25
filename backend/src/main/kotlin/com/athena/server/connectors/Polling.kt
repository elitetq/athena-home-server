package com.athena.server.connectors

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.slf4j.LoggerFactory
import org.slf4j.event.Level
import kotlin.time.Duration

/**
 * Runs [tick] in the background, [interval] apart. A failed tick doesn't stop the next one. Only the first failure in
 * a row is a warning, so a lasting fault doesn't fill the log (and wear the SD card).
 */
internal class Poller(private val name: String, private val interval: () -> Duration, private val tick: suspend () -> Unit) {
    private val kicks = Channel<Unit>(Channel.CONFLATED)

    /** Runs the next tick now instead of after the interval. */
    fun kick() {
        kicks.trySend(Unit)
    }

    fun start(scope: CoroutineScope): Job = scope.launch {
        var failing = false
        while (true) {
            try {
                tick()
                failing = false
            } catch (e: Throwable) {
                // Only cancelling this job ends the loop. A stray CancellationException from inside a tick doesn't.
                currentCoroutineContext().ensureActive()
                log.atLevel(if (failing) Level.DEBUG else Level.WARN).log("{} check failed: {}", name, e.javaClass.simpleName)
                failing = true
            }
            withTimeoutOrNull(interval()) { kicks.receive() }
        }
    }

    private companion object {
        val log = LoggerFactory.getLogger(Poller::class.java)
    }
}

/**
 * JSON from another device, which may be hostile. Null when it isn't valid, or when it is nested so deeply that
 * parsing it would overflow the stack.
 */
internal fun parseUpstreamJson(text: String): JsonElement? {
    if (nestingOf(text) > MAX_NESTING) return null
    return try {
        Json.parseToJsonElement(text)
    } catch (e: SerializationException) {
        null
    }
}

private const val MAX_NESTING = 40

private fun nestingOf(text: String): Int {
    var depth = 0
    var deepest = 0
    var quoted = false
    var i = 0
    while (i < text.length) {
        when (text[i]) {
            '\\' -> if (quoted) i++
            '"' -> quoted = !quoted
            '{', '[' -> if (!quoted) deepest = maxOf(deepest, ++depth)
            '}', ']' -> if (!quoted) depth--
        }
        i++
    }
    return deepest
}

/** The field as text, or null if it is missing, null, or not a plain value. */
internal fun JsonObject.text(key: String): String? = (this[key] as? JsonPrimitive)?.takeIf { it !is JsonNull }?.content

internal fun JsonObject.number(key: String): Double? = text(key)?.toDoubleOrNull()?.takeIf { it.isFinite() }

internal fun JsonObject.obj(key: String): JsonObject? = this[key] as? JsonObject
