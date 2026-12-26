package com.athena.server.services

import java.time.Clock
import java.util.concurrent.atomic.AtomicLong
import kotlin.time.Duration

/** Says yes at most once per [time], for messages that someone else can cause again and again. */
class AtMostEvery(time: Duration, private val clock: Clock) {
    private val ms = time.inWholeMilliseconds
    private val last = AtomicLong(NEVER)

    fun take(): Boolean {
        val now = clock.millis()
        val before = last.get()
        // A clock that was set back must not keep it quiet until it has caught up.
        if (before != NEVER && now - before in 0 until ms) return false
        return last.compareAndSet(before, now)
    }

    private companion object {
        const val NEVER = Long.MIN_VALUE
    }
}
