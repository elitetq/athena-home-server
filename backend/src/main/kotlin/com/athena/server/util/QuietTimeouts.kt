package com.athena.server.util

import ch.qos.logback.classic.spi.ILoggingEvent
import ch.qos.logback.classic.spi.IThrowableProxy
import ch.qos.logback.core.filter.Filter
import ch.qos.logback.core.spi.FilterReply

/**
 * Used in `logback.xml`. Ktor logs an error with its whole stack trace for every request that is ended because it hangs.
 * A phone that loses its connection does that, and someone who does it on purpose must not fill the log.
 */
class QuietTimeouts : Filter<ILoggingEvent>() {
    override fun decide(event: ILoggingEvent): FilterReply {
        val causes = generateSequence<IThrowableProxy>(event.throwableProxy) { it.cause }.take(MAX_DEPTH)
        return if (causes.any { it.className == TIMEOUT }) FilterReply.DENY else FilterReply.NEUTRAL
    }

    private companion object {
        const val TIMEOUT = "io.netty.handler.timeout.ReadTimeoutException"
        const val MAX_DEPTH = 10
    }
}
