package com.athena.server.util

import ch.qos.logback.classic.Level
import ch.qos.logback.classic.Logger
import ch.qos.logback.classic.LoggerContext
import ch.qos.logback.classic.joran.JoranConfigurator
import ch.qos.logback.classic.spi.LoggingEvent
import ch.qos.logback.classic.util.LogbackMDCAdapter
import ch.qos.logback.core.spi.FilterReply
import io.netty.handler.timeout.ReadTimeoutException
import java.io.ByteArrayOutputStream
import java.io.PrintStream
import java.util.concurrent.CancellationException
import kotlin.test.Test
import kotlin.test.assertEquals

class QuietTimeoutsTest {
    private fun decide(cause: Throwable?) =
        QuietTimeouts().decide(LoggingEvent("", LoggerContext().getLogger("test"), Level.ERROR, "It failed", cause, null))

    @Test
    fun `only a request that hung is left out`() {
        assertEquals(FilterReply.DENY, decide(CancellationException("hung").apply { initCause(ReadTimeoutException.INSTANCE) }))
        assertEquals(FilterReply.NEUTRAL, decide(IllegalStateException("something else")))
        assertEquals(FilterReply.NEUTRAL, decide(null))
    }

    @Test
    fun `the server's log settings load, and a line is one line`() {
        val out = ByteArrayOutputStream()
        val console = System.out
        val context: LoggerContext
        try {
            System.setOut(PrintStream(out, true))
            context = LoggerContext().apply { mdcAdapter = LogbackMDCAdapter() }
            JoranConfigurator().apply { this.context = context }.doConfigure(javaClass.getResource("/logback.xml")!!)
            val log: Logger = context.getLogger("com.athena.server.Test")
            log.error("one\nFAKE line", IllegalStateException("two\r\nFAKE too"))
            log.error("hung", CancellationException("hung").apply { initCause(ReadTimeoutException.INSTANCE) })
            context.stop()
        } finally {
            System.setOut(console)
        }
        val lines = out.toString().lines().filter { it.isNotBlank() }
        assertEquals(1, lines.size, out.toString() + context.statusManager.copyOfStatusList)
        assertEquals(true, "one | FAKE line" in lines.single() && "two | FAKE too" in lines.single(), lines.single())
    }
}
