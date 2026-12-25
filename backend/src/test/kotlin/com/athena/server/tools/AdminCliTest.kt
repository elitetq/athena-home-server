package com.athena.server.tools

import com.athena.server.auth.TotpService
import com.athena.server.crypto.SecretBox
import com.athena.server.testing.MutableClock
import com.athena.server.testing.testConfig
import java.nio.file.Files
import kotlin.io.path.deleteRecursively
import kotlin.io.path.exists
import kotlin.io.path.writeText
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class AdminCliTest {
    private val dir = Files.createTempDirectory("athena-cli")
    private val clock = MutableClock()
    private val config = testConfig(mapOf("ATHENA_DATA_DIR" to dir.toString(), "ATHENA_RUNTIME_DIR" to "$dir/run"))

    /** Types [answers] in order. "CODE" is replaced by the code for the secret that was shown. */
    private inner class Person(vararg answers: String) : Terminal {
        val typed = ArrayDeque(answers.toList())
        val seen = mutableListOf<String>()
        override fun say(text: String) { seen += text }
        override fun complain(text: String) { seen += text }
        override fun askSecret(question: String) = ask(question)
        override fun ask(question: String): String = typed.removeFirst().let { answer ->
            if (answer != "CODE") answer
            else TotpService(SecretBox(ByteArray(32)), clock).run { codeAt(shownSecret(), currentStep()) }
        }

        private fun shownSecret(): ByteArray {
            val bits = seen.last { it.startsWith("  ") }.filterNot { it.isWhitespace() }
                .map { "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(it).toString(2).padStart(5, '0') }.joinToString("")
            return bits.chunked(8).filter { it.length == 8 }.map { it.toInt(2).toByte() }.toByteArray()
        }
    }

    private fun run(person: Person, command: String) = AdminCli(person, clock) { config }.run(command.split(' '))
    private fun run(command: String, vararg answers: String): Pair<Int, String> = Person(*answers).let { run(it, command) to it.seen.joinToString("\n") }

    @OptIn(kotlin.io.path.ExperimentalPathApi::class)
    @AfterTest
    fun clean() = dir.deleteRecursively()

    @Test
    fun `an account from nothing, with a mistyped code on the way`() {
        assertEquals(1, run("user list").first, "init comes first")
        assertEquals(0, run("init").first)
        assertTrue("left as it is" in run("init").second)

        val (exit, seen) = run("user add", "owner", "", PASSWORD, PASSWORD, MASTER, MASTER, "000000", "CODE")
        assertEquals(0, exit, seen)
        assertFalse(PASSWORD in seen || MASTER in seen)
        assertTrue("owner (owner): authenticator yes, 0 passkey(s), 10 recovery codes left" in run("user list").second)
        assertEquals(1, run("user add", "owner").first, "the name is taken")
        assertEquals(1, run("user reset-password owner", PASSWORD, "$PASSWORD.").first, "not the same twice")
        assertEquals(0, run("audit verify").first)
    }

    @Test
    fun `the kill switch works from here, even without a database`() {
        run("init")
        run("kill")
        assertTrue("Kill switch:  ON" in run("status").second)
        assertEquals(0, run("unkill").first)
        assertFalse(dir.resolve("killswitch").exists())

        config.databasePath.writeText("this is not a database")
        assertEquals(1, run("kill").first)
        assertTrue(dir.resolve("killswitch").exists())
    }

    @Test
    fun `backup keys are made without settings, and wrong commands do nothing`() {
        val person = Person()
        val cli = AdminCli(person, clock) { error("the settings aren't needed") }
        assertEquals(0, cli.run(listOf("backup", "keygen", "$dir/pub", "$dir/priv")))
        assertEquals(1, cli.run(listOf("backup", "keygen", "$dir/pub", "$dir/priv")), "never overwritten")
        for (wrong in listOf("nothing", "user", "user unblock", "backup decrypt a b", "backup keygen a b --what", "audit verify nonsense", "kill now")) {
            assertEquals(2, cli.run(wrong.split(' ')), wrong)
        }
    }

    private companion object {
        const val PASSWORD = "a long enough password"
        const val MASTER = "something else entirely"
    }
}
