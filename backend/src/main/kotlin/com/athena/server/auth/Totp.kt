package com.athena.server.auth

import com.athena.server.crypto.Hashes
import com.athena.server.crypto.Rand
import com.athena.server.crypto.SecretBox
import java.net.URLEncoder
import java.nio.ByteBuffer
import java.time.Clock
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Time-based one-time codes (RFC 6238: HMAC-SHA1, 6 digits, 30 s), the format every authenticator app supports.
 * Secrets are 160 random bits, stored encrypted ([SecretBox], bound to the user). A code from the step before or
 * after is accepted for clock drift; the caller then claims the step so the code can't be used twice.
 */
class TotpService(private val box: SecretBox, private val clock: Clock) {
    fun newSecret(): ByteArray = Rand.bytes(20)

    fun seal(userId: Long, secret: ByteArray): ByteArray = box.seal(secret, aad(userId))

    fun open(userId: Long, sealed: ByteArray): ByteArray = box.open(sealed, aad(userId))

    fun currentStep(): Long = clock.millis() / 1000 / STEP_SECONDS

    /** The time step [code] belongs to, or null. Checks every window position, so timing doesn't say which matched. */
    fun matchStep(secret: ByteArray, code: String): Long? {
        val digits = code.filter { !it.isWhitespace() }
        if (digits.length != DIGITS || !digits.all { it in '0'..'9' }) return null
        val now = currentStep()
        var matched: Long? = null
        for (step in now - 1..now + 1) {
            if (Hashes.equal(codeAt(secret, step), digits)) matched = step
        }
        return matched
    }

    /** The `otpauth://` link to show as a QR code when enrolling. */
    fun otpauthUri(secret: ByteArray, account: String, issuer: String = "Athena"): String {
        val label = enc("$issuer:$account")
        return "otpauth://totp/$label?secret=${base32(secret)}&issuer=${enc(issuer)}&algorithm=SHA1&digits=$DIGITS&period=$STEP_SECONDS"
    }

    internal fun codeAt(secret: ByteArray, step: Long): String {
        val mac = Mac.getInstance("HmacSHA1").apply { init(SecretKeySpec(secret, "HmacSHA1")) }
        val h = mac.doFinal(ByteBuffer.allocate(8).putLong(step).array())
        val offset = h[h.size - 1].toInt() and 0x0f
        val bin = ((h[offset].toInt() and 0x7f) shl 24) or ((h[offset + 1].toInt() and 0xff) shl 16) or
            ((h[offset + 2].toInt() and 0xff) shl 8) or (h[offset + 3].toInt() and 0xff)
        return (bin % 1_000_000).toString().padStart(DIGITS, '0')
    }

    private fun aad(userId: Long) = "athena/totp/v1/user:$userId"

    private fun enc(s: String) = URLEncoder.encode(s, Charsets.UTF_8).replace("+", "%20")

    companion object {
        const val DIGITS = 6
        const val STEP_SECONDS = 30L
        private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

        fun base32(bytes: ByteArray): String {
            val sb = StringBuilder()
            var buffer = 0
            var bits = 0
            for (b in bytes) {
                buffer = (buffer shl 8) or (b.toInt() and 0xff)
                bits += 8
                while (bits >= 5) {
                    sb.append(ALPHABET[(buffer shr (bits - 5)) and 31])
                    bits -= 5
                }
            }
            if (bits > 0) sb.append(ALPHABET[(buffer shl (5 - bits)) and 31])
            return sb.toString()
        }
    }
}
