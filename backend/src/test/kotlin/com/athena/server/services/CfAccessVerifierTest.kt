package com.athena.server.services

import com.athena.server.config.CfAccessConfig
import com.auth0.jwk.Jwk
import com.auth0.jwk.JwkException
import com.auth0.jwk.JwkProvider
import com.auth0.jwt.JWT
import com.auth0.jwt.JWTCreator
import com.auth0.jwt.algorithms.Algorithm
import kotlinx.coroutines.runBlocking
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.interfaces.RSAPrivateKey
import java.security.interfaces.RSAPublicKey
import java.time.Instant
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class CfAccessVerifierTest {
    private val provider = JwkProvider { kid ->
        if (kid != KID) throw JwkException("no such key")
        jwk(TEAM_KEY.public as RSAPublicKey)
    }
    private val verifier = CfAccessVerifier(CONFIG, provider)

    private fun jwk(key: RSAPublicKey) = Jwk.fromValues(
        mapOf("kid" to KID, "kty" to "RSA", "use" to "sig", "alg" to "RS256", "n" to unsigned(key.modulus), "e" to unsigned(key.publicExponent)),
    )

    private fun unsigned(n: BigInteger): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(n.toByteArray().dropWhile { it == 0.toByte() }.toByteArray())

    /** What Cloudflare sends, with one thing changed at a time. The clock is the real one: the library reads it itself. */
    private fun token(
        algorithm: Algorithm = Algorithm.RSA256(null, TEAM_KEY.private as RSAPrivateKey),
        kid: String? = KID,
        change: JWTCreator.Builder.() -> Unit = {},
    ): String {
        val now = Instant.now()
        return JWT.create().withKeyId(kid).withIssuer("https://$TEAM").withAudience(AUD).withClaim("type", "app")
            .withClaim("email", "owner@example.com").withIssuedAt(now).withExpiresAt(now.plusSeconds(600))
            .apply(change).sign(algorithm)
    }

    private fun accepted(token: String, by: CfAccessVerifier = verifier) = runBlocking { by.verify(token) }

    @Test
    fun `a token from the team for this application is accepted`() {
        assertTrue(accepted(token()))
        assertTrue(accepted(token { withAudience("some other application", AUD) }))
    }

    @Test
    fun `any wrong claim is refused`() {
        assertFalse(accepted(token { withIssuer("https://evil.cloudflareaccess.com") }), "issuer")
        assertFalse(accepted(token { withAudience("ffffffffffffffffffffffffffffffff") }), "audience")
        assertFalse(accepted(token { withClaim("type", "org") }), "a team-wide token, not one for this application")
        assertFalse(accepted(token { withNullClaim("type") }), "no type")
        assertFalse(accepted(token { withExpiresAt(Instant.now().minusSeconds(60)) }), "expired")
        assertFalse(accepted(token { withNotBefore(Instant.now().plusSeconds(120)) }), "not valid yet")
    }

    @Test
    fun `only RS256 from the team's own key is accepted`() {
        val stranger = rsa()
        assertFalse(accepted(token(Algorithm.RSA256(null, stranger.private as RSAPrivateKey))), "another key")
        assertFalse(accepted(token(Algorithm.RSA512(null, TEAM_KEY.private as RSAPrivateKey))), "RS512 with the right key")
        assertFalse(accepted(token(Algorithm.none())), "alg none")
        // The classic confusion attack: HMAC with the public key, which everyone has.
        assertFalse(accepted(token(Algorithm.HMAC256(TEAM_KEY.public.encoded))), "HS256")
        assertFalse(accepted(token(kid = "unknown")), "unknown key id")
        assertFalse(accepted(token(kid = null)), "no key id")
    }

    @Test
    fun `garbage and a changed payload are refused without an exception`() {
        listOf("", "a.b.c", "not a token", token().dropLast(4) + "AAAA").forEach { assertFalse(accepted(it)) }
        val (header, _, signature) = token().split('.')
        val payload = token { withClaim("email", "someone@else.test") }.split('.')[1]
        assertFalse(accepted("$header.$payload.$signature"))
    }

    @Test
    fun `an email allowlist is exact, ignores case, and shuts out service tokens`() {
        val strict = CfAccessVerifier(CONFIG.copy(allowedEmails = setOf("owner@example.com")), provider)
        assertTrue(accepted(token(), strict))
        assertTrue(accepted(token { withClaim("email", "Owner@Example.com") }, strict))
        assertFalse(accepted(token { withClaim("email", "guest@example.com") }, strict))
        assertFalse(accepted(token { withNullClaim("email") }, strict))
        assertTrue(accepted(token { withNullClaim("email") }), "without a list, Access decides alone")
    }

    @Test
    fun `it refuses everyone when the team's keys can't be fetched`() {
        assertFalse(accepted(token(), CfAccessVerifier(CONFIG) { throw JwkException("timeout") }))
        assertFalse(accepted(token(), CfAccessVerifier(CONFIG) { throw IllegalStateException("timeout") }))
    }

    private companion object {
        const val TEAM = "example.cloudflareaccess.com"
        const val AUD = "0123456789abcdef0123456789abcdef"
        const val KID = "key-1"
        val CONFIG = CfAccessConfig(TEAM, AUD)
        val TEAM_KEY: KeyPair = rsa()

        fun rsa(): KeyPair = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
    }
}
