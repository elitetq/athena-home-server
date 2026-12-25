package com.athena.server.services

import com.athena.server.config.CfAccessConfig
import com.athena.server.plugins.AccessTokenVerifier
import com.auth0.jwk.JwkProvider
import com.auth0.jwk.JwkProviderBuilder
import com.auth0.jwt.JWT
import com.auth0.jwt.algorithms.Algorithm
import com.auth0.jwt.exceptions.JWTVerificationException
import com.auth0.jwt.interfaces.RSAKeyProvider
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.slf4j.LoggerFactory
import java.net.URI
import java.security.interfaces.RSAPrivateKey
import java.security.interfaces.RSAPublicKey
import java.util.concurrent.TimeUnit

/**
 * Checks the `Cf-Access-Jwt-Assertion` header that Cloudflare Access adds to every request it lets through.
 * Defense in depth: if Access were turned off or misconfigured, tunnel requests would be refused here.
 *
 * Only RS256 is accepted, the issuer and the application's AUD must match, the token must be an application token
 * (`type` is `app`), and it must be unexpired (30 s leeway for the Pi's clock). When an email allowlist is set,
 * the token's email must be on it, which also refuses service tokens (they have no email). Signing keys come from the team's certificate URL, built from config, cached
 * for 10 hours and fetched at most 10 times a minute.
 */
class CfAccessVerifier(private val config: CfAccessConfig, provider: JwkProvider? = null) : AccessTokenVerifier {
    private val log = LoggerFactory.getLogger(CfAccessVerifier::class.java)

    private val jwks: JwkProvider = provider ?: JwkProviderBuilder(URI(config.certsUrl).toURL())
        .cached(10, 10, TimeUnit.HOURS)
        .rateLimited(10, 1, TimeUnit.MINUTES)
        .timeouts(5_000, 5_000)
        .build()

    private val verifier = JWT.require(
        Algorithm.RSA256(
            object : RSAKeyProvider {
                override fun getPublicKeyById(keyId: String?): RSAPublicKey? =
                    keyId?.takeIf { it.length <= 128 }?.let { jwks.get(it).publicKey as? RSAPublicKey }

                override fun getPrivateKey(): RSAPrivateKey? = null
                override fun getPrivateKeyId(): String? = null
            },
        ),
    )
        .withIssuer(config.issuer)
        .withAudience(config.audience)
        .withClaim("type", "app")
        .acceptLeeway(30)
        .build()

    override suspend fun verify(token: String): Boolean = withContext(Dispatchers.IO) {
        try {
            val email = verifier.verify(token).getClaim("email").asString()?.lowercase()
            val allowed = config.allowedEmails.isEmpty() || email in config.allowedEmails
            if (!allowed) log.warn("A Cloudflare Access token was valid but its email isn't on the allowlist")
            allowed
        } catch (e: JWTVerificationException) {
            log.debug("Cloudflare Access token refused: {}", e.javaClass.simpleName)
            false
        } catch (e: Exception) {
            // Key fetch failed (network). Fail closed.
            log.warn("Could not check a Cloudflare Access token: {}", e.javaClass.simpleName)
            false
        }
    }
}
