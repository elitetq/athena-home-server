package com.athena.server.services

import com.athena.server.config.CfAccessConfig
import com.athena.server.plugins.AccessTokenVerifier
import com.auth0.jwk.Jwk
import com.auth0.jwk.JwkProvider
import com.auth0.jwk.SigningKeyNotFoundException
import com.auth0.jwk.UrlJwkProvider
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
 * the token's email must be on it, which also refuses service tokens (they have no email). Signing keys come from the
 * team's certificate URL, built from config, cached as a whole JWKS set for 1 hour with a 60 s refresh cooldown so
 * unknown `kid` probes can never exhaust key fetches or block legitimate rotation.
 */
class CfAccessVerifier(private val config: CfAccessConfig, provider: JwkProvider? = null) : AccessTokenVerifier {
    private val log = LoggerFactory.getLogger(CfAccessVerifier::class.java)

    private val jwks: JwkProvider = provider ?: CachingJwkSet(UrlJwkProvider(URI(config.certsUrl).toURL(), 5_000, 5_000))

    private class CachingJwkSet(private val source: UrlJwkProvider) : JwkProvider {
        @Volatile private var keys: Map<String, Jwk> = emptyMap()
        @Volatile private var fetchedAtNanos: Long = 0L

        override fun get(keyId: String): Jwk {
            val now = System.nanoTime()
            val fresh = fetchedAtNanos != 0L && now - fetchedAtNanos < CACHE_TTL_NANOS
            if (fresh) {
                keys[keyId]?.let { return it }
                if (now - fetchedAtNanos < REFRESH_COOLDOWN_NANOS) {
                    throw SigningKeyNotFoundException("No key found with id $keyId", null)
                }
            }
            return refreshAndGet(keyId)
        }

        @Synchronized
        private fun refreshAndGet(keyId: String): Jwk {
            val now = System.nanoTime()
            val fresh = fetchedAtNanos != 0L && now - fetchedAtNanos < CACHE_TTL_NANOS
            if (fresh) {
                keys[keyId]?.let { return it }
                if (now - fetchedAtNanos < REFRESH_COOLDOWN_NANOS) {
                    throw SigningKeyNotFoundException("No key found with id $keyId", null)
                }
            }
            val loaded = source.all.associateBy { it.id }
            keys = loaded
            fetchedAtNanos = System.nanoTime()
            return loaded[keyId] ?: throw SigningKeyNotFoundException("No key found with id $keyId", null)
        }

        private companion object {
            val CACHE_TTL_NANOS = TimeUnit.HOURS.toNanos(1)
            val REFRESH_COOLDOWN_NANOS = TimeUnit.SECONDS.toNanos(60)
        }
    }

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
