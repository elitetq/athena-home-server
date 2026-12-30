package com.athena.server.auth

import com.athena.server.config.WebAuthnConfig
import com.athena.server.repository.Database
import com.athena.server.repository.insert
import com.athena.server.repository.longOrNull
import com.athena.server.repository.query
import com.athena.server.repository.queryOne
import com.athena.server.repository.update
import com.yubico.webauthn.AssertionRequest
import com.yubico.webauthn.CredentialRepository
import com.yubico.webauthn.FinishAssertionOptions
import com.yubico.webauthn.FinishRegistrationOptions
import com.yubico.webauthn.RegisteredCredential
import com.yubico.webauthn.RelyingParty
import com.yubico.webauthn.StartAssertionOptions
import com.yubico.webauthn.StartRegistrationOptions
import com.yubico.webauthn.data.AuthenticatorSelectionCriteria
import com.yubico.webauthn.data.PublicKeyCredential
import com.yubico.webauthn.data.PublicKeyCredentialCreationOptions
import com.yubico.webauthn.data.PublicKeyCredentialDescriptor
import com.yubico.webauthn.data.RelyingPartyIdentity
import com.yubico.webauthn.data.ResidentKeyRequirement
import com.yubico.webauthn.data.UserIdentity
import com.yubico.webauthn.data.UserVerificationRequirement
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.slf4j.LoggerFactory
import java.time.Clock
import java.util.Optional
import java.util.concurrent.ConcurrentHashMap
import com.yubico.webauthn.data.ByteArray as WBytes

data class PasskeyInfo(val id: Long, val rpId: String, val label: String, val createdAt: Long, val lastUsedAt: Long?)

/**
 * Passkeys (WebAuthn) with the Yubico library. A passkey belongs to one host name, its RP id, so every configured
 * host has its own relying party and each stored credential remembers which one it was made for.
 *
 * Passkeys must be discoverable and user-verified (PIN or biometric), so sign-in needs no username and the
 * options never list anyone's credentials. Counters are checked so a cloned key shows up.
 */
class PasskeyService(
    private val db: Database,
    private val clock: Clock,
    private val config: WebAuthnConfig,
    private val users: UserRepository,
) : PasskeyLogin {
    private val log = LoggerFactory.getLogger(PasskeyService::class.java)

    private class Stored(val id: Long, val userId: Long, val handle: WBytes, val credentialId: WBytes, val cose: WBytes, val count: Long)

    private class PendingRegistration(val rpId: String, val userId: Long, val options: PublicKeyCredentialCreationOptions, val at: Long)

    private val pending = ConcurrentHashMap<String, PendingRegistration>()

    override fun rpIdFor(host: String): String? = host.lowercase().takeIf { it in config.relyingParties }

    override suspend fun hasPasskeys(userId: Long, rpId: String): Boolean = db.read { c ->
        c.queryOne("SELECT 1 FROM passkeys WHERE user_id = ? AND rp_id = ?", userId, rpId) { true } ?: false
    }

    suspend fun list(userId: Long): List<PasskeyInfo> = db.read { c ->
        c.query("SELECT id, rp_id, label, created_at, last_used_at FROM passkeys WHERE user_id = ? ORDER BY created_at", userId) {
            PasskeyInfo(it.getLong("id"), it.getString("rp_id"), it.getString("label"), it.getLong("created_at"), it.longOrNull("last_used_at"))
        }
    }

    /** Deletes one of [userId]'s passkeys unless it is the last one for [rpId]. One statement, so two at once can't delete both. */
    suspend fun deleteUnlessLast(userId: Long, rpId: String, id: Long): Boolean = db.read { c ->
        c.update(
            "DELETE FROM passkeys WHERE id = ? AND user_id = ? AND (SELECT count(*) FROM passkeys WHERE user_id = ? AND rp_id = ?) > 1",
            id, userId, userId, rpId,
        )
    } == 1

    /** Deletes one of [userId]'s passkeys. False if it isn't theirs. */
    suspend fun delete(userId: Long, id: Long): Boolean =
        db.read { c -> c.update("DELETE FROM passkeys WHERE id = ? AND user_id = ?", id, userId) } == 1

    suspend fun rpIdOf(userId: Long, id: Long): String? =
        db.read { c -> c.queryOne("SELECT rp_id FROM passkeys WHERE id = ? AND user_id = ?", id, userId) { it.getString(1) } }

    // ---- sign-in

    override suspend fun startLogin(rpId: String): PasskeyChallenge {
        val request = relyingParty(rpId, emptyList()).startAssertion(
            StartAssertionOptions.builder().userVerification(UserVerificationRequirement.REQUIRED).timeout(120_000L).build(),
        )
        return PasskeyChallenge(rpId, request.toCredentialsGetJson(), request)
    }

    override suspend fun finishLogin(challenge: PasskeyChallenge, responseJson: String): Long? {
        val request = challenge.state as? AssertionRequest ?: return null
        val stored = load(challenge.rpId)
        return withContext(Dispatchers.IO) {
            try {
                val response = PublicKeyCredential.parseAssertionResponseJson(responseJson)
                val result = relyingParty(challenge.rpId, stored).finishAssertion(
                    FinishAssertionOptions.builder().request(request).response(response).build(),
                )
                if (!result.isSuccess || !result.isUserVerified) return@withContext null
                val match = stored.firstOrNull { it.credentialId == result.credentialId } ?: return@withContext null
                val updated = db.read { c ->
                    c.update(
                        "UPDATE passkeys SET signature_count = ?, last_used_at = ? " +
                            "WHERE id = ? AND (? > signature_count OR (? = 0 AND signature_count = 0))",
                        result.signatureCount, clock.millis(), match.id, result.signatureCount, result.signatureCount,
                    )
                }
                if (updated != 1) {
                    log.warn("Passkey sign-in refused: signature counter did not advance monotonically (id={})", match.id)
                    return@withContext null
                }
                match.userId
            } catch (e: Exception) {
                // Bad JSON, wrong origin, bad signature, counter going backwards: all just "no".
                log.debug("Passkey sign-in refused: {}", e.javaClass.simpleName)
                null
            }
        }
    }

    // ---- registration (from a signed-in, elevated session)

    suspend fun startRegistration(sessionId: String, user: User, rpId: String): String {
        purgePending()
        val stored = load(rpId)
        // The library looks up existing keys through the repository, which may block: keep it off request threads.
        val options = withContext(Dispatchers.IO) { relyingParty(rpId, stored).startRegistration(
            StartRegistrationOptions.builder()
                .user(UserIdentity.builder().name(user.username).displayName(user.displayName).id(WBytes(user.webauthnHandle)).build())
                .authenticatorSelection(
                    AuthenticatorSelectionCriteria.builder()
                        .residentKey(ResidentKeyRequirement.REQUIRED)
                        .userVerification(UserVerificationRequirement.REQUIRED)
                        .build(),
                )
                .timeout(300_000L)
                .build(),
        ) }
        pending[sessionId] = PendingRegistration(rpId, user.id, options, clock.millis())
        return options.toCredentialsCreateJson()
    }

    /** Stores the new passkey. Returns its id, or null if the response didn't check out. */
    suspend fun finishRegistration(sessionId: String, userId: Long, responseJson: String, label: String): Long? {
        val reg = pending.remove(sessionId) ?: return null
        if (reg.userId != userId || clock.millis() - reg.at > PENDING_MS) return null
        val stored = load(reg.rpId)
        val result = withContext(Dispatchers.IO) {
            try {
                val response = PublicKeyCredential.parseRegistrationResponseJson(responseJson)
                relyingParty(reg.rpId, stored).finishRegistration(
                    FinishRegistrationOptions.builder().request(reg.options).response(response).build(),
                )
            } catch (e: Exception) {
                log.debug("Passkey registration refused: {}", e.javaClass.simpleName)
                null
            }
        } ?: return null
        if (!result.isUserVerified) return null
        return db.read { c ->
            c.insert(
                "INSERT INTO passkeys(user_id, rp_id, credential_id, public_key_cose, signature_count, label, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                userId, reg.rpId, result.keyId.id.bytes, result.publicKeyCose.bytes, result.signatureCount, label, clock.millis(),
            )
        }
    }

    private fun purgePending() {
        val oldest = clock.millis() - PENDING_MS
        pending.entries.removeIf { it.value.at < oldest }
    }

    /** Every credential for [rpId]. One owner and a few passkeys, so a snapshot is cheap and keeps the library's
     * synchronous repository calls off the database thread. */
    private suspend fun load(rpId: String): List<Stored> = db.read { c ->
        c.query(
            "SELECT p.id, p.user_id, u.webauthn_handle, p.credential_id, p.public_key_cose, p.signature_count " +
                "FROM passkeys p JOIN users u ON u.id = p.user_id WHERE p.rp_id = ?",
            rpId,
        ) {
            Stored(
                it.getLong("id"), it.getLong("user_id"), WBytes(it.getBytes("webauthn_handle")),
                WBytes(it.getBytes("credential_id")), WBytes(it.getBytes("public_key_cose")), it.getLong("signature_count"),
            )
        }
    }

    private fun relyingParty(rpId: String, stored: List<Stored>): RelyingParty {
        val origin = config.relyingParties[rpId] ?: error("No relying party for $rpId")
        return RelyingParty.builder()
            .identity(RelyingPartyIdentity.builder().id(rpId).name(config.rpName).build())
            .credentialRepository(SnapshotRepository(stored))
            .origins(setOf(origin))
            .allowOriginPort(false)
            .allowOriginSubdomain(false)
            .validateSignatureCounter(true)
            .clock(clock)
            .build()
    }

    /** The library asks by username for registration (to exclude existing keys) and by handle for sign-in. */
    private inner class SnapshotRepository(private val stored: List<Stored>) : CredentialRepository {
        private fun handleOf(username: String): WBytes? =
            kotlinx.coroutines.runBlocking { users.byUsername(username) }?.let { WBytes(it.webauthnHandle) }

        override fun getCredentialIdsForUsername(username: String): Set<PublicKeyCredentialDescriptor> {
            val handle = handleOf(username) ?: return emptySet()
            return stored.filter { it.handle == handle }.map { PublicKeyCredentialDescriptor.builder().id(it.credentialId).build() }.toSet()
        }

        override fun getUserHandleForUsername(username: String): Optional<WBytes> = Optional.ofNullable(handleOf(username))

        override fun getUsernameForUserHandle(userHandle: WBytes): Optional<String> =
            Optional.ofNullable(kotlinx.coroutines.runBlocking { users.byWebauthnHandle(userHandle.bytes) }?.username)

        override fun lookup(credentialId: WBytes, userHandle: WBytes): Optional<RegisteredCredential> =
            Optional.ofNullable(stored.firstOrNull { it.credentialId == credentialId && it.handle == userHandle }?.let(::registered))

        override fun lookupAll(credentialId: WBytes): Set<RegisteredCredential> =
            stored.filter { it.credentialId == credentialId }.map(::registered).toSet()

        private fun registered(s: Stored) = RegisteredCredential.builder()
            .credentialId(s.credentialId).userHandle(s.handle).publicKeyCose(s.cose).signatureCount(s.count).build()
    }

    companion object {
        private const val PENDING_MS = 5 * 60_000L
    }
}
