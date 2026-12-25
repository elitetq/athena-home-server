package com.athena.server.crypto

import com.athena.server.config.CryptoConfig
import com.athena.server.config.CryptoFloor
import com.athena.server.models.ClientContext
import com.athena.server.models.Ingress
import com.athena.server.models.Place
import com.athena.server.models.UserPrincipal
import com.athena.server.plugins.ApiException
import com.athena.server.repository.Database
import com.athena.server.repository.SettingKeys
import com.athena.server.repository.SettingsRepository
import com.athena.server.services.AlertLevel
import com.athena.server.services.AuditType
import com.athena.server.services.MasterPasswordCheck
import com.athena.server.testing.MutableClock
import com.athena.server.testing.RecordingAlerts
import com.athena.server.testing.RecordingAudit
import com.athena.server.testing.RecordingNotifier
import kotlinx.coroutines.runBlocking
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class CryptoSettingsServiceTest {
    private val db = Database.inMemory()
    private val settings = SettingsRepository(db, MutableClock())
    private val audit = RecordingAudit()
    private val alerts = RecordingAlerts()
    private val notifier = RecordingNotifier()
    private var tries = 0
    private val master = object : MasterPasswordCheck {
        override suspend fun check(user: UserPrincipal, client: ClientContext, password: String): Boolean {
            tries++
            return password == MASTER
        }
    }
    private val user = UserPrincipal(1, "owner", "Owner", "session-1", "csrf", 0, Ingress.PRIVATE)
    private val client = ClientContext("100.100.1.2", Ingress.PRIVATE, Place.TAILNET, "test")

    @AfterTest
    fun close() = db.close()

    private fun service(floor: CryptoFloor = CryptoFloor.HYBRID, recipient: KemAlgorithm? = null) =
        CryptoSettingsService(settings, CryptoConfig(floor, false), master, audit, alerts, notifier) { recipient }

    private suspend fun CryptoSettingsService.set(kem: KemAlgorithm? = null, signature: SignatureAlgorithm? = null, password: String = MASTER) =
        change(user, client, kem, signature, password)

    @Test
    fun `hybrid is the default`() = runBlocking {
        assertEquals(CryptoChoice(KemAlgorithm.X25519_MLKEM768, SignatureAlgorithm.ED25519_MLDSA65), service().current())
    }

    @Test
    fun `the floor refuses a classic option before the master password is even checked`() = runBlocking {
        val service = service()
        assertEquals("below_floor", assertFailsWith<ApiException> { service.set(kem = KemAlgorithm.X25519) }.code)
        assertEquals("below_floor", assertFailsWith<ApiException> { service.set(KemAlgorithm.X25519_MLKEM1024, SignatureAlgorithm.ED25519) }.code)
        assertEquals("bad_request", assertFailsWith<ApiException> { service.set() }.code)
        assertEquals(0, tries)
        assertEquals(CryptoSettingsService.DEFAULT, service.current())
    }

    @Test
    fun `a stored value below the floor or unknown is not used`() = runBlocking {
        settings.putAll(mapOf(SettingKeys.CRYPTO_KEM to "x25519", SettingKeys.CRYPTO_SIGNATURE to "none"))
        assertEquals(CryptoSettingsService.DEFAULT, service().current())
        assertEquals(KemAlgorithm.X25519, service(CryptoFloor.CLASSIC).current().kem)
    }

    @Test
    fun `a wrong master password changes nothing`() = runBlocking {
        val service = service()
        assertEquals("sign_in_failed", assertFailsWith<ApiException> { service.set(KemAlgorithm.X25519_MLKEM1024, password = "wrong") }.code)
        assertEquals(CryptoSettingsService.DEFAULT, service.current())
        assertTrue(audit.entries.isEmpty() && notifier.sent.isEmpty() && alerts.raised.isEmpty())
    }

    @Test
    fun `a stronger option is audited and tells the phone, without an alert`() = runBlocking {
        val service = service()
        var hooks = 0
        service.onChange { hooks++ }
        service.onChange { error("a broken hook must not undo or hide the change") }
        assertEquals(KemAlgorithm.X25519_MLKEM1024, service.set(KemAlgorithm.X25519_MLKEM1024).kem)
        val entry = audit.entries.single()
        assertEquals(AuditType.CRYPTO_CHANGED, entry.type)
        assertEquals(mapOf("kem" to "x25519-mlkem768 to x25519-mlkem1024"), entry.detail)
        assertEquals("session-1", entry.actor.sessionId)
        assertEquals(1, notifier.sent.size)
        assertEquals(1, hooks)
        assertTrue(alerts.raised.isEmpty())
        assertEquals("x25519-mlkem1024", SettingsRepository(db, MutableClock()).get(SettingKeys.CRYPTO_KEM), "stored")
    }

    @Test
    fun `a weaker option raises a critical alert`() = runBlocking {
        val service = service(CryptoFloor.CLASSIC)
        service.set(signature = SignatureAlgorithm.ED25519)
        service.set(kem = KemAlgorithm.X25519_MLKEM1024)
        service.set(kem = KemAlgorithm.X25519_MLKEM768)
        assertEquals(listOf(AlertLevel.CRIT, AlertLevel.CRIT), alerts.raised.map { it.level })
        assertEquals(3, notifier.sent.size)
        assertEquals(CryptoChoice(KemAlgorithm.X25519_MLKEM768, SignatureAlgorithm.ED25519), service.current())
    }

    @Test
    fun `choosing what is already set is not an event`() = runBlocking {
        val service = service()
        service.set(KemAlgorithm.X25519_MLKEM768, SignatureAlgorithm.ED25519_MLDSA65)
        assertTrue(audit.entries.isEmpty() && notifier.sent.isEmpty() && alerts.raised.isEmpty())
    }

    @Test
    fun `a minimum that the backup key doesn't meet is refused, since backups would stop`() = runBlocking {
        val service = service(recipient = KemAlgorithm.X25519_MLKEM768)
        assertEquals("backup_key_too_weak", assertFailsWith<ApiException> { service.set(KemAlgorithm.X25519_MLKEM1024) }.code)
        service.set(signature = SignatureAlgorithm.ED25519_MLDSA87)
        assertEquals(KemAlgorithm.X25519_MLKEM768, service.current().kem)
    }

    private companion object {
        const val MASTER = "the right master password"
    }
}
