package com.athena.server.metrics

import com.athena.server.plugins.ApiException
import com.athena.server.repository.Database
import com.athena.server.repository.SettingKeys
import com.athena.server.repository.SettingsRepository
import com.athena.server.testing.MutableClock
import kotlinx.coroutines.runBlocking
import java.nio.file.Files
import java.nio.file.Path
import org.junit.jupiter.api.Assumptions.assumeTrue
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class SettingsServiceTest {
    private val db = Database.inMemory()
    private val repo = SettingsRepository(db, MutableClock())
    private val settings = SettingsService(repo)

    @AfterTest
    fun close() = db.close()

    @Test
    fun `only what is sent and different is changed`() = runBlocking<Unit> {
        assertEquals(SiteSettings("Athena", "amethyst", 0.15), settings.current())
        val result = settings.update("  Home base ", "amethyst", null)
        assertEquals(mapOf(SettingKeys.SITE_NAME to "Home base"), result.changed)
        assertEquals(SiteSettings("Home base", "amethyst", 0.15), settings.current())
        assertEquals(emptyMap(), settings.update("Home base", null, null).changed)
        assertEquals(0.1235, settings.update(null, null, 0.12345).settings.pricePerKwh)
        assertFailsWith<ApiException> { settings.update(null, null, null) }
    }

    @Test
    fun `one wrong value means nothing is saved`() = runBlocking<Unit> {
        assertFailsWith<ApiException> { settings.update("New name", "neon", 0.2) }
        assertFailsWith<ApiException> { settings.update("New name", "olive", -0.01) }
        assertEquals(SiteSettings("Athena", "amethyst", 0.15), settings.current())
    }

    @Test
    fun `names are 1 to 32 visible characters`() = runBlocking<Unit> {
        for (good in listOf("A", "x".repeat(32), "Föhn & Søn", "\uD83E\uDD89 owl", "\uD83D\uDC69\u200D\uD83D\uDCBB desk", "<b>")) {
            assertEquals(good, settings.update(good, null, null).settings.siteName)
        }
        for (bad in listOf("", "   ", "x".repeat(33), "a\nb", "a\u0000b", "a\u001bb", "a\u202Eb", "a\u200Bb", "a\u2028b", "\u200D", "\uD83E", "x".repeat(10_000), " ".repeat(5_000) + "a")) {
            assertFailsWith<ApiException> { settings.update(bad, null, null) }
        }
    }

    @Test
    fun `a broken stored value falls back to the default`() = runBlocking<Unit> {
        repo.putAll(mapOf(SettingKeys.THEME to "neon", SettingKeys.PRICE_PER_KWH to "NaN", SettingKeys.SITE_NAME to ""))
        assertEquals(SiteSettings("Athena", "amethyst", 0.15), settings.current())
    }

    @Test
    fun `the themes are the ones on the page`() {
        val page = listOf(Path.of("../frontend/index.html"), Path.of("frontend/index.html")).firstOrNull(Files::exists)
        assumeTrue(page != null, "frontend/ isn't next to this build")
        val found = Regex("""^\s+([a-z]+): \{ name: '[A-Z]""", RegexOption.MULTILINE).findAll(Files.readString(page!!)).map { it.groupValues[1] }.toSet()
        assertEquals(found, SettingsService.THEMES)
    }
}
