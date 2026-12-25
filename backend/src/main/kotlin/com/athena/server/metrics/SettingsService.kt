package com.athena.server.metrics

import com.athena.server.plugins.Errors
import com.athena.server.repository.SettingKeys
import com.athena.server.repository.SettingsRepository
import java.math.BigDecimal
import java.math.RoundingMode

data class SiteSettings(val siteName: String, val theme: String, val pricePerKwh: Double)

/** The settings after a change, and what changed (setting to new value) for the audit log. */
data class SettingsChange(val settings: SiteSettings, val changed: Map<String, String>)

/** The dashboard's own settings: its name, its colour scheme and the electricity price. */
class SettingsService(private val settings: SettingsRepository) {
    suspend fun current() = SiteSettings(
        siteName = settings.get(SettingKeys.SITE_NAME)?.takeIf { it.isNotBlank() } ?: DEFAULT_NAME,
        theme = settings.get(SettingKeys.THEME)?.takeIf { it in THEMES } ?: DEFAULT_THEME,
        pricePerKwh = settings.get(SettingKeys.PRICE_PER_KWH)?.toDoubleOrNull()?.takeIf { it in PRICE } ?: DEFAULT_PRICE,
    )

    /** Checks everything first, then writes only what is different. Null leaves a setting as it is. */
    suspend fun update(siteName: String?, theme: String?, pricePerKwh: Double?): SettingsChange {
        if (siteName == null && theme == null && pricePerKwh == null) throw Errors.badRequest("There is nothing to change.")
        val before = current()
        val after = SiteSettings(
            siteName = siteName?.let(::cleanName) ?: before.siteName,
            theme = theme?.let { t -> t.takeIf { it in THEMES } ?: throw Errors.badRequest("That colour scheme doesn't exist.") } ?: before.theme,
            pricePerKwh = pricePerKwh?.let(::cleanPrice) ?: before.pricePerKwh,
        )
        val changed = buildMap {
            if (after.siteName != before.siteName) put(SettingKeys.SITE_NAME, after.siteName)
            if (after.theme != before.theme) put(SettingKeys.THEME, after.theme)
            if (after.pricePerKwh != before.pricePerKwh) put(SettingKeys.PRICE_PER_KWH, after.pricePerKwh.toString())
        }
        settings.putAll(changed)
        return SettingsChange(after, changed)
    }

    private fun cleanName(raw: String): String {
        if (raw.length > 256) throw badName()
        val name = raw.trim()
        if (name.length !in 1..MAX_NAME || name.codePoints().anyMatch(::hidden)) throw badName()
        // An emoji can be joined by invisible characters, but a name can't be made of only those.
        if (name.codePoints().allMatch { it == JOINER || Character.isWhitespace(it) }) throw badName()
        return name
    }

    /** Control characters, and the ones that reorder or hide text or break lines. */
    private fun hidden(codePoint: Int): Boolean = codePoint != JOINER && when (Character.getType(codePoint).toByte()) {
        Character.CONTROL, Character.FORMAT, Character.LINE_SEPARATOR, Character.PARAGRAPH_SEPARATOR,
        Character.SURROGATE, Character.UNASSIGNED, Character.PRIVATE_USE,
        -> true
        else -> false
    }

    private fun cleanPrice(price: Double): Double {
        if (price !in PRICE) throw Errors.badRequest("The price per kWh must be between 0 and ${PRICE.endInclusive.toInt()}.")
        return BigDecimal.valueOf(price).setScale(4, RoundingMode.HALF_UP).toDouble()
    }

    private fun badName() = Errors.badRequest("The dashboard name must be 1 to $MAX_NAME characters, without control characters.")

    companion object {
        const val DEFAULT_NAME = "Athena"
        const val DEFAULT_THEME = "amethyst"
        const val DEFAULT_PRICE = 0.15
        const val MAX_NAME = 32

        /** The colour schemes in frontend/index.html. */
        val THEMES = setOf("amethyst", "aegis", "ember", "olive")
        private val PRICE = 0.0..10.0
        private const val JOINER = 0x200D
    }
}
