package com.athena.server.services

import com.athena.server.repository.SettingKeys
import com.athena.server.repository.SettingsRepository
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions

/**
 * The kill switch's persisted state (bible rule 8). It is kept twice: in the database, and as a marker file that the
 * tunnel units' `ConditionPathExists=!<file>` reads, so cloudflared stays down across reboots even if Athena itself
 * doesn't start. Either one being set counts as engaged.
 *
 * [engaged] is read on every tunnel request, so it is a plain volatile field, never a database call.
 */
class KillSwitchFlag(private val settings: SettingsRepository, private val markerFile: Path) {
    @Volatile
    var engaged: Boolean = false
        private set

    suspend fun load() {
        engaged = Files.exists(markerFile) || settings.getOr(SettingKeys.KILL_SWITCH, "false") == "true"
    }

    /** Closes the tunnel listener at once, from memory alone. True if it was open until now. */
    @Synchronized
    fun close(): Boolean = !engaged.also { engaged = true }

    /** Someone presses the switch: [close], and a release that is on its way must notice. */
    @Synchronized
    fun press(): Boolean {
        presses++
        return close()
    }

    /** How often it was pressed. See [forget]. */
    @Volatile
    var presses: Long = 0
        private set

    /**
     * Forgets the switch in memory. Only for when the file and the row are both known to be gone. False, and nothing is
     * forgotten, if it was pressed again since [asOf].
     */
    @Synchronized
    fun forget(asOf: Long): Boolean {
        if (presses != asOf) return false
        engaged = false
        return true
    }

    /** Writes the marker file, then the database row. Either half alone survives a restart, so one failing doesn't stop the other. */
    suspend fun save() {
        try {
            if (!Files.exists(markerFile)) {
                markerFile.parent?.let { Files.createDirectories(it) }
                Files.createFile(markerFile, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))
            }
        } finally {
            settings.put(SettingKeys.KILL_SWITCH, "true")
        }
    }

    /** Removes the row, then the file. Memory stays as it was until [forget]. */
    suspend fun clear() {
        settings.put(SettingKeys.KILL_SWITCH, "false")
        // Whoever asked may have given up on a slow SD card and said that the switch stays on. Then it must.
        currentCoroutineContext().ensureActive()
        Files.deleteIfExists(markerFile)
    }
}
