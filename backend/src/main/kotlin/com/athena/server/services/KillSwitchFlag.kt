package com.athena.server.services

import com.athena.server.repository.SettingKeys
import com.athena.server.repository.SettingsRepository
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

    /**
     * Engaging sets the in-memory flag first (the tunnel listener closes at once), then the marker file, then the
     * database. Releasing goes the other way round. A failure to write is thrown after the in-memory flag is set,
     * so engaging always closes the listener even when storage is broken.
     */
    suspend fun set(on: Boolean) {
        if (on) {
            engaged = true
            try {
                if (!Files.exists(markerFile)) {
                    markerFile.parent?.let { Files.createDirectories(it) }
                    Files.createFile(markerFile, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))
                }
            } finally {
                // Either half alone survives a restart, so the row is written even if the file couldn't be.
                settings.put(SettingKeys.KILL_SWITCH, "true")
            }
        } else {
            settings.put(SettingKeys.KILL_SWITCH, "false")
            Files.deleteIfExists(markerFile)
            engaged = false
        }
    }
}
