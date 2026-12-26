package com.athena.server.services

import com.athena.server.repository.SettingKeys
import com.athena.server.repository.SettingsRepository
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import java.nio.file.Files
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.nio.file.attribute.FileTime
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

    /** Someone presses the switch: [close], and a release that is on its way must notice. True if it was open until now. */
    @Synchronized
    fun press(): Boolean {
        pressed++
        return close()
    }

    /** How often it was pressed in this process. */
    @Volatile
    var pressed: Long = 0
        private set

    /**
     * Every press so far, for telling later whether another one came: in this process ([here]), saved by any process
     * ([saved]), or left in the marker file by an `athena-admin kill` that couldn't open the database ([file]).
     */
    data class Presses(val here: Long, val saved: String?, val file: FileTime?)

    suspend fun presses() = Presses(pressed, settings.stored(SettingKeys.KILL_SWITCH_TIMES), fileTime())

    /**
     * Forgets the switch in memory. Only for when the file and the row are both known to be gone. False, and nothing is
     * forgotten, if it was pressed again since it had been pressed [asOf] times.
     */
    @Synchronized
    fun forget(asOf: Long): Boolean {
        if (pressed != asOf) return false
        engaged = false
        return true
    }

    /** Writes the marker file. It alone, or the row alone, survives a restart. */
    fun saveFile() {
        if (Files.exists(markerFile)) return
        markerFile.parent?.let { Files.createDirectories(it) }
        Files.createFile(markerFile, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))
    }

    /** Writes the row and counts one more press, which stops a release in any process. True if the row was on already. */
    suspend fun saveRow(): Boolean = settings.putCounting(SettingKeys.KILL_SWITCH, "true", SettingKeys.KILL_SWITCH_TIMES) == "true"

    /**
     * Removes the row, then the file, unless the switch was pressed since [asOf]. False if it was, and then a part of
     * it may be gone and has to be saved again. Memory stays as it was until [forget].
     */
    suspend fun clear(asOf: Presses): Boolean {
        if (!settings.putUnlessChanged(SettingKeys.KILL_SWITCH, "false", SettingKeys.KILL_SWITCH_TIMES, asOf.saved)) return false
        // Whoever asked may have given up on a slow SD card and said that the switch stays on. Then it must.
        currentCoroutineContext().ensureActive()
        if (fileTime() != asOf.file) return false
        Files.deleteIfExists(markerFile)
        // Another process that pressed it since the first step still found the file, and only wrote the row.
        return settings.stored(SettingKeys.KILL_SWITCH) == "false"
    }

    private fun fileTime(): FileTime? = try {
        Files.getLastModifiedTime(markerFile)
    } catch (e: NoSuchFileException) {
        null
    }
}
