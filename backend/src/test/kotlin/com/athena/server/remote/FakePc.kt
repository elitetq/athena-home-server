package com.athena.server.remote

import com.athena.server.models.Actor
import com.athena.server.services.PcMonitor
import com.athena.server.services.PcPowerState
import com.athena.server.services.PcSnapshot
import java.time.Clock

/** A PC whose readings tests set by hand. */
class FakePc(private val clock: Clock) : PcMonitor {
    private var snapshot = PcSnapshot(
        PcPowerState.AWAKE, null, false, null, null, null, null, true, false, false, clock.millis(), clock.millis(),
    )
    var wakes = 0
    var wakeFails = false

    override val configured = true
    override fun current(): PcSnapshot = snapshot

    fun set(state: PcPowerState = snapshot.state, streaming: Boolean? = snapshot.streaming) {
        val now = clock.millis()
        snapshot = snapshot.copy(
            state = state, streaming = streaming, stateSince = if (state != snapshot.state) now else snapshot.stateSince, checkedAt = now,
        )
    }

    /** A new poll with the same answer. */
    fun touch() = set()

    override suspend fun wake(actor: Actor): PcSnapshot {
        if (wakeFails) throw java.io.IOException("network is unreachable")
        wakes++
        set(state = PcPowerState.WAKING)
        return snapshot
    }
}

/** Cloudflare Access in front of the stream, as the settings ([configured]) and the stream's own address ([answers]) say. */
class FakeStreamAccess(override val configured: Boolean = true, @Volatile var answers: Boolean = configured) : StreamAccess {
    override suspend fun isProtected(stream: java.net.URI): Boolean = answers
}
