package com.athena.server.killswitch

import com.athena.server.services.ServiceControl
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.async
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withTimeoutOrNull
import org.slf4j.LoggerFactory
import kotlin.time.Duration

private val log = LoggerFactory.getLogger("com.athena.server.killswitch.Units")

/** What systemd says about a tunnel unit. */
enum class UnitState {
    STOPPED,
    RUNNING,

    /** systemctl couldn't say, or didn't answer in time. Never reported as closed. */
    UNKNOWN,

    /** No unit is named in the settings, so there is nothing Athena can stop. */
    NOT_SET_UP;

    val wire: String get() = name.lowercase()
}

internal suspend fun ServiceControl.stateOf(unit: String): UnitState = when (isActive(unit)) {
    true -> UnitState.RUNNING
    false -> UnitState.STOPPED
    null -> UnitState.UNKNOWN
}

/** Stops [unit], then asks systemd whether it really stopped: the stop command's own answer isn't proof. */
internal suspend fun ServiceControl.stopAndCheck(unit: String): UnitState {
    stop(unit)
    return stateOf(unit)
}

/**
 * Runs [work] in [scope] and waits at most [limit] for its answer; null if there is none by then. The work goes on
 * after that, and also when the caller goes away. Stopping cloudflared needs both: it waits for open requests to
 * finish, and the request that asked for the stop may be one of them.
 */
internal suspend fun <T : Any> runWithin(scope: CoroutineScope, limit: Duration, work: suspend () -> T): T? {
    val job = scope.async { attempt("background work") { work() } }
    return withTimeoutOrNull(limit) { attempt("waiting for background work") { job.await() } }
}

/** Runs one step of a longer job. A failure is logged and gives null, so the steps after it still run. */
internal suspend fun <T : Any> attempt(what: String, step: suspend () -> T?): T? = try {
    step()
} catch (e: Exception) {
    currentCoroutineContext().ensureActive() // Our own cancellation is not a failed step.
    log.error("Failed: {}", what, e)
    null
}

/** Runs [block] now and then every [period], for as long as the coroutine lives, whatever [block] throws. */
internal suspend fun repeatEvery(period: Duration, what: String, block: suspend () -> Unit) {
    while (true) {
        attempt(what) { block() }
        delay(period)
    }
}
