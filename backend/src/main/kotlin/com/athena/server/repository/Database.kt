package com.athena.server.repository

import kotlinx.coroutines.ExecutorCoroutineDispatcher
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.withContext
import org.slf4j.LoggerFactory
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.sql.Connection
import java.sql.DriverManager
import java.sql.PreparedStatement
import java.sql.ResultSet
import java.util.concurrent.Executors
import org.sqlite.SQLiteConfig

/**
 * The SQLite database. One connection, used from one thread: every call runs on [dispatcher], so calls never
 * overlap and no lock is needed. At one owner and a handful of devices this is far from a bottleneck, and it keeps
 * SQLite's single-writer rule out of the rest of the code.
 *
 * Repositories call [read] or [tx] and use plain JDBC with `?` parameters. Never build SQL from input.
 */
class Database private constructor(private val conn: Connection, private val dispatcher: ExecutorCoroutineDispatcher) :
    AutoCloseable {

    /** Runs [block] with the connection. For reads and for single statements. */
    suspend fun <T> read(block: (Connection) -> T): T = withContext(dispatcher) { block(conn) }

    /** Runs [block] in one transaction: all of it is written, or none of it. */
    suspend fun <T> tx(block: (Connection) -> T): T = withContext(dispatcher) { inTransaction(block) }

    /** The blocking form of [tx], for the admin CLI and start-up. Don't call it from a request. */
    fun <T> txBlocking(block: (Connection) -> T): T =
        kotlinx.coroutines.runBlocking { tx(block) }

    private fun <T> inTransaction(block: (Connection) -> T): T {
        conn.autoCommit = false
        try {
            val result = block(conn)
            conn.commit()
            return result
        } catch (e: Throwable) {
            runCatching { conn.rollback() }
            throw e
        } finally {
            conn.autoCommit = true
        }
    }

    /** A consistent copy of the whole database at [target] (for backups). */
    suspend fun snapshotTo(target: Path) = read { c ->
        c.prepareStatement("VACUUM INTO ?").use { st ->
            st.setString(1, target.toAbsolutePath().toString())
            st.execute()
        }
    }

    override fun close() {
        runCatching { conn.createStatement().use { it.execute("PRAGMA optimize") } }
        runCatching { conn.close() }
        dispatcher.close()
    }

    companion object {
        private val log = LoggerFactory.getLogger(Database::class.java)

        /**
         * Opens the database file, checks it, and brings the schema up to date. With [create] false a missing file is
         * an error: re-creating it silently would reset Lockdown, sign-in blocks and the audit chain. `athena-admin
         * init` creates it.
         */
        fun open(path: Path, create: Boolean): Database {
            val exists = Files.exists(path)
            if (!exists && !create) {
                throw StorageException("The database $path is missing. Run athena-admin init to create it.")
            }
            path.parent?.let { Files.createDirectories(it) }
            if (!exists) {
                // Create it owner-only before SQLite opens it, so it is never readable by others, even briefly.
                Files.createFile(path, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))
            }
            val conn = DriverManager.getConnection("jdbc:sqlite:${path.toAbsolutePath()}", sqliteConfig().toProperties())
            return configure(conn, checkIntegrity = exists)
        }

        /** An in-memory database, for tests. */
        fun inMemory(): Database = configure(DriverManager.getConnection("jdbc:sqlite::memory:", sqliteConfig().toProperties()), false)

        private fun sqliteConfig() = SQLiteConfig().apply {
            enforceForeignKeys(true)
            setBusyTimeout(5_000)
            // Take the write lock when a transaction starts, so the admin CLI and the server never deadlock.
            setTransactionMode(SQLiteConfig.TransactionMode.IMMEDIATE)
        }

        private fun configure(conn: Connection, checkIntegrity: Boolean): Database {
            conn.createStatement().use { st ->
                // WAL with synchronous=FULL: every commit is on the card before the call returns, so a sign-out, a
                // block, a used code or the kill switch survives a power cut. Commits are rare (metrics are written
                // once per 15 minutes), so the extra fsync costs little SD wear.
                st.execute("PRAGMA journal_mode = WAL")
                st.execute("PRAGMA synchronous = FULL")
                st.execute("PRAGMA secure_delete = ON")
                st.execute("PRAGMA wal_autocheckpoint = 1000")
                if (checkIntegrity) {
                    val result = st.executeQuery("PRAGMA quick_check").use { rs -> if (rs.next()) rs.getString(1) else "no result" }
                    if (result != "ok") {
                        conn.close()
                        throw StorageException("The database failed its integrity check ($result). Restore a backup.")
                    }
                }
            }
            val executor = Executors.newSingleThreadExecutor { r -> Thread(r, "athena-db").apply { isDaemon = true } }
            val db = Database(conn, executor.asCoroutineDispatcher())
            db.txBlocking { Migrations.apply(it) }
            return db
        }
    }
}

/** The database can't be opened or written. The API answers 503 storage_unavailable (fail closed). */
class StorageException(message: String, cause: Throwable? = null) : RuntimeException(message, cause)

// Small JDBC helpers so repositories stay short and every value goes through a parameter.

fun Connection.update(sql: String, vararg args: Any?): Int = prepareStatement(sql).use { st ->
    st.bind(args)
    st.executeUpdate()
}

fun Connection.insert(sql: String, vararg args: Any?): Long = prepareStatement(sql).use { st ->
    st.bind(args)
    st.executeUpdate()
    createStatement().use { it.executeQuery("SELECT last_insert_rowid()").use { rs -> rs.next(); rs.getLong(1) } }
}

fun <T> Connection.query(sql: String, vararg args: Any?, map: (ResultSet) -> T): List<T> = prepareStatement(sql).use { st ->
    st.bind(args)
    st.executeQuery().use { rs ->
        val out = ArrayList<T>()
        while (rs.next()) out += map(rs)
        out
    }
}

fun <T> Connection.queryOne(sql: String, vararg args: Any?, map: (ResultSet) -> T): T? = query(sql, *args, map = map).firstOrNull()

fun PreparedStatement.bind(args: Array<out Any?>) {
    args.forEachIndexed { i, v ->
        val idx = i + 1
        when (v) {
            null -> setObject(idx, null)
            is String -> setString(idx, v)
            is Int -> setInt(idx, v)
            is Long -> setLong(idx, v)
            is Double -> setDouble(idx, v)
            is Boolean -> setInt(idx, if (v) 1 else 0)
            is ByteArray -> setBytes(idx, v)
            is Enum<*> -> setString(idx, v.name)
            else -> throw IllegalArgumentException("Unsupported SQL parameter type ${v::class.simpleName}")
        }
    }
}

fun ResultSet.longOrNull(column: String): Long? = getLong(column).let { if (wasNull()) null else it }
fun ResultSet.doubleOrNull(column: String): Double? = getDouble(column).let { if (wasNull()) null else it }
fun ResultSet.bool(column: String): Boolean = getInt(column) != 0
