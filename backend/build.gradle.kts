import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    alias(libs.plugins.kotlin.jvm)
    alias(libs.plugins.kotlin.serialization)
    application
}

group = "com.athena"
version = "0.1.0"

// Bytecode for Java 21, the JDK that Raspberry Pi OS (Debian trixie) ships. Any newer JDK can build it. Only Java 21
// APIs are used; build with a full JDK 21 and add -Xjdk-release=21 to have the compiler enforce that.
kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_21)
        allWarningsAsErrors.set(false)
    }
}
java {
    sourceCompatibility = JavaVersion.VERSION_21
    targetCompatibility = JavaVersion.VERSION_21
}

application {
    mainClass.set("com.athena.server.ApplicationKt")
    applicationName = "athena"
    // Small heap for the 4 GB Pi. One Argon2id hash needs 128 MiB by default and at most one runs per ingress, so two
    // at once plus about 160 MiB for everything else. Start-up refuses Argon2 settings that wouldn't fit.
    applicationDefaultJvmArgs = listOf("-Xms96m", "-Xmx512m", "-XX:+UseSerialGC", "-XX:+ExitOnOutOfMemoryError", "-XX:-OmitStackTraceInFastThrow", "--enable-native-access=ALL-UNNAMED")
}

dependencies {
    implementation(platform(libs.ktor.bom))
    implementation(libs.ktor.server.core)
    implementation(libs.ktor.server.netty)
    implementation(libs.ktor.server.content.negotiation)
    implementation(libs.ktor.server.status.pages)
    implementation(libs.ktor.server.call.id)
    implementation(libs.ktor.server.call.logging)
    implementation(libs.ktor.server.auth)
    implementation(libs.ktor.server.rate.limit)
    implementation(libs.ktor.server.body.limit)
    implementation(libs.ktor.serialization.kotlinx.json)

    implementation(libs.kotlinx.coroutines.core)
    implementation(libs.kotlinx.serialization.json)
    implementation(libs.sqlite.jdbc)
    implementation(libs.bouncycastle)
    implementation(libs.webauthn.server.core)
    constraints {
        // webauthn asks for a range, so without this the server could run a newer version than the tests did.
        implementation(libs.httpclient5) { version { strictly(libs.versions.httpclient5.get()) } }
    }
    implementation(libs.java.jwt)
    implementation(libs.jwks.rsa)
    implementation(libs.logback.classic)

    testImplementation(libs.ktor.server.test.host)
    testImplementation(libs.kotlin.test.junit5)
    testImplementation(libs.kotlinx.coroutines.test)
    testImplementation(platform(libs.junit.bom))
    testRuntimeOnly(libs.junit.platform.launcher)
}

tasks.test {
    useJUnitPlatform()
    maxHeapSize = "768m"
    // Two at a time: each fork may use the heap above, and the Pi has 4 GB.
    maxParallelForks = (Runtime.getRuntime().availableProcessors() / 2).coerceIn(1, 2)
    // sqlite-jdbc loads its native library.
    jvmArgs("--enable-native-access=ALL-UNNAMED")
    // Tests use small Argon2 parameters through ATHENA_* config; never the production defaults.
    systemProperty("athena.test", "true")
    testLogging {
        events("failed")
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
    }
}

// The admin CLI (create users, enrol TOTP, set the master password, backups, audit checks) gets its own start
// script next to `athena` in the installed distribution. Like the ucalgary server's addUser task, it needs a shell
// on the Pi: that is the security boundary.
val adminJvmArgs = listOf(
    "-Xmx512m", "-XX:+UseSerialGC", "--enable-native-access=ALL-UNNAMED",
    "-Dlogback.configurationFile=logback-admin.xml",
    // Newer JDKs hand out a console even without a terminal. This keeps Java 21's behaviour: none, so pipes work.
    "-Djdk.console=java.base",
)
val adminScripts by tasks.registering(CreateStartScripts::class) {
    mainClass.set("com.athena.server.tools.AdminCliKt")
    applicationName = "athena-admin"
    outputDir = layout.buildDirectory.dir("admin-scripts").get().asFile
    classpath = tasks.jar.get().outputs.files + configurations.runtimeClasspath.get()
    defaultJvmOpts = adminJvmArgs
}
distributions {
    main {
        contents {
            from(adminScripts) { into("bin") }
        }
    }
}

tasks.register<JavaExec>("admin") {
    group = "application"
    description = "Run the Athena admin CLI (pass arguments with --args=\"...\")"
    classpath = sourceSets["main"].runtimeClasspath
    mainClass.set("com.athena.server.tools.AdminCliKt")
    standardInput = System.`in`
    jvmArgs(adminJvmArgs)
}
