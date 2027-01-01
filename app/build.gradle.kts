import java.util.Properties
import java.util.Base64

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

val targetAbis = (project.findProperty("targetAbi") as String?)
    ?.split(',')
    ?.map(String::trim)
    ?.filter(String::isNotEmpty)
    ?: listOf("arm64-v8a", "armeabi-v7a", "x86_64")
val releaseKeystore = project.findProperty("aetheryKeystore") as String?

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}

android {
    namespace = "com.msnguard.vpn"
    compileSdk = 36
    buildToolsVersion = "36.0.0"
    ndkVersion = "26.3.11579264"

    defaultConfig {
        applicationId = "com.msnguard.vpn"
        minSdk = 26
        targetSdk = 36
        versionCode = 538
        versionName = "3.4.5"
        // The encoded CI value is safe in generated Kotlin source. This is still extractable from an APK.
        val relaySecret = System.getenv("MSN_IDENTITY_RELAY_HMAC").orEmpty()
        val relayEncoded = Base64.getEncoder().encodeToString(relaySecret.toByteArray(Charsets.UTF_8))
        buildConfigField("String", "IDENTITY_RELAY_HMAC_B64", "\"$relayEncoded\"")

        // The native build and the ABI splits must agree. -PtargetAbi already
        // narrows the splits and the Rust core task; without an abiFilters
        // entry here, CMake still compiles every ABI — and ninja then fails on
        // the ABIs whose prebuilt libaether.so was never produced (the jniLibs
        // directory is the per-ABI contract between the two builds).
        ndk {
            abiFilters += targetAbis
        }
    }
    buildFeatures { buildConfig = true }

    splits {
        abi {
            isEnable = true
            reset()
            include(*targetAbis.toTypedArray())
            isUniversalApk = true
        }
    }

    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "3.22.1"
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    androidResources {
        // Fonts deflate well (~30-40%); letting AAPT compress them keeps the
        // arm64 APK under Telegram's 50 MB document cap while load cost stays
        // negligible (ResourcesCompat caches the Typeface).
        // noCompress is intentionally NOT set for ttf.
    }

    packaging {
        jniLibs {
            // REQUIRED for Tor. Not a size tweak — the feature does not work
            // without it.
            //
            // libtor.so and libobfs4proxy.so are executables that we exec() as
            // processes, because the built libtor.so exports no tor_run_main to
            // dlopen. Android 10+ forbids exec() from the app's writable home
            // directory (a W^X violation), and the only place a packaged binary
            // may be executed from is the read-only nativeLibraryDir under
            // /data/app.
            //
            // AGP 8 defaults this to false, which leaves native libs compressed
            // inside the APK and mapped straight out of it — nothing is ever
            // written to nativeLibraryDir, so there is no file to exec and Tor
            // fails with ENOENT no matter how correct the binary is.
            //
            // Side effect, in our favour: legacy packaging stores the libs
            // deflated instead of uncompressed, so the APK gets smaller even
            // with Tor added. The cost moves to installed size, since the system
            // then keeps an extracted copy alongside the APK.
            useLegacyPackaging = true
        }
        resources {
            // Netty jars each ship META-INF/INDEX.LIST + version properties +
            // license notices — ten identical entries once every module is on
            // the classpath, which mergeReleaseJavaResource refuses outright
            // (FoXy transport bring-in, only these resource names).
            pickFirsts += setOf(
                "META-INF/INDEX.LIST",
                "META-INF/io.netty.versions.properties",
                "META-INF/NOTICE.md",
                "META-INF/LICENSE.md",
                "META-INF/NOTICE.txt",
                "META-INF/LICENSE.txt",
            )
        }
    }

    if (releaseKeystore != null) {
        val envProps = Properties().apply {
            val envFile = rootProject.file("keystore.env")
            if (envFile.exists()) {
                envFile.inputStream().use { load(it) }
            }
        }
        signingConfigs {
            create("release") {
                storeFile = rootProject.file(releaseKeystore)
                storePassword = System.getenv("AETHERY_KEYSTORE_PASSWORD")
                    ?: envProps.getProperty("storePassword")
                keyAlias = System.getenv("AETHERY_KEY_ALIAS")
                    ?: envProps.getProperty("keyAlias")
                keyPassword = System.getenv("AETHERY_KEY_PASSWORD")
                    ?: envProps.getProperty("keyPassword")
                // Anti-malware engines (Avast in particular) unpack an APK as a
                // JAR to scan it, and a JAR without a v1 signature cannot be
                // verified at all — that surfaces to the user as "Suspicious".
                // v2 alone is valid for an Android install, so this only ever
                // mattered to scanners. Sign with both: v1 for the JAR view,
                // v2 for Android's own install integrity check.
                enableV1Signing = true
                enableV2Signing = true
                enableV3Signing = true
            }
        }
        buildTypes.named("release") {
            signingConfig = signingConfigs.getByName("release")
            isMinifyEnabled = false
            isShrinkResources = false
            isDebuggable = false
        }
    }
}


// Lantern/Radiance is a separate Android PIE executable, not a gomobile AAR.
// This avoids colliding with Psiphon's existing libgojni.so and go.Seq classes.
// The sidecar binds only a loopback SOCKS listener; MSN-GUARD remains the sole
// owner of Android VpnService and the device TUN.
val buildLanternSidecar = tasks.register<Exec>("buildLanternSidecar") {
    group = "build"
    description = "Builds the isolated Lantern/Radiance Android sidecar binaries"
    val buildScript = rootProject.file("core/lanternbridge/build-android.sh")
    // Git Bash (MSYS) expects a POSIX path when Gradle is launched from Windows.
    // The old /mnt/<drive> form is WSL syntax, and WSL is exactly the wrong
    // shell here: environment variables do not cross into WSL without WSLENV,
    // so the script received an empty ANDROID_HOME and failed its first check.
    // MSYS mounts drive letters at /<letter>/ directly.
    val bashBuildScript = buildScript.absolutePath.replace('\\', '/').let { path ->
        if (path.length > 1 && path[1] == ':') "/${path[0].lowercaseChar()}${path.substring(2)}" else path
    }
    // Pin the shell: a bare "bash" on Windows resolves to System32's WSL
    // launcher, which is what swallowed the environment above. Git Bash is a
    // normal Windows child process and inherits it untouched.
    val gitBash = listOf(
        "C:/Program Files/Git/bin/bash.exe",
        "C:/Program Files (x86)/Git/bin/bash.exe",
    ).map(::File).firstOrNull { it.exists() }
    commandLine(if (gitBash != null) gitBash.absolutePath else "bash", bashBuildScript)
    workingDir(rootProject.projectDir)
    // Forward-slash drive paths: MSYS's [ -d ] stats them natively, while
    // backslash sequences inside the script's double quotes are escapes.
    val sdkForward = android.sdkDirectory.absolutePath.replace('\\', '/')
    environment("ANDROID_HOME", sdkForward)
    environment("ANDROID_SDK_ROOT", sdkForward)
    environment("ANDROID_NDK_HOME", "$sdkForward/ndk/26.3.11579264")
    environment("ANDROID_NDK_ROOT", "$sdkForward/ndk/26.3.11579264")
    inputs.dir(rootProject.file("core/lanternbridge"))
    inputs.file(buildScript)
    // When the app itself is narrowed with -PtargetAbi=..., narrowing the
    // sidecar to the same ABIs saves one go build per dropped architecture.
    // Declared outputs must stay in lockstep or Gradle fails the task for
    // missing files it was promised.
    val requestedAbis = (project.findProperty("targetAbi") as String?)
        ?.split(',')?.map(String::trim)?.filter(String::isNotEmpty).orEmpty()
    val sidecarAbis = requestedAbis.ifEmpty { listOf("arm64-v8a", "armeabi-v7a", "x86_64") }
    if (requestedAbis.isNotEmpty()) {
        environment("LANTERN_ABIS", requestedAbis.joinToString(" "))
    }
    outputs.files(sidecarAbis.map { file("src/main/jniLibs/$it/liblantern.so") })
}

if (providers.gradleProperty("reuseOfficialNativeArtifacts").orNull != "true") {
    tasks.named("preBuild").configure {
        dependsOn(buildLanternSidecar)
    }
}

    dependencies {
    testImplementation("junit:junit:4.13.2")
    implementation("androidx.core:core-ktx:1.15.0")
    // Foxy transport (isolated package; nothing existing references these):
    // Firefox-account auth + control plane (OkHttp + EncryptedSharedPreferences),
    // H2 CONNECT upstream (netti modules), ALPN h2 on API 26-28 (conscrypt).
    implementation("com.squareup.okhttp3:okhttp:4.12.0")
    implementation("com.squareup.okhttp3:okhttp-dnsoverhttps:4.12.0")
    implementation("io.netty:netty-handler:4.1.115.Final")
    implementation("io.netty:netty-codec-http2:4.1.115.Final")
    implementation("io.netty:netty-transport:4.1.115.Final")
    implementation("io.netty:netty-handler-proxy:4.1.115.Final")
    implementation("org.conscrypt:conscrypt-android:2.5.2")
    implementation("org.bouncycastle:bcpkix-jdk18on:1.78.1")
    implementation("org.tomlj:tomlj:2.2.0")
    implementation("androidx.security:security-crypto:1.1.0-alpha06")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")
    implementation("androidx.core:core-splashscreen:1.0.1")
    implementation("com.google.android.material:material:1.12.0")
    implementation(fileTree(mapOf("dir" to "libs", "include" to listOf("*.aar"))))
}

targetAbis.forEach { abi ->
    val taskName = "buildRustCore${abi.split('-').joinToString("") { it.replaceFirstChar(Char::uppercase) }}"
    tasks.register<Exec>(taskName) {
        group = "build"
        description = "Builds Aether for Android $abi"
        val buildScript = if (org.gradle.internal.os.OperatingSystem.current().isWindows) {
            rootProject.file("core/build-android.ps1")
        } else {
            rootProject.file("core/build-android.sh")
        }
        if (org.gradle.internal.os.OperatingSystem.current().isWindows) {
            commandLine(
                "powershell.exe",
                "-ExecutionPolicy", "Bypass",
                "-File", buildScript.absolutePath,
                "-Abi", abi,
            )
        } else {
            commandLine("bash", buildScript.absolutePath, "--abi", abi)
        }
        environment("ANDROID_HOME", android.sdkDirectory.absolutePath)
        environment("ANDROID_SDK_ROOT", android.sdkDirectory.absolutePath)
        environment("ANDROID_NDK_HOME", "${android.sdkDirectory.absolutePath}/ndk/26.3.11579264")
        environment("ANDROID_NDK_ROOT", "${android.sdkDirectory.absolutePath}/ndk/26.3.11579264")
        inputs.dir(rootProject.file("core/aether/src"))
        inputs.file(rootProject.file("core/aether/Cargo.toml"))
        inputs.dir(rootProject.file("core/quiche"))
        inputs.file(buildScript)
        val output = file("src/main/jniLibs/$abi/libaether.so")
        outputs.file(output)
    }
    if (providers.gradleProperty("reuseOfficialNativeArtifacts").orNull != "true") {
        tasks.named("preBuild").configure { dependsOn(taskName) }
    }
}
