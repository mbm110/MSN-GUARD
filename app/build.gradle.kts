import java.util.Properties
import java.security.SecureRandom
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
        versionCode = 669
        versionName = "3.5.67"

        // 3.5: the ABIs this build may package at all.
        //
        // `splits.abi.include` decides which split APKs are written; it does NOT
        // decide what goes inside the universal APK — that one holds every ABI
        // the merge produced, which is why the first 3.5 attempt still shipped a
        // universal carrying lib/x86_64 (and lib/x86 from a dependency whose
        // 32-bit emulator libraries nobody asked for). Restricting packaging to
        // `targetAbi` here is what makes the universal an ARM-only fat APK.
        ndk {
            abiFilters += targetAbis
        }
        // The encoded CI value is safe in generated Kotlin source. This is still extractable from an APK.
        val relaySecret = System.getenv("MSN_IDENTITY_RELAY_HMAC").orEmpty()
        val relayEncoded = Base64.getEncoder().encodeToString(relaySecret.toByteArray(Charsets.UTF_8))
        buildConfigField("String", "IDENTITY_RELAY_HMAC_B64", "\"$relayEncoded\"")

        // 3.4.51: SlipNet's AES-256 config key. The key is NOT in this repo —
        // the CI secret SLIPNET_CONFIG_KEY carries the 64-hex value, and the
        // build obfuscates it exactly the way SlipNet's own build.rs does:
        // four 8-byte segments, each XORed with a random mask generated here.
        // Pulling the masks and segments out of an APK does not yield the key.
        val slipnetKeyHex = System.getenv("SLIPNET_CONFIG_KEY").orEmpty().trim()
        val slipnetKey: ByteArray = if (slipnetKeyHex.length == 64) {
            ByteArray(32) { i -> slipnetKeyHex.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
        } else {
            ByteArray(32)
        }
        val slipnetRandom = SecureRandom()
        val slipnetMasks = List(4) { ByteArray(8).also { slipnetRandom.nextBytes(it) } }
        val slipnetSegments = List(4) { seg ->
            ByteArray(8) { i -> (slipnetKey[seg * 8 + i].toInt() xor slipnetMasks[seg][i].toInt()).toByte() }
        }
        fun hexOf(parts: List<ByteArray>): String =
            parts.joinToString("") { part -> part.joinToString("") { "%02x".format(it) } }
        buildConfigField("String", "SLIPNET_KEY_SEG", "\"${hexOf(slipnetSegments)}\"")
        buildConfigField("String", "SLIPNET_KEY_MASK", "\"${hexOf(slipnetMasks)}\"")
        // A build without the secret can still import plaintext links; it says
        // so plainly instead of failing to decrypt an encrypted one.
        buildConfigField("boolean", "SLIPNET_KEY_PRESENT", "${slipnetKeyHex.length == 64}")

        // 3.4.51: MSN's OWN 32-byte key for `msn-enc://` (Storm / MasterDNS /
        // Cotten profiles). A DIFFERENT secret from SlipNet's on purpose: the
        // two formats have different audiences and neither may open the other's
        // envelopes. Same obfuscation — four 8-byte segments, four random masks.
        val msnKeyHex = System.getenv("MSN_CONFIG_KEY").orEmpty().trim()
        val msnKey: ByteArray = if (msnKeyHex.length == 64) {
            ByteArray(32) { i -> msnKeyHex.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
        } else {
            ByteArray(32)
        }
        val msnRandom = SecureRandom()
        val msnMasks = List(4) { ByteArray(8).also { msnRandom.nextBytes(it) } }
        val msnSegments = List(4) { seg ->
            ByteArray(8) { i -> (msnKey[seg * 8 + i].toInt() xor msnMasks[seg][i].toInt()).toByte() }
        }
        buildConfigField("String", "MSN_KEY_SEG", "\"${hexOf(msnSegments)}\"")
        buildConfigField("String", "MSN_KEY_MASK", "\"${hexOf(msnMasks)}\"")
        // A build without this secret cannot open msn-enc:// links and says so.
        buildConfigField("boolean", "MSN_KEY_PRESENT", "${msnKeyHex.length == 64}")

    }
    buildFeatures { buildConfig = true }

    testOptions {
        // FoxyLog is on the connect path, so the routing-table tests reach it
        // through IranIpRanges.loadFromLines. Without this, `android.util.Log`
        // in a local JVM test throws "Method i not mocked" and every test that
        // touches that code fails for a reason that has nothing to do with the
        // logic under test. Defaults keep the framework calls inert.
        unitTests.isReturnDefaultValues = true
    }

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
    commandLine("bash", buildScript.absolutePath)
    workingDir(rootProject.projectDir)
    environment("ANDROID_HOME", android.sdkDirectory.absolutePath)
    environment("ANDROID_SDK_ROOT", android.sdkDirectory.absolutePath)
    environment("ANDROID_NDK_HOME", "${android.sdkDirectory.absolutePath}/ndk/26.3.11579264")
    environment("ANDROID_NDK_ROOT", "${android.sdkDirectory.absolutePath}/ndk/26.3.11579264")
    inputs.dir(rootProject.file("core/lanternbridge"))
    inputs.file(buildScript)
    outputs.files(
        file("src/main/jniLibs/arm64-v8a/liblantern.so"),
        file("src/main/jniLibs/armeabi-v7a/liblantern.so"),
        file("src/main/jniLibs/x86_64/liblantern.so"),
    )
}

tasks.named("preBuild").configure {
    dependsOn(buildLanternSidecar)
}

// 3.4.51: the SlipNet DNS engines run as the libslipnetsvc.so sidecar, built by
// .github/workflows/slipnet-binary.yml and committed under jniLibs/. There is
// no way to build it on a developer machine (it needs SlipNet's Go module plus
// the NDK), so an absent binary must fail here — loudly — instead of producing
// an APK whose DNS engines silently cannot start. Same reasoning as the
// Tor/Xray/StormDNS binaries: a missing sidecar is a broken feature, not a
// smaller APK.
val verifySlipNetSidecar = tasks.register("verifySlipNetSidecar") {
    group = "verification"
    description = "Fails when the SlipNet DNS-engine sidecar is missing for a shipped ABI"
    doLast {
        val missing = targetAbis.filter {
            !file("src/main/jniLibs/$it/libslipnetsvc.so").isFile
        }
        if (missing.isNotEmpty()) {
            throw GradleException(
                "libslipnetsvc.so is missing for $missing — run the SlipNet sidecar " +
                    "workflow and commit app/src/main/jniLibs/<abi>/libslipnetsvc.so"
            )
        }
    }
}
tasks.named("preBuild").configure { dependsOn(verifySlipNetSidecar) }

    dependencies {
    testImplementation("junit:junit:4.13.2")
    // A real org.json for the SHARD outbound/import tests: android.jar's copy is
    // only stubs under isReturnDefaultValues and would answer null to every call.
    testImplementation("org.json:json:20240303")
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
    // 3.4.51: the SSH hop of the SlipNet *_ssh modes. Pinned on purpose — the
    // engine bindings are built against these two, and an unpinned JSch has
    // changed its key-parsing surface across minors before.
    implementation("com.github.mwiede:jsch:2.27.7")
    implementation("org.bouncycastle:bcprov-jdk18on:1.80")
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
    tasks.named("preBuild").configure { dependsOn(taskName) }
}
