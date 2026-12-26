import groovy.json.JsonSlurper
import org.gradle.api.DefaultTask
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.OutputDirectory
import org.gradle.api.tasks.TaskAction
import java.io.File
import java.security.MessageDigest
import java.util.Properties

plugins {
    id("com.android.application")
}

val appVersionCode = file("../../VERSION_CODE").readText().trim().toInt()
val awgMinSdk = (findProperty("AWG_MIN_SDK")?.toString() ?: System.getenv("AWG_MIN_SDK") ?: "33").trim().toInt()
require(awgMinSdk in 29..35) { "Unsupported AWG_MIN_SDK=$awgMinSdk (expected 29..35)" }
val awgAbisRaw = (findProperty("AWG_ABIS")?.toString() ?: System.getenv("AWG_ABIS") ?: "arm64-v8a").trim()
val awgAbis = awgAbisRaw.split(',').map { it.trim() }.filter { it.isNotEmpty() }.distinct()
require(awgAbis.isNotEmpty() && awgAbis.all { it == "arm64-v8a" || it == "armeabi-v7a" }) {
    "Unsupported AWG_ABIS=$awgAbisRaw (expected arm64-v8a and/or armeabi-v7a)"
}
val awgNativePlatform = if (awgMinSdk >= 33) 35 else awgMinSdk
val awgVersionSuffix = when {
    awgMinSdk == 29 -> "-android10"
    awgMinSdk < 33 -> "-api$awgMinSdk"
    else -> ""
}
val awgAbisKey = awgAbis.joinToString("_")
val awgRootSuffix = when {
    awgMinSdk == 33 && awgAbisKey == "arm64-v8a" -> ""
    awgAbisKey == "arm64-v8a" -> "-api$awgMinSdk"
    else -> "-api$awgMinSdk-$awgAbisKey"
}
val asanJniLibsDir = layout.buildDirectory.dir("generated/asanJniLibs")
val asanResDir = layout.buildDirectory.dir("generated/asanResources")
val localPropsFile = rootProject.file("local.properties")
val localProps = Properties().apply {
    if (localPropsFile.isFile) localPropsFile.inputStream().use { load(it) }
}
val awgGatewayConfigPath = (
    findProperty("AWG_GATEWAY_CONFIG")?.toString()
        ?: System.getenv("AWG_GATEWAY_CONFIG")
        ?: localProps.getProperty("AWG_GATEWAY_CONFIG")
        ?: ""
).trim()

abstract class PrepareGatewayBootstrapAssetTask : DefaultTask() {
    @get:Input
    abstract val sourcePath: Property<String>

    @get:Input
    abstract val sourceSha256: Property<String>

    @get:OutputDirectory
    abstract val outputDir: DirectoryProperty

    @TaskAction
    fun generate() {
        val out = outputDir.get().asFile
        out.deleteRecursively()
        out.mkdirs()
        val p = sourcePath.get()
        if (p.isNotEmpty()) {
            val clean = File(p).readBytes().toString(Charsets.UTF_8).removePrefix("\uFEFF")
            out.resolve("gateway-bootstrap.json").writeText(clean, Charsets.UTF_8)
        }
    }
}

android {
    namespace = "dev.awg.suite"
    compileSdk = 37
    buildToolsVersion = "37.0.0"
    ndkVersion = "30.0.16248370"

    defaultConfig {
        applicationId = "dev.awg.suite"
        minSdk = awgMinSdk
        targetSdk = 35
        versionCode = appVersionCode
        versionName = "0.4.0$awgVersionSuffix"
        ndk {
            abiFilters += awgAbis
        }
        externalNativeBuild {
            cmake {
                val awgEnableResolver = (findProperty("AWG_ENABLE_RESOLVER")?.toString() ?: System.getenv("AWG_ENABLE_RESOLVER") ?: "ON").trim()
                arguments += listOf("-DANDROID_STL=c++_static", "-DANDROID_PLATFORM=android-$awgNativePlatform", "-DAWG_ENABLE_RESOLVER=$awgEnableResolver")
            }
        }
    }

    externalNativeBuild {
        cmake {
            path = file("../../CMakeLists.txt")
            version = System.getenv("AWG_CMAKE_VERSION") ?: "4.3.6"
            val awgScratch = System.getenv("AWG_SCRATCH")?.takeIf { it.isNotBlank() } ?: "/var/tmp"
            val awgBaseRoot = System.getenv("AWG_BUILD_ROOT")?.takeIf { it.isNotBlank() }
            val awgBuildRoot = if (awgBaseRoot != null) {
                if (awgRootSuffix.isNotEmpty() && !awgBaseRoot.endsWith(awgRootSuffix)) "$awgBaseRoot$awgRootSuffix" else awgBaseRoot
            } else {
                "$awgScratch/awg-suite-gradle$awgRootSuffix"
            }
            buildStagingDirectory = file("$awgBuildRoot/cxx")
        }
    }

    buildTypes {
        debug {
            isDebuggable = true
            manifestPlaceholders["ctrlExported"] = "true"
        }
        create("asan") {
            initWith(getByName("debug"))
            isDebuggable = true
            manifestPlaceholders["ctrlExported"] = "true"
            externalNativeBuild {
                cmake {
                    arguments += listOf("-DAWG_ANDROID_ASAN=ON")
                }
            }
            packaging {
                jniLibs {
                    useLegacyPackaging = true
                }
            }
        }
        create("hwasan") {
            initWith(getByName("debug"))
            isDebuggable = true
            manifestPlaceholders["ctrlExported"] = "true"
            ndk {
                abiFilters.clear()
                abiFilters += "arm64-v8a"
            }
            externalNativeBuild {
                cmake {
                    arguments += listOf("-DAWG_ANDROID_HWASAN=ON")
                }
            }
        }
        release {
            isDebuggable = false
            isMinifyEnabled = false
            manifestPlaceholders["ctrlExported"] = "false"
        }
    }

    sourceSets {
        getByName("asan") {
            jniLibs.directories.add(asanJniLibsDir.get().asFile.path)
            resources.directories.add(asanResDir.get().asFile.path)
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

val resolvedGatewayConfigFile: File? = if (awgGatewayConfigPath.isNotEmpty()) {
    val raw = File(awgGatewayConfigPath)
    if (raw.isAbsolute) raw else rootDir.parentFile.resolve(awgGatewayConfigPath)
} else null

val resolvedGatewayConfigHash: String = if (resolvedGatewayConfigFile != null) {
    check(resolvedGatewayConfigFile.isFile) { "AWG_GATEWAY_CONFIG file not found: ${resolvedGatewayConfigFile.path}" }
    val bytes = resolvedGatewayConfigFile.readBytes()
    check(bytes.size <= 65536) { "AWG_GATEWAY_CONFIG exceeds 64 KiB: ${bytes.size}" }
    val clean = bytes.toString(Charsets.UTF_8).removePrefix("\uFEFF")
    val parsed = JsonSlurper().parseText(clean) as? Map<*, *>
        ?: error("AWG_GATEWAY_CONFIG must be a JSON object")
    val ep = (parsed["gateway_endpoint"] as? String).orEmpty().trim()
    val pem = (parsed["public_key_pem"] as? String).orEmpty().trim()
    check(ep.startsWith("http://") || ep.startsWith("https://")) { "AWG_GATEWAY_CONFIG has invalid gateway_endpoint" }
    check(pem.startsWith("-----BEGIN PUBLIC KEY-----") && pem.endsWith("-----END PUBLIC KEY-----")) {
        "AWG_GATEWAY_CONFIG has invalid public_key_pem"
    }
    MessageDigest.getInstance("SHA-256").digest(clean.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }
} else ""

androidComponents {
    beforeVariants(selector().withBuildType("hwasan")) {
        it.enable = "arm64-v8a" in awgAbis
    }
    onVariants { variant ->
        val capName = variant.name.replaceFirstChar { it.uppercaseChar() }
        val genTask = tasks.register<PrepareGatewayBootstrapAssetTask>("prepare${capName}GatewayBootstrapAsset") {
            sourcePath.set(resolvedGatewayConfigFile?.absolutePath ?: "")
            sourceSha256.set(resolvedGatewayConfigHash)
        }
        variant.sources.assets?.addGeneratedSourceDirectory(genTask, PrepareGatewayBootstrapAssetTask::outputDir)
    }
}

val copyAsanRuntime = tasks.register("copyAsanRuntime") {
    val sdkRoot = System.getenv("ANDROID_HOME") ?: "/srv/ssd/Android"
    val ndkToolchain = File(sdkRoot, "ndk/30.0.16248370/toolchains/llvm/prebuilt/linux-x86_64")
    val clangLibDir = ndkToolchain.resolve("lib/clang").listFiles()
        ?.sortedBy { it.name }
        ?.lastOrNull()
        ?.resolve("lib/linux")
        ?: error("Missing NDK clang runtime dir")
    val jniOut = asanJniLibsDir.get().asFile
    val resOut = asanResDir.get().asFile
    inputs.property("abis", awgAbis.joinToString(","))
    inputs.property("ndkVersion", "30.0.16248370")
    outputs.dirs(jniOut, resOut)
    doLast {
        jniOut.deleteRecursively()
        resOut.deleteRecursively()
        for (abi in awgAbis) {
            val rtName = if (abi == "armeabi-v7a") "libclang_rt.asan-arm-android.so" else "libclang_rt.asan-aarch64-android.so"
            val rtSrc = clangLibDir.resolve(rtName)
            check(rtSrc.isFile) { "Missing NDK ASan runtime $rtSrc" }
            val dstSo = jniOut.resolve("$abi/$rtName")
            dstSo.parentFile.mkdirs()
            rtSrc.copyTo(dstSo, overwrite = true)
            val wrap = resOut.resolve("lib/$abi/wrap.sh")
            wrap.parentFile.mkdirs()
            wrap.writeText(
                "#!/system/bin/sh\nHERE=\$(cd \"\$(dirname \"\$0\")\" && pwd)\n" +
                    "export ASAN_OPTIONS=allow_user_segv_handler=1:detect_leaks=0:detect_container_overflow=0\n" +
                    "export LD_PRELOAD=\"\$HERE/$rtName\"\nexec \"\$@\"\n",
            )
            wrap.setExecutable(true, false)
        }
    }
}

tasks.configureEach {
    if (name.contains("Asan") && (
            (name.startsWith("merge") && (name.endsWith("JniLibFolders") || name.endsWith("JavaResource"))) ||
            name.endsWith("JavaRes")
        )
    ) {
        dependsOn(copyAsanRuntime)
    }
}

dependencies {
    testImplementation("junit:junit:4.13.2")
}

val verifyZeroTelemetry = tasks.register("verifyZeroTelemetry") {
    val bannedFile = layout.projectDirectory.file("../../tools/banned_sdks.txt")
    val reportFile = layout.buildDirectory.file("reports/zero-telemetry-deps.txt")
    inputs.file(bannedFile)
    outputs.file(reportFile)
    doLast {
        val banned = bannedFile.asFile.readLines()
            .map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("#") }
        val resolvedIds = linkedSetOf<String>()
        val hits = mutableListOf<String>()
        configurations.forEach { cfg ->
            cfg.dependencies.forEach { dep ->
                val coord = listOfNotNull(dep.group, dep.name, dep.version).joinToString(":")
                if (coord.isNotEmpty()) resolvedIds.add("${cfg.name} declared $coord")
                banned.filter { coord.contains(it) }.forEach { b ->
                    hits.add("${cfg.name} declared '$coord' matches '$b'")
                }
            }
            if (cfg.isCanBeResolved &&
                (cfg.name.endsWith("CompileClasspath") || cfg.name.endsWith("RuntimeClasspath"))
            ) {
                cfg.incoming.resolutionResult.allComponents.forEach { comp ->
                    val id = comp.id.displayName
                    resolvedIds.add("${cfg.name} resolved $id")
                    banned.filter { id.contains(it) }.forEach { b ->
                        hits.add("${cfg.name} resolved '$id' matches '$b'")
                    }
                }
            }
        }
        val out = reportFile.get().asFile
        out.parentFile.mkdirs()
        out.writeText(resolvedIds.joinToString("\n", postfix = "\n"))
        if (hits.isNotEmpty()) {
            throw GradleException("Zero-telemetry check failed:\n" + hits.joinToString("\n"))
        }
        logger.lifecycle("verifyZeroTelemetry: checked ${resolvedIds.size} entries, 0 banned hits")
    }
}

tasks.named("check") {
    dependsOn(verifyZeroTelemetry)
}
