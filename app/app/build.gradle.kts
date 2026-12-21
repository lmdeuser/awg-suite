import java.io.File

plugins {
    id("com.android.application")
}

val appVersionCode = file("../../VERSION_CODE").readText().trim().toInt()
val asanJniLibsDir = layout.buildDirectory.dir("generated/asanJniLibs")

android {
    namespace = "dev.awg.suite"
    compileSdk = 37
    buildToolsVersion = "37.0.0"
    ndkVersion = "30.0.16248370"

    defaultConfig {
        applicationId = "dev.awg.suite"
        minSdk = 33
        targetSdk = 35
        versionCode = appVersionCode
        versionName = "0.2.0"
        ndk {
            abiFilters += "arm64-v8a"
        }
        externalNativeBuild {
            cmake {
                val awgEnableResolver = (findProperty("AWG_ENABLE_RESOLVER")?.toString() ?: System.getenv("AWG_ENABLE_RESOLVER") ?: "ON").trim()
                arguments += listOf("-DANDROID_STL=c++_static", "-DANDROID_PLATFORM=android-35", "-DAWG_ENABLE_RESOLVER=$awgEnableResolver")
            }
        }
    }

    externalNativeBuild {
        cmake {
            path = file("../../CMakeLists.txt")
            version = System.getenv("AWG_CMAKE_VERSION") ?: "4.3.6"
            val awgScratch = System.getenv("AWG_SCRATCH")?.takeIf { it.isNotBlank() } ?: "/var/tmp"
            val awgBuildRoot = System.getenv("AWG_BUILD_ROOT")?.takeIf { it.isNotBlank() } ?: "$awgScratch/awg-suite-gradle"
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
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

val copyAsanRuntime = tasks.register<Copy>("copyAsanRuntime") {
    val sdkRoot = System.getenv("ANDROID_HOME") ?: "/srv/ssd/Android"
    val ndkToolchain = File(sdkRoot, "ndk/30.0.16248370/toolchains/llvm/prebuilt/linux-x86_64")
    val asanRt = ndkToolchain.resolve("lib/clang").listFiles()
        ?.sortedBy { it.name }
        ?.lastOrNull()
        ?.resolve("lib/linux/libclang_rt.asan-aarch64-android.so")
        ?: error("Missing NDK ASan runtime libclang_rt.asan-aarch64-android.so")
    from(asanRt)
    into(asanJniLibsDir.map { it.dir("arm64-v8a") })
}

tasks.configureEach {
    if (name.startsWith("merge") && name.contains("Asan") && name.endsWith("JniLibFolders")) {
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
