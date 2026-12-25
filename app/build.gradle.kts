buildscript {
    configurations.classpath {
        resolutionStrategy.eachDependency {
            if (requested.group == "org.jetbrains.kotlin") {
                when (requested.name) {
                    "kotlin-gradle-plugin", "kotlin-gradle-plugin-api" -> useVersion("2.4.21")
                    "kotlin-reflect" -> useVersion("2.3.21")
                }
            }
        }
    }
}

plugins {
    id("com.android.application") version "9.5.1" apply false
}

val awgScratch = System.getenv("AWG_SCRATCH")?.takeIf { it.isNotBlank() } ?: "/var/tmp"
val awgMinSdk = (findProperty("AWG_MIN_SDK")?.toString() ?: System.getenv("AWG_MIN_SDK") ?: "33").trim().toInt()
val awgAbis = (findProperty("AWG_ABIS")?.toString() ?: System.getenv("AWG_ABIS") ?: "arm64-v8a")
    .split(',').map { it.trim() }.filter { it.isNotEmpty() }
val awgAbisKey = awgAbis.joinToString("_")
val awgRootSuffix = when {
    awgMinSdk == 33 && awgAbisKey == "arm64-v8a" -> ""
    awgAbisKey == "arm64-v8a" -> "-api$awgMinSdk"
    else -> "-api$awgMinSdk-$awgAbisKey"
}
val awgBuildRoot = System.getenv("AWG_BUILD_ROOT")?.takeIf { it.isNotBlank() } ?: "$awgScratch/awg-suite-gradle$awgRootSuffix"
allprojects {
    layout.buildDirectory.set(file("$awgBuildRoot/build/${project.name}"))
}
