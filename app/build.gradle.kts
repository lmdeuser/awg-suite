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
val awgBuildRoot = System.getenv("AWG_BUILD_ROOT")?.takeIf { it.isNotBlank() } ?: "$awgScratch/awg-suite-gradle"
allprojects {
    layout.buildDirectory.set(file("$awgBuildRoot/build/${project.name}"))
}
