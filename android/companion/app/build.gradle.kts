import java.security.MessageDigest
plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

// Owner-specific certificate pins are supplied only via an explicit private build file.
val sealPolicy = providers.environmentVariable("RONIN_ARMOR_CALLER_POLICY").orNull?.let { path ->
    val lines = file(path).readLines().filter { it.isNotBlank() }
    check(lines.all { it.matches(Regex("[a-z][a-z0-9_]*(\\.[a-z][a-z0-9_]*)+=[a-f0-9]{64}")) })
    check(lines.map { it.substringBefore("=") }.distinct().size == lines.size)
    check(lines.size <= 32)
    lines.joinToString(";")
} ?: ""

android {
    namespace = "org.ronininc.scripturearmor.companion"
    compileSdk = 35
    ndkVersion = "27.2.12479018"

    defaultConfig {
        applicationId = "org.ronininc.scripturearmor.companion"
        minSdk = 26
        targetSdk = 35
        versionCode = 10
        versionName = "1.4.7"
        buildConfigField("String", "SEAL_CALLER_POLICY", "\"$sealPolicy\"")
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "3.22.1"
        }
    }
    // The app carries its own copy of the tools, straight from the product folder.
    sourceSets["main"].assets.srcDir("../../../scripture-armor/mobile")

    buildTypes {
        release {
            ndk { abiFilters += listOf("arm64-v8a") }
            isMinifyEnabled = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
        }
        debug {
            // x86_64 is required by the isolated CI Android emulator; release remains ARM64-only.
            ndk { abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64") }
            isDebuggable = true
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
    testOptions {
        unitTests.isIncludeAndroidResources = true
        unitTests.all { it.systemProperty("robolectric.dependency.repo.url", gradle.extra["mavenSource"] as String) }
    }
    buildFeatures {
        viewBinding = true
        buildConfig = true
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("com.google.android.material:material:1.12.0")
    implementation("androidx.activity:activity-ktx:1.9.3")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")
    implementation("com.squareup.okhttp3:okhttp:4.12.0")
    implementation("androidx.camera:camera-camera2:1.4.1")
    implementation("androidx.camera:camera-lifecycle:1.4.1")
    implementation("androidx.camera:camera-view:1.4.1")
    implementation("com.google.zxing:core:3.5.3")
    androidTestImplementation("androidx.test:runner:1.6.2")
    androidTestImplementation("androidx.test.ext:junit:1.2.1")
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
    testImplementation("org.robolectric:robolectric:4.14.1")
    testImplementation("androidx.test:core:1.6.1")
}

val pqcArtifactProof by configurations.creating { isTransitive = false }
dependencies {
    implementation("org.bouncycastle:bcprov-jdk18on:1.87")
    implementation("com.fasterxml.jackson.core:jackson-core:2.20.1")
    pqcArtifactProof("org.bouncycastle:bcprov-jdk18on:1.87")
    pqcArtifactProof("com.fasterxml.jackson.core:jackson-core:2.20.1")
}
val verifyPqcArtifacts by tasks.registering {
    inputs.files(pqcArtifactProof)
    doLast {
        val expected = mapOf(
            "bcprov-jdk18on-1.87.jar" to "12d2d3dd82a9ec15e92ec7c7943ee64f6097c6dc12c07e984f1693b77565b9aa",
            "jackson-core-2.20.1.jar" to "ffab4d957daa2796cf24cb66d0b78a7090f1bcbe17c3a4578f09affaaf137089"
        )
        check(pqcArtifactProof.files.map { it.name }.toSet() == expected.keys)
        pqcArtifactProof.files.forEach { artifact ->
            val actual = MessageDigest.getInstance("SHA-256").digest(artifact.readBytes()).joinToString("") { "%02x".format(it.toInt() and 255) }
            check(actual == expected[artifact.name]) { "PQC dependency SHA-256 mismatch: ${artifact.name}" }
        }
    }
}
tasks.named("preBuild") { dependsOn(verifyPqcArtifacts) }
