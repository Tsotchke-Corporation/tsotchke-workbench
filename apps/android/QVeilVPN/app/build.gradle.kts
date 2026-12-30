plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "net.tsotchke.qveil"
    compileSdk = 35

    defaultConfig {
        applicationId = "net.tsotchke.qveil"
        minSdk = 26
        targetSdk = 35
        val envVerName = System.getenv("QVEIL_VERSION_NAME")?.removePrefix("v")?.takeIf { it.isNotBlank() }
        val envVerCode = System.getenv("QVEIL_VERSION_CODE")?.toIntOrNull()
        versionCode = envVerCode ?: 168
        versionName = envVerName ?: "1.6.8"
        ndk {
            abiFilters += listOf("arm64-v8a")
        }
    }

    buildFeatures {
        compose = true
    }

    signingConfigs {
        val ksPath = System.getenv("QVEIL_ANDROID_KEYSTORE")
        if (!ksPath.isNullOrBlank() && file(ksPath).exists()) {
            create("release") {
                storeFile = file(ksPath)
                storePassword = System.getenv("QVEIL_ANDROID_STORE_PASS") ?: ""
                keyAlias = System.getenv("QVEIL_ANDROID_KEY_ALIAS") ?: "qveil-release"
                keyPassword = System.getenv("QVEIL_ANDROID_KEY_PASS") ?: ""
            }
        }
    }

    buildTypes {
        getByName("release") {
            isMinifyEnabled = false
            val relCfg = signingConfigs.findByName("release")
            if (relCfg != null) {
                signingConfig = relCfg
            }
        }
    }

    packaging {
        jniLibs {
            useLegacyPackaging = true // Ensures libqveil_engine.so & libqveil_whisper.so are extracted to nativeLibraryDir with +x
            // libqveil_tun.so (Phase 2 Rust JNI dataplane) has zero active call sites; exclude from APK until wired.
            excludes += "**/libqveil_tun.so"
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
}

dependencies {
    val composeBom = platform("androidx.compose:compose-bom:2024.12.01")
    implementation(composeBom)
    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")

    testImplementation("junit:junit:4.13.2")
}
