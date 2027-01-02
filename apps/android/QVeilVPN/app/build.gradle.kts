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
        versionCode = envVerCode ?: 10700
        versionName = envVerName ?: "1.7.0"
        ndk {
            abiFilters += listOf("arm64-v8a")
        }
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    flavorDimensions += "product"
    productFlavors {
        create("unified") {
            dimension = "product"
            applicationId = "net.tsotchke.qveil"
            manifestPlaceholders["appLabel"] = "Q-Veil"
            manifestPlaceholders["tileLabel"] = "Q-Veil VPN"
            buildConfigField("boolean", "STANDALONE_WHISPER", "false")
            buildConfigField("int", "ENGINE_PORT", "9099")
            buildConfigField("int", "WHISPER_PORT", "9098")
            buildConfigField("int", "SOCKS5_PORT", "1080")
        }
        create("whisper") {
            dimension = "product"
            applicationId = "net.tsotchke.whisper"
            manifestPlaceholders["appLabel"] = "Q-Veil Whisper"
            manifestPlaceholders["tileLabel"] = "Whisper Shield"
            buildConfigField("boolean", "STANDALONE_WHISPER", "true")
            buildConfigField("int", "ENGINE_PORT", "9199")
            buildConfigField("int", "WHISPER_PORT", "9198")
            buildConfigField("int", "SOCKS5_PORT", "1180")
        }
    }

    signingConfigs {
        val ksPath = System.getenv("QVEIL_ANDROID_KEYSTORE")
            ?.takeIf { it.isNotBlank() }
            ?: System.getenv("ANDROID_KEYSTORE_PATH")?.takeIf { it.isNotBlank() }
        if (!ksPath.isNullOrBlank() && file(ksPath).exists()) {
            create("release") {
                storeFile = file(ksPath)
                storePassword = System.getenv("QVEIL_ANDROID_STORE_PASS")
                    ?: System.getenv("ANDROID_KEYSTORE_PASSWORD")
                    ?: ""
                keyAlias = System.getenv("QVEIL_ANDROID_KEY_ALIAS")
                    ?: System.getenv("ANDROID_KEY_ALIAS")
                    ?: "qveil-release"
                keyPassword = System.getenv("QVEIL_ANDROID_KEY_PASS")
                    ?: System.getenv("ANDROID_KEY_PASSWORD")
                    ?: ""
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

    // Apache-2.0 open-source CameraX + ZXing Core (zero Google Play Services / MLKit)
    val cameraXVersion = "1.4.1"
    implementation("androidx.camera:camera-core:$cameraXVersion")
    implementation("androidx.camera:camera-camera2:$cameraXVersion")
    implementation("androidx.camera:camera-lifecycle:$cameraXVersion")
    implementation("androidx.camera:camera-view:$cameraXVersion")
    implementation("com.google.zxing:core:3.5.3")

    testImplementation("junit:junit:4.13.2")
}
