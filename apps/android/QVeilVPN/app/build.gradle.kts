plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "net.tsotchke.qveil"
    compileSdk = 35

    defaultConfig {
        applicationId = "net.tsotchke.qveil"
        minSdk = 26
        targetSdk = 35
        versionCode = 155
        versionName = "1.5.5"
        ndk {
            abiFilters += listOf("arm64-v8a")
        }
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
            useLegacyPackaging = true // Ensures libqveil_engine.so is extracted to nativeLibraryDir with +x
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
