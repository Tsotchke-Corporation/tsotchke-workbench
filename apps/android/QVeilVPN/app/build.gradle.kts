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
        versionCode = 140
        versionName = "1.4.0"
        ndk {
            abiFilters += listOf("arm64-v8a")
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
