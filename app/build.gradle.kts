plugins {
    id("com.android.application")
}

android {
    namespace = "com.j4k.pakra"
    compileSdk = 37

    defaultConfig {
        applicationId = "com.j4k.pakra"
        minSdk = 26
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0"
    }

    // Permanent signing only. CI provides the keystore through GitHub
    // Secrets; the release build fails if it is missing. There is no
    // other-signature fallback, so updates always install over.
    val ksPath = System.getenv("KEYSTORE_PATH")
    if (!ksPath.isNullOrBlank()) {
        signingConfigs {
            create("permanent") {
                storeType = "PKCS12"
                storeFile = file(ksPath)
                storePassword = System.getenv("KEYSTORE_PASSWORD")
                keyAlias = System.getenv("KEY_ALIAS")
                keyPassword = System.getenv("KEY_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            isShrinkResources = false
            if (!ksPath.isNullOrBlank()) {
                signingConfig = signingConfigs.getByName("permanent")
                println("::notice::Pakra release signing: permanent keystore configured")
            } else {
                throw GradleException(
                    "Permanent signing required: set KEYSTORE_PATH " +
                        "(CI secrets PAKRA_KEYSTORE_BASE64, " +
                        "KEYSTORE_PASSWORD, KEY_ALIAS, KEY_PASSWORD). " +
                        "Unsigned releases are not allowed."
                )
            }
        }
        debug {
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    packaging {
        resources {
            excludes += setOf(
                "META-INF/DEPENDENCIES",
                "META-INF/LICENSE",
                "META-INF/LICENSE.txt",
                "META-INF/NOTICE",
                "META-INF/NOTICE.txt",
                "META-INF/*.SF",
                "META-INF/*.DSA",
                "META-INF/*.RSA"
            )
        }
    }

    lint {
        abortOnError = false
        checkReleaseBuilds = false
    }
}

// No third-party runtime dependencies in V0.1: framework Android APIs only,
// one universal APK for all architectures.
dependencies {
}
