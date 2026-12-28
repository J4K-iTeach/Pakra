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
        versionCode = 11
        versionName = "0.6.3"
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
                "META-INF/*.RSA",
                "META-INF/versions/**",
                "META-INF/*.kotlin_module"
            )
        }
    }

    lint {
        abortOnError = false
        checkReleaseBuilds = false
    }
}

// Pakra platform engines, all pinned to exact versions (no ranges,
// no dynamic versions). Archive: Commons Compress + XZ.
// Crypto/signing: BouncyCastle + apksig (APK V1/V2/V3 re-sign).
// Network: Commons Net (FTP client), JSch (SFTP client), jcifs-ng
// (SMB client, LGPL 2.1). Tools: Gson (JSON), ZXing core (QR
// generation), Shizuku API + provider (privileged access), Rhino
// (JavaScript script engine, MPL 2.0). Universal APK, one file for
// all architectures. See NOTICE.md for every license.
dependencies {
    implementation("org.apache.commons:commons-compress:1.25.0")
    implementation("org.tukaani:xz:1.9")
    implementation("org.bouncycastle:bcprov-jdk18on:1.78.1")
    implementation("org.bouncycastle:bcpkix-jdk18on:1.78.1")
    implementation("com.android.tools.build:apksig:8.6.1")
    implementation("commons-net:commons-net:3.11.1")
    implementation("com.jcraft:jsch:0.1.55")
    implementation("com.google.code.gson:gson:2.11.0")
    implementation("com.google.zxing:core:3.5.3")
    implementation("dev.rikka.shizuku:api:13.1.5")
    implementation("dev.rikka.shizuku:provider:13.1.5")
    implementation("eu.agno3.jcifs:jcifs-ng:2.1.10")
    implementation("org.mozilla:rhino:1.7.15")
}
