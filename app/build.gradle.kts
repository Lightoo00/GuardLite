plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.guardlite"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.guardlite"
        minSdk = 24
        targetSdk = 35
        // رقم الإصدار يزيد تلقائياً مع كل بناء على GitHub
        versionCode = 100 + (System.getenv("GITHUB_RUN_NUMBER")?.toInt() ?: 0)
        versionName = "1.3"
    }

    signingConfigs {
        create("release") {
            System.getenv("KEYSTORE_FILE")?.let {
                storeFile = file(it)
                storePassword = System.getenv("KEYSTORE_PASSWORD")
                keyAlias = "guardlite"
                keyPassword = System.getenv("KEYSTORE_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            // تصغير الكود والموارد إلى أقصى حد
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            // مفتاح ثابت على GitHub، وبصمة debug للبناء المحلي فقط
            signingConfig = signingConfigs.getByName(
                if (System.getenv("KEYSTORE_FILE") != null) "release" else "debug"
            )
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
        freeCompilerArgs += listOf(
            "-Xno-param-assertions",
            "-Xno-call-assertions",
            "-Xno-receiver-assertions"
        )
    }

    lint {
        checkReleaseBuilds = false
        abortOnError = false
    }
}

// لا توجد أي مكتبات خارجية عمداً: لا AndroidX ولا Compose ولا شبكة.
dependencies {
}
