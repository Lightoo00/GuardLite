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
        versionCode = 1
        versionName = "1.0"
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
            // توقيع ببصمة debug ليسهل التثبيت المباشر للاستخدام الشخصي
            signingConfig = signingConfigs.getByName("debug")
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
