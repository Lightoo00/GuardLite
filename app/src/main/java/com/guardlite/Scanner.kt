package com.guardlite

import android.app.AppOpsManager
import android.app.KeyguardManager
import android.app.admin.DevicePolicyManager
import android.app.usage.UsageStats
import android.app.usage.UsageStatsManager
import android.content.ComponentName
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.Process
import android.provider.Settings
import java.io.ByteArrayInputStream
import java.io.File
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.text.SimpleDateFormat
import java.util.Locale
import kotlin.math.abs
import kotlin.math.exp
import kotlin.math.roundToInt

/**
 * محرك الفحص. يعمل بصلاحيات تطبيق عادي (بدون root) ويقرأ فقط.
 *
 * التقييم نموذج احتمالي (log-odds): كل مؤشر خطر يرفع z وكل دليل ثقة يخفضه،
 * ثم يتحول إلى نسبة مئوية. الأهم لتقليل الإنذارات الكاذبة: أي تطبيق موقّع بنفس
 * شهادة تطبيقات النظام في هذا الجهاز (موتورولا، هواوي، شاومي، جوجل…) يُعدّ من
 * الشركة المصنّعة، لأن أحداً غيرها لا يملك مفتاح التوقيع.
 */
object Scanner {
    const val HIGH = 70
    const val MID = 45
    private const val P = "android.permission."
    private const val DAY = 86400000L

    class Finding(
        val pkg: String,
        val label: String,
        val score: Int,
        val reasons: List<String>,
        val trustNotes: List<String>,
        val apkPath: String,
        val bgMinutes: Long,
        val trust: String?,         // "vendor" | "user" | null
        val popups: Int = 0,
        val lastPopup: Long = 0L
    )

    class Result(
        val apps: List<Finding>,
        val background: List<Finding>,
        val systemSkipped: Int,
        val usageGranted: Boolean,
        val vendorCount: Int,
        val signatureCount: Int
    )

    class Check(val title: String, val ok: Boolean, val detail: String, val action: String?)

    /** المفتاح: اسم حزمة أو بصمة، القيمة: اسم العائلة الخبيثة */
    class Sigs(val pkgs: Map<String, String>, val hashes: Map<String, String>, val certs: Map<String, String>) {
        val size get() = pkgs.size + hashes.size + certs.size
    }

    private class Cert(val sha: String, val sha1: String, val generic: Boolean, val debug: Boolean)

    private class Ev(val w: Map<String, Double>) {
        var z: Double = w["prior"] ?: -3.5
        val pos = ArrayList<Pair<Double, String>>()
        val neg = ArrayList<String>()
        fun add(key: String, why: String) {
            val v = w[key] ?: 0.0
            z += v
            if (v > 0) pos.add(Pair(v, why)) else if (v < 0) neg.add(why)
        }
    }

    private val trustedStores = setOf(
        "com.android.vending", "com.sec.android.app.samsungapps", "com.huawei.appmarket",
        "com.xiaomi.mipicks", "com.heytap.market", "com.amazon.venezia", "org.fdroid.fdroid"
    )

    private val sysPaths = listOf(
        "/system", "/product", "/vendor", "/odm", "/oem", "/cust", "/preload",
        "/my_", "/hw_", "/apex", "/mnt/vendor"
    )

    private val oemPrefixes = listOf(
        "com.motorola.", "com.lenovo.", "com.huawei.", "com.hihonor.", "com.xiaomi.", "com.miui.",
        "com.mi.", "com.samsung.", "com.sec.", "com.oppo.", "com.heytap.", "com.coloros.",
        "com.vivo.", "com.oneplus.", "com.realme.", "com.transsion.", "com.nokia.", "com.sonymobile.",
        "com.asus."
    )

    private val impersonatedPrefixes = listOf(
        "com.android.", "android.", "com.google.android.gms", "com.google.android.gsf",
        "com.google.android.packageinstaller"
    )

    private val utilityWords = listOf(
        "flashlight", "torch", "calculator", "wallpaper", "ringtone", "cleaner", "booster",
        "battery saver", "مصباح", "حاسبة", "خلفيات", "نغمات", "منظف", "تنظيف", "تسريع"
    )

    // اسم تطبيق مشهور -> أسماء الحزم الأصلية المقبولة
    private val brands: Map<String, Set<String>> = mapOf(
        "whatsapp" to setOf("com.whatsapp"),
        "whatsapp business" to setOf("com.whatsapp.w4b"),
        "facebook" to setOf("com.facebook.katana", "com.facebook.lite"),
        "messenger" to setOf("com.facebook.orca", "com.facebook.mlite"),
        "instagram" to setOf("com.instagram.android"),
        "telegram" to setOf("org.telegram.messenger", "org.telegram.messenger.web"),
        "tiktok" to setOf("com.zhiliaoapp.musically", "com.ss.android.ugc.trill"),
        "snapchat" to setOf("com.snapchat.android"),
        "youtube" to setOf("com.google.android.youtube"),
        "chrome" to setOf("com.android.chrome"),
        "gmail" to setOf("com.google.android.gm"),
        "netflix" to setOf("com.netflix.mediaclient"),
        "signal" to setOf("org.thoughtcrime.securesms")
    )

    private val modWhatsApp = Regex("^([a-z]{1,3}whatsapp( ?(plus|pro|aero|gold))?|whatsapp ?(plus|aero|gold|pro|mod).*)$")

    private val sensitivePerms = listOf(
        "CAMERA", "RECORD_AUDIO", "READ_CONTACTS", "WRITE_CONTACTS", "READ_SMS", "RECEIVE_SMS",
        "SEND_SMS", "READ_CALL_LOG", "WRITE_CALL_LOG", "CALL_PHONE", "ACCESS_FINE_LOCATION",
        "ACCESS_COARSE_LOCATION", "ACCESS_BACKGROUND_LOCATION", "READ_PHONE_STATE",
        "READ_CALENDAR", "BODY_SENSORS", "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE"
    ).map { P + it }

    @Volatile private var sigCache: Sigs? = null
    @Volatile private var modelCache: Map<String, Double>? = null

    // ---------------------------------------------------------------- الفحص

    @Suppress("DEPRECATION")
    fun scan(ctx: Context, userTrusted: Set<String>): Result {
        val pm = ctx.packageManager
        val self = ctx.packageName
        val sigs = signatures(ctx)
        val w = weights(ctx)
        val accessibility = enabledPackages(ctx, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES)
        val listeners = enabledPackages(ctx, "enabled_notification_listeners")
        val admins = deviceAdmins(ctx)
        val ao = ctx.getSystemService(Context.APP_OPS_SERVICE) as AppOpsManager
        val usage = hasUsageAccess(ctx)
        val stats: Map<String, UsageStats> = if (usage) usageMap(ctx) else emptyMap()
        val now = System.currentTimeMillis()

        val certFlags = if (Build.VERSION.SDK_INT >= 28) PackageManager.GET_SIGNING_CERTIFICATES
        else PackageManager.GET_SIGNATURES
        val infoFlags = PackageManager.GET_PERMISSIONS or certFlags

        val all = pm.getInstalledApplications(0)
        val popups = if (usage) AdWatch.popups(ctx) else emptyMap()
        val hashCache = ctx.getSharedPreferences("hashes", Context.MODE_PRIVATE)

        // بصمة الملف تُحسب مرة واحدة ثم تُحفظ إلى أن يتغير الملف
        fun cachedSha(path: String): String {
            val f = File(path)
            val key = "$path|${f.length()}|${f.lastModified()}"
            hashCache.getString(key, null)?.let { return it }
            val v = try { sha256(path) } catch (e: Exception) { return "" }
            hashCache.edit().putString(key, v).apply()
            return v
        }

        // تطابق مع قاعدة التواقيع: اسم الحزمة، شهادة التوقيع، ثم بصمة الملف
        fun knownThreat(ai: ApplicationInfo, certs: List<Cert>, hashToo: Boolean): String? {
            sigs.pkgs[ai.packageName.lowercase()]?.let { return "$it (اسم الحزمة)" }
            for (c in certs) {
                if (c.generic) continue
                (sigs.certs[c.sha1] ?: sigs.certs[c.sha])?.let { return "$it (شهادة التوقيع)" }
            }
            if (hashToo) sigs.hashes[cachedSha(ai.sourceDir ?: return null)]?.let { return "$it (بصمة الملف)" }
            return null
        }

        // 1) بصمات شهادات تطبيقات النظام = شهادات الشركة المصنّعة وجوجل
        val systemPkgs = HashSet<String>()
        val vendorCerts = HashSet<String>()
        for (ai in all) {
            if (!isSystemApp(ai)) continue
            systemPkgs.add(ai.packageName)
            try {
                for (c in certsOf(pm.getPackageInfo(ai.packageName, certFlags))) {
                    if (!c.generic) vendorCerts.add(c.sha)
                }
            } catch (e: Exception) {
                // تجاهل
            }
        }
        val sysFirst = try { pm.getPackageInfo("android", 0).firstInstallTime } catch (e: Exception) { 0L }

        fun analyze(ai: ApplicationInfo): Finding {
            val pkg = ai.packageName
            val label = pm.getApplicationLabel(ai).toString()
            val apk = ai.sourceDir ?: ""

            val pi = pm.getPackageInfo(pkg, infoFlags)
            val certs = certsOf(pi)
            val pop = popups[pkg]
            val threat = knownThreat(ai, certs, !isSystemApp(ai))
            if (threat != null) {
                return Finding(pkg, label, 100, listOf("مطابق لبرنامج خبيث معروف: $threat"),
                    emptyList(), apk, 0L, null, pop?.count ?: 0, pop?.last ?: 0L)
            }

            if (pkg in userTrusted) {
                return Finding(pkg, label, 0, emptyList(), listOf("وضعتَه في قائمة الثقة"), apk, 0L, "user")
            }

            val req = pi.requestedPermissions ?: emptyArray()
            val fl = pi.requestedPermissionsFlags ?: IntArray(0)
            val requested = HashSet<String>()
            val granted = HashSet<String>()
            for (i in req.indices) {
                requested.add(req[i])
                if (i < fl.size && (fl[i] and PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0) {
                    granted.add(req[i])
                }
            }

            val isAcc = pkg in accessibility
            val isAdmin = pkg in admins
            val isListener = pkg in listeners
            val overlay = (P + "SYSTEM_ALERT_WINDOW") in requested &&
                opAllowed(ao, pm, "android:system_alert_window", ai.uid, pkg, P + "SYSTEM_ALERT_WINDOW")
            val installs = (P + "REQUEST_INSTALL_PACKAGES") in requested &&
                opAllowed(ao, pm, "android:request_install_packages", ai.uid, pkg, null)
            val sms = listOf("READ_SMS", "RECEIVE_SMS", "SEND_SMS").any { (P + it) in granted }
            val callLog = (P + "READ_CALL_LOG") in granted
            val contacts = (P + "READ_CONTACTS") in granted
            val rec = (P + "RECORD_AUDIO") in granted
            val cam = (P + "CAMERA") in granted
            val loc = (P + "ACCESS_FINE_LOCATION") in granted || (P + "ACCESS_COARSE_LOCATION") in granted
            val boot = (P + "RECEIVE_BOOT_COMPLETED") in requested
            val hidden = pm.getLaunchIntentForPackage(pkg) == null &&
                pm.getLeanbackLaunchIntentForPackage(pkg) == null

            val inst = installerOf(pm, pkg)
            val storeTrusted = inst != null &&
                (inst in trustedStores || (inst in systemPkgs && !isGenericInstaller(inst)))
            val ageDays = (now - pi.firstInstallTime) / DAY
            val lbl = label.lowercase().trim()

            var bgMin = 0L
            var usedMin = 0L
            val st = stats[pkg]
            if (st != null && Build.VERSION.SDK_INT >= 29) {
                val fgs = st.totalTimeForegroundServiceUsed
                val visible = maxOf(st.totalTimeInForeground, st.totalTimeVisible)
                usedMin = visible / 60000L
                // عمل طويل بالخلفية حتى لو فُتح التطبيق مرة
                if (fgs > 0 && (visible == 0L || fgs - visible >= 30 * 60000L)) {
                    bgMin = ((fgs - visible) / 60000L).coerceAtLeast(1L)
                }
            }

            val ev = Ev(w)

            // ---- مؤشرات الخطر
            if (isAcc) ev.add("acc", "خدمة إمكانية الوصول مفعّلة — تقرأ الشاشة وتتحكم بها")
            if (isAdmin) ev.add("admin", "مسؤول جهاز مفعّل — قد يمنع حذفه ويتحكم بالقفل")
            if (isListener) ev.add("listener", "تقرأ كل الإشعارات (ومنها رموز التحقق)")
            if (overlay) ev.add("overlay", "يرسم فوق التطبيقات الأخرى (قد يزيّف شاشات الدخول)")
            if (installs) ev.add("install", "مسموح له تثبيت تطبيقات أخرى")
            if (sms) ev.add("sms", "يملك صلاحية الرسائل SMS")
            if (callLog) ev.add("calllog", "يقرأ سجل المكالمات")
            if (hidden) ev.add("hidden", "بلا أيقونة تشغيل — لا يظهر في القائمة الرئيسية")
            if (certs.any { it.debug }) ev.add("debug_cert", "موقّع بشهادة تطوير (Debug) وليس بشهادة ناشر")
            if (!storeTrusted) ev.add("sideload", "مثبّت من خارج متجر موثوق (${inst ?: "مصدر غير معروف"})")
            if (!storeTrusted && impersonatedPrefixes.any { pkg.startsWith(it) }) {
                ev.add("impersonate_pkg", "اسم الحزمة يحاكي تطبيقات النظام وهو ليس منها")
            }
            val brandPkgs = brands[lbl]
            if (brandPkgs != null && pkg !in brandPkgs) {
                ev.add("fake_brand", "الاسم «$label» يطابق تطبيقاً مشهوراً لكن الحزمة ليست الأصلية")
            } else if (modWhatsApp.matches(lbl)) {
                ev.add("fake_brand", "نسخة معدّلة غير رسمية من واتساب (تُستخدم أحياناً لنشر برمجيات خبيثة)")
            }
            if (ai.targetSdkVersion < 23) {
                ev.add("old_target", "يستهدف نسخة أندرويد قديمة جداً (${ai.targetSdkVersion}) لتفادي أذونات التشغيل الحديثة")
            }
            val dangerous = sensitivePerms.count { it in granted }
            if (dangerous >= 8) ev.add("many_perms", "يملك عدداً كبيراً من الصلاحيات الحساسة ($dangerous)")
            if (bgMin > 0) ev.add("bg", "عمل بالخلفية نحو $bgMin دقيقة خلال 3 أيام دون أن تستخدمه")
            if (utilityWords.any { lbl.contains(it) } &&
                (sms || callLog || contacts || isAcc || isAdmin || isListener)
            ) {
                ev.add("util_overreach", "تطبيق أدوات بسيط «$label» يطلب صلاحيات لا يحتاجها")
            }

            // ---- الإعلانات
            val adSdks = AdWatch.adSdks(pm, pkg)
            if (pop != null) ev.add("adpopup", "أظهر شاشة من تلقاء نفسه ${pop.count} مرة (إعلانات منبثقة)")
            if (adSdks.isNotEmpty()) ev.add("adsdk", "يحتوي مكتبات إعلانات: ${adSdks.joinToString("، ")}")
            if (adSdks.isNotEmpty() && overlay) ev.add("combo_ad_overlay", "إعلانات + رسم فوق التطبيقات: قد يعرض إعلانات فوق أي شاشة")
            if (adSdks.isNotEmpty() && hidden) ev.add("combo_ad_hidden", "إعلانات بلا أيقونة: نمط برامج الإعلانات المخفية")

            // ---- تراكيب خطرة
            if (isAcc && overlay) ev.add("combo_acc_overlay", "الجمع بين الوصول والتراكب نمط شائع في البرمجيات المصرفية الخبيثة")
            if (isAcc && installs) ev.add("combo_acc_install", "وصول + تثبيت تطبيقات: نمط تحميل برمجيات إضافية")
            if (isAdmin && hidden) ev.add("combo_admin_hidden", "مسؤول جهاز + مخفي: يصعّب إزالته")
            if (isListener && sms) ev.add("combo_listener_sms", "قراءة الإشعارات والرسائل معاً: نمط سرقة رموز التحقق")
            if (hidden && boot && (rec || loc || cam)) {
                ev.add("combo_stalk", "مخفي ويبدأ مع التشغيل وله ميكروفون/موقع/كاميرا: نمط برامج التجسس")
            }
            if (ageDays < 7 && ev.pos.sumOf { it.first } >= 2.0) {
                ev.add("recent", "مثبّت حديثاً (أقل من أسبوع) مع مؤشرات خطر أخرى")
            }

            // ---- أدلة الثقة
            if (storeTrusted) ev.add("store", "مثبّت من متجر موثوق ($inst)")
            if (sysFirst > 0 && abs(pi.firstInstallTime - sysFirst) < 20L * 60000L &&
                (inst == null || storeTrusted)
            ) ev.add("with_system", "ثُبّت مع النظام عند أول إعداد للجهاز")
            if (inst == null && oemPrefixes.any { pkg.startsWith(it) }) {
                ev.add("oem_ns", "اسم الحزمة ضمن نطاق الشركة المصنّعة")
            }
            if (ageDays > 90) ev.add("old", "مثبّت منذ $ageDays يوماً دون مشاكل ظاهرة")
            if (usedMin >= 10) ev.add("used", "تستخدمه فعلياً ($usedMin دقيقة خلال 3 أيام)")

            // ---- الحكم النهائي
            val vendor = certs.any { !it.generic && it.sha in vendorCerts }
            var z = ev.z
            val trustNotes = ArrayList<String>(ev.neg)
            val reasons: List<String>
            var trust: String? = null
            // سلوك مرصود فعلياً: لا تلغيه أدلة الثقة (متجر، قِدم، استخدام)
            if (pop != null) z = maxOf(z, if (pop.count >= 3) 1.4 else 0.4)
            if (vendor && pop == null) {
                z = minOf(z, w["vendor_cap"] ?: -3.2)
                trustNotes.add(0, "موقّع بنفس شهادة الشركة المصنّعة/النظام — تطبيق أصلي للجهاز")
                reasons = emptyList()
                trust = "vendor"
            } else {
                reasons = ev.pos.sortedByDescending { it.first }.map { it.second }
            }
            val score = (100.0 / (1.0 + exp(-z))).roundToInt()
            return Finding(pkg, label, score, reasons, trustNotes, apk, bgMin, trust,
                pop?.count ?: 0, pop?.last ?: 0L)
        }

        var skipped = 0
        val apps = ArrayList<Finding>()
        for (ai in all) {
            if (ai.packageName == self) continue
            if (isSystemApp(ai)) {
                // تطبيقات النظام تُتجاوز إلا إذا طابقت توقيعاً أو أظهرت إعلانات
                val flagged = ai.packageName.lowercase() in sigs.pkgs ||
                    (ai.packageName in popups && pm.getLaunchIntentForPackage(ai.packageName) != null)
                if (!flagged) {
                    skipped++
                    continue
                }
            }
            try {
                apps.add(analyze(ai))
            } catch (e: Exception) {
                // تطبيق حُذف أثناء الفحص أو لا يمكن قراءته
            }
        }
        apps.sortWith(compareByDescending<Finding> { it.score }.thenBy { it.label.lowercase() })
        val bg = apps.filter { it.bgMinutes > 0 && it.trust == null }.sortedByDescending { it.bgMinutes }
        return Result(apps, bg, skipped, usage, apps.count { it.trust == "vendor" }, sigs.size)
    }

    // ------------------------------------------------------- فحص الجهاز نفسه

    fun deviceChecks(ctx: Context): List<Check> {
        val out = ArrayList<Check>()

        val kg = ctx.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        val secure = kg.isDeviceSecure
        out.add(
            Check(
                "قفل الشاشة", secure,
                if (secure) "مفعّل" else "غير مفعّل — فعّل رقماً سرياً أو بصمة",
                Settings.ACTION_SECURITY_SETTINGS
            )
        )

        val adb = Settings.Global.getInt(ctx.contentResolver, Settings.Global.ADB_ENABLED, 0) == 1
        out.add(
            Check(
                "تصحيح USB", !adb,
                if (adb) "مفعّل — عطّله إن لم تكن مطوّراً" else "معطّل",
                Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS
            )
        )

        val patch = Build.VERSION.SECURITY_PATCH ?: ""
        val days = try {
            val d = SimpleDateFormat("yyyy-MM-dd", Locale.US).parse(patch)
            if (d == null) -1L else (System.currentTimeMillis() - d.time) / DAY
        } catch (e: Exception) {
            -1L
        }
        val patchOk = days < 0 || days <= 365
        out.add(
            Check(
                "التحديث الأمني", patchOk,
                if (days < 0) "غير معروف" else if (patchOk) "آخر تحديث: $patch" else "قديم ($patch) — حدّث النظام إن توفر تحديث",
                Settings.ACTION_SETTINGS
            )
        )

        val suPaths = listOf(
            "/system/bin/su", "/system/xbin/su", "/sbin/su", "/system/sbin/su",
            "/vendor/bin/su", "/su/bin/su"
        )
        val rooted = (Build.TAGS?.contains("test-keys") == true) || suPaths.any { File(it).exists() }
        out.add(
            Check(
                "صلاحيات الجذر (Root)", !rooted,
                if (rooted) "مؤشرات على وجود root أو نظام غير رسمي" else "لا توجد مؤشرات",
                null
            )
        )
        return out
    }

    // --------------------------------------------------------- أدوات مساعدة

    fun hasUsageAccess(ctx: Context): Boolean = try {
        val ao = ctx.getSystemService(Context.APP_OPS_SERVICE) as AppOpsManager
        opMode(ao, "android:get_usage_stats", Process.myUid(), ctx.packageName) ==
            AppOpsManager.MODE_ALLOWED
    } catch (e: Exception) {
        false
    }

    fun sha256(path: String): String {
        val md = MessageDigest.getInstance("SHA-256")
        File(path).inputStream().use { s ->
            val buf = ByteArray(65536)
            while (true) {
                val n = s.read(buf)
                if (n < 0) break
                md.update(buf, 0, n)
            }
        }
        return md.digest().joinToString("") { "%02x".format(it) }
    }

    fun isKnownBadHash(ctx: Context, sha: String): Boolean = sha.lowercase() in signatures(ctx).hashes.keys

    private fun isSystemApp(ai: ApplicationInfo): Boolean {
        if ((ai.flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0) return true
        val p = ai.sourceDir ?: return false
        return sysPaths.any { p.startsWith(it) }
    }

    private fun isGenericInstaller(pkg: String): Boolean {
        val p = pkg.lowercase()
        return p.contains("packageinstaller") || p.contains("documentsui") || p.contains("filemanager") ||
            p.contains("fileexplorer") || p.contains("myfiles") || p.contains("browser") ||
            p.contains("chrome") || p.contains("bluetooth") || p == "com.android.shell"
    }

    private fun weights(ctx: Context): Map<String, Double> {
        modelCache?.let { return it }
        val m = HashMap<String, Double>()
        try {
            ctx.assets.open("model.txt").bufferedReader().useLines { lines ->
                for (line in lines) {
                    val t = line.trim()
                    if (t.isEmpty() || t[0] == '#') continue
                    val i = t.indexOf('=')
                    if (i <= 0) continue
                    val v = t.substring(i + 1).trim().toDoubleOrNull() ?: continue
                    m[t.substring(0, i).trim()] = v
                }
            }
        } catch (e: Exception) {
            // نستخدم القيم الافتراضية الصفرية
        }
        modelCache = m
        return m
    }

    private fun signatures(ctx: Context): Sigs {
        sigCache?.let { return it }
        val pk = HashMap<String, String>()
        val hs = HashMap<String, String>()
        val cs = HashMap<String, String>()
        for (file in listOf("ioc.txt", "signatures.txt")) {
            try {
                ctx.assets.open(file).bufferedReader().useLines { lines ->
                    for (line in lines) {
                        val t = line.trim()
                        if (t.isEmpty() || t[0] == '#') continue
                        val name = t.substringAfter('|', "توقيع محلي")
                        val entry = t.substringBefore('|')
                        val value = entry.substringAfter(':').trim().lowercase()
                        when (entry.substringBefore(':')) {
                            "pkg" -> pk[value] = name
                            "sha256" -> hs[value] = name
                            "cert" -> cs[value] = name
                        }
                    }
                }
            } catch (e: Exception) {
                // ملف مفقود
            }
        }
        val s = Sigs(pk, hs, cs)
        sigCache = s
        return s
    }

    private fun enabledPackages(ctx: Context, key: String): Set<String> {
        val raw = try {
            Settings.Secure.getString(ctx.contentResolver, key)
        } catch (e: Exception) {
            null
        } ?: return emptySet()
        return raw.split(':').mapNotNull { ComponentName.unflattenFromString(it)?.packageName }.toSet()
    }

    private fun deviceAdmins(ctx: Context): Set<String> = try {
        val dpm = ctx.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
        dpm.activeAdmins?.map { it.packageName }?.toSet() ?: emptySet()
    } catch (e: Exception) {
        emptySet()
    }

    private fun usageMap(ctx: Context): Map<String, UsageStats> = try {
        val usm = ctx.getSystemService(Context.USAGE_STATS_SERVICE) as UsageStatsManager
        val now = System.currentTimeMillis()
        usm.queryAndAggregateUsageStats(now - 3L * DAY, now) ?: emptyMap()
    } catch (e: Exception) {
        emptyMap()
    }

    @Suppress("DEPRECATION")
    private fun opMode(ao: AppOpsManager, op: String, uid: Int, pkg: String): Int =
        if (Build.VERSION.SDK_INT >= 29) ao.unsafeCheckOpNoThrow(op, uid, pkg)
        else ao.checkOpNoThrow(op, uid, pkg)

    private fun opAllowed(
        ao: AppOpsManager, pm: PackageManager, op: String, uid: Int, pkg: String, perm: String?
    ): Boolean = try {
        val m = opMode(ao, op, uid, pkg)
        m == AppOpsManager.MODE_ALLOWED ||
            (m == AppOpsManager.MODE_DEFAULT && perm != null &&
                pm.checkPermission(perm, pkg) == PackageManager.PERMISSION_GRANTED)
    } catch (e: Exception) {
        false
    }

    @Suppress("DEPRECATION")
    private fun installerOf(pm: PackageManager, pkg: String): String? = try {
        if (Build.VERSION.SDK_INT >= 30) pm.getInstallSourceInfo(pkg).installingPackageName
        else pm.getInstallerPackageName(pkg)
    } catch (e: Exception) {
        null
    }

    /**
     * شهادات توقيع الحزمة. «generic» = مفاتيح AOSP/التطوير العامة المعروفة للجميع،
     * فلا يصح الوثوق بها (أي شخص يستطيع التوقيع بها).
     */
    @Suppress("DEPRECATION")
    private fun certsOf(pi: PackageInfo): List<Cert> = try {
        val raw: List<ByteArray> = if (Build.VERSION.SDK_INT >= 28) {
            val si = pi.signingInfo
            if (si == null) emptyList()
            else (if (si.hasMultipleSigners()) si.apkContentsSigners else si.signingCertificateHistory)
                .map { it.toByteArray() }
        } else {
            pi.signatures?.map { it.toByteArray() } ?: emptyList()
        }
        val cf = CertificateFactory.getInstance("X.509")
        raw.map {
            val cert = cf.generateCertificate(ByteArrayInputStream(it)) as X509Certificate
            val name = cert.subjectX500Principal.name
            val debug = name.contains("CN=Android Debug", true)
            val generic = debug || (name.contains("O=Android") && name.contains("CN=Android"))
            val sha = MessageDigest.getInstance("SHA-256").digest(it).joinToString("") { b -> "%02x".format(b) }
            val sha1 = MessageDigest.getInstance("SHA-1").digest(it).joinToString("") { b -> "%02x".format(b) }
            Cert(sha, sha1, generic, debug)
        }
    } catch (e: Exception) {
        emptyList()
    }
}
