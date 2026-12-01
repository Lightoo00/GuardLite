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

/**
 * محرك الفحص. يعمل بصلاحيات تطبيق عادي (بدون root) ويقرأ فقط:
 * قائمة التطبيقات، صلاحياتها، شهادات توقيعها، مصدر التثبيت، وإعدادات النظام العامة.
 * لا يعدّل شيئاً في الجهاز ولا يلمس تطبيقات النظام.
 */
object Scanner {
    const val HIGH = 50
    const val MID = 20
    private const val P = "android.permission."

    class Finding(
        val pkg: String,
        val label: String,
        val score: Int,
        val reasons: List<String>,
        val apkPath: String,
        val bgMinutes: Long
    )

    class Result(
        val apps: List<Finding>,
        val background: List<Finding>,
        val systemSkipped: Int,
        val usageGranted: Boolean
    )

    class Check(val title: String, val ok: Boolean, val detail: String, val action: String?)

    class Sigs(val pkgs: Set<String>, val hashes: Set<String>)

    // متاجر موثوقة؛ أي مصدر آخر (مدير ملفات، متصفح، adb) يُعدّ تثبيتاً خارجياً
    private val trustedStores = setOf(
        "com.android.vending",
        "com.sec.android.app.samsungapps",
        "com.huawei.appmarket",
        "com.xiaomi.mipicks",
        "com.heytap.market",
        "com.amazon.venezia",
        "org.fdroid.fdroid"
    )

    private val impersonatedPrefixes = listOf(
        "com.android.", "android.", "com.google.android.gms", "com.google.android.gsf",
        "com.google.android.packageinstaller"
    )

    private val sensitivePerms = listOf(
        "CAMERA", "RECORD_AUDIO", "READ_CONTACTS", "WRITE_CONTACTS", "READ_SMS", "RECEIVE_SMS",
        "SEND_SMS", "READ_CALL_LOG", "WRITE_CALL_LOG", "CALL_PHONE", "ACCESS_FINE_LOCATION",
        "ACCESS_COARSE_LOCATION", "ACCESS_BACKGROUND_LOCATION", "READ_PHONE_STATE",
        "READ_CALENDAR", "BODY_SENSORS", "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE"
    ).map { P + it }

    @Volatile
    private var sigCache: Sigs? = null

    // ---------------------------------------------------------------- الفحص

    @Suppress("DEPRECATION")
    fun scan(ctx: Context): Result {
        val pm = ctx.packageManager
        val self = ctx.packageName
        val sigs = signatures(ctx)
        val accessibility = enabledPackages(ctx, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES)
        val listeners = enabledPackages(ctx, "enabled_notification_listeners")
        val admins = deviceAdmins(ctx)
        val ao = ctx.getSystemService(Context.APP_OPS_SERVICE) as AppOpsManager
        val usage = hasUsageAccess(ctx)
        val stats: Map<String, UsageStats> = if (usage) usageMap(ctx) else emptyMap()

        val infoFlags = PackageManager.GET_PERMISSIONS or
            (if (Build.VERSION.SDK_INT >= 28) PackageManager.GET_SIGNING_CERTIFICATES
            else PackageManager.GET_SIGNATURES)

        fun analyze(ai: ApplicationInfo): Finding {
            val pkg = ai.packageName
            val pi = pm.getPackageInfo(pkg, infoFlags)
            val label = pm.getApplicationLabel(ai).toString()
            val reasons = ArrayList<String>()
            var score = 0
            fun add(points: Int, why: String) {
                score += points
                reasons.add(why)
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
            val inst = installerOf(pm, pkg)
            val sideloaded = inst == null || inst !in trustedStores

            if (pkg.lowercase() in sigs.pkgs) add(100, "مطابق لقاعدة التواقيع الخبيثة المحلية")
            if (isAcc) add(40, "خدمة إمكانية الوصول مفعّلة — تقرأ الشاشة وتتحكم بها")
            if (isAdmin) add(35, "مسؤول جهاز مفعّل — قد يمنع حذفه ويتحكم بالقفل")
            if (isListener) add(20, "تقرأ كل الإشعارات (ومنها رموز التحقق)")
            if (overlay) add(15, "يرسم فوق التطبيقات الأخرى (قد يزيّف شاشات الدخول)")
            if (isAcc && overlay) add(20, "الجمع بين الوصول والتراكب نمط شائع في البرمجيات المصرفية الخبيثة")
            if (installs) add(15, "مسموح له تثبيت تطبيقات أخرى")
            if (sms) add(20, "يملك صلاحية الرسائل SMS")
            if (callLog) add(10, "يقرأ سجل المكالمات")
            if (sideloaded) add(10, "مثبّت من خارج متجر موثوق (${inst ?: "مصدر غير معروف"})")

            if (pm.getLaunchIntentForPackage(pkg) == null &&
                pm.getLeanbackLaunchIntentForPackage(pkg) == null
            ) add(15, "بلا أيقونة تشغيل — لا يظهر في القائمة الرئيسية")

            if (isDebugSigned(pi)) add(15, "موقّع بشهادة تطوير (Debug) وليس بشهادة ناشر")

            if (sideloaded && impersonatedPrefixes.any { pkg.startsWith(it) }) {
                add(30, "اسم الحزمة يحاكي تطبيقات النظام وهو ليس منها")
            }
            if (ai.targetSdkVersion < 23) {
                add(10, "يستهدف نسخة أندرويد قديمة جداً (${ai.targetSdkVersion}) لتفادي أذونات التشغيل الحديثة")
            }
            val dangerous = sensitivePerms.count { it in granted }
            if (dangerous >= 8) add(10, "يملك عدداً كبيراً من الصلاحيات الحساسة ($dangerous)")

            var bgMin = 0L
            val st = stats[pkg]
            if (st != null && Build.VERSION.SDK_INT >= 29) {
                val fgs = st.totalTimeForegroundServiceUsed
                val visible = maxOf(st.totalTimeInForeground, st.totalTimeVisible)
                if (fgs > 0 && visible == 0L) {
                    bgMin = (fgs / 60000L).coerceAtLeast(1L)
                    add(15, "عمل بالخلفية نحو $bgMin دقيقة خلال 3 أيام دون أن تفتحه")
                }
            }

            return Finding(pkg, label, score.coerceAtMost(100), reasons, ai.sourceDir ?: "", bgMin)
        }

        var skipped = 0
        val apps = ArrayList<Finding>()
        for (ai in pm.getInstalledApplications(0)) {
            val system = (ai.flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0
            if (system) {
                skipped++
                continue
            }
            if (ai.packageName == self) continue
            try {
                apps.add(analyze(ai))
            } catch (e: Exception) {
                // تطبيق حُذف أثناء الفحص أو لا يمكن قراءته: نتجاوزه
            }
        }
        apps.sortByDescending { it.score }
        val bg = apps.filter { it.bgMinutes > 0 }.sortedByDescending { it.bgMinutes }
        return Result(apps, bg, skipped, usage)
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
            if (d == null) -1L else (System.currentTimeMillis() - d.time) / 86400000L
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

    fun isKnownBadHash(ctx: Context, sha: String): Boolean = sha.lowercase() in signatures(ctx).hashes

    private fun signatures(ctx: Context): Sigs {
        sigCache?.let { return it }
        val pk = HashSet<String>()
        val hs = HashSet<String>()
        try {
            ctx.assets.open("signatures.txt").bufferedReader().useLines { lines ->
                for (line in lines) {
                    val t = line.trim()
                    if (t.isEmpty() || t[0] == '#') continue
                    if (t.startsWith("pkg:")) pk.add(t.substring(4).trim().lowercase())
                    else if (t.startsWith("sha256:")) hs.add(t.substring(7).trim().lowercase())
                }
            }
        } catch (e: Exception) {
            // الملف اختياري
        }
        val s = Sigs(pk, hs)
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
        usm.queryAndAggregateUsageStats(now - 3L * 86400000L, now) ?: emptyMap()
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

    @Suppress("DEPRECATION")
    private fun isDebugSigned(pi: PackageInfo): Boolean = try {
        val raw: List<ByteArray> = if (Build.VERSION.SDK_INT >= 28) {
            val si = pi.signingInfo
            if (si == null) emptyList()
            else (if (si.hasMultipleSigners()) si.apkContentsSigners else si.signingCertificateHistory)
                .map { it.toByteArray() }
        } else {
            pi.signatures?.map { it.toByteArray() } ?: emptyList()
        }
        val cf = CertificateFactory.getInstance("X.509")
        raw.any {
            val cert = cf.generateCertificate(ByteArrayInputStream(it)) as X509Certificate
            cert.subjectX500Principal.name.contains("CN=Android Debug", true)
        }
    } catch (e: Exception) {
        false
    }
}
