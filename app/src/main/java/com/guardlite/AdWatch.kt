package com.guardlite

import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.content.Context
import android.content.pm.PackageManager

/**
 * يرصد الإعلانات المنبثقة من سجل أحداث الاستخدام في أندرويد (يحتفظ بأيام قليلة فقط).
 * لا يرى الإعلانات المرسومة كنافذة عائمة دون فتح شاشة (Activity).
 */
object AdWatch {
    class Popup(var count: Int = 0, var last: Long = 0L)
    class Event(val time: Long, val type: Int, val pkg: String, val cls: String)

    const val RESUMED = 1          // ACTIVITY_RESUMED
    const val UNLOCKED = 18        // KEYGUARD_HIDDEN (أندرويد 9 فما فوق)

    // بداية اسم صنف شاشة الإعلان -> اسم المكتبة
    private val adClasses = mapOf(
        "com.google.android.gms.ads." to "AdMob",
        "com.applovin." to "AppLovin",
        "com.unity3d.ads." to "Unity Ads",
        "com.unity3d.services.ads." to "Unity Ads",
        "com.ironsource." to "ironSource",
        "com.facebook.ads." to "Meta Ads",
        "com.vungle." to "Vungle",
        "com.bytedance.sdk.openadsdk." to "Pangle",
        "com.mbridge.msdk." to "Mintegral",
        "com.inmobi." to "InMobi",
        "com.chartboost." to "Chartboost",
        "com.startapp." to "StartApp",
        "com.fyber." to "Fyber"
    )

    private fun sdkOf(cls: String): String? =
        adClasses.entries.firstOrNull { cls.startsWith(it.key) }?.value

    /**
     * منبثق = شاشة إعلان هي أول ما يظهر من التطبيق (لم يكن مفتوحاً قبلها)،
     * أو شاشة إعلان تظهر فور فتح القفل. فتحك للتطبيق يُظهر شاشته الرئيسية أولاً.
     */
    fun detect(events: List<Event>): Map<String, Popup> {
        val out = HashMap<String, Popup>()
        val lastSeen = HashMap<String, Long>()
        var front = ""
        var unlockedAt = -1L
        for (e in events) {
            if (e.type == UNLOCKED) unlockedAt = e.time
            if (e.type != RESUMED) continue
            // مغادرة التطبيق السابق: آخر لحظة كان فيها ظاهراً
            if (front.isNotEmpty() && front != e.pkg) lastSeen[front] = e.time
            if (sdkOf(e.cls) != null) {
                val seen = lastSeen[e.pkg]
                val cold = front != e.pkg && (seen == null || e.time - seen > 30000L)
                val onUnlock = unlockedAt >= 0 && e.time - unlockedAt < 4000L
                if (cold || onUnlock) {
                    val p = out.getOrPut(e.pkg) { Popup() }
                    p.count++
                    p.last = e.time
                }
            }
            front = e.pkg
        }
        return out
    }

    fun popups(ctx: Context): Map<String, Popup> = try {
        val usm = ctx.getSystemService(Context.USAGE_STATS_SERVICE) as UsageStatsManager
        val now = System.currentTimeMillis()
        val src = usm.queryEvents(now - 3L * 86400000L, now)
        val list = ArrayList<Event>()
        val ev = UsageEvents.Event()
        while (src.hasNextEvent()) {
            src.getNextEvent(ev)
            list.add(Event(ev.timeStamp, ev.eventType, ev.packageName ?: "", ev.className ?: ""))
        }
        detect(list)
    } catch (e: Exception) {
        emptyMap()
    }

    /** مكتبات الإعلانات المعلنة داخل التطبيق */
    @Suppress("DEPRECATION")
    fun adSdks(pm: PackageManager, pkg: String): List<String> = try {
        val pi = pm.getPackageInfo(pkg, PackageManager.GET_ACTIVITIES)
        pi.activities?.mapNotNull { sdkOf(it.name) }?.distinct() ?: emptyList()
    } catch (e: Exception) {
        emptyList()
    }
}
