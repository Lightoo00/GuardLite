package com.guardlite

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.Drawable
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.text.TextUtils
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.BaseAdapter
import android.widget.Button
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ListView
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast

/** واجهة بالكامل برمجية (بدون XML ولا AppCompat) لتبقى الحزمة بأصغر حجم. */
class MainActivity : Activity() {

    private val bg = Color.parseColor("#0E1621")
    private val card = Color.parseColor("#17222F")
    private val accent = Color.parseColor("#2DD4BF")
    private val red = Color.parseColor("#EF4444")
    private val amber = Color.parseColor("#F59E0B")
    private val green = Color.parseColor("#22C55E")
    private val muted = Color.parseColor("#8FA3B8")
    private val blue = Color.parseColor("#3B82F6")
    private val panel = Color.parseColor("#2A3B4F")

    private class Row(
        val title: String,
        val sub: String,
        val badge: String,
        val color: Int,
        val icon: Drawable?,
        val finding: Scanner.Finding?,
        val action: (() -> Unit)?
    )

    private lateinit var status: TextView
    private lateinit var detail: TextView
    private lateinit var scanBtn: Button
    private lateinit var progress: ProgressBar
    private lateinit var list: ListView
    private val tabs = ArrayList<TextView>()
    private val icons = HashMap<String, Drawable>()
    private val adapter = RowAdapter()

    private var rows: List<Row> = emptyList()
    private var result: Scanner.Result? = null
    private var checks: List<Scanner.Check> = emptyList()
    private var tab = 0
    private var scanning = false
    private var scannedOnce = false

    // ------------------------------------------------------------------ بناء الواجهة

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(bg)
            fitsSystemWindows = true
            layoutDirection = View.LAYOUT_DIRECTION_RTL
        }

        // الترويسة
        root.addView(LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(16), dp(20), dp(8))
            addView(TextView(context).apply {
                text = "Guard Lite"
                textSize = 26f
                setTextColor(Color.WHITE)
                typeface = Typeface.DEFAULT_BOLD
            })
            addView(TextView(context).apply {
                text = "فاحص أمان خفيف — الفحص على جهازك، والإنترنت للتحديث فقط"
                textSize = 12f
                setTextColor(muted)
            })
        })

        // بطاقة الملخص + زر الفحص
        status = TextView(this).apply {
            text = "لم يُجرَ فحص بعد"
            textSize = 20f
            setTextColor(Color.WHITE)
            typeface = Typeface.DEFAULT_BOLD
        }
        detail = TextView(this).apply {
            text = "سيُفحص ما ثبّتّه أنت فقط، وتبقى تطبيقات النظام كما هي."
            textSize = 12f
            setTextColor(muted)
            setPadding(0, dp(4), 0, 0)
        }
        progress = ProgressBar(this).apply {
            isIndeterminate = true
            visibility = View.GONE
        }
        scanBtn = Button(this).apply {
            text = "ابدأ الفحص"
            textSize = 15f
            setTextColor(Color.parseColor("#062925"))
            typeface = Typeface.DEFAULT_BOLD
            background = rounded(accent, 14)
            stateListAnimator = null
            setOnClickListener { startScan() }
        }
        val summary = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = rounded(card, 18)
            setPadding(dp(18), dp(16), dp(18), dp(16))
            addView(status)
            addView(detail)
            addView(progress, LinearLayout.LayoutParams(dp(28), dp(28)).apply { topMargin = dp(8) })
            addView(scanBtn, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(48)).apply { topMargin = dp(12) })
        }
        root.addView(FrameLayout(this).apply {
            setPadding(dp(16), dp(8), dp(16), dp(4))
            addView(summary, FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        })

        // التبويبات
        val tabBar = LinearLayout(this).apply { setPadding(dp(12), dp(8), dp(12), dp(8)) }
        listOf("التطبيقات", "الإعلانات", "الخلفية", "الجهاز").forEachIndexed { i, name ->
            val t = TextView(this).apply {
                text = name
                gravity = Gravity.CENTER
                textSize = 14f
                setPadding(0, dp(10), 0, dp(10))
                setOnClickListener { selectTab(i) }
            }
            tabs.add(t)
            tabBar.addView(t, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                setMargins(dp(4), 0, dp(4), 0)
            })
        }
        root.addView(tabBar)

        // القائمة
        list = ListView(this).apply {
            divider = null
            dividerHeight = 0
            clipToPadding = false
            setPadding(0, 0, 0, dp(12))
            adapter = this@MainActivity.adapter
            setOnItemClickListener { _, _, pos, _ ->
                val r = rows.getOrNull(pos)
                if (r != null) {
                    val act = r.action
                    if (act != null) act() else r.finding?.let { showDetail(it) }
                }
            }
        }
        root.addView(list, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))

        setContentView(root)
        selectTab(0)

        if (Build.VERSION.SDK_INT >= 33) {
            requestPermissions(arrayOf("android.permission.POST_NOTIFICATIONS"), 1)
        }
        Updater.schedule(this)
    }

    override fun onResume() {
        super.onResume()
        Updater.foreground = true
        val app = applicationContext
        Thread { Updater.checkAndInstall(app) }.start()
        // عند العودة من الإعدادات (منح صلاحية، إلغاء تثبيت…) نحدّث النتائج
        if (scannedOnce && !scanning) startScan()
    }

    override fun onPause() {
        Updater.foreground = false
        super.onPause()
    }

    // ------------------------------------------------------------------ الفحص

    private fun startScan() {
        if (scanning) return
        scanning = true
        scanBtn.isEnabled = false
        scanBtn.alpha = 0.5f
        progress.visibility = View.VISIBLE
        status.text = "جارٍ الفحص…"
        status.setTextColor(Color.WHITE)
        detail.text = "قراءة التطبيقات وصلاحياتها وتواقيعها"

        Thread {
            val res = try { Scanner.scan(this, trusted()) } catch (e: Exception) { null }
            val ch = try { Scanner.deviceChecks(this) } catch (e: Exception) { emptyList() }
            val ic = HashMap<String, Drawable>()
            if (res != null) {
                for (f in res.apps) {
                    try { ic[f.pkg] = packageManager.getApplicationIcon(f.pkg) } catch (e: Exception) { }
                }
            }
            runOnUiThread {
                scanning = false
                if (isFinishing) return@runOnUiThread
                scanBtn.isEnabled = true
                scanBtn.alpha = 1f
                progress.visibility = View.GONE
                scanBtn.text = "افحص مجدداً"
                if (res == null) {
                    status.text = "تعذّر إكمال الفحص"
                    status.setTextColor(amber)
                    detail.text = "حاول مرة أخرى"
                    return@runOnUiThread
                }
                scannedOnce = true
                result = res
                checks = ch
                icons.clear()
                icons.putAll(ic)
                showSummary(res)
                refreshRows()
            }
        }.start()
    }

    private fun showSummary(r: Scanner.Result) {
        val high = r.apps.count { it.score >= Scanner.HIGH }
        val mid = r.apps.count { it.score >= Scanner.MID && it.score < Scanner.HIGH }
        when {
            high > 0 -> { status.text = "$high تهديد محتمل"; status.setTextColor(red) }
            mid > 0 -> { status.text = "$mid تطبيق مشبوه للمراجعة"; status.setTextColor(amber) }
            else -> { status.text = "لا توجد مؤشرات خطر"; status.setTextColor(green) }
        }
        detail.text = "فُحص ${r.apps.size} تطبيقاً • ${r.vendorCount} منها أصلي من الشركة المصنّعة • تُجوهل ${r.systemSkipped} تطبيق نظام • ${r.signatureCount} توقيع خبيث" +
            if (r.usageGranted) " • ${r.background.size} يعمل بالخلفية" else ""
    }

    // ------------------------------------------------------------------ القوائم

    private fun selectTab(i: Int) {
        tab = i
        tabs.forEachIndexed { j, t ->
            val on = j == i
            t.setTextColor(if (on) accent else muted)
            t.typeface = if (on) Typeface.DEFAULT_BOLD else Typeface.DEFAULT
            t.background = if (on) rounded(card, 12) else null
        }
        refreshRows()
    }

    private fun refreshRows() {
        val r = result
        rows = when {
            r == null -> listOf(Row(
                "اضغط «ابدأ الفحص»",
                "يُفحص كل تطبيق ثبّتَّه بحثاً عن صلاحيات خطرة، وخدمات تتحكم بالجهاز، ومصادر تثبيت مريبة.",
                "", muted, null, null, null))
            tab == 0 -> r.apps.map { appRow(it) }
            tab == 1 -> adRows(r)
            tab == 2 -> backgroundRows(r)
            else -> deviceRows()
        }
        adapter.notifyDataSetChanged()
    }

    private fun appRow(f: Scanner.Finding): Row {
        if (f.trust == "vendor") {
            return Row(f.label, f.trustNotes.firstOrNull() ?: "", "الشركة المصنّعة", blue, icons[f.pkg], f, null)
        }
        if (f.trust == "user") {
            return Row(f.label, "وضعته في قائمة الثقة", "موثوق لديك", blue, icons[f.pkg], f, null)
        }
        val (label, color) = levelOf(f.score)
        val sub = when {
            f.reasons.isEmpty() -> "لا توجد مؤشرات خطر"
            f.reasons.size == 1 -> f.reasons[0]
            else -> f.reasons[0] + "  (+${f.reasons.size - 1})"
        }
        return Row(f.label, sub, "$label ${f.score}%", color, icons[f.pkg], f, null)
    }

    private fun adRows(r: Scanner.Result): List<Row> {
        if (!r.usageGranted) {
            return listOf(Row(
                "تفعيل كشف الإعلانات المنبثقة",
                "امنح «الوصول إلى بيانات الاستخدام» لمعرفة أي تطبيق يُظهر الإعلانات من تلقاء نفسه.",
                "تفعيل", accent, null, null
            ) { openSettings(Settings.ACTION_USAGE_ACCESS_SETTINGS) })
        }
        val found = r.apps.filter { it.popups > 0 }.sortedByDescending { it.lastPopup }
        if (found.isEmpty()) {
            return listOf(Row(
                "لم يُرصد إعلان منبثق",
                "إذا ظهر لك إعلان مزعج الآن فافتح هذا التطبيق فوراً واضغط «افحص مجدداً». الإعلانات العائمة قد لا تُرصد هنا: راجع صلاحية «الظهور فوق التطبيقات».",
                "", muted, null, null, null))
        }
        val fmt = java.text.SimpleDateFormat("MM-dd HH:mm", java.util.Locale.US)
        return found.map {
            Row(it.label, "ظهر من تلقاء نفسه ${it.popups} مرة • آخرها ${fmt.format(java.util.Date(it.lastPopup))}",
                "إعلانات", red, icons[it.pkg], it, null)
        }
    }

    private fun backgroundRows(r: Scanner.Result): List<Row> {
        if (!r.usageGranted) {
            return listOf(Row(
                "تفعيل مراقبة الخلفية",
                "امنح «الوصول إلى بيانات الاستخدام» لهذا التطبيق ليعرف أي تطبيق يعمل دون أن تفتحه. أندرويد لا يتيح ذلك بطريقة أخرى.",
                "تفعيل", accent, null, null
            ) { openSettings(Settings.ACTION_USAGE_ACCESS_SETTINGS) })
        }
        if (r.background.isEmpty()) {
            return listOf(Row(
                "لا توجد تطبيقات خفية",
                "لم يُرصد تطبيق يعمل طويلاً بالخلفية خلال آخر 3 أيام.",
                "سليم", green, null, null, null))
        }
        return r.background.map {
            Row(it.label, "عمل بالخلفية نحو ${it.bgMinutes} دقيقة دون أن تستخدمه",
                "${levelOf(it.score).first} ${it.score}%", levelOf(it.score).second, icons[it.pkg], it, null)
        }
    }

    private fun deviceRows(): List<Row> {
        val out = ArrayList<Row>()
        for (c in checks) {
            val act = c.action
            val cb: (() -> Unit)? = if (act != null) ({ openSettings(act) }) else null
            out.add(Row(c.title, c.detail, if (c.ok) "سليم" else "تنبيه",
                if (c.ok) green else amber, null, null, cb))
        }
        out.add(manage("خدمات إمكانية الوصول", "راجع من يتحكم بشاشتك", Settings.ACTION_ACCESSIBILITY_SETTINGS))
        out.add(manage("الوصول إلى الإشعارات", "راجع من يقرأ إشعاراتك", Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
        out.add(manage("الظهور فوق التطبيقات", "راجع من يستطيع وضع إعلانات فوق الشاشة", Settings.ACTION_MANAGE_OVERLAY_PERMISSION))
        out.add(manage("مسؤولو الجهاز", "راجع التطبيقات ذات الصلاحيات الإدارية", Settings.ACTION_SECURITY_SETTINGS))
        if (Build.VERSION.SDK_INT >= 26) {
            out.add(manage("تثبيت تطبيقات مجهولة", "راجع من يستطيع تثبيت تطبيقات", Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES))
        }
        return out
    }

    private fun manage(title: String, sub: String, action: String) =
        Row(title, sub, "فتح", accent, null, null) { openSettings(action) }

    private fun levelOf(score: Int): Pair<String, Int> = when {
        score >= Scanner.HIGH -> Pair("خطر", red)
        score >= Scanner.MID -> Pair("مشبوه", amber)
        else -> Pair("سليم", green)
    }

    // ------------------------------------------------------------------ التفاصيل

    private fun showDetail(f: Scanner.Finding) {
        Toast.makeText(this, "جارٍ التحليل…", Toast.LENGTH_SHORT).show()
        Thread {
            val sha = try { Scanner.sha256(f.apkPath) } catch (e: Exception) { "" }
            val known = sha.isNotEmpty() && Scanner.isKnownBadHash(this, sha)
            runOnUiThread {
                if (!isFinishing) presentDetail(f, sha, known)
            }
        }.start()
    }

    private fun presentDetail(f: Scanner.Finding, sha: String, known: Boolean) {
        val sb = StringBuilder()
        sb.append(f.pkg).append("\n\n")
        if (f.trust == null) sb.append("احتمال الخطورة: ").append(if (known) 100 else f.score).append("%\n\n")
        if (known) sb.append("⚠ مطابق لقاعدة التواقيع الخبيثة المحلية (بصمة الملف)\n")
        for (r in f.reasons) sb.append("⚠ ").append(r).append('\n')
        for (t in f.trustNotes) sb.append("✓ ").append(t).append('\n')
        if (f.reasons.isEmpty() && f.trustNotes.isEmpty() && !known) sb.append("لا توجد مؤشرات خطر.\n")
        if (sha.isNotEmpty()) sb.append("\nSHA-256:\n").append(sha).append('\n')
        sb.append("\nالنتيجة تقدير احتمالي وليست حكماً قاطعاً. إن كنت تعرف التطبيق وتثق به فاضغط «أثق به».")

        var dlg: AlertDialog? = null

        fun action(label: String, color: Int, go: () -> Unit): Button = Button(this).apply {
            text = label
            textSize = 13f
            setTextColor(Color.WHITE)
            background = rounded(color, 10)
            stateListAnimator = null
            setOnClickListener {
                dlg?.dismiss()
                go()
            }
        }

        fun rowOf(buttons: List<Button>): LinearLayout = LinearLayout(this).apply {
            for (x in buttons) {
                addView(x, LinearLayout.LayoutParams(0, dp(44), 1f).apply {
                    setMargins(dp(4), dp(4), dp(4), dp(4))
                })
            }
        }

        val trustedNow = f.trust == "user"
        val first = ArrayList<Button>()
        if (sha.isNotEmpty()) {
            first.add(action("VirusTotal", blue) {
                openIntent(Intent(Intent.ACTION_VIEW, Uri.parse("https://www.virustotal.com/gui/file/$sha")))
            })
        }
        first.add(action("الإعدادات", panel) {
            openIntent(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:" + f.pkg)))
        })
        val second = listOf(
            action("إلغاء التثبيت", red) {
                openIntent(Intent(Intent.ACTION_DELETE, Uri.parse("package:" + f.pkg)))
            },
            action(if (trustedNow) "إلغاء الثقة" else "أثق به", green) {
                setTrusted(f.pkg, !trustedNow)
                startScan()
            }
        )

        val body = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutDirection = View.LAYOUT_DIRECTION_RTL
            setPadding(dp(16), dp(8), dp(16), dp(12))
            addView(TextView(context).apply {
                text = sb.toString()
                textSize = 13f
                setTextColor(Color.parseColor("#D6E0EA"))
                setTextIsSelectable(true)
                setPadding(0, 0, 0, dp(8))
            })
            addView(rowOf(first))
            addView(rowOf(second))
        }

        dlg = AlertDialog.Builder(this, android.R.style.Theme_DeviceDefault_Dialog_Alert)
            .setTitle(f.label)
            .setView(ScrollView(this).apply { addView(body) })
            .create()
        dlg?.show()
    }

    private fun trusted(): Set<String> {
        val s = getSharedPreferences("gl", MODE_PRIVATE).getStringSet("trusted", null)
        return if (s == null) emptySet() else HashSet(s)
    }

    private fun setTrusted(pkg: String, on: Boolean) {
        val s = HashSet(trusted())
        if (on) s.add(pkg) else s.remove(pkg)
        getSharedPreferences("gl", MODE_PRIVATE).edit().putStringSet("trusted", s).apply()
    }

    private fun openSettings(action: String) = openIntent(Intent(action))

    private fun openIntent(i: Intent) {
        try {
            startActivity(i)
        } catch (e: Exception) {
            Toast.makeText(this, "تعذّر فتح هذه الشاشة على جهازك", Toast.LENGTH_SHORT).show()
        }
    }

    // ------------------------------------------------------------------ أدوات رسم

    private fun dp(v: Int) = (v * resources.displayMetrics.density).toInt()

    private fun rounded(color: Int, radius: Int) = GradientDrawable().apply {
        setColor(color)
        cornerRadius = dp(radius).toFloat()
    }

    private inner class Holder {
        lateinit var icon: ImageView
        lateinit var title: TextView
        lateinit var sub: TextView
        lateinit var badge: TextView

        fun build(): View {
            icon = ImageView(this@MainActivity)
            title = TextView(this@MainActivity).apply {
                textSize = 15f
                setTextColor(Color.WHITE)
                typeface = Typeface.DEFAULT_BOLD
                maxLines = 1
                ellipsize = TextUtils.TruncateAt.END
            }
            sub = TextView(this@MainActivity).apply {
                textSize = 12f
                setTextColor(muted)
                maxLines = 3
                ellipsize = TextUtils.TruncateAt.END
            }
            badge = TextView(this@MainActivity).apply {
                textSize = 11f
                setTextColor(Color.WHITE)
                typeface = Typeface.DEFAULT_BOLD
                setPadding(dp(10), dp(4), dp(10), dp(4))
            }
            val col = LinearLayout(this@MainActivity).apply {
                orientation = LinearLayout.VERTICAL
                addView(title)
                addView(sub)
            }
            val row = LinearLayout(this@MainActivity).apply {
                gravity = Gravity.CENTER_VERTICAL
                setPadding(dp(14), dp(12), dp(14), dp(12))
                background = rounded(card, 14)
                addView(icon, LinearLayout.LayoutParams(dp(40), dp(40)))
                addView(col, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                    marginStart = dp(12)
                    marginEnd = dp(8)
                })
                addView(badge)
            }
            return FrameLayout(this@MainActivity).apply {
                layoutDirection = View.LAYOUT_DIRECTION_RTL
                setPadding(dp(16), dp(5), dp(16), dp(5))
                addView(row, FrameLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
            }
        }
    }

    private inner class RowAdapter : BaseAdapter() {
        override fun getCount() = rows.size
        override fun getItem(position: Int): Any = rows[position]
        override fun getItemId(position: Int) = position.toLong()

        override fun getView(position: Int, convertView: View?, parent: ViewGroup?): View {
            val h: Holder
            val v: View
            if (convertView == null) {
                h = Holder()
                v = h.build()
                v.tag = h
            } else {
                v = convertView
                h = convertView.tag as Holder
            }
            val r = rows[position]
            h.title.text = r.title
            h.sub.text = r.sub
            if (r.icon != null) {
                h.icon.setImageDrawable(r.icon)
                h.icon.visibility = View.VISIBLE
            } else {
                h.icon.setImageDrawable(null)
                h.icon.visibility = View.GONE
            }
            if (r.badge.isEmpty()) {
                h.badge.visibility = View.GONE
            } else {
                h.badge.visibility = View.VISIBLE
                h.badge.text = r.badge
                h.badge.background = rounded(r.color, 10)
            }
            return v
        }
    }
}
