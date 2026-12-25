package com.guardlite

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import java.net.HttpURLConnection
import java.net.URL

/**
 * التحديث الذاتي من إصدارات GitHub. هذا هو الاستخدام الوحيد للإنترنت:
 * تنزيل فقط، ولا يُرسل شيء من بيانات الجهاز.
 * أندرويد نفسه يرفض أي تحديث لا يحمل توقيع النسخة المثبّتة.
 */
object Updater {
    private const val BASE = "https://github.com/Lightoo00/GuardLite/releases/download/latest/"
    private const val JOB_ID = 1
    private const val CHANNEL = "update"

    @Volatile var foreground = false
    @Volatile private var busy = false

    fun schedule(ctx: Context) {
        val js = ctx.getSystemService(Context.JOB_SCHEDULER_SERVICE) as JobScheduler
        if (js.allPendingJobs.any { it.id == JOB_ID }) return
        js.schedule(
            JobInfo.Builder(JOB_ID, ComponentName(ctx, UpdateJob::class.java))
                .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                .setPeriodic(12L * 3600000L)
                .setPersisted(true)
                .build()
        )
    }

    private fun open(name: String): HttpURLConnection {
        val c = URL(BASE + name).openConnection() as HttpURLConnection
        c.connectTimeout = 15000
        c.readTimeout = 30000
        c.useCaches = false
        if (c.responseCode != 200) throw java.io.IOException("HTTP ${c.responseCode}")
        return c
    }

    @Suppress("DEPRECATION")
    private fun installedCode(ctx: Context): Long {
        val pi = ctx.packageManager.getPackageInfo(ctx.packageName, 0)
        return if (Build.VERSION.SDK_INT >= 28) pi.longVersionCode else pi.versionCode.toLong()
    }

    /** يُستدعى من خيط خلفي */
    fun checkAndInstall(ctx: Context) {
        synchronized(this) {
            if (busy) return
            busy = true
        }
        try {
            val latest = open("version.txt").inputStream.bufferedReader().use { it.readText() }
                .trim().toLong()
            if (latest <= installedCode(ctx)) return

            if (Build.VERSION.SDK_INT >= 26 && !ctx.packageManager.canRequestPackageInstalls()) {
                ask(ctx, Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                    Uri.parse("package:" + ctx.packageName)),
                    "يوجد تحديث: اسمح لـ Guard Lite بتثبيت التحديثات")
                return
            }
            install(ctx)
        } catch (e: Exception) {
            // لا إنترنت أو لا يوجد إصدار: نحاول لاحقاً
        } finally {
            busy = false
        }
    }

    private fun install(ctx: Context) {
        val installer = ctx.packageManager.packageInstaller
        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL)
        params.setAppPackageName(ctx.packageName)
        // أندرويد 12+: تحديث صامت بعد أول تحديث يثبّته التطبيق بنفسه
        if (Build.VERSION.SDK_INT >= 31) {
            params.setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED)
        }
        val id = installer.createSession(params)
        try {
            installer.openSession(id).use { session ->
                val c = open("GuardLite.apk")
                c.inputStream.use { input ->
                    session.openWrite("base.apk", 0, -1).use { out ->
                        input.copyTo(out)
                        session.fsync(out)
                    }
                }
                val flags = PendingIntent.FLAG_UPDATE_CURRENT or
                    (if (Build.VERSION.SDK_INT >= 31) PendingIntent.FLAG_MUTABLE else 0)
                val done = PendingIntent.getBroadcast(
                    ctx, id, Intent(ctx, InstallReceiver::class.java), flags)
                session.commit(done.intentSender)
            }
        } catch (e: Exception) {
            try { installer.abandonSession(id) } catch (x: Exception) { }
            throw e
        }
    }

    /** يفتح شاشة الموافقة إن كان التطبيق ظاهراً، وإلا يرسل إشعاراً */
    @Suppress("DEPRECATION")
    fun ask(ctx: Context, intent: Intent, text: String) {
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        if (foreground) {
            try { ctx.startActivity(intent); return } catch (e: Exception) { }
        }
        val nm = ctx.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val b = if (Build.VERSION.SDK_INT >= 26) {
            nm.createNotificationChannel(
                NotificationChannel(CHANNEL, "التحديثات", NotificationManager.IMPORTANCE_DEFAULT))
            Notification.Builder(ctx, CHANNEL)
        } else Notification.Builder(ctx)
        val flags = PendingIntent.FLAG_UPDATE_CURRENT or
            (if (Build.VERSION.SDK_INT >= 23) PendingIntent.FLAG_IMMUTABLE else 0)
        nm.notify(1, b.setSmallIcon(android.R.drawable.stat_sys_download_done)
            .setContentTitle("Guard Lite")
            .setContentText(text)
            .setContentIntent(PendingIntent.getActivity(ctx, 1, intent, flags))
            .setAutoCancel(true)
            .build())
    }
}

class UpdateJob : JobService() {
    override fun onStartJob(params: JobParameters): Boolean {
        Thread {
            Updater.checkAndInstall(applicationContext)
            jobFinished(params, false)
        }.start()
        return true
    }

    override fun onStopJob(params: JobParameters) = true
}

class InstallReceiver : BroadcastReceiver() {
    @Suppress("DEPRECATION")
    override fun onReceive(ctx: Context, intent: Intent) {
        val status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, -1)
        if (status == PackageInstaller.STATUS_PENDING_USER_ACTION) {
            val confirm = intent.getParcelableExtra<Intent>(Intent.EXTRA_INTENT) ?: return
            Updater.ask(ctx, confirm, "تحديث جديد جاهز: اضغط للتثبيت")
        }
    }
}
