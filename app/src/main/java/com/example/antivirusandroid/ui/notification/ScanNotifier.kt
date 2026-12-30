package com.example.antivirusandroid.ui.notification

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import com.example.antivirusandroid.MainActivity
import com.example.antivirusandroid.R

/**
 * Notificación del progreso del escaneo: se actualiza en tiempo real con los
 * archivos analizados, avisa cuando aparecen amenazas y resume el resultado.
 */
class ScanNotifier(private val context: Context) {

    private val manager = NotificationManagerCompat.from(context)
    private var lastUpdateAt = 0L

    init {
        createChannel()
    }

    private fun createChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                context.getString(R.string.notification_channel_scan),
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = context.getString(R.string.notification_channel_scan_desc)
            }
            context.getSystemService(NotificationManager::class.java)
                ?.createNotificationChannel(channel)
        }
    }

    /** Progreso en curso. Se limita la frecuencia de actualización. */
    fun scanning(
        filesScanned: Int,
        currentFile: String,
        threatsFound: Int,
        force: Boolean = false,
        etaSeconds: Int = -1
    ) {
        val now = System.currentTimeMillis()
        if (!force && now - lastUpdateAt < UPDATE_INTERVAL_MS) return
        lastUpdateAt = now
        if (!canNotify()) return

        try {
            manager.notify(
                NOTIFICATION_ID,
                buildScanningNotification(filesScanned, currentFile, threatsFound, etaSeconds)
            )
        } catch (e: SecurityException) {
            // Sin permiso de notificaciones
        }
    }

    /** Notificación de progreso usada también por el servicio en primer plano. */
    fun buildScanningNotification(
        filesScanned: Int,
        currentFile: String,
        threatsFound: Int,
        etaSeconds: Int = -1
    ): android.app.Notification {
        val title = if (threatsFound > 0) {
            context.getString(R.string.notification_threats_title, threatsFound)
        } else {
            context.getString(R.string.notification_scanning_title)
        }
        val text = buildString {
            append(context.getString(R.string.notification_files_count, filesScanned))
            if (currentFile.isNotEmpty()) append(" · ").append(currentFile)
            val eta = formatEta(etaSeconds)
            if (eta.isNotEmpty()) append(" · ~").append(eta)
        }
        return base(title, text)
            .setProgress(0, 0, true)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .build()
    }

    private fun formatEta(seconds: Int): String = when {
        seconds <= 0 -> ""
        seconds < 60 -> "${seconds}s"
        seconds < 3600 -> "${seconds / 60}m ${seconds % 60}s"
        else -> "${seconds / 3600}h ${(seconds % 3600) / 60}m"
    }

    /** Resultado final del escaneo, con aviso si hubo amenazas. */
    fun completed(filesScanned: Int, threatsFound: Int) {
        if (!canNotify()) return
        val title = if (threatsFound > 0) {
            context.getString(R.string.notification_threats_title, threatsFound)
        } else {
            context.getString(R.string.notification_scan_clean_title)
        }
        val text = context.getString(R.string.notification_scan_completed, filesScanned)
        val notification = base(title, text)
            .setOngoing(false)
            .setAutoCancel(true)
            .setOnlyAlertOnce(false)
            .setPriority(if (threatsFound > 0) NotificationCompat.PRIORITY_HIGH else NotificationCompat.PRIORITY_LOW)
            .build()
        try {
            manager.notify(RESULT_NOTIFICATION_ID, notification)
        } catch (e: SecurityException) {
            // Sin permiso de notificaciones
        }
    }

    fun failed(message: String) {
        if (!canNotify()) return
        val notification = base(
            context.getString(R.string.notification_scan_failed_title),
            message
        ).setOngoing(false).setAutoCancel(true).build()
        try {
            manager.notify(RESULT_NOTIFICATION_ID, notification)
        } catch (e: SecurityException) {
            // Sin permiso de notificaciones
        }
    }

    fun cancelled() {
        manager.cancel(NOTIFICATION_ID)
        manager.cancel(RESULT_NOTIFICATION_ID)
    }

    private fun base(title: String, text: String): NotificationCompat.Builder {
        val intent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val pendingFlags = PendingIntent.FLAG_UPDATE_CURRENT or
            (if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) PendingIntent.FLAG_IMMUTABLE else 0)
        val pendingIntent = PendingIntent.getActivity(
            context,
            0,
            intent,
            pendingFlags
        )
        return NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_nav_scan)
            .setContentTitle(title)
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setContentIntent(pendingIntent)
            .setPriority(NotificationCompat.PRIORITY_LOW)
    }

    private fun canNotify(): Boolean = manager.areNotificationsEnabled()

    companion object {
        /** Id compartido con el servicio en primer plano. */
        const val NOTIFICATION_ID = 1001
        const val CHANNEL_ID = "scan_progress"
        private const val RESULT_NOTIFICATION_ID = 1002
        private const val UPDATE_INTERVAL_MS = 400L
    }
}
