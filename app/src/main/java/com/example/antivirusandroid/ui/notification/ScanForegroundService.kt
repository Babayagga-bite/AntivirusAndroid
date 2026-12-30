package com.example.antivirusandroid.ui.notification

import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.IBinder
import android.os.PowerManager

/**
 * Servicio en primer plano que mantiene vivo el proceso mientras dura el
 * escaneo (que puede tardar minutos al analizar todo el almacenamiento) y
 * hospeda su notificación de progreso.
 *
 * Además mantiene un wake lock parcial para que la CPU no se suspenda
 * mientras se analizan archivos.
 */
class ScanForegroundService : Service() {

    private var wakeLock: PowerManager.WakeLock? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val notification = ScanNotifier(this).buildScanningNotification(0, "", 0)
        startForeground(ScanNotifier.NOTIFICATION_ID, notification)
        acquireWakeLock()
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        releaseWakeLock()
        super.onDestroy()
    }

    private fun acquireWakeLock() {
        if (wakeLock?.isHeld == true) return
        try {
            val powerManager = getSystemService(Context.POWER_SERVICE) as? PowerManager
            wakeLock = powerManager
                ?.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "$packageName:scan")
                ?.apply {
                    setReferenceCounted(false)
                    acquire(SCAN_WAKE_LOCK_TIMEOUT_MS)
                }
        } catch (e: Exception) {
            // Sin permiso de wake lock: el escaneo continúa igualmente
        }
    }

    private fun releaseWakeLock() {
        try {
            wakeLock?.let { if (it.isHeld) it.release() }
        } catch (e: Exception) {
            // Ya liberado
        }
        wakeLock = null
    }

    private companion object {
        const val SCAN_WAKE_LOCK_TIMEOUT_MS = 60 * 60 * 1000L
    }
}
