package com.example.antivirusandroid.domain.security

import android.app.admin.DevicePolicyManager
import android.content.Context
import android.os.Build
import android.os.Environment
import android.os.PowerManager
import android.provider.Settings
import androidx.core.app.NotificationManagerCompat
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Analiza la configuración de seguridad del dispositivo y genera una lista de
 * recomendaciones con su estado actual y la acción necesaria para ajustarlas.
 * La lista se recalcula cada vez que se consulta, de modo que refleja al
 * instante los ajustes que el usuario ya ha cambiado.
 */
class SecurityConfigAdvisor(private val context: Context) {

    enum class Status { OK, RECOMMENDED, RISK }

    enum class Action {
        STORAGE, BATTERY, NOTIFICATIONS, ACCESSIBILITY, DEVICE_ADMIN,
        SCREEN_LOCK, ADB, SYSTEM_UPDATE
    }

    data class Check(
        val title: String,
        val description: String,
        val status: Status,
        val action: Action? = null
    )

    fun checks(): List<Check> = listOfNotNull(
        storageCheck(),
        batteryCheck(),
        notificationsCheck(),
        accessibilityCheck(),
        deviceAdminCheck(),
        screenLockCheck(),
        adbCheck(),
        securityPatchCheck()
    )

    // ---------- Comprobaciones ----------

    private fun storageCheck(): Check {
        val ok = Build.VERSION.SDK_INT < Build.VERSION_CODES.R ||
            Environment.isExternalStorageManager()
        return Check(
            title = "Acceso completo al almacenamiento",
            description = if (ok) {
                "Concedido: se pueden analizar todos los archivos del dispositivo."
            } else {
                "Se recomienda para escanear todo el almacenamiento y eliminar archivos infectados."
            },
            status = if (ok) Status.OK else Status.RECOMMENDED,
            action = if (ok) null else Action.STORAGE
        )
    }

    private fun batteryCheck(): Check {
        val powerManager = context.getSystemService(Context.POWER_SERVICE) as? PowerManager
        // Antes de Android 6 (API 23) no existe Doze ni optimización de batería
        val ok = Build.VERSION.SDK_INT < Build.VERSION_CODES.M ||
            powerManager?.isIgnoringBatteryOptimizations(context.packageName) == true
        return Check(
            title = "Exención de optimización de batería",
            description = if (ok) {
                "Concedida: el sistema no detendrá el escaneo en segundo plano."
            } else {
                "Sin ella el fabricante puede detener el escaneo al salir de la app."
            },
            status = if (ok) Status.OK else Status.RECOMMENDED,
            action = if (ok) null else Action.BATTERY
        )
    }

    private fun notificationsCheck(): Check {
        val ok = NotificationManagerCompat.from(context).areNotificationsEnabled()
        return Check(
            title = "Notificaciones del escaneo",
            description = if (ok) {
                "Activas: verás el progreso del escaneo y las amenazas encontradas."
            } else {
                "Desactivadas: no se puede avisar del progreso ni de las amenazas."
            },
            status = if (ok) Status.OK else Status.RECOMMENDED,
            action = if (ok) null else Action.NOTIFICATIONS
        )
    }

    private fun accessibilityCheck(): Check {
        val enabled = Settings.Secure.getString(
            context.contentResolver,
            Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES
        ).orEmpty()
        val thirdParty = enabled.split(':')
            .mapNotNull { it.substringBefore('/').takeIf { pkg -> pkg.isNotBlank() } }
            .filterNot { isSystemPackage(it) }
            .distinct()
        val ok = thirdParty.isEmpty()
        return Check(
            title = "Servicios de accesibilidad",
            description = if (ok) {
                "No hay servicios de accesibilidad de terceros activos."
            } else {
                "Activos: ${thirdParty.joinToString()}. Pueden leer la pantalla y simular pulsaciones."
            },
            status = when {
                thirdParty.isEmpty() -> Status.OK
                thirdParty.size >= 2 -> Status.RISK
                else -> Status.RECOMMENDED
            },
            action = if (ok) null else Action.ACCESSIBILITY
        )
    }

    private fun deviceAdminCheck(): Check {
        val admins = try {
            (context.getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager)
                ?.activeAdmins?.map { it.packageName }?.distinct() ?: emptyList()
        } catch (e: Exception) {
            emptyList()
        }
        return Check(
            title = "Administradores del dispositivo",
            description = if (admins.isEmpty()) {
                "Ninguna app tiene privilegios de administrador."
            } else {
                "Activos: ${admins.joinToString()}. Pueden bloquear o borrar datos del dispositivo."
            },
            status = if (admins.isEmpty()) Status.OK else Status.RISK,
            action = if (admins.isEmpty()) null else Action.DEVICE_ADMIN
        )
    }

    private fun screenLockCheck(): Check {
        val keyguardManager =
            context.getSystemService(Context.KEYGUARD_SERVICE) as? android.app.KeyguardManager
        val ok = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            keyguardManager?.isDeviceSecure == true
        } else {
            @Suppress("DEPRECATION")
            keyguardManager?.isKeyguardSecure == true
        }
        return Check(
            title = "Bloqueo de pantalla seguro",
            description = if (ok) {
                "PIN, patrón o contraseña configurados."
            } else {
                "Sin bloqueo seguro, cualquiera puede acceder al dispositivo y al malware aislado."
            },
            status = if (ok) Status.OK else Status.RISK,
            action = if (ok) null else Action.SCREEN_LOCK
        )
    }

    private fun adbCheck(): Check {
        val enabled = try {
            Settings.Global.getInt(context.contentResolver, Settings.Global.ADB_ENABLED, 0) != 0
        } catch (e: Exception) {
            false
        }
        return Check(
            title = "Depuración USB",
            description = if (enabled) {
                "Activa: cualquier equipo conectado puede controlar el dispositivo. Desactívala si no la usas."
            } else {
                "Desactivada correctamente."
            },
            status = if (enabled) Status.RECOMMENDED else Status.OK,
            action = if (enabled) Action.ADB else null
        )
    }

    private fun securityPatchCheck(): Check {
        val patch = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            Build.VERSION.SECURITY_PATCH
        } else {
            ""
        }
        val isRecent = patch.isEmpty() || try {
            val date = SimpleDateFormat("yyyy-MM-dd", Locale.US).parse(patch)
            date != null && System.currentTimeMillis() - date.time < ONE_YEAR_MS
        } catch (e: Exception) {
            true
        }
        return Check(
            title = "Parche de seguridad de Android",
            description = "Nivel actual: ${patch.ifEmpty { "desconocido" }}" +
                if (isRecent) "" else ". Hay parches más recientes disponibles.",
            status = if (isRecent) Status.OK else Status.RECOMMENDED,
            action = if (isRecent) null else Action.SYSTEM_UPDATE
        )
    }

    // ---------- Utilidades ----------

    private fun isSystemPackage(packageName: String): Boolean =
        packageName.startsWith("com.android.") ||
            packageName == "com.android" ||
            packageName.startsWith("com.google.") ||
            packageName.startsWith("com.samsung.")

    private companion object {
        const val ONE_YEAR_MS = 365L * 24 * 60 * 60 * 1000
    }
}
