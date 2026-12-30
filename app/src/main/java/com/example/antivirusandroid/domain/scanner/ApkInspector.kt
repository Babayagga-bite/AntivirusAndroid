package com.example.antivirusandroid.domain.scanner

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import java.io.File
import java.security.MessageDigest
import java.util.zip.ZipFile

/**
 * Ingeniería inversa estática básica de un APK instalado: inspecciona el
 * contenido del ZIP (DEX y librerías nativas), busca APIs peligrosas en las
 * cadenas del bytecode y extrae el certificado y los receptores del manifiesto.
 *
 * Es análisis estático, no un desensamblador completo: sirve como evidencia
 * técnica para la ficha de la amenaza y como señales para el agente de IA.
 */
class ApkInspector {

    data class Report(
        val nativeLibs: List<String> = emptyList(),
        val suspiciousApis: List<String> = emptyList(),
        val certificateSha256: String? = null,
        val receivers: List<String> = emptyList(),
        val dexScannedBytes: Long = 0,
        val hasDynamicCode: Boolean = false,
        val hasSurveillanceApis: Boolean = false,
        val hasExfiltrationApis: Boolean = false
    ) {
        fun toDetails(): String = buildString {
            appendLine("--- Ingeniería inversa del APK ---")
            appendLine("Certificado SHA-256: ${certificateSha256 ?: "desconocido"}")
            appendLine("Librerías nativas: ${if (nativeLibs.isEmpty()) "ninguna" else nativeLibs.joinToString()}")
            appendLine("Receptores: ${if (receivers.isEmpty()) "ninguno" else receivers.joinToString()}")
            appendLine("DEX analizado: $dexScannedBytes bytes")
            append("APIs sospechosas: ${if (suspiciousApis.isEmpty()) "ninguna" else suspiciousApis.joinToString()}")
        }
    }

    fun inspect(context: Context, packageName: String, apkPath: String): Report {
        val apk = File(apkPath)
        val nativeLibs = mutableListOf<String>()
        val apis = mutableListOf<String>()
        var dexScanned = 0L

        if (apk.isFile) {
            try {
                ZipFile(apk).use { zip ->
                    val entries = zip.entries()
                    while (entries.hasMoreElements()) {
                        val entry = entries.nextElement()
                        when {
                            entry.name.startsWith("lib/") && entry.name.endsWith(".so") ->
                                nativeLibs += entry.name.substringAfterLast('/')

                            DEX_NAME.matches(entry.name) && dexScanned < MAX_DEX_BYTES -> {
                                val budget = (MAX_DEX_BYTES - dexScanned).toInt()
                                val bytes = zip.getInputStream(entry).use { input ->
                                    readLimited(input, budget)
                                }
                                dexScanned += bytes.size
                                val text = String(bytes, Charsets.ISO_8859_1)
                                for ((marker, label) in API_MARKERS) {
                                    if (text.contains(marker) && label !in apis) {
                                        apis += label
                                    }
                                }
                            }
                        }
                    }
                }
            } catch (e: Exception) {
                // APK ilegible o corrupto
            }
        }

        return Report(
            nativeLibs = nativeLibs.distinct().sorted(),
            suspiciousApis = apis,
            certificateSha256 = certificateSha256(context.packageManager, packageName),
            receivers = receivers(context.packageManager, packageName),
            dexScannedBytes = dexScanned,
            hasDynamicCode = apis.any { it in DYNAMIC_CODE_APIS },
            hasSurveillanceApis = apis.any { it in SURVEILLANCE_APIS },
            hasExfiltrationApis = apis.any { it in EXFILTRATION_APIS }
        )
    }

    private fun certificateSha256(packageManager: PackageManager, packageName: String): String? {
        return try {
            val signatures = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                packageManager.getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES)
                    .signingInfo?.apkContentsSigners
            } else {
                @Suppress("DEPRECATION")
                packageManager.getPackageInfo(packageName, PackageManager.GET_SIGNATURES).signatures
            }
            signatures?.firstOrNull()?.toByteArray()?.let { bytes ->
                MessageDigest.getInstance("SHA-256")
                    .digest(bytes)
                    .joinToString("") { "%02x".format(it) }
            }
        } catch (e: Exception) {
            null
        }
    }

    private fun receivers(packageManager: PackageManager, packageName: String): List<String> {
        return try {
            packageManager.getPackageInfo(packageName, PackageManager.GET_RECEIVERS)
                .receivers?.map { it.name }?.take(MAX_RECEIVERS) ?: emptyList()
        } catch (e: Exception) {
            emptyList()
        }
    }

    /** Lee hasta [max] bytes sin depender de `InputStream.readNBytes` (API 33). */
    private fun readLimited(input: java.io.InputStream, max: Int): ByteArray {
        val buffer = ByteArray(max)
        var total = 0
        while (total < max) {
            val read = input.read(buffer, total, max - total)
            if (read < 0) break
            total += read
        }
        return if (total == max) buffer else buffer.copyOf(total)
    }

    private companion object {
        val DEX_NAME = Regex("classes\\d*\\.dex")
        const val MAX_DEX_BYTES = 40L * 1024 * 1024
        const val MAX_RECEIVERS = 6

        /** Marcadores de clases/APIs que se buscan en las cadenas del DEX. */
        val API_MARKERS = listOf(
            "Ldalvik/system/DexClassLoader;" to "DexClassLoader",
            "Ljava/lang/Runtime;->exec" to "Runtime.exec",
            "Ljava/lang/reflect/Method;" to "Reflexión",
            "Landroid/telephony/SmsManager;" to "SmsManager",
            "Landroid/media/MediaRecorder;" to "MediaRecorder",
            "Landroid/media/AudioRecord;" to "AudioRecord",
            "Landroid/hardware/Camera" to "Camera",
            "Landroid/accessibilityservice/AccessibilityService;" to "AccessibilityService",
            "Landroid/content/pm/PackageInstaller" to "PackageInstaller",
            "Landroid/app/admin/DeviceAdminReceiver" to "DeviceAdmin",
            "Ljava/net/HttpURLConnection;" to "HTTP",
            "Landroid/telephony/TelephonyManager;->getDeviceId" to "Identificadores del dispositivo"
        )

        val DYNAMIC_CODE_APIS = setOf("DexClassLoader", "Runtime.exec", "Reflexión")
        val SURVEILLANCE_APIS = setOf("MediaRecorder", "AudioRecord", "Camera", "AccessibilityService")
        val EXFILTRATION_APIS = setOf("SmsManager", "HTTP")
    }
}
