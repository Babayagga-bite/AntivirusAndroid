package com.example.antivirusandroid.domain.scanner

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.provider.Settings
import com.example.antivirusandroid.data.model.DetectedThreat
import com.example.antivirusandroid.data.model.ThreatSignature
import com.example.antivirusandroid.domain.ai.AiThreatAgent
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.withContext
import java.io.File
import java.security.MessageDigest

/**
 * Analiza las aplicaciones instaladas buscando malware real: IOC conocidos
 * (Pegasus/Chrysaor y similares), hashes de APK contra la base de firmas,
 * combinaciones de permisos peligrosas y un agente de IA que puntúa el riesgo.
 */
class AppScanner {

    private val aiAgent = AiThreatAgent()
    private val apkInspector = ApkInspector()

    /** Instaladores considerados de confianza. */
    private val trustedInstallers = setOf(
        "com.android.vending", // Google Play
        "com.google.android.packageinstaller",
        "com.android.packageinstaller"
    )

    /** Peso de cada permiso sensible para la puntuación de riesgo. */
    private val weightedPermissions = mapOf(
        "android.permission.READ_SMS" to 3,
        "android.permission.SEND_SMS" to 3,
        "android.permission.RECEIVE_SMS" to 2,
        "android.permission.READ_CALL_LOG" to 2,
        "android.permission.WRITE_CALL_LOG" to 2,
        "android.permission.READ_CONTACTS" to 2,
        "android.permission.RECORD_AUDIO" to 2,
        "android.permission.SYSTEM_ALERT_WINDOW" to 2,
        "android.permission.REQUEST_INSTALL_PACKAGES" to 2,
        "android.permission.ACCESS_FINE_LOCATION" to 1,
        "android.permission.CAMERA" to 1,
        "android.permission.READ_PHONE_STATE" to 1
    )

    /** Caché en memoria de hashes de APK: "paquete:tamaño:fecha" -> SHA-256. */
    private val hashCache = mutableMapOf<String, String>()

    suspend fun scanInstalledApps(
        context: Context,
        signatures: List<ThreatSignature>,
        onProgress: suspend (done: Int, total: Int) -> Unit = { _, _ -> }
    ): List<DetectedThreat> = withContext(Dispatchers.IO) {
        val packageManager = context.packageManager
        val apps = packageManager.getInstalledApplications(PackageManager.GET_META_DATA)
        val accessibilityPackages = enabledAccessibilityPackages(context)
        val signatureHashes = signatures
            .filter { it.type.uppercase() in setOf("HASH", "SHA256") }
            .map { it.value.lowercase() }
            .toSet()

        val threats = mutableListOf<DetectedThreat>()

        for ((index, app) in apps.withIndex()) {
            onProgress(index + 1, apps.size)
            val packageName = app.packageName
            val appName = app.loadLabel(packageManager).toString()
            val isSystem = (app.flags and ApplicationInfo.FLAG_SYSTEM) != 0

            try {
                val findings = mutableListOf<Finding>()
                val apk = File(app.sourceDir ?: "")
                var sha256: String? = null
                var iocMatch = false
                var hashMatch = false

                // 1. IOC conocidos por nombre de paquete (Pegasus/Chrysaor)
                IndicatorDatabase.matchPackage(packageName)?.let { ioc ->
                    findings += Finding(ioc.family, ioc.severity)
                    iocMatch = true
                }

                // 2. Hash del APK: IOC conocidos y base de firmas
                if (apk.isFile && !isSystem) {
                    sha256 = apkSha256(app, apk)
                }
                if (sha256 != null) {
                    IndicatorDatabase.matchSha256(sha256)?.let { ioc ->
                        findings += Finding(ioc.family, ioc.severity)
                        iocMatch = true
                    }
                    if (sha256 in signatureHashes) {
                        val signature = signatures.first {
                            it.value.equals(sha256, ignoreCase = true)
                        }
                        findings += Finding(signature.name, signature.severity)
                        hashMatch = true
                    }
                }

                // 3. Permisos peligrosos y accesibilidad (solo apps no preinstaladas)
                var installer: String? = null
                var hasAccessibility = false
                var trustedInstaller = true
                val sensitivePermissions = mutableListOf<String>()
                if (!isSystem) {
                    val info = packageManager.getPackageInfo(
                        packageName,
                        PackageManager.GET_PERMISSIONS
                    )
                    val permissions = info.requestedPermissions ?: emptyArray()
                    sensitivePermissions += permissions.filter { it in weightedPermissions }
                    val score = permissions.sumOf { weightedPermissions[it] ?: 0 }
                    installer = installingPackage(packageManager, packageName)
                    trustedInstaller = installer == null || installer in trustedInstallers
                    hasAccessibility = packageName in accessibilityPackages

                    when {
                        !trustedInstaller && hasAccessibility && score >= 2 ->
                            findings += Finding("Spyware.Accessibility: $appName", "CRITICAL")

                        !trustedInstaller && score >= 3 ->
                            findings += Finding("Spyware.Sideloaded: $appName", "HIGH")
                    }
                }

                // 4. Ingeniería inversa estática del APK (solo apps de interés)
                var apkReport: ApkInspector.Report? = null
                if (!isSystem && (!trustedInstaller || findings.isNotEmpty())) {
                    apkReport = apkInspector.inspect(context, packageName, app.sourceDir ?: "")
                }

                // 5. Agente de IA: red neuronal sobre las señales observadas
                val verdict = aiAgent.analyze(
                    AiThreatAgent.Features(
                        sms = sensitivePermissions.any { it.endsWith(".READ_SMS") || it.endsWith(".SEND_SMS") || it.endsWith(".RECEIVE_SMS") },
                        contacts = "android.permission.READ_CONTACTS" in sensitivePermissions,
                        callLog = sensitivePermissions.any { it.contains("CALL_LOG") },
                        microphone = "android.permission.RECORD_AUDIO" in sensitivePermissions,
                        camera = "android.permission.CAMERA" in sensitivePermissions,
                        location = "android.permission.ACCESS_FINE_LOCATION" in sensitivePermissions,
                        overlay = "android.permission.SYSTEM_ALERT_WINDOW" in sensitivePermissions,
                        installPackages = "android.permission.REQUEST_INSTALL_PACKAGES" in sensitivePermissions,
                        accessibility = hasAccessibility,
                        sideloaded = installer != null && installer !in trustedInstallers,
                        iocMatch = iocMatch,
                        hashMatch = hashMatch,
                        surveillanceApi = apkReport?.hasSurveillanceApis == true,
                        exfiltrationApi = apkReport?.hasExfiltrationApis == true,
                        dynamicCode = apkReport?.hasDynamicCode == true,
                        nativeLibs = apkReport?.nativeLibs?.isNotEmpty() == true
                    )
                )
                if (verdict.riskScore >= AI_FINDING_THRESHOLD &&
                    (!trustedInstaller || iocMatch || hashMatch)
                ) {
                    // Solo las coincidencias con IOC/firma pueden ser CRITICAL; el IA es una señal
                    val aiSeverity = if (iocMatch || hashMatch) verdict.level else "HIGH"
                    findings += Finding("AI.Agent: $appName", aiSeverity)
                }

                if (findings.isNotEmpty()) {
                    val top = findings.maxBy { severityRank(it.severity) }
                    threats += DetectedThreat(
                        scanResultId = -1,
                        filePath = app.sourceDir ?: "",
                        fileName = appName,
                        threatName = top.name,
                        severity = top.severity,
                        sha256 = sha256 ?: "",
                        kind = DetectedThreat.KIND_APP,
                        packageName = packageName,
                        details = buildString {
                            appendLine("Aplicación: $appName ($packageName)")
                            appendLine("APK: ${app.sourceDir}")
                            if (!sha256.isNullOrEmpty()) appendLine("SHA-256: $sha256")
                            appendLine("Instalador: ${installer ?: "desconocido"}")
                            if (sensitivePermissions.isNotEmpty()) {
                                appendLine("Permisos sensibles: " + sensitivePermissions.joinToString { it.substringAfterLast('.') })
                            }
                            if (hasAccessibility) {
                                appendLine("Accesibilidad: servicio habilitado (puede leer la pantalla y simular pulsaciones)")
                            }
                            appendLine("Detección: ${top.name} [${top.severity}]")
                            apkReport?.let { report ->
                                appendLine(report.toDetails())
                            }
                            append("Agente IA: riesgo ${(verdict.riskScore * 100).toInt()}% (${verdict.level})")
                            if (verdict.factors.isNotEmpty()) {
                                append(" · factores: ${verdict.factors.joinToString()}")
                            }
                        }
                    )
                }
            } catch (e: PackageManager.NameNotFoundException) {
                // La app se desinstaló mientras se escaneaba
            }
        }

        threats.toList()
    }

    fun scanInstalledAppsFlow(context: Context): Flow<DetectedThreatInfo> = flow {
        val threats = scanInstalledApps(context, emptyList())
        for (t in threats) {
            emit(
                DetectedThreatInfo(
                    filePath = t.filePath,
                    fileName = t.fileName,
                    threatName = t.threatName,
                    severity = t.severity,
                    details = t.details
                )
            )
        }
    }.flowOn(Dispatchers.IO)

    // ---------- Utilidades ----------

    private data class Finding(val name: String, val severity: String)

    private fun severityRank(severity: String): Int = when (severity.uppercase()) {
        "CRITICAL" -> 4
        "HIGH" -> 3
        "MEDIUM" -> 2
        "LOW" -> 1
        else -> 0
    }

    private fun installingPackage(packageManager: PackageManager, packageName: String): String? =
        try {
            if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.R) {
                packageManager.getInstallSourceInfo(packageName).installingPackageName
            } else {
                @Suppress("DEPRECATION")
                packageManager.getInstallerPackageName(packageName)
            }
        } catch (e: Exception) {
            null
        }

    private fun enabledAccessibilityPackages(context: Context): Set<String> {
        val enabled = Settings.Secure.getString(
            context.contentResolver,
            Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES
        ) ?: return emptySet()
        return enabled.split(':')
            .mapNotNull { it.substringBefore('/').takeIf { pkg -> pkg.isNotBlank() } }
            .toSet()
    }

    private fun apkSha256(app: ApplicationInfo, apk: File): String? {
        val cacheKey = "${app.packageName}:${apk.length()}:${apk.lastModified()}"
        hashCache[cacheKey]?.let { return it }
        return try {
            val digest = MessageDigest.getInstance("SHA-256")
            apk.inputStream().use { input ->
                val buffer = ByteArray(64 * 1024)
                var read = input.read(buffer)
                while (read != -1) {
                    digest.update(buffer, 0, read)
                    read = input.read(buffer)
                }
            }
            digest.digest().joinToString("") { "%02x".format(it) }
                .also { hashCache[cacheKey] = it }
        } catch (e: Exception) {
            null
        }
    }

    private companion object {
        /** Umbral de probabilidad del agente de IA para reportar una amenaza. */
        const val AI_FINDING_THRESHOLD = 0.85f
    }
}
