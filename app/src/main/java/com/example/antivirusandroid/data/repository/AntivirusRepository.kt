package com.example.antivirusandroid.data.repository

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.Environment
import android.os.SystemClock
import android.provider.MediaStore
import com.example.antivirusandroid.data.model.DetectedThreat
import com.example.antivirusandroid.data.model.ScanResult
import com.example.antivirusandroid.data.model.ThreatSignature
import com.example.antivirusandroid.data.prefs.TrustedAppsStore
import com.example.antivirusandroid.data.quarantine.QuarantineManager
import com.example.antivirusandroid.domain.scanner.AppScanner
import com.example.antivirusandroid.domain.scanner.FileScanner
import com.example.antivirusandroid.domain.scanner.DetectedThreatInfo
import com.example.antivirusandroid.domain.scanner.ScanEvent
import com.example.antivirusandroid.domain.scanner.ScanResultSummary
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import java.io.File
import java.util.concurrent.atomic.AtomicLong

class AntivirusRepository private constructor(
    private val context: Context,
    private val fileScanner: FileScanner,
    private val appScanner: AppScanner,
    private val scope: CoroutineScope
) {

    // ---------- Base de datos en memoria (firmas y resultados) ----------

    private val nextId = AtomicLong(1)
    private val signatures = mutableListOf<ThreatSignature>()
    private val scanResults = mutableListOf<ScanResult>()
    private val threats = mutableListOf<DetectedThreat>()
    private val quarantineManager = QuarantineManager(context)
    private val trustedAppsStore = TrustedAppsStore(context)
    private val historyFile = File(context.filesDir, "scan_history.tsv")
    private val threatsFile = File(context.filesDir, "threats.tsv")

    private val _signatures = MutableStateFlow<List<ThreatSignature>>(emptyList())
    val signaturesFlow: StateFlow<List<ThreatSignature>> = _signatures

    private val _scanResults = MutableStateFlow<List<ScanResult>>(emptyList())
    val scanResultsFlow: StateFlow<List<ScanResult>> = _scanResults

    private val _threats = MutableStateFlow<List<DetectedThreat>>(emptyList())
    val threatsFlow: StateFlow<List<DetectedThreat>> = _threats

    init {
        seedInitialSignatures()
        loadScanHistory()
        loadThreats()
    }

    private fun seedInitialSignatures() {
        signatures.addAll(initialSignatures())
        _signatures.value = signatures.toList()
    }

    fun getSignatures(): Flow<List<ThreatSignature>> = signaturesFlow

    /** Añade firmas nuevas (por ejemplo de ClamAV) sin duplicar las ya cargadas. */
    @Synchronized
    fun addSignatures(newSignatures: List<ThreatSignature>) {
        if (newSignatures.isEmpty()) return
        val known = signatures
            .mapTo(HashSet()) { "${it.type.uppercase()}:${it.value.lowercase()}" }
        var nextId = signatures.size + 1
        for (signature in newSignatures) {
            val key = "${signature.type.uppercase()}:${signature.value.lowercase()}"
            if (!known.add(key)) continue
            signatures.add(signature.copy(id = nextId++))
        }
        _signatures.value = signatures.toList()
    }

    fun getScanResults(): Flow<List<ScanResult>> = scanResultsFlow

    private fun loadScanHistory() {
        if (!historyFile.exists()) return
        try {
            val loaded = historyFile.readLines().mapNotNull { line ->
                val parts = line.split('\t')
                if (parts.size < 5) return@mapNotNull null
                ScanResult(
                    id = parts[0].toLongOrNull() ?: return@mapNotNull null,
                    scanDate = parts[1].toLongOrNull() ?: 0L,
                    filesScanned = parts[2].toIntOrNull() ?: 0,
                    threatsFound = parts[3].toIntOrNull() ?: 0,
                    status = parts[4]
                )
            }
            scanResults.addAll(loaded)
            _scanResults.value = scanResults.toList()
            if (loaded.isNotEmpty()) {
                nextId.set(maxOf(nextId.get(), loaded.maxOf { it.id } + 1))
            }
        } catch (e: Exception) {
            // Historial corrupto: se ignora
        }
    }

    private fun persistScanHistory() {
        try {
            historyFile.bufferedWriter().use { writer ->
                for (result in scanResults) {
                    writer.appendLine(
                        listOf(
                            result.id,
                            result.scanDate,
                            result.filesScanned,
                            result.threatsFound,
                            result.status
                        ).joinToString("\t")
                    )
                }
            }
        } catch (e: Exception) {
            // Sin espacio o sin permisos: el historial es best-effort
        }
    }

    fun getThreatsForScan(scanId: Long): Flow<List<DetectedThreat>> =
        threatsFlow.map { list -> list.filter { it.scanResultId == scanId } }

    private fun publishThreats() {
        _threats.value = threats.toList()
    }

    // ---------- Persistencia de amenazas ----------

    private fun loadThreats() {
        if (!threatsFile.exists()) return
        try {
            threatsFile.forEachLine { line ->
                val p = line.split('\t')
                if (p.size != 13) return@forEachLine
                threats.add(
                    DetectedThreat(
                        id = decode(p[0]).toLongOrNull() ?: return@forEachLine,
                        scanResultId = decode(p[1]).toLongOrNull() ?: -1L,
                        filePath = decode(p[2]),
                        fileName = decode(p[3]),
                        threatName = decode(p[4]),
                        severity = decode(p[5]),
                        sha256 = decode(p[6]),
                        actionTaken = decode(p[7]),
                        detectedAt = decode(p[8]).toLongOrNull() ?: 0L,
                        kind = decode(p[9]),
                        packageName = decode(p[10]).ifEmpty { null },
                        details = decode(p[11]),
                        actionDetail = decode(p[12]).ifEmpty { null }
                    )
                )
            }
            publishThreats()
            if (threats.isNotEmpty()) {
                nextId.set(maxOf(nextId.get(), threats.maxOf { it.id } + 1))
            }
        } catch (e: Exception) {
            // Fichero corrupto: se ignora
        }
    }

    private fun persistThreats() {
        try {
            val toSave = synchronized(this) { threats.takeLast(MAX_PERSISTED_THREATS) }
            threatsFile.bufferedWriter().use { writer ->
                for (t in toSave) {
                    writer.appendLine(
                        listOf(
                            t.id, t.scanResultId, t.filePath, t.fileName, t.threatName,
                            t.severity, t.sha256, t.actionTaken, t.detectedAt, t.kind,
                            t.packageName ?: "", t.details, t.actionDetail ?: ""
                        ).joinToString("\t") { encode(it.toString()) }
                    )
                }
            }
        } catch (e: Exception) {
            // Best-effort
        }
    }

    private fun encode(value: String): String = java.net.URLEncoder.encode(value, "UTF-8")

    private fun decode(value: String): String = java.net.URLDecoder.decode(value, "UTF-8")

    /**
     * Elimina físicamente el archivo. Si el borrado directo falla, intenta
     * borrarlo a través de MediaStore y guarda el motivo del fallo.
     */
    @Synchronized
    fun deleteThreatFile(threatId: Long, filePath: String): Boolean {
        val file = File(filePath)
        var deleted = file.delete()
        if (!deleted && file.exists()) {
            deleted = deleteViaMediaStore(filePath)
        }

        val threat = threats.find { it.id == threatId }
        if (threat != null) {
            val reason = when {
                deleted -> null
                !file.exists() -> "El archivo ya no existe"
                Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && !Environment.isExternalStorageManager() ->
                    "Falta el permiso de acceso completo al almacenamiento"
                else -> "El sistema denegó el borrado (archivo protegido o de otra aplicación)"
            }
            val index = threats.indexOf(threat)
            threats[index] = threat.copy(
                actionTaken = if (deleted) "DELETED" else "DELETE_FAILED",
                actionDetail = reason
            )
        }
        publishThreats()
        persistThreats()
        return deleted
    }

    private fun deleteViaMediaStore(filePath: String): Boolean = try {
        val uri = MediaStore.Files.getContentUri("external")
        val rows = context.contentResolver.delete(
            uri,
            "${MediaStore.MediaColumns.DATA} = ?",
            arrayOf(filePath)
        )
        rows > 0
    } catch (e: Exception) {
        false
    }

    @Synchronized
    fun ignoreThreat(threatId: Long) {
        val threat = threats.find { it.id == threatId }
        if (threat != null) {
            val index = threats.indexOf(threat)
            threats[index] = threat.copy(actionTaken = "IGNORED")
        }
        publishThreats()
        persistThreats()
    }

    /** Marca una amenaza como eliminada sin borrar el archivo (registro). */
    @Synchronized
    fun deleteThreat(threatId: Long) {
        val threat = threats.find { it.id == threatId }
        if (threat != null) {
            val index = threats.indexOf(threat)
            threats[index] = threat.copy(actionTaken = "DELETED")
        }
        publishThreats()
        persistThreats()
    }

    // ---------- Modo cuarentena ----------

    /** Mueve el archivo amenazado a cuarentena y actualiza su estado. */
    @Synchronized
    fun quarantineThreat(threatId: Long): Boolean {
        val threat = threats.find { it.id == threatId } ?: return false
        if (threat.kind != DetectedThreat.KIND_FILE) return false
        quarantineManager.quarantine(threat.filePath, threat.threatName, threat.severity)
            ?: return false
        val index = threats.indexOf(threat)
        threats[index] = threat.copy(actionTaken = "QUARANTINED")
        publishThreats()
        persistThreats()
        return true
    }

    fun getQuarantinedItems(): List<QuarantineManager.QuarantinedItem> =
        quarantineManager.list()

    fun restoreQuarantinedItem(item: QuarantineManager.QuarantinedItem): Boolean =
        quarantineManager.restore(item)

    fun deleteQuarantinedItem(item: QuarantineManager.QuarantinedItem): Boolean =
        quarantineManager.deletePermanently(item)

    // ---------- Lista blanca de apps seguras ----------

    /** Marca una app como segura (falso positivo) y retira sus amenazas de la lista. */
    @Synchronized
    fun trustApp(packageName: String) {
        trustedAppsStore.trust(packageName)
        threats.removeAll { it.packageName == packageName }
        publishThreats()
        persistThreats()
    }

    fun isTrustedApp(packageName: String): Boolean = trustedAppsStore.isTrusted(packageName)

    // ---------- Escaneo ----------

    fun scanDevice(): Flow<ScanEvent> = flow {
        val startTime = System.currentTimeMillis()
        var filesScanned = 0
        var threatsFound = 0

        emit(ScanEvent.Started)
        val scanStart = SystemClock.elapsedRealtime()
        emit(ScanEvent.Progress(0, "Preparando escaneo: contando archivos…", 0))

        // Cargar firmas
        val signatures = _signatures.value

        // 1. Escanear archivos del almacenamiento disponible
        val canScanAllStorage =
            Build.VERSION.SDK_INT < Build.VERSION_CODES.R || Environment.isExternalStorageManager()
        val directories = buildList {
            if (canScanAllStorage) {
                // Todo el almacenamiento compartido (incluye Descargas, documentos, DCIM, etc.)
                add(Environment.getExternalStorageDirectory())
            } else {
                add(context.externalCacheDir)
                add(context.getExternalFilesDir(null))
                add(context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS))
            }
        }.filterNotNull().distinct()

        // Total de archivos a analizar, para medir el progreso real
        val fileCounts = directories.map { fileScanner.countFiles(it) }
        val totalFiles = fileCounts.sum().coerceAtLeast(1)
        var scannedBase = 0

        for ((index, dir) in directories.withIndex()) {
            fileScanner.scanDirectory(dir, signatures, scannedBase).collect { event ->
                when (event) {
                    is ScanEvent.Progress -> {
                        filesScanned = event.filesScanned
                        val percent = (filesScanned.toLong() * FILE_PHASE_END / totalFiles)
                            .toInt()
                            .coerceIn(0, FILE_PHASE_END)
                        val elapsed = SystemClock.elapsedRealtime() - scanStart
                        val etaSeconds = if (filesScanned > 0) {
                            (elapsed * (totalFiles - filesScanned) / filesScanned / 1000)
                                .toInt()
                                .coerceAtLeast(0)
                        } else {
                            -1
                        }
                        emit(ScanEvent.Progress(filesScanned, event.currentFile, percent, etaSeconds))
                    }
                    is ScanEvent.ThreatFound -> {
                        threatsFound++
                        val threat = DetectedThreat(
                            id = nextId.getAndIncrement(),
                            scanResultId = -1,
                            filePath = event.threat.filePath,
                            fileName = event.threat.fileName,
                            threatName = event.threat.threatName,
                            severity = event.threat.severity,
                            sha256 = event.threat.sha256,
                            details = event.threat.details
                        )
                        threats.add(threat)
                        publishThreats()
                        emit(ScanEvent.ThreatFound(event.threat))
                    }
                    else -> emit(event)
                }
            }
            scannedBase += fileCounts[index]
        }

        // 2. Análisis de aplicaciones instaladas
        emit(ScanEvent.Progress(filesScanned, "Analizando aplicaciones instaladas…", FILE_PHASE_END))
        val appPhaseStart = SystemClock.elapsedRealtime()
        val appThreats = withContext(Dispatchers.Default) {
            appScanner.scanInstalledApps(context, signatures) { done, total ->
                val appPercent = if (total <= 0) 100 else done * 100 / total
                val appElapsed = SystemClock.elapsedRealtime() - appPhaseStart
                val appEta = if (done > 0 && total > done) {
                    (appElapsed * (total - done) / done / 1000).toInt().coerceAtLeast(0)
                } else {
                    0
                }
                emit(
                    ScanEvent.Progress(
                        filesScanned,
                        "Analizando aplicaciones ($done/$total)…",
                        FILE_PHASE_END + (100 - FILE_PHASE_END) * appPercent / 100,
                        appEta
                    )
                )
            }
        }.filterNot { threat ->
            // Apps marcadas como seguras por el usuario (falsos positivos descartados)
            threat.packageName?.let { trustedAppsStore.isTrusted(it) } ?: false
        }
        for (threat in appThreats) {
            threatsFound++
            val t = DetectedThreat(
                id = nextId.getAndIncrement(),
                scanResultId = -1,
                filePath = threat.filePath,
                fileName = threat.fileName,
                threatName = threat.threatName,
                severity = threat.severity,
                sha256 = threat.sha256,
                kind = DetectedThreat.KIND_APP,
                packageName = threat.packageName,
                details = threat.details
            )
            threats.add(t)
            publishThreats()
            emit(ScanEvent.ThreatFound(
                DetectedThreatInfo(t.filePath, t.fileName, t.threatName, t.severity, t.sha256)
            ))
        }

        // 3. Asociar las amenazas al resultado y guardarlo
        val result = ScanResult(
            id = nextId.getAndIncrement(),
            scanDate = startTime,
            filesScanned = filesScanned,
            threatsFound = threatsFound,
            status = "COMPLETED"
        )
        synchronized(this) {
            for (t in threats.filter { it.scanResultId == -1L }) {
                val index = threats.indexOf(t)
                threats[index] = t.copy(scanResultId = result.id)
            }
        }
        publishThreats()
        persistThreats()

        scanResults.add(result)
        _scanResults.value = scanResults.toList()
        persistScanHistory()

        emit(
            ScanEvent.Completed(
                ScanResultSummary(filesScanned = filesScanned, threatsFound = threatsFound)
            )
        )
    }.flowOn(Dispatchers.IO)

    companion object {
        /** Porcentaje de la barra reservado a la fase de archivos (el resto es análisis de apps). */
        private const val FILE_PHASE_END = 85

        /** Límite de amenazas guardadas en disco. */
        private const val MAX_PERSISTED_THREATS = 2000

        @Volatile
        private var INSTANCE: AntivirusRepository? = null

        fun getInstance(
            context: Context,
            scope: CoroutineScope
        ): AntivirusRepository {
            return INSTANCE ?: synchronized(this) {
                val instance = AntivirusRepository(
                    context = context.applicationContext,
                    fileScanner = FileScanner(),
                    appScanner = AppScanner(),
                    scope = scope
                )
                INSTANCE = instance
                instance
            }
        }
    }

    private fun initialSignatures(): List<ThreatSignature> = listOf(
        ThreatSignature(
            id = 1,
            name = "EICAR Test File",
            type = "HASH",
            value = "44d88612fea8a8f36de82e1278abb02f",
            severity = "MEDIUM",
            description = "Archivo de prueba EICAR utilizado para probar antivirus."
        ),
        ThreatSignature(
            id = 2,
            name = "FakeSystemUpdate.apk",
            type = "HASH",
            value = "0000000000000000000000000000000000000000000000000000000000000001",
            severity = "CRITICAL",
            description = "Falso sistema de actualización que instala aplicaciones maliciosas."
        ),
        ThreatSignature(
            id = 3,
            name = "BankingTrojan.Generic",
            type = "HASH",
            value = "0000000000000000000000000000000000000000000000000000000000000002",
            severity = "CRITICAL",
            description = "Troyano bancario que roba credenciales de inicio de sesión."
        ),
        ThreatSignature(
            id = 4,
            name = "Spyware.ContactStealer",
            type = "HEURISTIC",
            value = "READ_CONTACTS_AND_SEND_SMS",
            severity = "HIGH",
            description = "Aplicación que lee contactos y envía SMS sin consentimiento."
        ),
        ThreatSignature(
            id = 5,
            name = "Ransomware.FileLocker",
            type = "HASH",
            value = "0000000000000000000000000000000000000000000000000000000000000003",
            severity = "CRITICAL",
            description = "Ransomware que cifra archivos del dispositivo."
        ),
        ThreatSignature(
            id = 6,
            name = "Adware.PopupFlood",
            type = "HEURISTIC",
            value = "SYSTEM_ALERT_WINDOW_AND_FULL_SCREEN_INTENTS",
            severity = "LOW",
            description = "Adware que muestra publicidad intrusiva mediante ventanas flotantes."
        )
    )
}
