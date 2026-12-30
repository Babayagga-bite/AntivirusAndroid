package com.example.antivirusandroid.domain.scanner

/**
 * Eventos emitidos durante un escaneo para actualizar la UI en tiempo real.
 */
sealed class ScanEvent {
    object Started : ScanEvent()
    data class Progress(
        val filesScanned: Int,
        val currentFile: String,
        val percent: Int = -1,
        val etaSeconds: Int = -1
    ) : ScanEvent()
    data class ThreatFound(val threat: DetectedThreatInfo) : ScanEvent()
    data class Completed(val result: ScanResultSummary) : ScanEvent()
    data class Error(val message: String) : ScanEvent()
}

data class DetectedThreatInfo(
    val filePath: String,
    val fileName: String,
    val threatName: String,
    val severity: String,
    val sha256: String = "",
    val details: String = ""
)

data class ScanResultSummary(
    val filesScanned: Int,
    val threatsFound: Int
)
