package com.example.antivirusandroid.data.model

data class DetectedThreat(
    val id: Long = -1,
    val scanResultId: Long = -1,
    val filePath: String,
    val fileName: String,
    val threatName: String,
    val severity: String,
    val sha256: String = "",
    val actionTaken: String = "NONE", // NONE, DELETED, DELETE_FAILED, IGNORED, QUARANTINED
    val detectedAt: Long = System.currentTimeMillis(),
    val kind: String = KIND_FILE,
    /** Paquete Android cuando la amenaza es una aplicación instalada. */
    val packageName: String? = null,
    /** Explicación técnica: qué se detectó y por qué es una amenaza. */
    val details: String = "",
    /** Motivo del resultado de la última acción (p. ej. por qué no se pudo borrar). */
    val actionDetail: String? = null
) {
    companion object {
        /** Amenaza encontrada al escanear archivos. */
        const val KIND_FILE = "FILE"

        /** Amenaza encontrada al analizar una aplicación instalada. */
        const val KIND_APP = "APP"
    }
}
