package com.example.antivirusandroid.data.model

data class ThreatSignature(
    val id: Int = 0,
    val name: String,
    val type: String, // "MD5", "SHA1", "SHA256" (o "HASH"), "HEX" o "HEURISTIC"
    val value: String,
    val severity: String,
    val description: String,
    val source: String = SOURCE_REPOSITORY
) {
    companion object {
        const val SOURCE_REPOSITORY = "REPOSITORIO"
        const val SOURCE_CLAMAV = "CLAMAV"
    }
}
