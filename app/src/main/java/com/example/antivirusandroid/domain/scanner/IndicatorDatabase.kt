package com.example.antivirusandroid.domain.scanner

/**
 * Indicadores de compromiso (IOC) públicos de spyware móvil de nivel avanzado.
 *
 * Pegasus en Android (familia que Google denominó "Chrysaor") se distribuye como
 * aplicaciones fuera de Google Play. Los indicadores incluidos aquí provienen de
 * la investigación pública de Google (abril 2017) y Lookout sobre Chrysaor.
 *
 * Esta detección se basa en IOC (nombre de paquete y hash SHA-256 del APK), no en
 * un análisis forense del dispositivo: un resultado negativo no garantiza que el
 * dispositivo esté limpio.
 */
object IndicatorDatabase {

    enum class IndicatorType { PACKAGE, SHA256 }

    data class Indicator(
        val type: IndicatorType,
        val value: String,
        val family: String,
        val severity: String
    )

    private val indicators = listOf(
        // Nombres de paquete documentados de Pegasus/Chrysaor
        Indicator(IndicatorType.PACKAGE, "com.network.android", FAMILY_PEGASUS, "CRITICAL"),
        Indicator(IndicatorType.PACKAGE, "com.binary.sms.receiver", FAMILY_PEGASUS, "CRITICAL"),
        Indicator(IndicatorType.PACKAGE, "com.android.copy", FAMILY_PEGASUS, "CRITICAL"),

        // Hashes SHA-256 de muestras de Chrysaor publicados por Google y Lookout
        Indicator(
            IndicatorType.SHA256,
            "ade8bef0ac29fa363fc9afd958af0074478aef650adeb0318517b48bd996d5d5",
            FAMILY_PEGASUS,
            "CRITICAL"
        ),
        Indicator(
            IndicatorType.SHA256,
            "3474625e63d0893fc8f83034e835472d95195254e1e4bdf99153b7c74eb44d86",
            FAMILY_PEGASUS,
            "CRITICAL"
        ),
        Indicator(
            IndicatorType.SHA256,
            "98ca5f94638768e7b58889bb5df4584bf5b6af56b188da48c10a02648791b30c",
            FAMILY_PEGASUS,
            "CRITICAL"
        ),
        Indicator(
            IndicatorType.SHA256,
            "5353212b70aa096d918e4eb6b49eb5ad8f59d9bec02d089e88802c01e707c3a1",
            FAMILY_PEGASUS,
            "CRITICAL"
        ),
        Indicator(
            IndicatorType.SHA256,
            "9fae5d148b89001555132c896879652fe1ca633d35271db34622248e048c78ae",
            FAMILY_PEGASUS,
            "CRITICAL"
        ),
        Indicator(
            IndicatorType.SHA256,
            "e384694d3d17cd88ec3a66c740c6398e07b8ee401320ca61e26bdf96c20485b4",
            FAMILY_PEGASUS,
            "CRITICAL"
        ),
        Indicator(
            IndicatorType.SHA256,
            "12e085ab85db887438655feebd249127d813e31df766f8c7b009f9519916e389",
            FAMILY_PEGASUS,
            "CRITICAL"
        ),
        Indicator(
            IndicatorType.SHA256,
            "6348104f8ef22eba5ac8ee737b192887629de987badbb1642e347d0dd01420f8",
            FAMILY_PEGASUS,
            "CRITICAL"
        )
    )

    private val byPackage = indicators
        .filter { it.type == IndicatorType.PACKAGE }
        .associateBy { it.value.lowercase() }

    private val bySha256 = indicators
        .filter { it.type == IndicatorType.SHA256 }
        .associateBy { it.value.lowercase() }

    fun matchPackage(packageName: String): Indicator? = byPackage[packageName.lowercase()]

    fun matchSha256(sha256: String): Indicator? = bySha256[sha256.lowercase()]

    fun count(): Int = indicators.size

    private const val FAMILY_PEGASUS = "Pegasus/Chrysaor (NSO)"
}
