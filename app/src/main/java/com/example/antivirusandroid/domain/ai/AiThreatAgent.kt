package com.example.antivirusandroid.domain.ai

import kotlin.math.exp

/**
 * Agente de IA para puntuar el riesgo de una aplicación instalada.
 *
 * Arquitectura: red neuronal feed-forward
 *   16 entradas -> 8 neuronas (ReLU) -> 6 neuronas (ReLU) -> 1 salida (sigmoide)
 *
 * Las entradas son hechos observables de la app (permisos, accesibilidad,
 * instalador, coincidencia con IOC/firmas y el informe de ingeniería inversa
 * del APK). Las neuronas ocultas representan conceptos de seguridad
 * (exfiltración, vigilancia, persistencia, malware conocido, sigilo, fraude,
 * privacidad, robo de datos) y la salida es la probabilidad de comportamiento
 * malicioso.
 *
 * IMPORTANTE: los pesos están inicializados a mano con criterios de seguridad y
 * NO han sido entrenados con un corpus real de malware. La arquitectura está
 * preparada para sustituirlos por pesos entrenados sin cambiar la interfaz.
 */
class AiThreatAgent {

    data class Features(
        val sms: Boolean = false,
        val contacts: Boolean = false,
        val callLog: Boolean = false,
        val microphone: Boolean = false,
        val camera: Boolean = false,
        val location: Boolean = false,
        val overlay: Boolean = false,
        val installPackages: Boolean = false,
        val accessibility: Boolean = false,
        val sideloaded: Boolean = false,
        val iocMatch: Boolean = false,
        val hashMatch: Boolean = false,
        val surveillanceApi: Boolean = false,
        val exfiltrationApi: Boolean = false,
        val dynamicCode: Boolean = false,
        val nativeLibs: Boolean = false
    ) {
        fun toVector(): FloatArray = floatArrayOf(
            f(sms), f(contacts), f(callLog), f(microphone), f(camera), f(location),
            f(overlay), f(installPackages), f(accessibility), f(sideloaded),
            f(iocMatch), f(hashMatch), f(surveillanceApi), f(exfiltrationApi),
            f(dynamicCode), f(nativeLibs)
        )

        private fun f(value: Boolean) = if (value) 1f else 0f
    }

    data class Verdict(
        val riskScore: Float,
        val level: String,
        val factors: List<String>
    )

    fun analyze(features: Features): Verdict {
        val x = features.toVector()

        val h1 = relu(matVec(W1, x, B1))
        val h2 = relu(matVec(W2, h1, B2))
        val logit = dot(W3, h2) + B3
        val score = sigmoid(logit)

        val factors = CONCEPT_LABELS
            .mapIndexedNotNull { index, label -> if (h2[index] > 0.5f) label else null }

        return Verdict(
            riskScore = score,
            level = when {
                score >= 0.85f -> "CRITICAL"
                score >= 0.70f -> "HIGH"
                score >= 0.50f -> "MEDIUM"
                else -> "LOW"
            },
            factors = factors
        )
    }

    // ---------- Matemáticas de la red ----------

    private fun matVec(weights: Array<FloatArray>, input: FloatArray, bias: FloatArray): FloatArray {
        val out = FloatArray(weights.size)
        for (i in weights.indices) {
            var sum = bias[i]
            val row = weights[i]
            for (j in input.indices) sum += row[j] * input[j]
            out[i] = sum
        }
        return out
    }

    private fun relu(values: FloatArray): FloatArray {
        for (i in values.indices) if (values[i] < 0f) values[i] = 0f
        return values
    }

    private fun dot(a: FloatArray, b: FloatArray): Float {
        var sum = 0f
        for (i in a.indices) sum += a[i] * b[i]
        return sum
    }

    private fun sigmoid(value: Float): Float = (1.0 / (1.0 + exp(-value.toDouble()))).toFloat()

    private companion object {
        // Orden de entrada (16):
        // sms, contacts, callLog, microphone, camera, location,
        // overlay, installPackages, accessibility, sideloaded, iocMatch, hashMatch,
        // surveillanceApi, exfiltrationApi, dynamicCode, nativeLibs

        // Capa 1: 8 conceptos de seguridad
        val W1 = arrayOf(
            floatArrayOf(1.4f, 1.2f, 1.0f, 0f, 0f, 0.4f, 0f, 0f, 0f, 0f, 0f, 0f, 0f, 0.8f, 0.4f, 0f), // exfiltración
            floatArrayOf(0f, 0f, 0f, 1.3f, 1.0f, 0.8f, 0f, 0f, 0.6f, 0f, 0f, 0f, 1.0f, 0f, 0f, 0f), // vigilancia
            floatArrayOf(0f, 0f, 0f, 0f, 0f, 0f, 0.8f, 1.1f, 1.2f, 0f, 0f, 0f, 0f, 0f, 0.4f, 0.2f), // persistencia
            floatArrayOf(0f, 0f, 0f, 0f, 0f, 0f, 0f, 0f, 0f, 0f, 2.5f, 2.5f, 0f, 0f, 0f, 0f), // malware conocido
            floatArrayOf(0f, 0f, 0f, 0f, 0f, 0f, 0.5f, 0f, 0.5f, 1.0f, 0f, 0f, 0f, 0f, 0.6f, 0.3f), // sigilo
            floatArrayOf(1.0f, 0f, 0f, 0f, 0f, 0f, 0.6f, 0.5f, 0f, 0f, 0f, 0f, 0f, 0.3f, 0f, 0f), // fraude
            floatArrayOf(0f, 0.8f, 0f, 0.6f, 0.6f, 0.6f, 0f, 0f, 0f, 0f, 0f, 0f, 0.5f, 0f, 0f, 0f), // privacidad
            floatArrayOf(0.8f, 0.8f, 0.8f, 0f, 0f, 0f, 0f, 0f, 0f, 0f, 0f, 0f, 0f, 0.5f, 0.4f, 0f) // robo de datos
        )
        val B1 = floatArrayOf(-0.6f, -0.7f, -0.7f, -0.8f, -0.5f, -0.4f, -0.5f, -0.5f)

        // Capa 2: combinación de conceptos
        val W2 = arrayOf(
            floatArrayOf(1.0f, 1.0f, 0.2f, 0.2f, 0.5f, 0f, 0.3f, 0.3f),
            floatArrayOf(0f, 0f, 0f, 1.8f, 0.3f, 0f, 0f, 0f),
            floatArrayOf(0f, 0f, 1.2f, 0.2f, 1.0f, 0.3f, 0f, 0f),
            floatArrayOf(0.5f, 0f, 0.2f, 0f, 0.2f, 1.0f, 0.2f, 0.5f),
            floatArrayOf(0.2f, 0.5f, 0f, 0f, 0f, 0f, 0.8f, 0.2f),
            floatArrayOf(0.8f, 0f, 0.2f, 0f, 0.2f, 0f, 0.2f, 1.0f)
        )
        val B2 = floatArrayOf(-0.5f, -0.4f, -0.4f, -0.3f, -0.3f, -0.3f)

        // Capa de salida
        val W3 = floatArrayOf(0.9f, 2.6f, 1.0f, 0.6f, 0.3f, 0.8f)
        val B3 = -2.2f

        val CONCEPT_LABELS = listOf(
            "vigilancia activa",
            "malware conocido",
            "acceso persistente",
            "riesgo de fraude",
            "riesgo de privacidad",
            "exfiltración de datos"
        )
    }
}
