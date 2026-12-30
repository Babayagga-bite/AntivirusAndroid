package com.example.antivirusandroid.data.signature

import android.content.Context
import android.util.Log
import com.example.antivirusandroid.data.model.ThreatSignature
import java.io.InputStream
import java.util.zip.GZIPInputStream

/**
 * Carga firmas en formato ClamAV desde `assets/clamav` para combinarlas con
 * las firmas del repositorio.
 *
 * Formatos soportados:
 *  - `.hdb` / `.mdb`: hashes MD5 (`hash:tamaño:nombre`)
 *  - `.hsb`: hashes SHA1
 *  - `.sfp`: hashes SHA256
 *  - `.ndb`: firmas extendidas con patrón hexadecimal (`nombre:target:offset:hex`)
 *  - `.cvd` / `.cld`: contenedores oficiales de ClamAV (cabecera + tar.gz)
 */
object ClamAvSignatureLoader {

    private const val TAG = "ClamAvSignatures"
    private const val ASSET_DIR = "clamav"
    private const val MAX_SIGNATURES = 50_000
    private const val MAX_TAR_ENTRY_BYTES = 64L * 1024 * 1024

    fun load(context: Context): List<ThreatSignature> {
        val result = mutableListOf<ThreatSignature>()
        val names = try {
            context.assets.list(ASSET_DIR)
        } catch (e: Exception) {
            Log.w(TAG, "No se pudo listar $ASSET_DIR", e)
            null
        } ?: return result

        for (assetName in names.sorted()) {
            if (result.size >= MAX_SIGNATURES) break
            try {
                context.assets.open("$ASSET_DIR/$assetName").use { input ->
                    if (assetName.endsWith(".cvd") || assetName.endsWith(".cld")) {
                        result += extractCvd(input, MAX_SIGNATURES - result.size)
                    } else {
                        result += parseFile(assetName, input.readBytes(), MAX_SIGNATURES - result.size)
                    }
                }
            } catch (e: Exception) {
                Log.w(TAG, "No se pudo leer $assetName", e)
            }
        }
        return result
    }

    // ---------- Parseo de ficheros de firmas ----------

    private fun parseFile(name: String, content: ByteArray, limit: Int): List<ThreatSignature> {
        val ext = name.substringAfterLast('.', "").lowercase()
        if (ext !in setOf("hdb", "mdb", "hsb", "sfp", "ndb")) return emptyList()

        val out = mutableListOf<ThreatSignature>()
        content.inputStream().bufferedReader().useLines { lines ->
            for (line in lines) {
                if (out.size >= limit) break
                val trimmed = line.trim()
                if (trimmed.isEmpty() || trimmed.startsWith("#")) continue
                val signature = when (ext) {
                    "hdb", "mdb" -> parseHashLine(trimmed, "MD5", ext)
                    "hsb" -> parseHashLine(trimmed, "SHA1", ext)
                    "sfp" -> parseHashLine(trimmed, "SHA256", ext)
                    "ndb" -> parseNdbLine(trimmed)
                    else -> null
                }
                if (signature != null) out += signature
            }
        }
        return out
    }

    private fun parseHashLine(line: String, type: String, ext: String): ThreatSignature? {
        val parts = line.split(':', limit = 3)
        if (parts.size < 3) return null
        val hash = parts[0].trim()
        val name = parts[2].trim().ifEmpty { "ClamAV.$type" }
        if (hash.isEmpty() || hash.any { it !in "0123456789abcdefABCDEF" }) return null
        return ThreatSignature(
            name = name,
            type = type,
            value = hash.lowercase(),
            severity = severityFor(name),
            description = "Firma ClamAV (.$ext)",
            source = ThreatSignature.SOURCE_CLAMAV
        )
    }

    private fun parseNdbLine(line: String): ThreatSignature? {
        val parts = line.split(':')
        if (parts.size < 4) return null
        val name = parts[0].trim()
        val hex = parts[3].trim()
        if (name.isEmpty() || hex.isEmpty()) return null
        return ThreatSignature(
            name = name,
            type = "HEX",
            value = hex,
            severity = severityFor(name),
            description = "Firma ClamAV (.ndb)",
            source = ThreatSignature.SOURCE_CLAMAV
        )
    }

    private fun severityFor(name: String): String {
        val n = name.lowercase()
        return when {
            n.contains("ransom") || n.contains("banker") || n.contains("stealer") -> "CRITICAL"
            n.contains("trojan") || n.contains("backdoor") || n.contains("rootkit") -> "HIGH"
            n.contains("adware") || n.contains("pua") || n.contains("toolbar") -> "LOW"
            else -> "MEDIUM"
        }
    }

    // ---------- Contenedores .cvd / .cld ----------

    private fun extractCvd(input: InputStream, limit: Int): List<ThreatSignature> {
        val out = mutableListOf<ThreatSignature>()
        val header = ByteArray(512)
        if (!readFully(input, header)) return out

        GZIPInputStream(input).use { gz ->
            readTar(gz) { name, content ->
                if (out.size < limit) {
                    out += parseFile(name, content, limit - out.size)
                }
            }
        }
        return out
    }

    private fun readTar(stream: InputStream, onEntry: (String, ByteArray) -> Unit) {
        val header = ByteArray(512)
        while (readFully(stream, header)) {
            val name = String(header, 0, 100, Charsets.ISO_8859_1).trimEnd('\u0000')
            if (name.isEmpty()) break

            val sizeField = String(header, 124, 12, Charsets.ISO_8859_1).trim('\u0000', ' ')
            val size = if (sizeField.isEmpty()) 0L else sizeField.toLongOrNull(8) ?: 0L
            val typeFlag = header[156].toInt().toChar()
            val isFile = typeFlag == '0' || header[156].toInt() == 0

            if (isFile && size >= 1 && size <= MAX_TAR_ENTRY_BYTES) {
                val data = ByteArray(size.toInt())
                if (!readFully(stream, data)) break
                onEntry(name.substringAfterLast('/'), data)
            } else {
                skipFully(stream, size)
            }
            skipFully(stream, (512 - size % 512) % 512)
        }
    }

    private fun readFully(stream: InputStream, buffer: ByteArray): Boolean {
        var read = 0
        while (read < buffer.size) {
            val r = stream.read(buffer, read, buffer.size - read)
            if (r < 0) return false
            read += r
        }
        return true
    }

    private fun skipFully(stream: InputStream, count: Long) {
        var remaining = count
        while (remaining > 0) {
            val skipped = stream.skip(remaining)
            if (skipped <= 0) {
                if (stream.read() < 0) return
                remaining--
            } else {
                remaining -= skipped
            }
        }
    }
}
