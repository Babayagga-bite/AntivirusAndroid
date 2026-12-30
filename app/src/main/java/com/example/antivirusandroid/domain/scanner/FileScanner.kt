package com.example.antivirusandroid.domain.scanner

import com.example.antivirusandroid.data.model.ThreatSignature
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.FlowCollector
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.withContext
import java.io.File
import java.security.MessageDigest

/**
 * Escanea archivos del sistema de archivos comparándolos contra una base de firmas.
 *
 * Las firmas se indexan por tipo de hash (O(1) por archivo) para que una base
 * grande, como la de ClamAV, siga siendo viable en un móvil.
 */
class FileScanner {

    private class SignatureIndex(signatures: List<ThreatSignature>) {
        val md5 = mutableMapOf<String, ThreatSignature>()
        val sha1 = mutableMapOf<String, ThreatSignature>()
        val sha256 = mutableMapOf<String, ThreatSignature>()
        val hex = mutableListOf<ThreatSignature>()

        init {
            for (sig in signatures) {
                val value = sig.value.lowercase()
                when (sig.type.uppercase()) {
                    "HASH", "SHA256" -> sha256[value] = sig
                    "MD5" -> md5[value] = sig
                    "SHA1" -> sha1[value] = sig
                    "HEX" -> if (hex.size < MAX_HEX_PATTERNS) hex.add(sig)
                }
            }
        }
    }

    private suspend fun hash(file: File, algorithm: String): String? = withContext(Dispatchers.IO) {
        try {
            val digest = MessageDigest.getInstance(algorithm)
            file.inputStream().use { input ->
                val buffer = ByteArray(8192)
                var read = input.read(buffer)
                while (read != -1) {
                    digest.update(buffer, 0, read)
                    read = input.read(buffer)
                }
            }
            digest.digest().joinToString("") { "%02x".format(it) }
        } catch (e: Exception) {
            null
        }
    }

    private suspend fun matchSignature(
        file: File,
        index: SignatureIndex
    ): DetectedThreatInfo? {
        val size = file.length()
        if (size > MAX_SCAN_BYTES) return null
        // Los archivos grandes no ejecutables (vídeos, fotos…) se omiten para no
        // hashear gigabytes en cada escaneo del almacenamiento completo.
        val extension = file.extension.lowercase()
        if (size > MAX_HASH_BYTES && extension !in EXECUTABLE_EXTENSIONS) return null
        if (extension in MEDIA_EXTENSIONS && size > MAX_MEDIA_HASH_BYTES) return null

        val hashes = mutableMapOf<String, String?>()

        suspend fun digestFor(algorithm: String): String? {
            if (!hashes.containsKey(algorithm)) {
                hashes[algorithm] = hash(file, algorithm)
            }
            return hashes[algorithm]
        }

        var matched: ThreatSignature? = null
        if (index.sha256.isNotEmpty()) {
            digestFor("SHA-256")?.let { matched = index.sha256[it] }
        }
        if (matched == null && index.md5.isNotEmpty()) {
            digestFor("MD5")?.let { matched = index.md5[it] }
        }
        if (matched == null && index.sha1.isNotEmpty()) {
            digestFor("SHA-1")?.let { matched = index.sha1[it] }
        }
        if (matched == null) {
            for (sig in index.hex) {
                if (hexMatches(file, sig.value)) {
                    matched = sig
                    break
                }
            }
        }

        val signature = matched
        if (signature != null) {
            val hash = digestFor("SHA-256") ?: ""
            return DetectedThreatInfo(
                filePath = file.absolutePath,
                fileName = file.name,
                threatName = signature.name,
                severity = signature.severity,
                sha256 = hash,
                details = buildString {
                    appendLine("Firma: ${signature.name} [${signature.type}] · origen: ${signature.source}")
                    appendLine("Valor de la firma: ${signature.value}")
                    if (hash.isNotEmpty()) appendLine("SHA-256 del archivo: $hash")
                    appendLine("Tamaño: ${file.length()} bytes")
                    append("Por qué es amenaza: el archivo coincide con una firma de malware conocida.")
                }
            )
        }

        // Heurística simple: archivos ejecutables/APKs desconocidos en ubicaciones sospechosas
        val name = file.name.lowercase()
        if (name.endsWith(".apk") || name.endsWith(".dex")) {
            val suspiciousPath = file.absolutePath.lowercase()
            if (suspiciousPath.contains("download") || suspiciousPath.contains(".tmp")) {
                val hash = digestFor("SHA-256") ?: ""
                return DetectedThreatInfo(
                    filePath = file.absolutePath,
                    fileName = file.name,
                    threatName = "SuspiciousApk",
                    severity = "MEDIUM",
                    sha256 = hash,
                    details = buildString {
                        appendLine("Heurística: APK/DEX en una ubicación de descarga (${file.absolutePath})")
                        if (hash.isNotEmpty()) appendLine("SHA-256 del archivo: $hash")
                        appendLine("Tamaño: ${file.length()} bytes")
                        append("Por qué es amenaza: un APK fuera de una tienda oficial puede instalar código malicioso; no coincide con firmas conocidas.")
                    }
                )
            }
        }

        return null
    }

    fun scanDirectory(
        directory: File,
        signatures: List<ThreatSignature>,
        startCount: Int = 0
    ): Flow<ScanEvent> = flow {
        if (!directory.exists() || !directory.isDirectory) return@flow
        val index = SignatureIndex(signatures)
        val scannedFiles = intArrayOf(startCount)
        scanRecursive(directory, index, scannedFiles, 0)
    }.flowOn(Dispatchers.IO)

    /** Cuenta los archivos que visitará [scanDirectory], para medir el progreso. */
    fun countFiles(directory: File): Int {
        if (!directory.exists() || !directory.isDirectory) return 0
        return countFiles(directory, 0)
    }

    private fun countFiles(directory: File, depth: Int): Int {
        if (depth > MAX_DEPTH) return 0
        val files = try {
            directory.listFiles()
        } catch (e: Exception) {
            null
        } ?: return 0
        var count = 0
        for (file in files) {
            count += if (file.isDirectory) countFiles(file, depth + 1) else 1
        }
        return count
    }

    private suspend fun FlowCollector<ScanEvent>.scanRecursive(
        directory: File,
        index: SignatureIndex,
        scannedFiles: IntArray,
        depth: Int
    ) {
        if (depth > MAX_DEPTH) return
        val files = try {
            directory.listFiles()
        } catch (e: Exception) {
            null
        } ?: return

        for (file in files) {
            if (file.isDirectory) {
                scanRecursive(file, index, scannedFiles, depth + 1)
            } else {
                scannedFiles[0]++
                emit(ScanEvent.Progress(scannedFiles[0], file.name))
                val threat = matchSignature(file, index)
                if (threat != null) {
                    emit(ScanEvent.ThreatFound(threat))
                }
            }
        }
    }

    // ---------- Coincidencia de patrones hexadecimales (firmas .ndb de ClamAV) ----------

    private sealed interface HexToken {
        data class Fixed(val value: Int) : HexToken
        object AnyByte : HexToken
        /** `min`..`max` bytes cualesquiera; `max` negativo significa sin límite (`*`). */
        data class AnyRun(val min: Int, val max: Int) : HexToken
    }

    private fun parseHexPattern(pattern: String): List<HexToken>? {
        val tokens = mutableListOf<HexToken>()
        var i = 0
        while (i < pattern.length) {
            when {
                pattern.startsWith("??", i) -> {
                    tokens += HexToken.AnyByte
                    i += 2
                }
                pattern[i] == '*' -> {
                    tokens += HexToken.AnyRun(0, -1)
                    i++
                }
                pattern[i] == '{' -> {
                    val end = pattern.indexOf('}', i)
                    if (end < 0) return null
                    val parts = pattern.substring(i + 1, end).split('-')
                    val min = parts.getOrNull(0)?.toIntOrNull() ?: return null
                    val max = if (parts.size > 1) parts[1].toIntOrNull() ?: -1 else min
                    tokens += HexToken.AnyRun(min, max)
                    i = end + 1
                }
                // Alternativas y negaciones de ClamAV no soportadas
                pattern[i] == '(' || pattern[i] == '!' -> return null
                i + 1 < pattern.length &&
                    isHexDigit(pattern[i]) && isHexDigit(pattern[i + 1]) -> {
                    tokens += HexToken.Fixed(pattern.substring(i, i + 2).toInt(16))
                    i += 2
                }
                else -> return null
            }
        }
        return tokens
    }

    private fun isHexDigit(c: Char): Boolean =
        c in '0'..'9' || c in 'a'..'f' || c in 'A'..'F'

    private fun hexMatches(file: File, pattern: String): Boolean {
        val tokens = parseHexPattern(pattern) ?: return false
        if (tokens.isEmpty()) return false
        val data = try {
            if (file.length() > MAX_HEX_SCAN_BYTES) return false
            file.readBytes()
        } catch (e: Exception) {
            return false
        }
        if (data.isEmpty()) return false

        val failed = HashSet<Long>()

        fun match(ti: Int, di: Int): Boolean {
            if (ti == tokens.size) return true
            val key = (ti.toLong() shl 32) or di.toLong()
            if (key in failed) return false

            val result = when (val token = tokens[ti]) {
                is HexToken.Fixed ->
                    di < data.size && (data[di].toInt() and 0xFF) == token.value && match(ti + 1, di + 1)
                HexToken.AnyByte ->
                    di < data.size && match(ti + 1, di + 1)
                is HexToken.AnyRun -> {
                    val max = if (token.max < 0) data.size - di else minOf(token.max, data.size - di)
                    var length = token.min
                    var found = false
                    while (!found && length <= max) {
                        found = match(ti + 1, di + length)
                        length++
                    }
                    found
                }
            }
            if (!result) failed.add(key)
            return result
        }

        // Si el patrón empieza con un byte fijo, solo probamos esas posiciones
        val firstFixed = (tokens.first() as? HexToken.Fixed)?.value
        if (firstFixed != null) {
            for (start in data.indices) {
                if ((data[start].toInt() and 0xFF) == firstFixed && match(0, start)) return true
            }
            return false
        }
        for (start in data.indices) {
            if (match(0, start)) return true
        }
        return false
    }

    private companion object {
        const val MAX_HEX_SCAN_BYTES = 16L * 1024 * 1024
        const val MAX_SCAN_BYTES = 128L * 1024 * 1024
        const val MAX_HASH_BYTES = 8L * 1024 * 1024
        const val MAX_MEDIA_HASH_BYTES = 512L * 1024
        const val MAX_DEPTH = 40
        const val MAX_HEX_PATTERNS = 300

        /** Multimedia: se recorre y cuenta, pero no se hashea si es grande. */
        val MEDIA_EXTENSIONS = setOf(
            "jpg", "jpeg", "png", "gif", "webp", "bmp", "heic", "avif",
            "mp4", "mkv", "avi", "mov", "webm", "3gp",
            "mp3", "m4a", "opus", "ogg", "wav", "flac", "aac"
        )

        val EXECUTABLE_EXTENSIONS = setOf(
            "apk", "dex", "jar", "zip", "pdf", "so", "bin", "elf", "exe", "dll",
            "sh", "py", "js", "xml", "doc", "docx", "xls", "xlsx", "ppt", "pptx"
        )
    }
}
