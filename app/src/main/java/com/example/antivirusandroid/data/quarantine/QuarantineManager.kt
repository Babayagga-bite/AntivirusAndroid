package com.example.antivirusandroid.data.quarantine

import android.content.Context
import android.util.Log
import java.io.File
import java.net.URLDecoder
import java.net.URLEncoder

/**
 * Modo cuarentena: mueve archivos sospechosos a un almacenamiento privado de la
 * aplicación (no ejecutable, no accesible por otras apps), guardando un índice
 * persistente que permite restaurarlos o eliminarlos definitivamente.
 */
class QuarantineManager(context: Context) {

    data class QuarantinedItem(
        val id: Long,
        val fileName: String,
        val originalPath: String,
        val threatName: String,
        val severity: String,
        val storedName: String,
        val quarantinedAt: Long
    )

    private val directory = File(context.filesDir, "quarantine")
    private val indexFile = File(directory, "index.tsv")
    private val items = mutableListOf<QuarantinedItem>()

    init {
        directory.mkdirs()
        loadIndex()
    }

    @Synchronized
    fun list(): List<QuarantinedItem> = items.sortedByDescending { it.quarantinedAt }

    /** Mueve [originalPath] a cuarentena. Devuelve el elemento creado o null si no se pudo. */
    @Synchronized
    fun quarantine(originalPath: String, threatName: String, severity: String): QuarantinedItem? {
        val source = File(originalPath)
        if (!source.exists() || !source.isFile) return null
        directory.mkdirs()

        val id = System.currentTimeMillis()
        val storedName = "q${id}_${source.name}"
        val target = File(directory, storedName)

        val moved = try {
            if (source.renameTo(target)) {
                true
            } else {
                source.copyTo(target, overwrite = true)
                if (source.delete()) {
                    true
                } else {
                    target.delete()
                    false
                }
            }
        } catch (e: Exception) {
            Log.w(TAG, "No se pudo poner en cuarentena $originalPath", e)
            false
        }
        if (!moved) return null

        val item = QuarantinedItem(
            id = id,
            fileName = source.name,
            originalPath = source.absolutePath,
            threatName = threatName,
            severity = severity,
            storedName = storedName,
            quarantinedAt = id
        )
        items.add(item)
        persistIndex()
        return item
    }

    /** Devuelve el archivo a su ubicación original. */
    @Synchronized
    fun restore(item: QuarantinedItem): Boolean {
        val stored = File(directory, item.storedName)
        if (!stored.exists()) {
            removeFromIndex(item)
            return false
        }
        val target = File(item.originalPath)
        target.parentFile?.mkdirs()
        val restored = try {
            stored.renameTo(target) || run {
                stored.copyTo(target, overwrite = true)
                stored.delete()
            }
        } catch (e: Exception) {
            Log.w(TAG, "No se pudo restaurar ${item.fileName}", e)
            false
        }
        if (restored) removeFromIndex(item)
        return restored
    }

    /** Elimina definitivamente el archivo en cuarentena. */
    @Synchronized
    fun deletePermanently(item: QuarantinedItem): Boolean {
        val stored = File(directory, item.storedName)
        val deleted = !stored.exists() || stored.delete()
        if (deleted) removeFromIndex(item)
        return deleted
    }

    // ---------- Índice persistente ----------

    private fun removeFromIndex(item: QuarantinedItem) {
        items.removeAll { it.id == item.id }
        persistIndex()
    }

    private fun persistIndex() {
        try {
            directory.mkdirs()
            indexFile.bufferedWriter().use { writer ->
                for (item in items) {
                    writer.appendLine(
                        listOf(
                            item.id.toString(),
                            item.fileName,
                            item.originalPath,
                            item.threatName,
                            item.severity,
                            item.storedName,
                            item.quarantinedAt.toString()
                        ).joinToString("\t") { encode(it) }
                    )
                }
            }
        } catch (e: Exception) {
            Log.w(TAG, "No se pudo guardar el índice de cuarentena", e)
        }
    }

    private fun loadIndex() {
        if (!indexFile.exists()) return
        try {
            indexFile.forEachLine { line ->
                val parts = line.split('\t')
                if (parts.size == 7) {
                    items.add(
                        QuarantinedItem(
                            id = parts[0].toLong(),
                            fileName = decode(parts[1]),
                            originalPath = decode(parts[2]),
                            threatName = decode(parts[3]),
                            severity = decode(parts[4]),
                            storedName = decode(parts[5]),
                            quarantinedAt = parts[6].toLong()
                        )
                    )
                }
            }
        } catch (e: Exception) {
            Log.w(TAG, "No se pudo leer el índice de cuarentena", e)
        }
    }

    private fun encode(value: String): String = URLEncoder.encode(value, "UTF-8")

    private fun decode(value: String): String = URLDecoder.decode(value, "UTF-8")

    private companion object {
        const val TAG = "QuarantineManager"
    }
}
