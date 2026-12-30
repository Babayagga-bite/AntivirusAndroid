package com.example.antivirusandroid.domain.scan

import android.content.Context
import android.content.Intent
import androidx.core.content.ContextCompat
import com.example.antivirusandroid.data.repository.AntivirusRepository
import com.example.antivirusandroid.domain.scanner.DetectedThreatInfo
import com.example.antivirusandroid.domain.scanner.ScanEvent
import com.example.antivirusandroid.ui.notification.ScanForegroundService
import com.example.antivirusandroid.ui.notification.ScanNotifier
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.launch

/**
 * Dueño del escaneo a nivel de aplicación: el trabajo corre en el scope del
 * proceso (no en el ViewModel), de modo que salir de la Activity o quitarla de
 * recientes no lo cancela. El servicio en primer plano mantiene vivo el proceso
 * y hospeda la notificación de progreso.
 */
class ScanController(
    private val context: Context,
    private val repository: AntivirusRepository,
    private val scope: CoroutineScope,
    private val notifier: ScanNotifier
) {

    data class ScanState(
        val isScanning: Boolean = false,
        val filesScanned: Int = 0,
        val currentFile: String = "",
        val threatsFound: Int = 0,
        val threats: List<DetectedThreatInfo> = emptyList(),
        val error: String? = null,
        val progressPercent: Int = 0,
        val etaSeconds: Int = -1
    )

    private val _state = MutableStateFlow(ScanState())
    val state: StateFlow<ScanState> = _state.asStateFlow()

    private var job: Job? = null

    fun start() {
        if (job?.isActive == true) return
        _state.value = ScanState(isScanning = true)
        startService()
        job = scope.launch {
            try {
                repository.scanDevice().collect { event -> handle(event) }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                _state.value = _state.value.copy(
                    isScanning = false,
                    error = e.message ?: "Error desconocido"
                )
                stopService()
                notifier.failed(e.message ?: "Error desconocido")
            }
        }
    }

    fun cancel() {
        job?.cancel()
        job = null
        stopService()
        notifier.cancelled()
        _state.value = _state.value.copy(isScanning = false)
    }

    private fun handle(event: ScanEvent) {
        when (event) {
            ScanEvent.Started -> {
                _state.value = _state.value.copy(isScanning = true, threatsFound = 0, progressPercent = 0)
                notifier.scanning(0, "", 0, force = true)
            }
            is ScanEvent.Progress -> {
                _state.value = _state.value.copy(
                    filesScanned = event.filesScanned,
                    currentFile = event.currentFile,
                    progressPercent = event.percent.coerceIn(0, 100),
                    etaSeconds = event.etaSeconds
                )
                notifier.scanning(
                    event.filesScanned,
                    event.currentFile,
                    _state.value.threatsFound,
                    etaSeconds = event.etaSeconds
                )
            }
            is ScanEvent.ThreatFound -> {
                val current = _state.value
                _state.value = current.copy(
                    threatsFound = current.threatsFound + 1,
                    threats = current.threats + event.threat
                )
                notifier.scanning(
                    current.filesScanned,
                    event.threat.fileName,
                    _state.value.threatsFound,
                    force = true
                )
            }
            is ScanEvent.Completed -> {
                _state.value = _state.value.copy(
                    isScanning = false,
                    filesScanned = event.result.filesScanned,
                    progressPercent = 100,
                    etaSeconds = 0
                )
                stopService()
                notifier.completed(event.result.filesScanned, event.result.threatsFound)
            }
            is ScanEvent.Error -> {
                _state.value = _state.value.copy(isScanning = false, error = event.message)
                stopService()
                notifier.failed(event.message)
            }
        }
    }

    private fun startService() {
        try {
            ContextCompat.startForegroundService(
                context,
                Intent(context, ScanForegroundService::class.java)
            )
        } catch (e: Exception) {
            // Si el sistema no permite el servicio, el escaneo continúa de todos modos
        }
    }

    private fun stopService() {
        try {
            context.stopService(Intent(context, ScanForegroundService::class.java))
        } catch (e: Exception) {
            // Servicio ya detenido
        }
    }
}
