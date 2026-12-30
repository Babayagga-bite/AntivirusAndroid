package com.example.antivirusandroid.ui.viewmodel

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.LiveData
import androidx.lifecycle.MutableLiveData
import androidx.lifecycle.asLiveData
import androidx.lifecycle.switchMap
import androidx.lifecycle.viewModelScope
import com.example.antivirusandroid.AntivirusApplication
import com.example.antivirusandroid.data.model.DetectedThreat
import com.example.antivirusandroid.data.model.ScanResult
import com.example.antivirusandroid.data.repository.AntivirusRepository
import com.example.antivirusandroid.domain.scan.ScanController
import com.example.antivirusandroid.domain.scanner.DetectedThreatInfo
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch

data class UiState(
    val isScanning: Boolean = false,
    val progressFiles: Int = 0,
    val currentFile: String = "",
    val filesScanned: Int = 0,
    val threatsFound: Int = 0,
    val threats: List<DetectedThreatInfo> = emptyList(),
    val error: String? = null,
    val scanId: Long = -1,
    val progressPercent: Int = 0,
    val etaSeconds: Int = -1
)

sealed class UiEvent {
    object StartScan : UiEvent()
    object CancelScan : UiEvent()
    data class DeleteThreat(val threatId: Long) : UiEvent()
    data class IgnoreThreat(val threatId: Long) : UiEvent()
}

class AntivirusViewModel(application: Application) : AndroidViewModel(application) {

    private val repository: AntivirusRepository = (application as AntivirusApplication).repository
    private val scanController: ScanController = (application as AntivirusApplication).scanController

    /** Refleja el estado del escaneo, que vive fuera del ViewModel (sobrevive a la Activity). */
    val uiState: LiveData<UiState> = scanController.state
        .map { state ->
            UiState(
                isScanning = state.isScanning,
                progressFiles = state.filesScanned,
                currentFile = state.currentFile,
                filesScanned = state.filesScanned,
                threatsFound = state.threatsFound,
                threats = state.threats,
                error = state.error,
                progressPercent = state.progressPercent,
                etaSeconds = state.etaSeconds
            )
        }
        .asLiveData()

    fun onEvent(event: UiEvent) = viewModelScope.launch {
        when (event) {
            UiEvent.StartScan -> scanController.start()
            UiEvent.CancelScan -> scanController.cancel()
            is UiEvent.DeleteThreat -> repository.deleteThreat(event.threatId)
            is UiEvent.IgnoreThreat -> repository.ignoreThreat(event.threatId)
        }
    }

    fun getScanResults(): LiveData<List<ScanResult>> = repository.getScanResults().asLiveData()

    fun getThreatsForScan(scanId: Long): LiveData<List<DetectedThreat>> =
        repository.getThreatsForScan(scanId).asLiveData()

    /** Amenazas del último escaneo; se actualiza al eliminar o ignorar una amenaza. */
    val lastScanThreats: LiveData<List<DetectedThreat>> =
        getScanResults().switchMap { results ->
            val lastScan = results.maxByOrNull { it.scanDate }
            if (lastScan == null) {
                MutableLiveData(emptyList())
            } else {
                getThreatsForScan(lastScan.id)
            }
        }

    private val selectedScanId = MutableLiveData<Long?>(null)

    /** Amenazas del escaneo elegido en "Escaneos recientes"; por defecto, el último. */
    val selectedScanThreats: LiveData<List<DetectedThreat>> = selectedScanId.switchMap { id ->
        if (id == null) lastScanThreats else getThreatsForScan(id)
    }

    fun selectScan(scanId: Long?) {
        selectedScanId.value = scanId
    }

    fun deleteThreatFile(threatId: Long, filePath: String) =
        viewModelScope.launch(Dispatchers.IO) {
            repository.deleteThreatFile(threatId, filePath)
        }

    fun quarantineThreat(threatId: Long) = viewModelScope.launch(Dispatchers.IO) {
        repository.quarantineThreat(threatId)
    }

    fun trustApp(packageName: String) = viewModelScope.launch(Dispatchers.IO) {
        repository.trustApp(packageName)
    }
}
