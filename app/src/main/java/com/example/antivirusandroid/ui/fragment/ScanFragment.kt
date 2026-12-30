package com.example.antivirusandroid.ui.fragment

import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.ProgressBar
import android.widget.TextView
import androidx.fragment.app.Fragment
import androidx.lifecycle.ViewModelProvider
import com.example.antivirusandroid.MainActivity
import com.example.antivirusandroid.R
import com.example.antivirusandroid.ui.viewmodel.AntivirusViewModel
import com.example.antivirusandroid.ui.viewmodel.AntivirusViewModelFactory
import com.example.antivirusandroid.ui.viewmodel.UiEvent

class ScanFragment : Fragment() {

    private lateinit var viewModel: AntivirusViewModel

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View {
        viewModel = ViewModelProvider(
            requireActivity(),
            AntivirusViewModelFactory(requireActivity())
        ).get(AntivirusViewModel::class.java)
        return inflater.inflate(R.layout.fragment_scan, container, false)
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)

        val txtStatus = view.findViewById<TextView>(R.id.txt_scan_status)
        val txtFiles = view.findViewById<TextView>(R.id.txt_scan_files)
        val txtThreats = view.findViewById<TextView>(R.id.txt_scan_threats)
        val txtCurrent = view.findViewById<TextView>(R.id.txt_current_file)
        val txtError = view.findViewById<TextView>(R.id.txt_scan_error)
        val progress = view.findViewById<ProgressBar>(R.id.progress_scan)
        val txtEta = view.findViewById<TextView>(R.id.txt_scan_eta)
        val btnAction = view.findViewById<Button>(R.id.btn_scan_action)

        viewModel.uiState.observe(viewLifecycleOwner) { state ->
            txtStatus.text = if (state.isScanning) getString(R.string.scan_scanning) else getString(R.string.scan_completed)
            txtFiles.text = state.filesScanned.toString()
            txtThreats.text = state.threatsFound.toString()
            txtCurrent.text = state.currentFile
            progress.progress = state.progressPercent.coerceIn(0, 100)
            txtEta.text = when {
                !state.isScanning -> ""
                state.etaSeconds < 0 -> getString(R.string.scan_eta_calculating)
                else -> getString(R.string.scan_eta, formatEta(state.etaSeconds))
            }
            txtError.text = state.error ?: ""
            txtError.visibility = if (state.error != null) android.view.View.VISIBLE else android.view.View.GONE
            btnAction.text = if (state.isScanning) getString(R.string.cancel) else getString(R.string.start_scan)
        }

        btnAction.setOnClickListener {
            val current = viewModel.uiState.value
            if (current != null && current.isScanning) {
                viewModel.onEvent(UiEvent.CancelScan)
            } else {
                val activity = requireActivity() as MainActivity
                if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.R && !activity.isStorageManagerEnabled()) {
                    activity.showManageStorageSettings()
                }
                viewModel.onEvent(UiEvent.StartScan)
            }
        }
    }

    companion object {
        fun newInstance(): ScanFragment = ScanFragment()
    }

    private fun formatEta(seconds: Int): String = when {
        seconds < 60 -> "${seconds}s"
        seconds < 3600 -> "${seconds / 60}m ${seconds % 60}s"
        else -> "${seconds / 3600}h ${(seconds % 3600) / 60}m"
    }
}
