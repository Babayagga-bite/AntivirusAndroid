package com.example.antivirusandroid.ui.fragment

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.provider.Settings
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.LinearLayout
import android.widget.ListView
import android.widget.TextView
import androidx.core.content.ContextCompat
import androidx.fragment.app.Fragment
import androidx.lifecycle.ViewModelProvider
import androidx.appcompat.app.AlertDialog
import com.example.antivirusandroid.R
import com.example.antivirusandroid.data.model.DetectedThreat
import com.example.antivirusandroid.ui.adapter.ThreatAdapter
import com.example.antivirusandroid.ui.viewmodel.AntivirusViewModel
import com.example.antivirusandroid.ui.viewmodel.AntivirusViewModelFactory
import com.example.antivirusandroid.ui.viewmodel.UiEvent

class ThreatsFragment : Fragment() {

    private lateinit var viewModel: AntivirusViewModel
    private lateinit var adapter: ThreatAdapter

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View {
        viewModel = ViewModelProvider(
            requireActivity(),
            AntivirusViewModelFactory(requireActivity())
        ).get(AntivirusViewModel::class.java)
        return inflater.inflate(R.layout.fragment_threats, container, false)
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)

        val txtEmpty = view.findViewById<TextView>(R.id.txt_empty_threats)
        val txtCount = view.findViewById<TextView>(R.id.txt_threats_count)
        val list = view.findViewById<ListView>(R.id.list_threats)
        adapter = ThreatAdapter(requireContext())
        list.adapter = adapter

        viewModel.selectedScanThreats.observe(viewLifecycleOwner) { threats ->
            val items = threats.orEmpty()
            txtCount.text = getString(R.string.threats_count, items.size)
            if (items.isEmpty()) {
                txtEmpty.visibility = View.VISIBLE
                list.visibility = View.GONE
            } else {
                txtEmpty.visibility = View.GONE
                list.visibility = View.VISIBLE
                adapter.submitList(items)
            }
        }

        adapter.onDeleteClick = { threat ->
            if (threat.kind == DetectedThreat.KIND_APP && threat.packageName != null) {
                // Para apps instaladas lo correcto es desinstalar, no borrar el APK
                try {
                    startActivity(
                        Intent(Intent.ACTION_DELETE, Uri.parse("package:${threat.packageName}"))
                    )
                } catch (e: Exception) {
                    // Sin gestor de paquetes disponible
                }
            } else {
                viewModel.deleteThreatFile(threat.id, threat.filePath)
            }
        }

        adapter.onIgnoreClick = { threat ->
            viewModel.onEvent(UiEvent.IgnoreThreat(threat.id))
        }

        adapter.onQuarantineClick = { threat ->
            if (threat.kind == DetectedThreat.KIND_FILE) {
                viewModel.quarantineThreat(threat.id)
            } else {
                showCleanupOptions(threat)
            }
        }

        adapter.onTrustClick = { threat ->
            threat.packageName?.let { viewModel.trustApp(it) }
        }
    }

    /**
     * Plan de reparación para una app amenazante. Sin root Android no permite
     * desinstalar ni revocar permisos de otra app silenciosamente: se ofrecen las
     * acciones del sistema que sí puede hacer el usuario.
     */
    private fun showCleanupOptions(threat: DetectedThreat) {
        val packageName = threat.packageName ?: return
        val isPegasus = threat.threatName.contains("Pegasus", ignoreCase = true) ||
            threat.details.contains("Pegasus", ignoreCase = true) ||
            threat.details.contains("Chrysaor", ignoreCase = true)
        val context = requireContext()

        val options = listOf(
            getString(R.string.clean_uninstall) to {
                try {
                    startActivity(Intent(Intent.ACTION_DELETE, Uri.parse("package:$packageName")))
                } catch (e: Exception) {
                    // Sin gestor de paquetes
                }
            },
            getString(R.string.clean_app_info) to { openAppInfo(packageName) },
            getString(R.string.clean_accessibility) to {
                openSystemSettings(Settings.ACTION_ACCESSIBILITY_SETTINGS)
            },
            getString(R.string.clean_device_admin) to {
                openSystemSettings(Settings.ACTION_SECURITY_SETTINGS)
            }
        )

        // Contenido propio: AlertDialog no muestra la lista si también hay mensaje
        val content = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(12), dp(20), dp(4))
        }
        content.addView(
            TextView(context).apply {
                text = if (isPegasus) {
                    getString(R.string.clean_pegasus_warning)
                } else {
                    getString(R.string.clean_options_message)
                }
                setTextColor(ContextCompat.getColor(context, R.color.mil_text))
                textSize = 13f
            }
        )

        val dialog = AlertDialog.Builder(context)
            .setTitle(threat.threatName)
            .setView(android.widget.ScrollView(context).apply { addView(content) })
            .setNegativeButton(android.R.string.cancel, null)
            .create()

        for ((label, action) in options) {
            content.addView(
                TextView(context).apply {
                    text = "▶ $label"
                    setPadding(0, dp(14), 0, dp(14))
                    textSize = 14f
                    isClickable = true
                    setTextColor(ContextCompat.getColor(context, R.color.mil_green))
                    setOnClickListener {
                        dialog.dismiss()
                        action()
                    }
                }
            )
        }

        dialog.show()
    }

    private fun dp(value: Int): Int = (value * resources.displayMetrics.density).toInt()

    private fun openSystemSettings(action: String) {
        try {
            startActivity(Intent(action))
        } catch (e: Exception) {
            try {
                startActivity(Intent(Settings.ACTION_SETTINGS))
            } catch (e2: Exception) {
                // Sin ajustes disponibles
            }
        }
    }

    /** Abre la ficha del sistema de la app: única "reparación" posible sin root. */
    private fun openAppInfo(packageName: String?) {
        if (packageName == null) return
        try {
            startActivity(
                Intent(
                    Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                    Uri.parse("package:$packageName")
                )
            )
        } catch (e: Exception) {
            // Sin ajustes disponibles
        }
    }

    companion object {
        fun newInstance(): ThreatsFragment = ThreatsFragment()
    }
}
