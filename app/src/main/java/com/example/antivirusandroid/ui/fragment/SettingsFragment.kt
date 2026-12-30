package com.example.antivirusandroid.ui.fragment

import android.content.Intent
import android.content.res.ColorStateList
import android.net.Uri
import android.os.Bundle
import android.os.PowerManager
import android.provider.Settings
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.widget.SwitchCompat
import androidx.core.content.ContextCompat
import androidx.fragment.app.Fragment
import com.example.antivirusandroid.MainActivity
import com.example.antivirusandroid.R
import com.example.antivirusandroid.data.model.ThreatSignature
import com.example.antivirusandroid.data.quarantine.QuarantineManager
import com.example.antivirusandroid.domain.security.SecurityConfigAdvisor

class SettingsFragment : Fragment() {

    private lateinit var rootView: View

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View {
        return inflater.inflate(R.layout.fragment_settings, container, false)
    }

    override fun onResume() {
        super.onResume()
        // Al volver de los ajustes del sistema se recalcula el estado real
        if (::rootView.isInitialized) {
            renderSecurityChecks()
        }
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        rootView = view

        val activity = requireActivity() as MainActivity

        val btnUpdate = view.findViewById<Button>(R.id.btn_update_signatures)
        val btnGrant = view.findViewById<Button>(R.id.btn_grant_permission)
        val btnQuarantine = view.findViewById<Button>(R.id.btn_quarantine)
        val btnBattery = view.findViewById<Button>(R.id.btn_battery_exemption)
        val switchScheduled = view.findViewById<SwitchCompat>(R.id.switch_scheduled_scan)

        btnUpdate.setOnClickListener {
            showSignatures()
        }

        btnQuarantine.setOnClickListener {
            showQuarantine()
        }

        btnGrant.setOnClickListener {
            activity.showManageStorageSettings()
        }

        btnBattery.setOnClickListener {
            requestBatteryExemption()
        }

        switchScheduled.isChecked = true

        renderSecurityChecks()
    }

    /** Pinta la lista de reconfiguración de seguridad con el estado actual. */
    private fun renderSecurityChecks() {
        val container = rootView.findViewById<LinearLayout>(R.id.security_checks_container)
        val summary = rootView.findViewById<TextView>(R.id.security_summary)
        val checks = SecurityConfigAdvisor(requireContext()).checks()
        val applied = checks.count { it.status == SecurityConfigAdvisor.Status.OK }

        summary.text = getString(R.string.security_summary, applied, checks.size)
        container.removeAllViews()

        for (check in checks) {
            val row = layoutInflater.inflate(R.layout.item_security_check, container, false)
            row.findViewById<TextView>(R.id.check_title).text = check.title
            row.findViewById<TextView>(R.id.check_desc).text = check.description

            val color = ContextCompat.getColor(
                requireContext(),
                when (check.status) {
                    SecurityConfigAdvisor.Status.OK -> R.color.mil_green
                    SecurityConfigAdvisor.Status.RECOMMENDED -> R.color.mil_amber
                    SecurityConfigAdvisor.Status.RISK -> R.color.mil_red
                }
            )
            row.findViewById<View>(R.id.check_stripe).setBackgroundColor(color)

            val badge = row.findViewById<TextView>(R.id.check_status)
            badge.text = when (check.status) {
                SecurityConfigAdvisor.Status.OK -> "OK"
                SecurityConfigAdvisor.Status.RECOMMENDED -> "RECOMENDADO"
                SecurityConfigAdvisor.Status.RISK -> "RIESGO"
            }
            badge.backgroundTintList = ColorStateList.valueOf(color)

            val actionButton = row.findViewById<Button>(R.id.check_action)
            val action = check.action
            if (action == null) {
                actionButton.visibility = View.GONE
            } else {
                actionButton.setOnClickListener { performSecurityAction(action) }
            }

            container.addView(row)
        }
    }

    private fun performSecurityAction(action: SecurityConfigAdvisor.Action) {
        when (action) {
            SecurityConfigAdvisor.Action.STORAGE ->
                (requireActivity() as MainActivity).showManageStorageSettings()

            SecurityConfigAdvisor.Action.BATTERY -> requestBatteryExemption()

            SecurityConfigAdvisor.Action.NOTIFICATIONS -> {
                try {
                    if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.O) {
                        startActivity(
                            Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                                .putExtra(Settings.EXTRA_APP_PACKAGE, requireContext().packageName)
                        )
                    } else {
                        openSystemSettings(Settings.ACTION_SETTINGS)
                    }
                } catch (e: Exception) {
                    openSystemSettings(Settings.ACTION_SETTINGS)
                }
            }

            SecurityConfigAdvisor.Action.ACCESSIBILITY ->
                openSystemSettings(Settings.ACTION_ACCESSIBILITY_SETTINGS)

            SecurityConfigAdvisor.Action.DEVICE_ADMIN,
            SecurityConfigAdvisor.Action.SCREEN_LOCK ->
                openSystemSettings(Settings.ACTION_SECURITY_SETTINGS)

            SecurityConfigAdvisor.Action.ADB ->
                openSystemSettings(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS)

            SecurityConfigAdvisor.Action.SYSTEM_UPDATE ->
                openSystemSettings(Settings.ACTION_DEVICE_INFO_SETTINGS)
        }
    }

    /** Pide al sistema que no optimice la batería de esta app mientras escanea. */
    private fun requestBatteryExemption() {
        val context = requireContext()
        // Antes de Android 6 no hay optimización de batería que desactivar
        if (android.os.Build.VERSION.SDK_INT < android.os.Build.VERSION_CODES.M) {
            Toast.makeText(context, R.string.battery_exemption_granted, Toast.LENGTH_SHORT).show()
            return
        }
        val powerManager = context.getSystemService(PowerManager::class.java)
        if (powerManager?.isIgnoringBatteryOptimizations(context.packageName) == true) {
            Toast.makeText(context, R.string.battery_exemption_granted, Toast.LENGTH_SHORT).show()
            return
        }
        try {
            startActivity(
                Intent(
                    Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                    Uri.parse("package:${context.packageName}")
                )
            )
        } catch (e: Exception) {
            try {
                startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
            } catch (e2: Exception) {
                Toast.makeText(context, R.string.battery_exemption_requested, Toast.LENGTH_SHORT).show()
            }
        }
    }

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

    private fun showSignatures() {
        val repository = (requireActivity() as MainActivity).getRepository()
        val signatures = repository.signaturesFlow.value
            .sortedWith(compareBy({ it.source }, { it.name }))
        val repositoryCount = signatures.count { it.source == ThreatSignature.SOURCE_REPOSITORY }
        val clamAvCount = signatures.count { it.source == ThreatSignature.SOURCE_CLAMAV }

        val items = signatures.map { signature ->
            "${signature.name}\n${signature.source} · ${signature.type}"
        }
        val adapter = ArrayAdapter(requireContext(), android.R.layout.simple_list_item_1, items)

        AlertDialog.Builder(requireContext())
            .setTitle(
                getString(
                    R.string.signatures_dialog_title,
                    signatures.size,
                    repositoryCount,
                    clamAvCount
                )
            )
            .setAdapter(adapter) { _, _ -> }
            .setPositiveButton(android.R.string.ok, null)
            .show()
    }

    private fun showQuarantine() {
        val repository = (requireActivity() as MainActivity).getRepository()
        val items = repository.getQuarantinedItems()
        if (items.isEmpty()) {
            AlertDialog.Builder(requireContext())
                .setTitle(R.string.settings_quarantine)
                .setMessage(R.string.quarantine_empty)
                .setPositiveButton(android.R.string.ok, null)
                .show()
            return
        }
        val labels = items.map { "${it.fileName}\n${it.threatName} · ${it.severity}" }
        AlertDialog.Builder(requireContext())
            .setTitle(getString(R.string.quarantine_title, items.size))
            .setItems(labels.toTypedArray()) { _, which ->
                showQuarantineItem(items[which])
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    private fun showQuarantineItem(item: QuarantineManager.QuarantinedItem) {
        val repository = (requireActivity() as MainActivity).getRepository()
        AlertDialog.Builder(requireContext())
            .setTitle(item.fileName)
            .setMessage("${item.threatName}\n${item.originalPath}")
            .setPositiveButton(R.string.quarantine_restore) { _, _ ->
                repository.restoreQuarantinedItem(item)
            }
            .setNegativeButton(R.string.quarantine_delete) { _, _ ->
                repository.deleteQuarantinedItem(item)
            }
            .setNeutralButton(android.R.string.cancel, null)
            .show()
    }

    companion object {
        fun newInstance(): SettingsFragment = SettingsFragment()
    }
}