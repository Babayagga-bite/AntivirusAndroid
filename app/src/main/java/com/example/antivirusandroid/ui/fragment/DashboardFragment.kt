package com.example.antivirusandroid.ui.fragment

import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import androidx.core.content.ContextCompat
import androidx.fragment.app.Fragment
import androidx.lifecycle.ViewModelProvider
import com.example.antivirusandroid.R
import com.example.antivirusandroid.MainActivity
import com.example.antivirusandroid.ui.viewmodel.AntivirusViewModel
import com.example.antivirusandroid.ui.viewmodel.AntivirusViewModelFactory
import java.text.DateFormat
import java.util.Date

class DashboardFragment : Fragment() {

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
        return inflater.inflate(R.layout.fragment_dashboard, container, false)
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)

        val btnStartScan = view.findViewById<Button>(R.id.btn_start_scan)
        val txtStatus = view.findViewById<TextView>(R.id.txt_dashboard_status)
        val txtFiles = view.findViewById<TextView>(R.id.txt_dashboard_files)
        val txtThreats = view.findViewById<TextView>(R.id.txt_dashboard_threats)
        val txtNoScans = view.findViewById<TextView>(R.id.txt_no_scans)
        val scansContainer = view.findViewById<LinearLayout>(R.id.recent_scans_container)

        btnStartScan.setOnClickListener {
            requireActivity().supportFragmentManager.beginTransaction()
                .replace(R.id.container, ScanFragment())
                .addToBackStack(null)
                .commit()
        }

        viewModel.getScanResults().observe(viewLifecycleOwner) { results ->
            val latest = results?.maxByOrNull { it.scanDate }
            if (latest == null) {
                txtStatus.text = requireContext().getString(R.string.status_protected)
                txtFiles.text = "0"
                txtThreats.text = "0"
            } else {
                txtFiles.text = latest.filesScanned.toString()
                txtThreats.text = latest.threatsFound.toString()
                txtStatus.text = if (latest.threatsFound > 0) {
                    requireContext().getString(R.string.status_threats_found)
                } else {
                    requireContext().getString(R.string.status_protected)
                }
            }

            renderRecentScans(scansContainer, txtNoScans, results.orEmpty())
        }
    }

    private fun renderRecentScans(
        container: LinearLayout,
        txtNoScans: TextView,
        results: List<com.example.antivirusandroid.data.model.ScanResult>
    ) {
        val latest = results.sortedByDescending { it.scanDate }.take(MAX_HISTORY_ITEMS)
        txtNoScans.visibility = if (latest.isEmpty()) View.VISIBLE else View.GONE
        container.removeAllViews()

        val dateFormat = DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT)
        for (result in latest) {
            val row = layoutInflater.inflate(R.layout.item_scan_history, container, false)
            row.findViewById<TextView>(R.id.txt_scan_date).text =
                dateFormat.format(Date(result.scanDate))
            row.findViewById<TextView>(R.id.txt_scan_stats).text = getString(
                R.string.scan_history_stats,
                result.filesScanned,
                result.threatsFound
            )
            row.findViewById<TextView>(R.id.txt_scan_status).text = result.status
            row.findViewById<View>(R.id.scan_history_stripe).setBackgroundColor(
                ContextCompat.getColor(
                    requireContext(),
                    if (result.threatsFound > 0) R.color.mil_red else R.color.mil_green
                )
            )
            row.setOnClickListener {
                (requireActivity() as MainActivity).openThreatsForScan(result.id)
            }
            container.addView(row)
        }
    }

    companion object {
        private const val MAX_HISTORY_ITEMS = 10

        fun newInstance(): DashboardFragment = DashboardFragment()
    }
}
