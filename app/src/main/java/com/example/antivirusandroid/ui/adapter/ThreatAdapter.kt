package com.example.antivirusandroid.ui.adapter

import android.content.Context
import android.content.res.ColorStateList
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.TextView
import androidx.core.content.ContextCompat
import com.example.antivirusandroid.R
import com.example.antivirusandroid.data.model.DetectedThreat

class ThreatAdapter(private val context: Context) :
    ArrayAdapter<DetectedThreat>(context, 0) {

    var onDeleteClick: ((DetectedThreat) -> Unit)? = null
    var onIgnoreClick: ((DetectedThreat) -> Unit)? = null
    var onQuarantineClick: ((DetectedThreat) -> Unit)? = null
    var onTrustClick: ((DetectedThreat) -> Unit)? = null

    private val expandedIds = mutableSetOf<Long>()

    override fun getView(position: Int, convertView: View?, parent: ViewGroup): View {
        val threat = getItem(position) ?: return convertView ?: android.widget.FrameLayout(context)
        val view = convertView ?: LayoutInflater.from(context).inflate(R.layout.item_threat, parent, false)

        view.findViewById<TextView>(R.id.item_name).text = threat.threatName
        view.findViewById<TextView>(R.id.item_file).text = threat.fileName
        view.findViewById<TextView>(R.id.item_path).text = threat.filePath

        val severityColor = when (threat.severity.uppercase()) {
            "CRITICAL", "HIGH" -> ContextCompat.getColor(context, R.color.mil_red)
            "MEDIUM" -> ContextCompat.getColor(context, R.color.mil_amber)
            else -> ContextCompat.getColor(context, R.color.mil_green)
        }
        view.findViewById<View>(R.id.item_stripe).setBackgroundColor(severityColor)

        val severityView = view.findViewById<TextView>(R.id.item_severity)
        severityView.text = threat.severity
        severityView.backgroundTintList = ColorStateList.valueOf(severityColor)

        val action = threat.actionTaken.uppercase()
        val actionView = view.findViewById<TextView>(R.id.item_action)
        val statusText = context.getString(
            when (action) {
                "DELETED" -> R.string.threat_action_deleted
                "DELETE_FAILED" -> R.string.threat_action_delete_failed
                "IGNORED" -> R.string.threat_action_ignored
                "QUARANTINED" -> R.string.threat_action_quarantined
                else -> R.string.threat_action_pending
            }
        )
        actionView.text = threat.actionDetail?.let { "$statusText\n$it" } ?: statusText
        actionView.setTextColor(
            when (action) {
                "DELETED", "DELETE_FAILED" -> ContextCompat.getColor(context, R.color.mil_red)
                "IGNORED" -> ContextCompat.getColor(context, R.color.mil_amber)
                "QUARANTINED" -> ContextCompat.getColor(context, R.color.mil_green)
                else -> ContextCompat.getColor(context, R.color.mil_green_dim)
            }
        )

        val resolved = action == "DELETED" || action == "IGNORED" || action == "QUARANTINED"
        val ignoreButton = view.findViewById<Button>(R.id.btn_ignore)
        val deleteButton = view.findViewById<Button>(R.id.btn_delete)
        val quarantineButton = view.findViewById<Button>(R.id.btn_quarantine)
        val isApp = threat.kind == DetectedThreat.KIND_APP

        if (isApp) {
            ignoreButton.text = context.getString(R.string.action_mark_safe)
            quarantineButton.text = context.getString(R.string.action_repair)
            deleteButton.visibility = View.GONE
        } else {
            ignoreButton.text = context.getString(R.string.action_ignore)
            quarantineButton.text = context.getString(R.string.action_repair)
            deleteButton.visibility = View.VISIBLE
        }

        val canQuarantine = !resolved && !isApp
        ignoreButton.isEnabled = !resolved
        quarantineButton.isEnabled = !resolved
        deleteButton.isEnabled = !resolved
        ignoreButton.alpha = if (resolved) 0.35f else 1f
        quarantineButton.alpha = if (resolved) 0.35f else 1f
        deleteButton.alpha = if (resolved) 0.35f else 1f

        ignoreButton.setOnClickListener {
            if (isApp) onTrustClick?.invoke(threat) else onIgnoreClick?.invoke(threat)
        }
        quarantineButton.setOnClickListener { onQuarantineClick?.invoke(threat) }
        deleteButton.setOnClickListener { onDeleteClick?.invoke(threat) }

        // Ficha técnica: se muestra resumida y se expande al tocarla
        val detailsView = view.findViewById<TextView>(R.id.item_details)
        if (threat.details.isBlank()) {
            detailsView.visibility = View.GONE
        } else {
            detailsView.visibility = View.VISIBLE
            val expanded = threat.id in expandedIds
            detailsView.maxLines = if (expanded) Int.MAX_VALUE else 4
            detailsView.ellipsize = if (expanded) null else android.text.TextUtils.TruncateAt.END
            detailsView.text = threat.details
            detailsView.setOnClickListener {
                if (expanded) expandedIds.remove(threat.id) else expandedIds.add(threat.id)
                notifyDataSetChanged()
            }
        }

        return view
    }

    fun submitList(threats: List<DetectedThreat>) {
        clear()
        addAll(threats)
        notifyDataSetChanged()
    }
}
