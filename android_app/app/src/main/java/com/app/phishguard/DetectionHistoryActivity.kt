// DetectionHistoryActivity.kt
// Displays a list of all SMS detections with threat status and source app

package com.app.phishguard

import android.content.Intent
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.app.phishguard.data.DetectionDatabase
import com.app.phishguard.data.DetectionEntity
import com.app.phishguard.data.DetectionRepository
import com.google.android.material.card.MaterialCardView
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.util.*

class DetectionHistoryActivity : AppCompatActivity() {

    private lateinit var recyclerView: RecyclerView
    private lateinit var emptyView: TextView
    private lateinit var repository: DetectionRepository

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_detection_history)

        supportActionBar?.title = "Detection History"
        supportActionBar?.setDisplayHomeAsUpEnabled(true)

        val db = DetectionDatabase.getDatabase(this)
        repository = DetectionRepository(db.detectionDao())

        recyclerView = findViewById(R.id.recyclerDetections)
        emptyView = findViewById(R.id.tvEmpty)
        recyclerView.layoutManager = LinearLayoutManager(this)

        loadHistory()
    }

    override fun onResume() {
        super.onResume()
        loadHistory()
    }

    private fun loadHistory() {
        lifecycleScope.launch {
            val detections = repository.getAllDetections()
            if (detections.isEmpty()) {
                emptyView.visibility = View.VISIBLE
                recyclerView.visibility = View.GONE
            } else {
                emptyView.visibility = View.GONE
                recyclerView.visibility = View.VISIBLE
                recyclerView.adapter = DetectionAdapter(detections) { detection ->
                    val intent = Intent(this@DetectionHistoryActivity, ThreatDetailActivity::class.java)
                    intent.putExtra("DETECTION_ID", detection.id)
                    startActivity(intent)
                }
            }
        }
    }

    override fun onSupportNavigateUp(): Boolean {
        finish()
        return true
    }

    // ─── RecyclerView Adapter ───────────────────────────────────

    inner class DetectionAdapter(
        private val detections: List<DetectionEntity>,
        private val onClick: (DetectionEntity) -> Unit
    ) : RecyclerView.Adapter<DetectionAdapter.ViewHolder>() {

        inner class ViewHolder(view: View) : RecyclerView.ViewHolder(view) {
            val card: MaterialCardView = view.findViewById(R.id.cardDetection)
            val tvSourceApp: TextView = view.findViewById(R.id.tvSourceApp)
            val tvSender: TextView = view.findViewById(R.id.tvSender)
            val tvMessage: TextView = view.findViewById(R.id.tvMessagePreview)
            val tvThreatLevel: TextView = view.findViewById(R.id.tvThreatLevel)
            val tvTimestamp: TextView = view.findViewById(R.id.tvTimestamp)
            val tvConfidence: TextView = view.findViewById(R.id.tvConfidence)
        }

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): ViewHolder {
            val view = LayoutInflater.from(parent.context)
                .inflate(R.layout.item_detection, parent, false)
            return ViewHolder(view)
        }

        override fun onBindViewHolder(holder: ViewHolder, position: Int) {
            val detection = detections[position]

            // Source app badge with emoji
            val appEmoji = getAppEmoji(detection.sourceApp)
            holder.tvSourceApp.text = "$appEmoji ${detection.sourceApp}"
            holder.tvSourceApp.setTextColor(getAppColor(holder.itemView, detection.sourceApp))

            holder.tvSender.text = "From: ${detection.sender}"
            holder.tvMessage.text = detection.messageText.take(100) +
                if (detection.messageText.length > 100) "..." else ""

            // Threat level badge
            holder.tvThreatLevel.text = detection.threatLevel
            val badgeColor = when (detection.threatLevel) {
                "HIGH" -> android.R.color.holo_red_light
                "MEDIUM" -> android.R.color.holo_orange_light
                "SAFE" -> android.R.color.holo_green_light
                else -> android.R.color.holo_green_light
            }
            holder.tvThreatLevel.setTextColor(ContextCompat.getColor(holder.itemView.context, badgeColor))

            // Confidence
            holder.tvConfidence.text = "Confidence: ${String.format("%.1f%%", detection.confidence * 100)}"

            // Timestamp
            val dateFormat = SimpleDateFormat("MMM dd, yyyy HH:mm", Locale.getDefault())
            holder.tvTimestamp.text = dateFormat.format(Date(detection.timestamp))

            // Click listener
            holder.card.setOnClickListener { onClick(detection) }
        }

        override fun getItemCount() = detections.size

        private fun getAppEmoji(sourceApp: String): String {
            return when (sourceApp) {
                "SMS" -> "💬"
                "WhatsApp", "WhatsApp Business" -> "📗"
                "Telegram" -> "✈️"
                "Gmail" -> "📧"
                "Outlook" -> "📨"
                "Messenger" -> "💭"
                "Signal" -> "🔒"
                "Instagram" -> "📸"
                "Twitter/X" -> "🐦"
                "Discord" -> "🎮"
                "Viber" -> "💜"
                "LinkedIn" -> "💼"
                "Snapchat" -> "👻"
                "Skype" -> "☁️"
                else -> "📱"
            }
        }

        private fun getAppColor(view: View, sourceApp: String): Int {
            val colorRes = when (sourceApp) {
                "SMS" -> android.R.color.holo_blue_light
                "WhatsApp", "WhatsApp Business" -> android.R.color.holo_green_light
                "Telegram" -> android.R.color.holo_blue_light
                "Gmail" -> android.R.color.holo_red_light
                "Messenger" -> android.R.color.holo_blue_light
                "Instagram" -> android.R.color.holo_purple
                else -> android.R.color.holo_blue_light
            }
            return ContextCompat.getColor(view.context, colorRes)
        }
    }
}
