// ThreatDetailActivity.kt
// Displays detailed threat analysis with explanation and action buttons

package com.app.phishguard

import android.os.Bundle
import android.widget.Button
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import com.app.phishguard.data.DetectionDatabase
import com.app.phishguard.data.DetectionRepository
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.util.*

class ThreatDetailActivity : AppCompatActivity() {

    private lateinit var repository: DetectionRepository
    private var detectionId: Long = -1

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_threat_detail)

        supportActionBar?.title = "Threat Analysis"
        supportActionBar?.setDisplayHomeAsUpEnabled(true)

        val db = DetectionDatabase.getDatabase(this)
        repository = DetectionRepository(db.detectionDao())

        detectionId = intent.getLongExtra("DETECTION_ID", -1)

        if (detectionId == -1L) {
            Toast.makeText(this, "Detection not found", Toast.LENGTH_SHORT).show()
            finish()
            return
        }

        loadDetection()
        setupButtons()
    }

    private fun loadDetection() {
        lifecycleScope.launch {
            val detection = repository.getDetectionById(detectionId)
            if (detection == null) {
                Toast.makeText(this@ThreatDetailActivity, "Detection not found", Toast.LENGTH_SHORT).show()
                finish()
                return@launch
            }

            // Populate UI
            findViewById<TextView>(R.id.tvDetailThreatLevel).apply {
                text = "⚠️ Threat Level: ${detection.threatLevel}"
                val color = when (detection.threatLevel) {
                    "HIGH" -> android.R.color.holo_red_dark
                    "MEDIUM" -> android.R.color.holo_orange_dark
                    "SAFE" -> android.R.color.holo_green_dark
                    else -> android.R.color.holo_green_dark
                }
                setTextColor(ContextCompat.getColor(this@ThreatDetailActivity, color))
            }

            findViewById<TextView>(R.id.tvDetailSender).text = "From: ${detection.sender}  •  via ${detection.sourceApp}"

            val dateFormat = SimpleDateFormat("MMMM dd, yyyy 'at' HH:mm:ss", Locale.getDefault())
            findViewById<TextView>(R.id.tvDetailTimestamp).text =
                "Received: ${dateFormat.format(Date(detection.timestamp))}"

            findViewById<TextView>(R.id.tvDetailMessage).text = detection.messageText

            findViewById<TextView>(R.id.tvDetailConfidence).text =
                "Detection Confidence: ${String.format("%.1f%%", detection.confidence * 100)}"

            findViewById<TextView>(R.id.tvDetailModel).text =
                "Detection Model: ${detection.modelUsed}  •  Source: ${detection.sourceApp}"

            // Explanation
            val explanationText = detection.explanation ?: "No detailed explanation available."
            findViewById<TextView>(R.id.tvDetailExplanation).text = explanationText

            // Indicators
            val indicatorsText = detection.indicators ?: "No specific indicators identified."
            findViewById<TextView>(R.id.tvDetailIndicators).text = indicatorsText

            // Recommendations
            val recommendationsText = detection.recommendations
                ?: "❌ Do NOT click any links\n🗑️ Delete this message\n📢 Report as spam"
            findViewById<TextView>(R.id.tvDetailRecommendations).text = recommendationsText

            // Status label
            val statusLabel = if (detection.isPhishing) "🚨 PHISHING DETECTED" else "✅ SAFE"
            findViewById<TextView>(R.id.tvDetailStatus).text = statusLabel
        }
    }

    private fun setupButtons() {
        // Delete button
        findViewById<Button>(R.id.btnDelete).setOnClickListener {
            AlertDialog.Builder(this)
                .setTitle("Delete Detection")
                .setMessage("Are you sure you want to delete this detection record?")
                .setPositiveButton("Delete") { _, _ ->
                    lifecycleScope.launch {
                        repository.deleteDetection(detectionId)
                        Toast.makeText(this@ThreatDetailActivity, "Detection deleted", Toast.LENGTH_SHORT).show()
                        finish()
                    }
                }
                .setNegativeButton("Cancel", null)
                .show()
        }

        // Mark as Safe button
        findViewById<Button>(R.id.btnMarkSafe).setOnClickListener {
            AlertDialog.Builder(this)
                .setTitle("Mark as Safe")
                .setMessage("Are you sure this message is safe? This will mark it as a false positive.")
                .setPositiveButton("Mark Safe") { _, _ ->
                    lifecycleScope.launch {
                        repository.markAsSafe(detectionId)
                        Toast.makeText(this@ThreatDetailActivity, "Marked as safe", Toast.LENGTH_SHORT).show()
                        loadDetection()  // Refresh UI
                    }
                }
                .setNegativeButton("Cancel", null)
                .show()
        }

        // Report button
        findViewById<Button>(R.id.btnReport).setOnClickListener {
            lifecycleScope.launch {
                val detection = repository.getDetectionById(detectionId)
                if (detection != null) {
                    repository.submitFeedback(
                        detectionId = detection.serverId ?: detectionId.toInt(),
                        wasCorrect = true,
                        actualLabel = "phishing",
                        comment = "User reported as phishing"
                    )
                    Toast.makeText(this@ThreatDetailActivity, "Reported as phishing. Thank you!", Toast.LENGTH_SHORT).show()
                }
            }
        }
    }

    override fun onSupportNavigateUp(): Boolean {
        finish()
        return true
    }
}
