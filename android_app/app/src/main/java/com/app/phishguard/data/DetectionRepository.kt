// DetectionRepository.kt
// Repository pattern wrapping Room database and backend API calls

package com.app.phishguard.data

import com.app.phishguard.api.AnalyzeRequest
import com.app.phishguard.api.FeedbackRequest
import com.app.phishguard.api.PhishGuardApiService
import com.app.phishguard.ml.DetectionResult

class DetectionRepository(private val dao: DetectionDao) {

    // ─── Local Database Operations ──────────────────────────────

    suspend fun saveDetection(
        sender: String,
        messageText: String,
        result: DetectionResult,
        serverId: Int? = null,
        modelUsed: String = "local",
        sourceApp: String = "SMS"
    ): Long {
        val entity = DetectionEntity(
            serverId = serverId,
            sender = sender,
            messageText = messageText,
            isPhishing = result.isPhishing,
            confidence = result.confidence,
            threatLevel = result.threatLevel,
            explanation = result.explanation,
            indicators = result.indicators.joinToString("\n"),
            recommendations = result.recommendations.joinToString("\n"),
            modelUsed = modelUsed,
            sourceApp = sourceApp
        )
        return dao.insert(entity)
    }

    suspend fun updateDetection(
        id: Long,
        sender: String,
        messageText: String,
        result: DetectionResult,
        serverId: Int? = null,
        modelUsed: String = "backend_api",
        sourceApp: String = "SMS"
    ) {
        val entity = DetectionEntity(
            id = id,
            serverId = serverId,
            sender = sender,
            messageText = messageText,
            isPhishing = result.isPhishing,
            confidence = result.confidence,
            threatLevel = result.threatLevel,
            explanation = result.explanation,
            indicators = result.indicators.joinToString("\n"),
            recommendations = result.recommendations.joinToString("\n"),
            modelUsed = modelUsed,
            sourceApp = sourceApp
        )
        dao.update(entity)
    }

    suspend fun getAllDetections(): List<DetectionEntity> {
        return dao.getAllDetections()
    }

    suspend fun getDetectionById(id: Long): DetectionEntity? {
        return dao.getDetectionById(id)
    }

    suspend fun getPhishingDetections(): List<DetectionEntity> {
        return dao.getPhishingDetections()
    }

    suspend fun getTotalCount(): Int {
        return dao.getTotalCount()
    }

    suspend fun getPhishingCount(): Int {
        return dao.getPhishingCount()
    }

    suspend fun getBlockedThisWeek(): Int {
        val weekAgo = System.currentTimeMillis() - (7 * 24 * 60 * 60 * 1000)
        return dao.getPhishingCountSince(weekAgo)
    }

    suspend fun markAsSafe(id: Long) {
        dao.markAsSafe(id)
    }

    suspend fun deleteDetection(id: Long) {
        dao.deleteById(id)
    }

    suspend fun getDistinctSourceApps(): List<String> {
        return dao.getDistinctSourceApps()
    }

    // ─── Backend API Operations ─────────────────────────────────

    suspend fun analyzeViaBackend(text: String, sender: String = "Unknown"): DetectionResult? {
        return try {
            val api = PhishGuardApiService.getApi()
            val response = api.analyzeSMS(AnalyzeRequest(text = text, sender = sender))

            DetectionResult(
                isPhishing = response.is_phishing,
                confidence = response.confidence,
                threatLevel = response.threat_level,
                explanation = response.explanation.explanation_text,
                indicators = response.explanation.indicators?.map { it.category } ?: emptyList(),
                recommendations = response.explanation.recommended_actions ?: emptyList()
            )
        } catch (e: Exception) {
            null  // Backend unreachable, use local detection
        }
    }

    suspend fun submitFeedback(detectionId: Int, wasCorrect: Boolean, 
                                actualLabel: String?, comment: String?) {
        try {
            val api = PhishGuardApiService.getApi()
            api.submitFeedback(FeedbackRequest(
                detection_id = detectionId,
                was_correct = wasCorrect,
                actual_label = actualLabel,
                user_comment = comment
            ))
        } catch (e: Exception) {
            // Feedback submission failed silently
        }
    }
}
