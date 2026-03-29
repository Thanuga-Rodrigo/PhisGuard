// PhishGuardApiService.kt
// Retrofit client for communicating with the PhisGuard Flask backend API

package com.app.phishguard.api

import retrofit2.Retrofit
import retrofit2.converter.gson.GsonConverterFactory
import retrofit2.http.*

// ─── Data Models ────────────────────────────────────────────────

data class AnalyzeRequest(
    val text: String,
    val sender: String = "Unknown"
)

data class AnalyzeResponse(
    val detection_id: Int,
    val is_phishing: Boolean,
    val confidence: Float,
    val threat_level: String,
    val explanation: ExplanationResponse,
    val urls_checked: List<UrlCheckResult>,
    val model_used: String
)

data class ExplanationResponse(
    val is_phishing: Boolean,
    val confidence: Float,
    val threat_level: String,
    val indicators: List<IndicatorResponse>?,
    val explanation_text: String,
    val recommended_actions: List<String>?
)

data class IndicatorResponse(
    val category: String,
    val keywords: List<String>?
)

data class UrlCheckResult(
    val url: String,
    val checked: Boolean,
    val is_threat: Boolean?,
    val source: String?,
    val malicious: Int?,
    val suspicious: Int?,
    val error: String?
)

data class CheckUrlRequest(val url: String)

data class CheckUrlResponse(
    val url: String,
    val virustotal: UrlCheckResult?,
    val google_safe_browsing: UrlCheckResult?,
    val is_threat: Boolean
)

data class FeedbackRequest(
    val detection_id: Int,
    val was_correct: Boolean,
    val actual_label: String?,
    val user_comment: String?
)

data class FeedbackResponse(
    val status: String,
    val feedback_id: Int?,
    val message: String
)

data class HistoryResponse(
    val count: Int,
    val history: List<DetectionHistoryItem>
)

data class DetectionHistoryItem(
    val id: Int,
    val sender: String?,
    val message_text: String,
    val is_phishing: Int,
    val confidence: Float,
    val threat_level: String,
    val explanation: String?,
    val indicators: String?,
    val recommendations: String?,
    val model_used: String?,
    val timestamp: String?
)

data class StatsResponse(
    val total_scanned: Int,
    val phishing_detected: Int,
    val legitimate_detected: Int,
    val blocked_this_week: Int,
    val detections_today: Int,
    val avg_phishing_confidence: Float
)

data class HealthResponse(
    val status: String,
    val service: String,
    val version: String,
    val ml_model_loaded: Boolean,
    val virustotal_configured: Boolean,
    val safe_browsing_configured: Boolean
)

data class GenericResponse(
    val status: String?,
    val message: String?,
    val error: String?
)

// ─── API Interface ──────────────────────────────────────────────

interface PhishGuardAPI {

    @POST("analyze")
    suspend fun analyzeSMS(@Body request: AnalyzeRequest): AnalyzeResponse

    @POST("check_url")
    suspend fun checkUrl(@Body request: CheckUrlRequest): CheckUrlResponse

    @POST("feedback")
    suspend fun submitFeedback(@Body request: FeedbackRequest): FeedbackResponse

    @GET("history")
    suspend fun getHistory(
        @Query("limit") limit: Int = 50,
        @Query("offset") offset: Int = 0
    ): HistoryResponse

    @GET("history/{id}")
    suspend fun getDetection(@Path("id") detectionId: Int): DetectionHistoryItem

    @DELETE("history/{id}")
    suspend fun deleteDetection(@Path("id") detectionId: Int): GenericResponse

    @POST("history/{id}/mark_safe")
    suspend fun markAsSafe(@Path("id") detectionId: Int): GenericResponse

    @GET("stats")
    suspend fun getStats(): StatsResponse

    @GET("health")
    suspend fun healthCheck(): HealthResponse
}

// ─── Service Singleton ──────────────────────────────────────────

object PhishGuardApiService {

    // Default to localhost for emulator. For physical device, use your machine's IP.
    //private const val DEFAULT_BASE_URL = "http://10.0.2.2:5002/"
    private const val DEFAULT_BASE_URL = "http://192.168.1.7:5002/"

    private var baseUrl: String = DEFAULT_BASE_URL
    private var retrofit: Retrofit? = null
    private var api: PhishGuardAPI? = null

    fun initialize(baseUrl: String = DEFAULT_BASE_URL) {
        this.baseUrl = baseUrl
        retrofit = Retrofit.Builder()
            .baseUrl(baseUrl)
            .addConverterFactory(GsonConverterFactory.create())
            .build()
        api = retrofit?.create(PhishGuardAPI::class.java)
    }

    fun getApi(): PhishGuardAPI {
        if (api == null) {
            initialize()
        }
        return api!!
    }
}
