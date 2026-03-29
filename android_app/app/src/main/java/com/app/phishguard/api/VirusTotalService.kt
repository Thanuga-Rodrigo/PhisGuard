// VirusTotalService.kt

package com.app.phishguard.api

import retrofit2.Retrofit
import retrofit2.converter.gson.GsonConverterFactory
import retrofit2.http.GET
import retrofit2.http.Header
import retrofit2.http.Path

interface VirusTotalAPI {
    @GET("api/v3/urls/{url_id}")
    suspend fun getURLReport(
        @Path("url_id") urlId: String,
        @Header("x-apikey") apiKey: String
    ): URLReportResponse
}

data class URLReportResponse(
    val data: URLData
)

data class URLData(
    val attributes: URLAttributes
)

data class URLAttributes(
    val last_analysis_stats: AnalysisStats
)

data class AnalysisStats(
    val harmless: Int,
    val malicious: Int,
    val suspicious: Int,
    val undetected: Int
)

class VirusTotalService {
    
    private val API_KEY = "YOUR_VIRUSTOTAL_API_KEY"  // Replace with actual key
    private val BASE_URL = "https://www.virustotal.com/"
    
    private val retrofit = Retrofit.Builder()
        .baseUrl(BASE_URL)
        .addConverterFactory(GsonConverterFactory.create())
        .build()
    
    private val api = retrofit.create(VirusTotalAPI::class.java)
    
    suspend fun checkURL(url: String): URLThreatResult {
        return try {
            // Encode URL to base64 for API
            val urlId = android.util.Base64.encodeToString(
                url.toByteArray(),
                android.util.Base64.URL_SAFE or android.util.Base64.NO_WRAP
            )
            
            val response = api.getURLReport(urlId, API_KEY)
            val stats = response.data.attributes.last_analysis_stats
            
            URLThreatResult(
                isMalicious = stats.malicious > 0,
                maliciousCount = stats.malicious,
                suspiciousCount = stats.suspicious,
                totalScans = stats.harmless + stats.malicious + stats.suspicious + stats.undetected
            )
        } catch (e: Exception) {
            URLThreatResult(isMalicious = false, maliciousCount = 0, suspiciousCount = 0, totalScans = 0)
        }
    }
}

data class URLThreatResult(
    val isMalicious: Boolean,
    val maliciousCount: Int,
    val suspiciousCount: Int,
    val totalScans: Int
)