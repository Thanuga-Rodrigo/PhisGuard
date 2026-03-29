// MainViewModel.kt

package com.app.phishguard.viewmodel

import androidx.lifecycle.LiveData
import androidx.lifecycle.MutableLiveData
import androidx.lifecycle.ViewModel

data class DetectionStats(
    val totalScanned: Int = 0,
    val phishingDetected: Int = 0,
    val blockedThisWeek: Int = 0
)

class MainViewModel : ViewModel() {
    
    private val _detectionStats = MutableLiveData<DetectionStats>()
    val detectionStats: LiveData<DetectionStats> = _detectionStats
    
    private val _protectionEnabled = MutableLiveData<Boolean>()
    val protectionEnabled: LiveData<Boolean> = _protectionEnabled
    
    init {
        _protectionEnabled.value = false
        _detectionStats.value = DetectionStats()
    }
    
    fun enableThreatProtection() {
        _protectionEnabled.value = true
    }
    
    fun disableThreatProtection() {
        _protectionEnabled.value = false
    }
    
    fun updateDetectionStats(stats: DetectionStats) {
        _detectionStats.value = stats
    }
    
    fun incrementScannedCount() {
        _detectionStats.value?.let { current ->
            _detectionStats.value = current.copy(
                totalScanned = current.totalScanned + 1
            )
        }
    }
    
    fun incrementPhishingDetected() {
        _detectionStats.value?.let { current ->
            _detectionStats.value = current.copy(
                phishingDetected = current.phishingDetected + 1,
                blockedThisWeek = current.blockedThisWeek + 1
            )
        }
    }
}
