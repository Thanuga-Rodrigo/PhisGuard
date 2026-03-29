// PhishingDetectorTest.kt

package com.app.phishguard.test

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.app.phishguard.ml.PhishingDetector
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class PhishingDetectorTest {
    
    private lateinit var detector: PhishingDetector
    private lateinit var context: Context
    
    @Before
    fun setup() {
        context = ApplicationProvider.getApplicationContext()
        detector = PhishingDetector(context)
    }
    
    @Test
    fun testPhishingDetection_urgentMessage() = runBlocking {
        val phishingMessage = "URGENT: Your bank account will be suspended. Click here immediately to verify: http://fake-bank.com"
        
        val result = detector.detectPhishing(phishingMessage)
        
        assertTrue("Should detect phishing", result.isPhishing)
        assertTrue("Confidence should be > 0.7", result.confidence > 0.7f)
        assertEquals("HIGH", result.threatLevel)
    }
    
    @Test
    fun testLegitimateMessage() = runBlocking {
        val legitimateMessage = "Hi, are we still meeting for lunch tomorrow at 12pm?"
        
        val result = detector.detectPhishing(legitimateMessage)
        
        assertFalse("Should not detect phishing", result.isPhishing)
    }
    
    @Test
    fun testInferenceLatency() = runBlocking {
        val message = "Test message for latency measurement"
        
        val startTime = System.currentTimeMillis()
        detector.detectPhishing(message)
        val endTime = System.currentTimeMillis()
        
        val latency = endTime - startTime
        assertTrue("Latency should be < 1000ms", latency < 1000)
    }
}