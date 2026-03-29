// SMSReceiver.kt

package com.app.phishguard.receiver

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.provider.Telephony
import android.telephony.SmsMessage
import com.app.phishguard.data.DetectionDatabase
import com.app.phishguard.data.DetectionRepository
import com.app.phishguard.ml.PhishingDetector
import com.app.phishguard.notification.ThreatNotificationManager
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

class SMSReceiver : BroadcastReceiver() {
    
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action == Telephony.Sms.Intents.SMS_RECEIVED_ACTION) {
            val messages = Telephony.Sms.Intents.getMessagesFromIntent(intent)
            
            messages?.forEach { smsMessage ->
                processSMS(context, smsMessage)
            }
        }
    }
    
    private fun processSMS(context: Context, smsMessage: SmsMessage) {
        val messageBody = smsMessage.messageBody
        val sender = smsMessage.originatingAddress ?: "Unknown"
        
        CoroutineScope(Dispatchers.IO).launch {
            try {
                val db = DetectionDatabase.getDatabase(context)
                val repository = DetectionRepository(db.detectionDao())

                // Step 1: Try local on-device detection
                val detector = PhishingDetector(context)
                val localResult = detector.detectPhishing(messageBody)
                
                // Save local result to database
                val detectionId = repository.saveDetection(
                    sender = sender,
                    messageText = messageBody,
                    result = localResult,
                    modelUsed = if (detector.isModelLoaded()) "local_onnx" else "local_rules",
                    sourceApp = "SMS"
                )

                // Step 2: Also try backend API for more accurate detection
                val backendResult = repository.analyzeViaBackend(messageBody, sender)
                
                if (backendResult != null) {
                    repository.updateDetection(
                        id = detectionId,
                        sender = sender,
                        messageText = messageBody,
                        result = backendResult,
                        modelUsed = "backend_api",
                        sourceApp = "SMS"
                    )
                }

                // Step 3: Use the best available result
                val finalResult = backendResult ?: localResult
                
                if (finalResult.isPhishing && finalResult.confidence > 0.7) {
                    val notificationManager = ThreatNotificationManager(context)
                    notificationManager.showThreatAlert(
                        sender = sender,
                        message = messageBody,
                        threatLevel = finalResult.threatLevel,
                        explanation = finalResult.explanation
                    )
                }

                detector.close()
            } catch (e: Exception) {
                android.util.Log.e("PhisGuard_SMS", "Error processing SMS: ${e.message}", e)
            }
        }
    }
}