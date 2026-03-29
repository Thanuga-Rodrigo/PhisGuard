// NotificationMonitorService.kt
// Intercepts notifications from WhatsApp, Telegram, Gmail, and other messaging apps
// to scan message content for phishing threats.

package com.app.phishguard.service

import android.app.Notification
import android.content.pm.PackageManager
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import android.util.Log
import com.app.phishguard.data.DetectionDatabase
import com.app.phishguard.data.DetectionRepository
import com.app.phishguard.ml.PhishingDetector
import com.app.phishguard.notification.ThreatNotificationManager
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

class NotificationMonitorService : NotificationListenerService() {

    companion object {
        private const val TAG = "PhisGuard_NotifMonitor"

        // Map of package names to friendly app names
        val MONITORED_APPS = mapOf(
            // Messaging Apps
            "com.whatsapp" to "WhatsApp",
            "com.whatsapp.w4b" to "WhatsApp Business",
            "org.telegram.messenger" to "Telegram",
            "com.facebook.orca" to "Messenger",
            "com.viber.voip" to "Viber",
            "org.thoughtcrime.securesms" to "Signal",
            "com.instagram.android" to "Instagram",
            "com.twitter.android" to "Twitter/X",
            "com.snapchat.android" to "Snapchat",
            "com.discord" to "Discord",
            "com.skype.raider" to "Skype",
            "jp.naver.line.android" to "LINE",
            "com.imo.android.imoim" to "IMO",
            
            // Email Apps
            "com.google.android.gm" to "Gmail",
            "com.microsoft.office.outlook" to "Outlook",
            "com.yahoo.mobile.client.android.mail" to "Yahoo Mail",
            "com.samsung.android.email.provider" to "Samsung Email",
            "com.apple.android.email" to "Apple Mail",
            
            // Social Media (DMs)
            "com.linkedin.android" to "LinkedIn",
            "com.reddit.frontpage" to "Reddit",
            "com.zhiliaoapp.musically" to "TikTok"
        )

        // Recently processed notifications to avoid duplicates
        private val recentlyProcessed = LinkedHashSet<String>()
        private const val MAX_RECENT = 100
    }

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private lateinit var repository: DetectionRepository
    private lateinit var detector: PhishingDetector

    override fun onCreate() {
        super.onCreate()
        val db = DetectionDatabase.getDatabase(this)
        repository = DetectionRepository(db.detectionDao())
        detector = PhishingDetector(this)
        Log.i(TAG, "NotificationMonitorService started — monitoring ${MONITORED_APPS.size} apps")
    }

    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        sbn ?: return

        val packageName = sbn.packageName

        // Only process notifications from monitored apps
        val appName = MONITORED_APPS[packageName] ?: return

        // Skip our own notifications to avoid infinite loop
        if (packageName == this.packageName) return

        // Extract notification text
        val extras = sbn.notification.extras
        val title = extras.getCharSequence(Notification.EXTRA_TITLE)?.toString() ?: ""
        val text = extras.getCharSequence(Notification.EXTRA_TEXT)?.toString() ?: ""
        val bigText = extras.getCharSequence(Notification.EXTRA_BIG_TEXT)?.toString() ?: ""

        // Use the longest available text for analysis
        val messageText = when {
            bigText.isNotBlank() -> bigText
            text.isNotBlank() -> text
            else -> return  // No text to analyze
        }

        // Skip very short messages (likely system notifications)
        if (messageText.length < 10) return

        // Deduplicate: skip if we've recently processed this exact message
        val dedupeKey = "$packageName:${messageText.hashCode()}"
        synchronized(recentlyProcessed) {
            if (recentlyProcessed.contains(dedupeKey)) return
            recentlyProcessed.add(dedupeKey)
            if (recentlyProcessed.size > MAX_RECENT) {
                recentlyProcessed.remove(recentlyProcessed.first())
            }
        }

        // Determine sender from notification title
        val sender = if (title.isNotBlank()) "$title ($appName)" else appName

        Log.d(TAG, "Scanning $appName message from $sender: ${messageText.take(50)}...")

        // Run phishing detection
        serviceScope.launch {
            try {
                val result = detector.detectPhishing(messageText)

                // Save every detection to history (initially local result)
                val localModelUsed = if (detector.isModelLoaded()) "local_onnx" else "local_rules"
                val detectionId = repository.saveDetection(
                    sender = sender,
                    messageText = messageText,
                    result = result,
                    modelUsed = localModelUsed,
                    sourceApp = appName
                )

                // Also try backend API for more accurate detection
                val backendResult = repository.analyzeViaBackend(messageText, sender)
                
                if (backendResult != null) {
                    // Update the local database record with the more accurate backend result
                    repository.updateDetection(
                        id = detectionId,
                        sender = sender,
                        messageText = messageText,
                        result = backendResult,
                        modelUsed = "backend_api",
                        sourceApp = appName
                    )
                }

                val finalResult = backendResult ?: result

                if (finalResult.isPhishing && finalResult.confidence > 0.7) {
                    Log.w(TAG, "⚠️ PHISHING detected in $appName message! Confidence: ${finalResult.confidence}")

                    val notificationManager = ThreatNotificationManager(this@NotificationMonitorService)
                    notificationManager.showThreatAlert(
                        sender = sender,
                        message = messageText,
                        threatLevel = finalResult.threatLevel,
                        explanation = "Phishing detected in $appName: ${finalResult.explanation}"
                    )
                }

            } catch (e: Exception) {
                Log.e(TAG, "Error analyzing $appName notification: ${e.message}")
            }
        }
    }

    override fun onNotificationRemoved(sbn: StatusBarNotification?) {
        // No action needed when notifications are dismissed
    }

    override fun onDestroy() {
        super.onDestroy()
        Log.i(TAG, "NotificationMonitorService stopped")
    }
}
