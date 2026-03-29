// MainActivity.kt

package com.app.phishguard

import android.Manifest
import android.content.ComponentName
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Bundle
import android.provider.Settings
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.lifecycleScope
import com.app.phishguard.data.DetectionDatabase
import com.app.phishguard.data.DetectionRepository
import com.app.phishguard.databinding.ActivityMainBinding
import com.app.phishguard.service.NotificationMonitorService
import com.app.phishguard.viewmodel.MainViewModel
import kotlinx.coroutines.launch

class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding
    private lateinit var viewModel: MainViewModel
    private lateinit var repository: DetectionRepository
    private var isProtectionEnabled = false

    private val requestPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { permissions ->
        val allGranted = permissions.all { it.value }
        if (allGranted) {
            checkNotificationAccess()
        } else {
            Toast.makeText(this, "SMS permissions are required for threat protection",
                Toast.LENGTH_LONG).show()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        // Hide the action bar for our custom header
        supportActionBar?.hide()

        viewModel = ViewModelProvider(this)[MainViewModel::class.java]

        // Initialize repository
        val db = DetectionDatabase.getDatabase(this)
        repository = DetectionRepository(db.detectionDao())

        setupUI()
        checkPermissions()
    }

    override fun onResume() {
        super.onResume()
        loadStats()
        updateNotificationAccessStatus()
    }

    private fun setupUI() {
        // Protection toggle button
        binding.btnEnableProtection.setOnClickListener {
            if (!isProtectionEnabled) {
                requestPermissions()
            } else {
                disableThreatProtection()
            }
        }

        // History card tap
        binding.cardViewHistory.setOnClickListener {
            val intent = Intent(this, DetectionHistoryActivity::class.java)
            startActivity(intent)
        }

        // Legacy hidden button
        binding.btnViewHistory.setOnClickListener {
            val intent = Intent(this, DetectionHistoryActivity::class.java)
            startActivity(intent)
        }

        // Notification access card tap — open settings
        binding.cardNotificationAccess.setOnClickListener {
            if (!isNotificationAccessGranted()) {
                AlertDialog.Builder(this)
                    .setTitle("Enable Notification Access")
                    .setMessage("PhisGuard needs notification access to scan messages from WhatsApp, Telegram, Gmail, and other apps.\n\nIn the next screen, find \"PhisGuard\" and enable it.")
                    .setPositiveButton("Open Settings") { _, _ ->
                        startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
                    }
                    .setNegativeButton("Cancel", null)
                    .show()
            } else {
                Toast.makeText(this, "✅ Notification access is already enabled!", Toast.LENGTH_SHORT).show()
            }
        }

        // Observe detection statistics
        viewModel.detectionStats.observe(this) { stats ->
            binding.tvTotalScanned.text = stats.totalScanned.toString()
            binding.tvPhishingDetected.text = stats.phishingDetected.toString()
            binding.tvBlockedThisWeek.text = stats.blockedThisWeek.toString()
        }
    }

    private fun loadStats() {
        lifecycleScope.launch {
            val totalScanned = repository.getTotalCount()
            val phishingDetected = repository.getPhishingCount()
            val blockedThisWeek = repository.getBlockedThisWeek()

            viewModel.updateDetectionStats(
                com.app.phishguard.viewmodel.DetectionStats(
                    totalScanned = totalScanned,
                    phishingDetected = phishingDetected,
                    blockedThisWeek = blockedThisWeek
                )
            )
        }
    }

    private fun checkPermissions() {
        val permissionsNeeded = mutableListOf<String>()

        if (ContextCompat.checkSelfPermission(this, Manifest.permission.RECEIVE_SMS)
            != PackageManager.PERMISSION_GRANTED) {
            permissionsNeeded.add(Manifest.permission.RECEIVE_SMS)
        }

        if (ContextCompat.checkSelfPermission(this, Manifest.permission.READ_SMS)
            != PackageManager.PERMISSION_GRANTED) {
            permissionsNeeded.add(Manifest.permission.READ_SMS)
        }
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED) {
                permissionsNeeded.add(Manifest.permission.POST_NOTIFICATIONS)
            }
        }

        if (permissionsNeeded.isEmpty()) {
            enableThreatProtection()
        }
    }

    private fun requestPermissions() {
        val perms = mutableListOf(
            Manifest.permission.RECEIVE_SMS,
            Manifest.permission.READ_SMS
        )
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.TIRAMISU) {
            perms.add(Manifest.permission.POST_NOTIFICATIONS)
        }
        requestPermissionLauncher.launch(perms.toTypedArray())
    }

    private fun checkNotificationAccess() {
        if (!isNotificationAccessGranted()) {
            AlertDialog.Builder(this)
                .setTitle("Enable App Monitoring")
                .setMessage("To scan WhatsApp, Telegram, Gmail, and other apps for phishing, PhisGuard needs notification access.\n\nWould you like to enable it now?")
                .setPositiveButton("Enable") { _, _ ->
                    startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
                }
                .setNegativeButton("Skip") { _, _ ->
                    enableThreatProtection()
                }
                .show()
        } else {
            enableThreatProtection()
        }
    }

    private fun isNotificationAccessGranted(): Boolean {
        val componentName = ComponentName(this, NotificationMonitorService::class.java)
        val enabledListeners = Settings.Secure.getString(contentResolver,
            "enabled_notification_listeners") ?: return false
        return enabledListeners.contains(componentName.flattenToString())
    }

    private fun updateNotificationAccessStatus() {
        val granted = isNotificationAccessGranted()
        val tvNotifStatus = findViewById<TextView>(R.id.tvNotifAccessStatus)
        val tvNotifSubtext = findViewById<TextView>(R.id.tvNotifAccessSubtext)

        if (granted) {
            tvNotifStatus?.text = "App Monitoring Active"
            tvNotifStatus?.setTextColor(ContextCompat.getColor(this, android.R.color.holo_green_light))
            tvNotifSubtext?.text = "Scanning WhatsApp, Telegram, Gmail & 20+ apps"
        } else {
            tvNotifStatus?.text = "App Monitoring Inactive"
            tvNotifStatus?.setTextColor(ContextCompat.getColor(this, android.R.color.holo_orange_light))
            tvNotifSubtext?.text = "Tap to enable scanning for third-party apps"
        }
    }

    private fun enableThreatProtection() {
        isProtectionEnabled = true
        viewModel.enableThreatProtection()

        // Update UI to show active state
        binding.tvProtectionStatus.text = "Protection Active"
        binding.tvProtectionStatus.setTextColor(ContextCompat.getColor(this, android.R.color.holo_green_light))
        binding.tvShieldIcon.text = "🟢"
        binding.tvProtectionSubtext.text = "Your messages are being monitored for threats"
        binding.btnEnableProtection.text = "Disable Protection"
        binding.btnEnableProtection.setBackgroundColor(ContextCompat.getColor(this, android.R.color.holo_red_dark))

        updateNotificationAccessStatus()
        Toast.makeText(this, "✅ Threat protection enabled", Toast.LENGTH_SHORT).show()
    }

    private fun disableThreatProtection() {
        isProtectionEnabled = false
        viewModel.disableThreatProtection()

        // Update UI to show inactive state
        binding.tvProtectionStatus.text = "Protection Inactive"
        binding.tvProtectionStatus.setTextColor(ContextCompat.getColor(this, android.R.color.holo_red_light))
        binding.tvShieldIcon.text = "🔴"
        binding.tvProtectionSubtext.text = "Tap below to enable SMS threat detection"
        binding.btnEnableProtection.text = "Enable Threat Protection"

        Toast.makeText(this, "⚠️ Threat protection disabled", Toast.LENGTH_SHORT).show()
    }
}
