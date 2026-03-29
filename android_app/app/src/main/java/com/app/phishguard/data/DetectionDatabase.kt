// DetectionDatabase.kt
// Room database for storing detection history on-device

package com.app.phishguard.data

import android.content.Context
import androidx.room.*

// ─── Entity ─────────────────────────────────────────────────────

@Entity(tableName = "detections")
data class DetectionEntity(
    @PrimaryKey(autoGenerate = true)
    val id: Long = 0,

    @ColumnInfo(name = "server_id")
    val serverId: Int? = null,

    @ColumnInfo(name = "sender")
    val sender: String = "Unknown",

    @ColumnInfo(name = "message_text")
    val messageText: String,

    @ColumnInfo(name = "is_phishing")
    val isPhishing: Boolean,

    @ColumnInfo(name = "confidence")
    val confidence: Float,

    @ColumnInfo(name = "threat_level")
    val threatLevel: String,

    @ColumnInfo(name = "explanation")
    val explanation: String? = null,

    @ColumnInfo(name = "indicators")
    val indicators: String? = null,

    @ColumnInfo(name = "recommendations")
    val recommendations: String? = null,

    @ColumnInfo(name = "model_used")
    val modelUsed: String = "rule_based",

    @ColumnInfo(name = "source_app")
    val sourceApp: String = "SMS",

    @ColumnInfo(name = "timestamp")
    val timestamp: Long = System.currentTimeMillis()
)

// ─── DAO ────────────────────────────────────────────────────────

@Dao
interface DetectionDao {

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(detection: DetectionEntity): Long

    @Update
    suspend fun update(detection: DetectionEntity)

    @Query("SELECT * FROM detections ORDER BY timestamp DESC")
    suspend fun getAllDetections(): List<DetectionEntity>

    @Query("SELECT * FROM detections WHERE id = :id")
    suspend fun getDetectionById(id: Long): DetectionEntity?

    @Query("SELECT * FROM detections WHERE is_phishing = 1 ORDER BY timestamp DESC")
    suspend fun getPhishingDetections(): List<DetectionEntity>

    @Query("SELECT COUNT(*) FROM detections")
    suspend fun getTotalCount(): Int

    @Query("SELECT COUNT(*) FROM detections WHERE is_phishing = 1")
    suspend fun getPhishingCount(): Int

    @Query("SELECT COUNT(*) FROM detections WHERE is_phishing = 1 AND timestamp >= :sinceTimestamp")
    suspend fun getPhishingCountSince(sinceTimestamp: Long): Int

    @Query("UPDATE detections SET is_phishing = 0, threat_level = 'SAFE' WHERE id = :id")
    suspend fun markAsSafe(id: Long)

    @Delete
    suspend fun delete(detection: DetectionEntity)

    @Query("DELETE FROM detections WHERE id = :id")
    suspend fun deleteById(id: Long)

    @Query("SELECT DISTINCT source_app FROM detections")
    suspend fun getDistinctSourceApps(): List<String>
}

// ─── Database ───────────────────────────────────────────────────

@Database(entities = [DetectionEntity::class], version = 2, exportSchema = false)
abstract class DetectionDatabase : RoomDatabase() {

    abstract fun detectionDao(): DetectionDao

    companion object {
        @Volatile
        private var INSTANCE: DetectionDatabase? = null

        fun getDatabase(context: Context): DetectionDatabase {
            return INSTANCE ?: synchronized(this) {
                val instance = Room.databaseBuilder(
                    context.applicationContext,
                    DetectionDatabase::class.java,
                    "phishguard_database"
                )
                .fallbackToDestructiveMigration()
                .build()
                INSTANCE = instance
                instance
            }
        }
    }
}
