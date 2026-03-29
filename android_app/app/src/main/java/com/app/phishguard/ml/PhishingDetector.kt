// PhishingDetector.kt
// On-device phishing detection using ONNX Runtime with MobileBERT model
// Falls back to rule-based detection if the ONNX model is unavailable

package com.app.phishguard.ml

import android.content.Context
import android.util.Log
import ai.onnxruntime.OnnxTensor
import ai.onnxruntime.OrtEnvironment
import ai.onnxruntime.OrtSession
import java.io.BufferedReader
import java.io.InputStreamReader
import java.nio.LongBuffer
import kotlin.math.exp

data class DetectionResult(
    val isPhishing: Boolean,
    val confidence: Float,
    val threatLevel: String,
    val explanation: String,
    val indicators: List<String>,
    val recommendations: List<String>
)

class PhishingDetector(private val context: Context) {

    companion object {
        private const val TAG = "PhisGuard_Detector"
        private const val ONNX_MODEL_FILE = "phishing_detector.onnx"
        private const val VOCAB_FILE = "vocab.txt"
        private const val MAX_LENGTH = 128
        private const val CLS_TOKEN_ID = 101L
        private const val SEP_TOKEN_ID = 102L
        private const val PAD_TOKEN_ID = 0L
        private const val UNK_TOKEN_ID = 100L
    }

    private var ortSession: OrtSession? = null
    private var ortEnv: OrtEnvironment? = null
    private var vocab: Map<String, Long> = emptyMap()
    private var modelLoaded = false

    init {
        loadVocab()
        loadModel()
    }

    // ─── Model Loading ──────────────────────────────────────────

    private fun loadVocab() {
        try {
            val reader = BufferedReader(
                InputStreamReader(context.assets.open(VOCAB_FILE), "UTF-8")
            )
            val vocabMap = mutableMapOf<String, Long>()
            var index = 0L
            reader.useLines { lines ->
                lines.forEach { line ->
                    vocabMap[line] = index
                    index++
                }
            }
            vocab = vocabMap
            Log.i(TAG, "✅ Vocab loaded: ${vocab.size} tokens")
        } catch (e: Exception) {
            Log.w(TAG, "⚠️ Vocab file not found: ${e.message}")
        }
    }

    private fun loadModel() {
        try {
            ortEnv = OrtEnvironment.getEnvironment()

            // Copy ONNX model from assets to internal storage (required for file-based loading)
            val modelFile = java.io.File(context.filesDir, ONNX_MODEL_FILE)
            if (!modelFile.exists()) {
                Log.i(TAG, "Copying ONNX model to internal storage...")
                context.assets.open(ONNX_MODEL_FILE).use { input ->
                    modelFile.outputStream().use { output ->
                        input.copyTo(output)
                    }
                }
            }

            ortSession = ortEnv?.createSession(modelFile.absolutePath)
            modelLoaded = true
            Log.i(TAG, "✅ ONNX model loaded successfully (${modelFile.length() / (1024*1024)} MB)")
        } catch (e: Exception) {
            modelLoaded = false
            Log.w(TAG, "⚠️ ONNX model not available (${e.message}). Using rule-based fallback.")
        }
    }

    fun isModelLoaded(): Boolean = modelLoaded

    // ─── Main Detection Entry Point ─────────────────────────────

    suspend fun detectPhishing(messageText: String): DetectionResult {
        return if (modelLoaded && ortSession != null && vocab.isNotEmpty()) {
            try {
                detectWithModel(messageText)
            } catch (e: Exception) {
                Log.e(TAG, "ONNX inference failed: ${e.message}. Falling back to rules.")
                detectWithRules(messageText)
            }
        } else {
            detectWithRules(messageText)
        }
    }

    // ─── ONNX Model Inference ───────────────────────────────────

    private fun detectWithModel(messageText: String): DetectionResult {
        val env = ortEnv ?: throw IllegalStateException("ORT environment not initialized")
        val session = ortSession ?: throw IllegalStateException("ORT session not initialized")

        // Step 1: Tokenize with WordPiece
        val tokenIds = tokenize(messageText)

        // Step 2: Create attention mask (1 for real tokens, 0 for padding)
        val attentionMask = LongArray(MAX_LENGTH) { i ->
            if (tokenIds[i] != PAD_TOKEN_ID) 1L else 0L
        }

        // Step 3: Create ONNX tensors
        val inputIdsTensor = OnnxTensor.createTensor(
            env,
            LongBuffer.wrap(tokenIds),
            longArrayOf(1, MAX_LENGTH.toLong())
        )
        val attentionMaskTensor = OnnxTensor.createTensor(
            env,
            LongBuffer.wrap(attentionMask),
            longArrayOf(1, MAX_LENGTH.toLong())
        )

        // Step 4: Run inference
        val inputs = mapOf(
            "input_ids" to inputIdsTensor,
            "attention_mask" to attentionMaskTensor
        )

        val results = session.run(inputs)

        // Step 5: Parse output logits
        val logitsArray = (results[0].value as Array<FloatArray>)[0]
        inputIdsTensor.close()
        attentionMaskTensor.close()
        results.close()

        // Step 6: Apply stable softmax
        val maxLogit = logitsArray.max()
        val expLogits = logitsArray.map { exp((it - maxLogit).toDouble()).toFloat() }
        val sumExp = expLogits.sum()
        val probabilities = expLogits.map { it / sumExp }

        val legitimateProb = probabilities[0]
        val phishingProb = probabilities[1]

        var isPhishing = phishingProb > legitimateProb
        var confidence = if (isPhishing) phishingProb else legitimateProb

        Log.d(TAG, "ONNX result: phishing=$isPhishing, confidence=$confidence " +
              "(legit=${legitimateProb}, phish=${phishingProb})")

        // Blend with rule-based detection to catch what ML misses
        // (mirrors backend ml_model.py behavior)
        val ruleResult = detectWithRules(messageText)
        if (!isPhishing && ruleResult.isPhishing) {
            isPhishing = true
            confidence = maxOf(ruleResult.confidence, 0.75f)
            Log.w(TAG, "⚠️ ML missed phishing, but rule-based caught it. Overriding (conf: $confidence)")
        }

        val explanation = generateExplanation(messageText, isPhishing, confidence)

        return DetectionResult(
            isPhishing = isPhishing,
            confidence = confidence,
            threatLevel = determineThreatLevel(isPhishing, confidence),
            explanation = explanation.explanationText,
            indicators = explanation.indicators,
            recommendations = explanation.recommendations
        )
    }

    // ─── WordPiece Tokenizer ────────────────────────────────────

    private fun tokenize(text: String): LongArray {
        val cleanedText = text.lowercase().trim()

        // Split on whitespace and punctuation
        val words = cleanedText.split(Regex("\\s+"))

        val tokenIds = mutableListOf(CLS_TOKEN_ID) // Start with [CLS]

        for (word in words) {
            if (tokenIds.size >= MAX_LENGTH - 1) break // Leave room for [SEP]

            val subTokens = wordPieceTokenize(word)
            for (subToken in subTokens) {
                if (tokenIds.size >= MAX_LENGTH - 1) break
                tokenIds.add(vocab[subToken] ?: UNK_TOKEN_ID)
            }
        }

        tokenIds.add(SEP_TOKEN_ID) // End with [SEP]

        // Pad to MAX_LENGTH
        val result = LongArray(MAX_LENGTH) { PAD_TOKEN_ID }
        for (i in tokenIds.indices) {
            result[i] = tokenIds[i]
        }
        return result
    }

    private fun wordPieceTokenize(word: String): List<String> {
        if (word.isEmpty()) return emptyList()

        val tokens = mutableListOf<String>()
        var start = 0

        while (start < word.length) {
            var end = word.length
            var found = false

            while (start < end) {
                val substr = if (start > 0) "##${word.substring(start, end)}" else word.substring(start, end)

                if (vocab.containsKey(substr)) {
                    tokens.add(substr)
                    found = true
                    break
                }
                end--
            }

            if (!found) {
                // Character not in vocab, use [UNK]
                tokens.add("[UNK]")
                start++
            } else {
                start = end
            }
        }

        return tokens
    }

    // ─── Rule-Based Fallback Detection ──────────────────────────

    private fun detectWithRules(messageText: String): DetectionResult {
        val textLower = messageText.lowercase()

        val phishingKeywords = listOf(
            "urgent", "verify", "suspended", "expire", "confirm",
            "winner", "prize", "claim", "click here", "account",
            "bank", "password", "security", "update", "locked",
            "congratulations", "free", "act now", "limited time"
        )

        val suspiciousUrls = listOf("bit.ly", "tinyurl", "t.co", "goo.gl")

        var score = 0
        val detectedIndicators = mutableListOf<String>()

        for (keyword in phishingKeywords) {
            if (keyword in textLower) {
                score += 1
                detectedIndicators.add("Contains '$keyword'")
            }
        }

        if ("http" in textLower) {
            score += 2
            detectedIndicators.add("Contains a URL link")
        }

        for (shortener in suspiciousUrls) {
            if (shortener in textLower) {
                score += 3
                detectedIndicators.add("Contains shortened URL ($shortener)")
            }
        }

        if (listOf("urgent", "immediately", "now").any { it in textLower } &&
            listOf("click", "verify", "confirm").any { it in textLower }) {
            score += 2
            detectedIndicators.add("Urgency + action pressure detected")
        }

        val isPhishing: Boolean
        val confidence: Float

        if (score >= 3) {
            isPhishing = true
            confidence = (0.6f + (score * 0.05f)).coerceAtMost(0.95f)
        } else {
            isPhishing = false
            confidence = (0.7f + ((5 - score) * 0.05f)).coerceAtMost(0.95f)
        }

        val explanation = generateExplanation(messageText, isPhishing, confidence)

        Log.d(TAG, "Rule-based result: phishing=$isPhishing, confidence=$confidence, score=$score")

        return DetectionResult(
            isPhishing = isPhishing,
            confidence = confidence,
            threatLevel = determineThreatLevel(isPhishing, confidence),
            explanation = explanation.explanationText,
            indicators = if (isPhishing) detectedIndicators else emptyList(),
            recommendations = explanation.recommendations
        )
    }

    // ─── Shared Helpers ─────────────────────────────────────────

    private fun generateExplanation(
        text: String,
        isPhishing: Boolean,
        confidence: Float
    ): ExplanationData {
        val explainer = ExplanationGenerator()
        return explainer.generateExplanation(text, isPhishing, confidence)
    }

    private fun determineThreatLevel(isPhishing: Boolean, confidence: Float): String {
        if (!isPhishing) return "SAFE"
        return when {
            confidence >= 0.9 -> "HIGH"
            confidence >= 0.7 -> "MEDIUM"
            else -> "LOW"
        }
    }

    fun close() {
        ortSession?.close()
        ortEnv?.close()
    }
}

// Explanation data class
data class ExplanationData(
    val explanationText: String,
    val indicators: List<String>,
    val recommendations: List<String>
)

// Explanation Generator (Kotlin version)
class ExplanationGenerator {

    private val urgencyKeywords = listOf("urgent", "immediate", "act now", "expires")
    private val financialKeywords = listOf("bank", "account", "verify", "suspended")

    fun generateExplanation(text: String, isPhishing: Boolean, confidence: Float): ExplanationData {
        if (!isPhishing) {
            return ExplanationData(
                explanationText = "This message appears to be legitimate.",
                indicators = emptyList(),
                recommendations = listOf("You can safely read this message")
            )
        }

        val indicators = mutableListOf<String>()
        val textLower = text.lowercase()

        if (urgencyKeywords.any { it in textLower }) {
            indicators.add("⚠️ Uses urgent language to pressure you")
        }

        if (financialKeywords.any { it in textLower }) {
            indicators.add("💳 Mentions bank/account verification")
        }

        if (textLower.contains("http")) {
            indicators.add("🔗 Contains suspicious links")
        }

        val explanationText = if (indicators.isEmpty()) {
            "🚨 This message shows patterns commonly used in phishing attacks"
        } else {
            indicators.joinToString("\n")
        }

        val recommendations = listOf(
            "❌ Do NOT click any links",
            "🗑️ Delete this message",
            "📢 Report as spam"
        )

        return ExplanationData(explanationText, indicators, recommendations)
    }
}
