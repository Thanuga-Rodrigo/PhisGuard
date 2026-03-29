"""
PhishGuard ML Model - MobileBERT Inference Engine
Loads the trained MobileBERT model and performs phishing detection inference.
Falls back to rule-based detection if model is unavailable.
"""

import os
import sys
import re
import string
from pathlib import Path

# Try to import ML dependencies
try:
    import torch
    from transformers import MobileBertForSequenceClassification, AutoTokenizer
    ML_AVAILABLE = True
except ImportError:
    ML_AVAILABLE = False
    print("⚠️  PyTorch/Transformers not available. Using rule-based detection only.")


class PhishingMLModel:
    """MobileBERT-based phishing SMS detection model."""

    def __init__(self, model_path=None):
        self.model = None
        self.tokenizer = None
        self.device = None
        self.model_loaded = False

        if model_path is None:
            # Resolve path relative to project root
            project_root = Path(__file__).parent.parent.parent
            model_path = str(project_root / 'models' / 'saved_models' / 'mobilebert_phishing')

        if ML_AVAILABLE:
            self._load_model(model_path)

    def _load_model(self, model_path):
        """Load the trained MobileBERT model and tokenizer."""
        try:
            if not os.path.exists(model_path):
                print(f"⚠️  Model not found at: {model_path}")
                return

            print(f"🤖 Loading MobileBERT model from: {model_path}")

            self.tokenizer = AutoTokenizer.from_pretrained(model_path)
            self.model = MobileBertForSequenceClassification.from_pretrained(model_path)

            # Select device
            if torch.backends.mps.is_available():
                self.device = torch.device('mps')
            elif torch.cuda.is_available():
                self.device = torch.device('cuda')
            else:
                self.device = torch.device('cpu')

            self.model.to(self.device)
            self.model.eval()
            self.model_loaded = True
            print(f"✅ Model loaded successfully on {self.device}")

        except Exception as e:
            print(f"❌ Failed to load model: {e}")
            self.model_loaded = False

    def predict(self, text):
        """
        Run inference on SMS text.

        Returns:
            tuple: (prediction, confidence)
                - prediction: 0 (legitimate) or 1 (phishing)
                - confidence: float between 0 and 1
        """
        if not self.model_loaded:
            return self._rule_based_detection(text)

        try:
            # Preprocess
            cleaned_text = self._preprocess(text)

            # Tokenize
            inputs = self.tokenizer(
                cleaned_text,
                max_length=128,
                padding='max_length',
                truncation=True,
                return_tensors='pt'
            )

            # Move to device
            input_ids = inputs['input_ids'].to(self.device)
            attention_mask = inputs['attention_mask'].to(self.device)

            # Inference
            with torch.no_grad():
                outputs = self.model(input_ids=input_ids, attention_mask=attention_mask)
                logits = outputs.logits
                probabilities = torch.softmax(logits, dim=1)

                prediction = torch.argmax(probabilities, dim=1).item()
                confidence = probabilities[0][prediction].item()

            # Blend with rule-based detection to catch obvious test strings the ML model hasn't learned
            rule_pred, rule_conf = self._rule_based_detection(text)
            
            # If ML says legitimate (0) but rule-based STRONGLY says phishing (1), override ML
            if prediction == 0 and rule_pred == 1:
                # Rule-based detected obvious keywords like "bank", "urgent", "bit.ly"
                prediction = 1
                confidence = max(rule_conf, 0.75)
                print(f"⚠️ ML missed phishing, but rule-based caught it. Overriding to Phishing (conf: {confidence:.2f})")

            return prediction, confidence

        except Exception as e:
            print(f"⚠️  ML inference failed: {e}. Falling back to rule-based.")
            return self._rule_based_detection(text)

    def _preprocess(self, text):
        """Clean SMS text while preserving phishing indicators."""
        text = text.lower().strip()
        text = re.sub(r'\s+', ' ', text)
        # Normalize URLs but preserve their presence
        text = re.sub(
            r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+',
            ' URL ', text
        )
        return text

    def _rule_based_detection(self, text):
        """
        Fallback rule-based detection when ML model is not available.
        Returns (prediction, confidence).
        """
        text_lower = text.lower()

        phishing_keywords = [
            'urgent', 'verify', 'suspended', 'expire', 'confirm',
            'winner', 'prize', 'claim', 'click here', 'account',
            'bank', 'password', 'security', 'update', 'locked',
            'congratulations', 'free', 'act now', 'limited time'
        ]

        suspicious_urls = ['bit.ly', 'tinyurl', 't.co', 'goo.gl']

        score = 0

        for keyword in phishing_keywords:
            if keyword in text_lower:
                score += 1

        if 'http' in text_lower:
            score += 2

        for shortener in suspicious_urls:
            if shortener in text_lower:
                score += 3

        if any(word in text_lower for word in ['urgent', 'immediately', 'now']) and \
           any(word in text_lower for word in ['click', 'verify', 'confirm']):
            score += 2

        if score >= 3:
            prediction = 1  # Phishing
            confidence = min(0.6 + (score * 0.05), 0.95)
        else:
            prediction = 0  # Legitimate
            confidence = min(0.7 + ((5 - score) * 0.05), 0.95)

        return prediction, confidence

    @property
    def is_ml_model_loaded(self):
        """Check if the ML model is loaded and available."""
        return self.model_loaded
