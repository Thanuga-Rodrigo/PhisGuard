# explainability.py

import re
from typing import Dict, List

class ExplanationGenerator:
    def __init__(self):
        self.threat_indicators = {
            'urgency': ['urgent', 'immediate', 'act now', 'limited time', 'expires'],
            'suspicious_urls': ['bit.ly', 'tinyurl', 'suspicious domain patterns'],
            'financial_pressure': ['bank', 'account', 'verify', 'suspended', 'confirm'],
            'prize_scam': ['winner', 'prize', 'congratulations', 'claim', 'free'],
            'impersonation': ['verify your', 'confirm your', 'update your']
        }
    
    def generate_explanation(self, text: str, prediction: int, confidence: float) -> Dict:
        """
        Generate human-readable explanation for phishing detection
        """
        explanation = {
            'is_phishing': prediction == 1,
            'confidence': confidence,
            'threat_level': self._determine_threat_level(prediction, confidence),
            'indicators': [],
            'explanation_text': '',
            'recommended_actions': []
        }
        
        if prediction == 1:  # Phishing detected
            # Extract threat indicators
            indicators_found = self._extract_indicators(text)
            explanation['indicators'] = indicators_found
            
            # Generate natural language explanation
            explanation['explanation_text'] = self._create_explanation_text(indicators_found)
            
            # Provide recommendations
            explanation['recommended_actions'] = self._get_recommendations(indicators_found)
        else:
            explanation['explanation_text'] = "This message appears to be legitimate. No phishing indicators detected."
            explanation['recommended_actions'] = ["You can safely read this message"]
        
        return explanation
    
    def _extract_indicators(self, text: str) -> List[Dict]:
        """
        Extract specific phishing indicators from text
        """
        indicators = []
        text_lower = text.lower()
        
        for category, keywords in self.threat_indicators.items():
            found_keywords = [kw for kw in keywords if kw in text_lower]
            if found_keywords:
                indicators.append({
                    'category': category,
                    'keywords': found_keywords
                })
        
        # Check for URLs
        urls = re.findall(r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+', text)
        if urls:
            indicators.append({
                'category': 'suspicious_url',
                'urls': urls
            })
        
        return indicators
    
    def _create_explanation_text(self, indicators: List[Dict]) -> str:
        """
        Create simple, non-technical explanation
        """
        explanations = []
        
        for indicator in indicators:
            category = indicator['category']
            
            if category == 'urgency':
                explanations.append("⚠️ This message uses urgent language to pressure you into acting quickly")
            elif category == 'financial_pressure':
                explanations.append("💳 This message mentions your bank account and asks you to verify information")
            elif category == 'suspicious_url':
                explanations.append(f"🔗 This message contains a suspicious link: {indicator['urls'][0] if indicator.get('urls') else 'hidden link'}")
            elif category == 'prize_scam':
                explanations.append("🎁 This message claims you won a prize you didn't enter")
            elif category == 'impersonation':
                explanations.append("👤 This message tries to impersonate a trusted organization")
        
        if not explanations:
            explanations.append("🚨 This message shows patterns commonly used in phishing attacks")
        
        return "\n".join(explanations)
    
    def _get_recommendations(self, indicators: List[Dict]) -> List[str]:
        """
        Provide actionable recommendations
        """
        recommendations = [
            "❌ Do NOT click any links in this message",
            "🗑️ Delete this message immediately",
        ]
        
        # Add context-specific recommendations
        for indicator in indicators:
            if indicator['category'] == 'financial_pressure':
                recommendations.append("📞 Contact your bank directly using their official number")
            elif indicator['category'] == 'suspicious_url':
                recommendations.append("🔍 Never enter passwords on suspicious websites")
        
        recommendations.append("📢 Report this message as spam")
        
        return recommendations
    
    def _determine_threat_level(self, prediction: int, confidence: float) -> str:
        """
        Determine threat severity level
        """
        if prediction == 0:  # Legitimate
            return "SAFE"
        if confidence >= 0.9:
            return "HIGH"
        elif confidence >= 0.7:
            return "MEDIUM"
        else:
            return "LOW"

# Usage example
def generate_alert_for_sms(sms_text: str, model_output: Dict):
    """
    Generate complete alert with explanation
    """
    explainer = ExplanationGenerator()
    
    explanation = explainer.generate_explanation(
        text=sms_text,
        prediction=model_output['prediction'],
        confidence=model_output['confidence']
    )
    
    return explanation