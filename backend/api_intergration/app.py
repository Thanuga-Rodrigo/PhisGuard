"""
PhishGuard Backend API Server
Provides REST endpoints for phishing detection, URL verification,
detection history, and statistics.
"""

import os
import re
from flask import Flask, request, jsonify
from flask_cors import CORS
import sys
from pathlib import Path
from dotenv import load_dotenv
import requests

# Add parent directories to path
sys.path.append(str(Path(__file__).parent.parent))
from explainability.explanation_generator import ExplanationGenerator

# Local modules
from ml_model import PhishingMLModel
from database import DatabaseManager
from google_safe_browsing import GoogleSafeBrowsingService

# Load environment variables
load_dotenv()

app = Flask(__name__)
CORS(app)  # Enable CORS for Android app

# Initialize components
explanation_generator = ExplanationGenerator()
ml_model = PhishingMLModel()
db = DatabaseManager()
safe_browsing = GoogleSafeBrowsingService()
VIRUSTOTAL_API_KEY = os.getenv('VIRUSTOTAL_API_KEY', '')

# Confidence threshold for cloud API fallback
CLOUD_FALLBACK_THRESHOLD = 0.7


@app.route('/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({
        'status': 'healthy',
        'service': 'PhishGuard API',
        'version': '1.0.0',
        'ml_model_loaded': ml_model.is_ml_model_loaded,
        'virustotal_configured': bool(VIRUSTOTAL_API_KEY),
        'safe_browsing_configured': safe_browsing.is_configured
    })


@app.route('/analyze', methods=['POST'])
def analyze_sms():
    """
    Analyze SMS text for phishing indicators using hybrid detection.

    Request body:
    {
        "text": "Your bank account has been suspended...",
        "phone_number": "+1234567890" (optional),
        "sender": "Unknown" (optional)
    }

    Response:
    {
        "is_phishing": true,
        "confidence": 0.95,
        "threat_level": "high",
        "explanation": {...},
        "urls_checked": [...],
        "detection_id": 1
    }
    """
    try:
        data = request.get_json()

        if not data or 'text' not in data:
            return jsonify({'error': 'Missing text field'}), 400

        text = data['text']
        sender = data.get('sender', data.get('phone_number', 'Unknown'))

        # Step 1: Run ML model prediction (or rule-based fallback)
        prediction, confidence = ml_model.predict(text)
        model_used = 'mobilebert' if ml_model.is_ml_model_loaded else 'rule_based'

        # Step 2: If confidence is moderate, also check URLs with cloud APIs
        urls_checked = []
        extracted_urls = extract_urls(text)

        if extracted_urls:
            # Check with VirusTotal
            vt_results = check_urls_virustotal(text)
            urls_checked.extend(vt_results)

            # Check with Google Safe Browsing
            gsb_results = safe_browsing.check_urls(extracted_urls[:5])
            urls_checked.extend(gsb_results)

            # If any URL is flagged as malicious, boost phishing confidence
            any_url_malicious = any(
                r.get('is_threat', False) or r.get('malicious', 0) > 0
                for r in urls_checked if r.get('checked', False)
            )
            if any_url_malicious and prediction == 0:
                prediction = 1
                confidence = max(confidence, 0.85)

        # Step 3: Generate explanation
        explanation = explanation_generator.generate_explanation(
            text, prediction, confidence
        )

        # Step 4: Store detection in database
        detection_id = db.save_detection(
            sender=sender,
            message_text=text,
            is_phishing=(prediction == 1),
            confidence=confidence,
            threat_level=explanation['threat_level'],
            explanation=explanation.get('explanation_text'),
            indicators=explanation.get('indicators'),
            recommendations=explanation.get('recommended_actions'),
            urls_checked=urls_checked,
            model_used=model_used
        )

        return jsonify({
            'detection_id': detection_id,
            'is_phishing': prediction == 1,
            'confidence': float(confidence),
            'threat_level': explanation['threat_level'],
            'explanation': explanation,
            'urls_checked': urls_checked,
            'model_used': model_used,
            'timestamp': request.headers.get('X-Timestamp', '')
        })

    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/check_url', methods=['POST'])
def check_url():
    """
    Check a specific URL using VirusTotal and Google Safe Browsing APIs.

    Request body:
    {
        "url": "http://suspicious-site.com"
    }
    """
    try:
        data = request.get_json()

        if not data or 'url' not in data:
            return jsonify({'error': 'Missing url field'}), 400

        url = data['url']
        results = {
            'url': url,
            'virustotal': check_url_virustotal(url),
            'google_safe_browsing': safe_browsing.check_url(url)
        }

        # Determine overall threat status
        vt_threat = results['virustotal'].get('is_threat', False)
        gsb_threat = results['google_safe_browsing'].get('is_threat', False)
        results['is_threat'] = vt_threat or gsb_threat

        return jsonify(results)

    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/feedback', methods=['POST'])
def submit_feedback():
    """
    Submit user feedback on detection accuracy.

    Request body:
    {
        "detection_id": 1,
        "was_correct": true,
        "actual_label": "phishing",
        "user_comment": "This was correct"
    }
    """
    try:
        data = request.get_json()

        if not data:
            return jsonify({'error': 'Missing request body'}), 400

        detection_id = data.get('detection_id')
        was_correct = data.get('was_correct', True)
        actual_label = data.get('actual_label')
        user_comment = data.get('user_comment')

        feedback_id = db.save_feedback(
            detection_id=detection_id,
            was_correct=was_correct,
            actual_label=actual_label,
            user_comment=user_comment
        )

        return jsonify({
            'status': 'success',
            'feedback_id': feedback_id,
            'message': 'Feedback recorded. Thank you!'
        })

    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/history', methods=['GET'])
def get_history():
    """
    Get detection history.

    Query params:
        limit (int): Number of results (default: 50)
        offset (int): Offset for pagination (default: 0)
    """
    try:
        limit = request.args.get('limit', 50, type=int)
        offset = request.args.get('offset', 0, type=int)

        history = db.get_history(limit=limit, offset=offset)

        return jsonify({
            'count': len(history),
            'history': history
        })

    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/history/<int:detection_id>', methods=['GET'])
def get_detection(detection_id):
    """Get a specific detection by ID."""
    try:
        detection = db.get_detection_by_id(detection_id)
        if detection:
            return jsonify(detection)
        return jsonify({'error': 'Detection not found'}), 404

    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/history/<int:detection_id>', methods=['DELETE'])
def delete_detection(detection_id):
    """Delete a detection record."""
    try:
        if db.delete_detection(detection_id):
            return jsonify({'status': 'success', 'message': 'Detection deleted'})
        return jsonify({'error': 'Detection not found'}), 404

    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/history/<int:detection_id>/mark_safe', methods=['POST'])
def mark_safe(detection_id):
    """Mark a detection as safe (false positive)."""
    try:
        if db.mark_as_safe(detection_id):
            return jsonify({'status': 'success', 'message': 'Detection marked as safe'})
        return jsonify({'error': 'Detection not found'}), 404

    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/stats', methods=['GET'])
def get_stats():
    """Get aggregate detection statistics."""
    try:
        stats = db.get_stats()
        return jsonify(stats)

    except Exception as e:
        return jsonify({'error': str(e)}), 500


# ─── Helper Functions ───────────────────────────────────────────


def extract_urls(text):
    """Extract URLs from text."""
    url_pattern = r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+'
    return re.findall(url_pattern, text)


def check_urls_virustotal(text):
    """Extract URLs from text and check them with VirusTotal."""
    urls = extract_urls(text)

    results = []
    for url in urls[:3]:  # Limit to 3 URLs to avoid API rate limits
        result = check_url_virustotal(url)
        results.append(result)

    return results


def check_url_virustotal(url):
    """Check a single URL with VirusTotal API."""
    if not VIRUSTOTAL_API_KEY:
        return {
            'url': url,
            'checked': False,
            'source': 'virustotal',
            'error': 'VirusTotal API key not configured'
        }

    try:
        headers = {'x-apikey': VIRUSTOTAL_API_KEY}

        # Submit URL for scanning
        response = requests.post(
            'https://www.virustotal.com/api/v3/urls',
            headers=headers,
            data={'url': url},
            timeout=10
        )

        if response.status_code == 200:
            data = response.json()
            analysis_id = data['data']['id']

            # Get analysis results
            analysis_response = requests.get(
                f'https://www.virustotal.com/api/v3/analyses/{analysis_id}',
                headers=headers,
                timeout=10
            )

            if analysis_response.status_code == 200:
                analysis_data = analysis_response.json()
                stats = analysis_data['data']['attributes']['stats']

                return {
                    'url': url,
                    'checked': True,
                    'source': 'virustotal',
                    'malicious': stats.get('malicious', 0),
                    'suspicious': stats.get('suspicious', 0),
                    'harmless': stats.get('harmless', 0),
                    'undetected': stats.get('undetected', 0),
                    'is_threat': stats.get('malicious', 0) > 0
                }

        return {
            'url': url,
            'checked': False,
            'source': 'virustotal',
            'error': f'API error: {response.status_code}'
        }

    except Exception as e:
        return {
            'url': url,
            'checked': False,
            'source': 'virustotal',
            'error': str(e)
        }


# ─── Main ───────────────────────────────────────────────────────

if __name__ == '__main__':
    print("=" * 60)
    print("PhishGuard Backend API Server")
    print("=" * 60)
    print(f"ML Model:            {'MobileBERT ✓' if ml_model.is_ml_model_loaded else 'Rule-based (fallback) ✗'}")
    print(f"VirusTotal API:      {'Configured ✓' if VIRUSTOTAL_API_KEY else 'Not configured ✗'}")
    print(f"Safe Browsing API:   {'Configured ✓' if safe_browsing.is_configured else 'Not configured ✗'}")
    print(f"Database:            Initialized ✓")
    print("=" * 60)
    print("\nEndpoints:")
    print("  GET  /health                          - Health check")
    print("  POST /analyze                         - Analyze SMS for phishing")
    print("  POST /check_url                       - Check URL with VirusTotal + Safe Browsing")
    print("  POST /feedback                        - Submit user feedback")
    print("  GET  /history                         - Get detection history")
    print("  GET  /history/<id>                    - Get specific detection")
    print("  DELETE /history/<id>                  - Delete detection")
    print("  POST /history/<id>/mark_safe          - Mark as safe")
    print("  GET  /stats                           - Get detection statistics")
    print("\nStarting server on http://localhost:5002")
    print("=" * 60)

    app.run(debug=True, host='0.0.0.0', port=5002)
