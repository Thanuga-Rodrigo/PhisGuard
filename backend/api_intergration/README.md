<<<<<<< HEAD
# Backend API Integration

Flask-based REST API for PhishGuard mobile application.

## Features

- SMS text analysis for phishing detection
- URL verification via VirusTotal API
- Explainable AI feedback generation
- User feedback collection

## Setup

1. Install dependencies:
```bash
pip install flask flask-cors python-dotenv requests
```

2. Create `.env` file with your VirusTotal API key:
```
VIRUSTOTAL_API_KEY=your_key_here
```

3. Run server:
```bash
python app.py
```

Server will start on http://localhost:5000

## API Endpoints

### POST /analyze
Analyze SMS text for phishing indicators.

**Request:**
```json
{
    "text": "Your bank account has been suspended. Click here to verify.",
    "phone_number": "+1234567890"
}
```

**Response:**
```json
{
    "is_phishing": true,
    "confidence": 0.92,
    "threat_level": "high",
    "explanation": {
        "indicators": [...],
        "explanation_text": "...",
        "recommended_actions": [...]
    },
    "urls_checked": [...]
}
```

### POST /check_url
Check a specific URL using VirusTotal.

**Request:**
```json
{
    "url": "http://suspicious-site.com"
}
```

### POST /feedback
Submit user feedback.

**Request:**
```json
{
    "message_id": "123",
    "was_correct": true,
    "actual_label": "phishing"
}
```

## Notes

- Currently uses rule-based detection as fallback
- TODO: Integrate actual TFLite model inference
- VirusTotal API has rate limits (4 requests/minute for free tier)
=======
# PhisGuard
On-Device AI-Powered Phishing Detection with Generative Explanatory Alerts
>>>>>>> adf4c63d5b61fba5f51d71219d5378c195dcfe8e
