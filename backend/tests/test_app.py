"""
PhishGuard Backend Tests
Tests for all API endpoints, ML model inference, and database operations.
"""

import pytest
import json
import sys
import os
from pathlib import Path

# Add the api_intergration directory to path
sys.path.insert(0, str(Path(__file__).parent.parent / 'api_intergration'))

from app import app
from database import DatabaseManager
from ml_model import PhishingMLModel


@pytest.fixture
def client():
    """Create test client."""
    app.config['TESTING'] = True
    with app.test_client() as client:
        yield client


@pytest.fixture
def test_db(tmp_path):
    """Create a temporary test database."""
    db = DatabaseManager(str(tmp_path / 'test.db'))
    return db


# ─── Health Check Tests ─────────────────────────────────────────

class TestHealthCheck:
    def test_health_endpoint(self, client):
        response = client.get('/health')
        assert response.status_code == 200
        data = json.loads(response.data)
        assert data['status'] == 'healthy'
        assert data['service'] == 'PhishGuard API'
        assert 'ml_model_loaded' in data


# ─── Analysis Tests ─────────────────────────────────────────────

class TestAnalyze:
    def test_analyze_phishing_message(self, client):
        """Test that the analyze endpoint returns correct response structure."""
        response = client.post('/analyze',
            data=json.dumps({
                'text': 'URGENT: Your bank account has been suspended and locked! '
                        'Click here immediately to verify your password and confirm '
                        'your security update now: http://bit.ly/fake123'
            }),
            content_type='application/json'
        )
        assert response.status_code == 200
        data = json.loads(response.data)
        # Validate response structure (prediction depends on whether ML model is loaded)
        assert 'is_phishing' in data
        assert 'confidence' in data
        assert data['confidence'] > 0
        assert data['threat_level'] in ['HIGH', 'MEDIUM', 'LOW']
        assert 'explanation' in data
        assert 'detection_id' in data
        assert 'model_used' in data

    def test_analyze_legitimate_message(self, client):
        response = client.post('/analyze',
            data=json.dumps({
                'text': 'Hi, are we still meeting for lunch tomorrow at 12pm?'
            }),
            content_type='application/json'
        )
        assert response.status_code == 200
        data = json.loads(response.data)
        assert data['is_phishing'] is False

    def test_analyze_missing_text(self, client):
        response = client.post('/analyze',
            data=json.dumps({}),
            content_type='application/json'
        )
        assert response.status_code == 400

    def test_analyze_with_sender(self, client):
        response = client.post('/analyze',
            data=json.dumps({
                'text': 'You have won a prize! Claim now!',
                'sender': '+1234567890'
            }),
            content_type='application/json'
        )
        assert response.status_code == 200
        data = json.loads(response.data)
        assert 'detection_id' in data


# ─── URL Check Tests ────────────────────────────────────────────

class TestCheckUrl:
    def test_check_url_endpoint(self, client):
        response = client.post('/check_url',
            data=json.dumps({'url': 'http://example.com'}),
            content_type='application/json'
        )
        assert response.status_code == 200
        data = json.loads(response.data)
        assert 'url' in data

    def test_check_url_missing_field(self, client):
        response = client.post('/check_url',
            data=json.dumps({}),
            content_type='application/json'
        )
        assert response.status_code == 400


# ─── History Tests ───────────────────────────────────────────────

class TestHistory:
    def test_get_history(self, client):
        # First create a detection
        client.post('/analyze',
            data=json.dumps({'text': 'Test phishing message with http://bad.com'}),
            content_type='application/json'
        )

        response = client.get('/history')
        assert response.status_code == 200
        data = json.loads(response.data)
        assert 'history' in data
        assert 'count' in data

    def test_get_history_with_pagination(self, client):
        response = client.get('/history?limit=10&offset=0')
        assert response.status_code == 200


# ─── Stats Tests ─────────────────────────────────────────────────

class TestStats:
    def test_get_stats(self, client):
        response = client.get('/stats')
        assert response.status_code == 200
        data = json.loads(response.data)
        assert 'total_scanned' in data
        assert 'phishing_detected' in data
        assert 'blocked_this_week' in data


# ─── Feedback Tests ──────────────────────────────────────────────

class TestFeedback:
    def test_submit_feedback(self, client):
        # Create a detection first
        analyze_response = client.post('/analyze',
            data=json.dumps({'text': 'URGENT bank verify now http://fake.com'}),
            content_type='application/json'
        )
        detection_id = json.loads(analyze_response.data).get('detection_id')

        response = client.post('/feedback',
            data=json.dumps({
                'detection_id': detection_id,
                'was_correct': True,
                'actual_label': 'phishing',
                'user_comment': 'Correct detection'
            }),
            content_type='application/json'
        )
        assert response.status_code == 200
        data = json.loads(response.data)
        assert data['status'] == 'success'


# ─── Database Tests ──────────────────────────────────────────────

class TestDatabase:
    def test_save_and_retrieve_detection(self, test_db):
        detection_id = test_db.save_detection(
            sender='+1234567890',
            message_text='Test phishing SMS',
            is_phishing=True,
            confidence=0.95,
            threat_level='HIGH',
            explanation='Test explanation',
            model_used='mobilebert'
        )
        assert detection_id is not None

        detection = test_db.get_detection_by_id(detection_id)
        assert detection is not None
        assert detection['message_text'] == 'Test phishing SMS'
        assert detection['is_phishing'] == 1
        assert detection['confidence'] == 0.95

    def test_get_stats(self, test_db):
        test_db.save_detection('sender', 'legitimate msg', False, 0.9, 'LOW')
        test_db.save_detection('sender', 'phishing msg', True, 0.95, 'HIGH')

        stats = test_db.get_stats()
        assert stats['total_scanned'] == 2
        assert stats['phishing_detected'] == 1

    def test_mark_as_safe(self, test_db):
        detection_id = test_db.save_detection(
            'sender', 'false positive', True, 0.8, 'MEDIUM'
        )
        test_db.mark_as_safe(detection_id)

        detection = test_db.get_detection_by_id(detection_id)
        assert detection['is_phishing'] == 0
        assert detection['threat_level'] == 'SAFE'

    def test_delete_detection(self, test_db):
        detection_id = test_db.save_detection(
            'sender', 'to delete', True, 0.9, 'HIGH'
        )
        assert test_db.delete_detection(detection_id) is True
        assert test_db.get_detection_by_id(detection_id) is None

    def test_save_feedback(self, test_db):
        detection_id = test_db.save_detection(
            'sender', 'test', True, 0.9, 'HIGH'
        )
        feedback_id = test_db.save_feedback(detection_id, True, 'phishing', 'correct')
        assert feedback_id is not None


# ─── ML Model Tests ─────────────────────────────────────────────

class TestMLModel:
    def test_rule_based_detection_phishing(self):
        model = PhishingMLModel.__new__(PhishingMLModel)
        model.model_loaded = False
        prediction, confidence = model._rule_based_detection(
            'URGENT: Your bank account suspended! Click here to verify: http://bit.ly/fake'
        )
        assert prediction == 1
        assert confidence > 0.6

    def test_rule_based_detection_legitimate(self):
        model = PhishingMLModel.__new__(PhishingMLModel)
        model.model_loaded = False
        prediction, confidence = model._rule_based_detection(
            'Hi, are we still meeting for lunch tomorrow?'
        )
        assert prediction == 0
        assert confidence > 0.5
