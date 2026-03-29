"""
PhishGuard Database Manager
SQLite database for storing detection history and user feedback.
"""

import sqlite3
import json
import os
from datetime import datetime, timedelta
from pathlib import Path


class DatabaseManager:
    """SQLite database manager for PhishGuard detection history and feedback."""

    def __init__(self, db_path=None):
        if db_path is None:
            project_root = Path(__file__).parent.parent.parent
            db_path = str(project_root / 'phishguard.db')

        self.db_path = db_path
        self._init_db()

    def _init_db(self):
        """Initialize database tables."""
        with self._get_connection() as conn:
            cursor = conn.cursor()

            # Detection history table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS detections (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    sender TEXT DEFAULT 'Unknown',
                    message_text TEXT NOT NULL,
                    is_phishing INTEGER NOT NULL,
                    confidence REAL NOT NULL,
                    threat_level TEXT NOT NULL,
                    explanation TEXT,
                    indicators TEXT,
                    recommendations TEXT,
                    urls_checked TEXT,
                    model_used TEXT DEFAULT 'rule_based',
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
                )
            ''')

            # User feedback table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS feedback (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    detection_id INTEGER,
                    was_correct INTEGER,
                    actual_label TEXT,
                    user_comment TEXT,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (detection_id) REFERENCES detections(id)
                )
            ''')

            conn.commit()

    def _get_connection(self):
        """Get a database connection."""
        return sqlite3.connect(self.db_path)

    def save_detection(self, sender, message_text, is_phishing, confidence,
                       threat_level, explanation=None, indicators=None,
                       recommendations=None, urls_checked=None, model_used='rule_based'):
        """Save a detection result to the database."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO detections 
                (sender, message_text, is_phishing, confidence, threat_level,
                 explanation, indicators, recommendations, urls_checked, model_used)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                sender,
                message_text,
                1 if is_phishing else 0,
                confidence,
                threat_level,
                json.dumps(explanation) if explanation else None,
                json.dumps(indicators) if indicators else None,
                json.dumps(recommendations) if recommendations else None,
                json.dumps(urls_checked) if urls_checked else None,
                model_used
            ))
            conn.commit()
            return cursor.lastrowid

    def save_feedback(self, detection_id, was_correct, actual_label=None, user_comment=None):
        """Save user feedback on a detection."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO feedback (detection_id, was_correct, actual_label, user_comment)
                VALUES (?, ?, ?, ?)
            ''', (detection_id, 1 if was_correct else 0, actual_label, user_comment))
            conn.commit()
            return cursor.lastrowid

    def get_history(self, limit=50, offset=0):
        """Get detection history ordered by most recent first."""
        with self._get_connection() as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            cursor.execute('''
                SELECT * FROM detections 
                ORDER BY timestamp DESC 
                LIMIT ? OFFSET ?
            ''', (limit, offset))
            rows = cursor.fetchall()
            return [self._row_to_dict(row) for row in rows]

    def get_detection_by_id(self, detection_id):
        """Get a specific detection by ID."""
        with self._get_connection() as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            cursor.execute('SELECT * FROM detections WHERE id = ?', (detection_id,))
            row = cursor.fetchone()
            return self._row_to_dict(row) if row else None

    def get_stats(self):
        """Get aggregate detection statistics."""
        with self._get_connection() as conn:
            cursor = conn.cursor()

            # Total scanned
            cursor.execute('SELECT COUNT(*) FROM detections')
            total_scanned = cursor.fetchone()[0]

            # Total phishing detected
            cursor.execute('SELECT COUNT(*) FROM detections WHERE is_phishing = 1')
            phishing_detected = cursor.fetchone()[0]

            # Blocked this week
            week_ago = (datetime.now() - timedelta(days=7)).strftime('%Y-%m-%d %H:%M:%S')
            cursor.execute(
                'SELECT COUNT(*) FROM detections WHERE is_phishing = 1 AND timestamp >= ?',
                (week_ago,)
            )
            blocked_this_week = cursor.fetchone()[0]

            # Average confidence
            cursor.execute('SELECT AVG(confidence) FROM detections WHERE is_phishing = 1')
            avg_confidence = cursor.fetchone()[0] or 0.0

            # Detections today
            today = datetime.now().strftime('%Y-%m-%d')
            cursor.execute(
                'SELECT COUNT(*) FROM detections WHERE date(timestamp) = ?',
                (today,)
            )
            detections_today = cursor.fetchone()[0]

            # Model usage stats
            cursor.execute(
                'SELECT model_used, COUNT(*) FROM detections GROUP BY model_used'
            )
            model_usage = dict(cursor.fetchall())

            return {
                'total_scanned': total_scanned,
                'phishing_detected': phishing_detected,
                'legitimate_detected': total_scanned - phishing_detected,
                'blocked_this_week': blocked_this_week,
                'detections_today': detections_today,
                'avg_phishing_confidence': round(avg_confidence, 4),
                'model_usage': model_usage
            }

    def delete_detection(self, detection_id):
        """Delete a detection record."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('DELETE FROM detections WHERE id = ?', (detection_id,))
            conn.commit()
            return cursor.rowcount > 0

    def mark_as_safe(self, detection_id):
        """Mark a detection as safe (false positive)."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                'UPDATE detections SET is_phishing = 0, threat_level = ? WHERE id = ?',
                ('SAFE', detection_id)
            )
            conn.commit()
            # Also record as feedback
            self.save_feedback(detection_id, was_correct=False,
                             actual_label='legitimate',
                             user_comment='User marked as safe')
            return cursor.rowcount > 0

    def _row_to_dict(self, row):
        """Convert a database row to a dictionary."""
        d = dict(row)
        # Parse JSON fields
        for field in ['explanation', 'indicators', 'recommendations', 'urls_checked']:
            if d.get(field):
                try:
                    d[field] = json.loads(d[field])
                except (json.JSONDecodeError, TypeError):
                    pass
        return d
