"""
Unit Tests for KRISH-SOC Modules
Run with: python -m pytest tests/test_modules.py
Or: python tests/test_modules.py
"""

import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from modules.threat_detector import ThreatDetector
from modules.alert_system import AlertSystem


class TestThreatDetector(unittest.TestCase):
    """Tests for threat detection."""

    def setUp(self):
        self.detector = ThreatDetector()

    def test_brute_force_detection(self):
        """Test brute force detection with multiple failed logins."""
        for i in range(6):
            event = {
                "timestamp": "2026-12-05 10:00:00",
                "source": "Security",
                "event_id": 4625,
                "message": "Failed logon"
            }
            result = self.detector.analyze_event(event)
            if result:
                self.assertEqual(result["threat_id"], "brute_force")
                break
        else:
            self.fail("Brute force not detected after 6 events")

    def test_threat_summary(self):
        """Test threat summary generation."""
        summary = self.detector.get_threat_summary()
        self.assertIn("Critical", summary)
        self.assertIn("High", summary)
        self.assertIn("Medium", summary)


class TestAlertSystem(unittest.TestCase):
    """Tests for alert system."""

    def setUp(self):
        self.alert_system = AlertSystem(log_path="logs/test_alerts.log")

    def test_create_alert(self):
        """Test alert creation."""
        threat = {
            "timestamp": "2026-12-05 10:00:00",
            "threat_id": "test_001",
            "severity": "High",
            "description": "Test threat",
            "event_count": 1,
            "source_event": {}
        }
        alert = self.alert_system.create_alert(threat)
        self.assertEqual(alert["threat_id"], "test_001")
        self.assertEqual(alert["severity"], "High")
        self.assertEqual(alert["status"], "Open")

    def test_resolve_alert(self):
        """Test alert resolution."""
        threat = {
            "timestamp": "2026-12-05 10:00:00",
            "threat_id": "test_002",
            "severity": "Medium",
            "description": "Test threat 2",
            "event_count": 1,
            "source_event": {}
        }
        self.alert_system.create_alert(threat)
        result = self.alert_system.resolve_alert("ALERT-0001")
        self.assertTrue(result)


if __name__ == "__main__":
    import unittest
    unittest.main()