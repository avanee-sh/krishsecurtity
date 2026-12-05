"""
Threat Detector for KRISH-SOC
Analyzes events and detects security threats based on signatures.
"""

from typing import List, Dict, Optional
from datetime import datetime, timedelta
import json
import os


class ThreatDetector:
    """Detects threats based on event patterns and signatures."""

    def __init__(self, signatures_path: str = None):
        self.signatures = self._load_signatures(signatures_path)
        self.event_history = []
        self.alerts = []

    def _load_signatures(self, path: str = None) -> Dict:
        """Load threat signatures from JSON file."""
        default_signatures = {
            "brute_force": {
                "pattern": "4625",
                "threshold": 5,
                "timeframe": 60,
                "severity": "High",
                "description": "Multiple failed login attempts detected"
            },
            "privilege_escalation": {
                "pattern": "4672",
                "threshold": 1,
                "timeframe": 60,
                "severity": "Critical",
                "description": "Special privileges assigned to account"
            },
            "log_cleared": {
                "pattern": "1102",
                "threshold": 1,
                "timeframe": 60,
                "severity": "High",
                "description": "Security audit log was cleared"
            },
            "suspicious_process": {
                "pattern": "4688",
                "threshold": 1,
                "timeframe": 60,
                "severity": "Medium",
                "description": "New process created"
            }
        }

        if path and os.path.exists(path):
            try:
                with open(path, 'r') as f:
                    return json.load(f)
            except:
                pass

        return default_signatures

    def analyze_event(self, event: Dict) -> Optional[Dict]:
        """Analyze a single event for threats."""
        self.event_history.append(event)

        cutoff = datetime.now() - timedelta(minutes=10)
        self.event_history = [
            e for e in self.event_history
            if datetime.strptime(e["timestamp"], "%Y-%m-%d %H:%M:%S") > cutoff
        ]

        for sig_id, signature in self.signatures.items():
            threat = self._check_signature(event, signature, sig_id)
            if threat:
                self.alerts.append(threat)
                return threat

        return None

    def _check_signature(self, event: Dict, signature: Dict, sig_id: str) -> Optional[Dict]:
        """Check if an event matches a threat signature."""
        event_id = str(event.get("event_id", ""))

        if event_id != signature.get("pattern", ""):
            return None

        timeframe = signature.get("timeframe", 60)
        cutoff = datetime.now() - timedelta(seconds=timeframe)

        matching_events = [
            e for e in self.event_history
            if str(e.get("event_id", "")) == signature.get("pattern", "")
            and datetime.strptime(e["timestamp"], "%Y-%m-%d %H:%M:%S") > cutoff
        ]

        if len(matching_events) >= signature.get("threshold", 1):
            return {
                "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "threat_id": sig_id,
                "severity": signature.get("severity", "Medium"),
                "description": signature.get("description", "Unknown threat"),
                "event_count": len(matching_events),
                "source_event": event
            }

        return None

    def get_alerts(self, limit: int = 100) -> List[Dict]:
        """Get recent alerts."""
        return self.alerts[-limit:]

    def get_threat_summary(self) -> Dict:
        """Get summary of threats by severity."""
        summary = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
        for alert in self.alerts:
            severity = alert.get("severity", "Info")
            if severity in summary:
                summary[severity] += 1
        return summary