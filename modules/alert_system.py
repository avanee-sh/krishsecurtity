"""
Alert System for KRISH-SOC
Generates and manages security alerts.
"""

import json
import os
from datetime import datetime
from typing import List, Dict


class AlertSystem:
    """Manages security alerts and notifications."""

    def __init__(self, log_path: str = "logs/soc_alerts.log"):
        self.log_path = log_path
        self.alerts = []
        self._ensure_log_dir()

    def _ensure_log_dir(self):
        """Ensure log directory exists."""
        os.makedirs(os.path.dirname(self.log_path), exist_ok=True)

    def create_alert(self, threat: Dict) -> Dict:
        """Create a new alert from a threat detection."""
        alert = {
            "alert_id": f"ALERT-{len(self.alerts) + 1:04d}",
            "timestamp": threat.get("timestamp", datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
            "threat_id": threat.get("threat_id", "UNKNOWN"),
            "severity": threat.get("severity", "Medium"),
            "description": threat.get("description", "Unknown threat"),
            "event_count": threat.get("event_count", 1),
            "status": "Open",
            "source_event": threat.get("source_event", {})
        }

        self.alerts.append(alert)
        self._save_alert(alert)
        return alert

    def _save_alert(self, alert: Dict):
        """Save alert to log file."""
        try:
            with open(self.log_path, 'a') as f:
                f.write(json.dumps(alert) + "\n")
        except:
            pass

    def get_alerts(self, status: str = None, limit: int = 100) -> List[Dict]:
        """Get alerts, optionally filtered by status."""
        if status:
            return [a for a in self.alerts if a.get("status") == status][-limit:]
        return self.alerts[-limit:]

    def resolve_alert(self, alert_id: str) -> bool:
        """Mark an alert as resolved."""
        for alert in self.alerts:
            if alert["alert_id"] == alert_id:
                alert["status"] = "Resolved"
                alert["resolved_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                return True
        return False

    def get_alert_count_by_severity(self) -> Dict:
        """Get count of open alerts by severity."""
        summary = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
        for alert in self.alerts:
            if alert.get("status") == "Open":
                severity = alert.get("severity", "Info")
                if severity in summary:
                    summary[severity] += 1
        return summary