# KRISH-SOC Configuration
APP_NAME = "KRISH-SOC"
APP_VERSION = "1.0.0"
APP_DESCRIPTION = "Security Operations Center Tool for Windows"

# Monitoring settings
MONITOR_INTERVAL = 2  # seconds
MAX_ALERTS_DISPLAY = 100

# Windows Event Logs to monitor
EVENT_LOGS = ["Security", "System", "Application"]

# Suspicious Event IDs
SUSPICIOUS_EVENTS = {
    4624: "Successful Logon",
    4625: "Failed Logon",
    4672: "Special Privileges Assigned",
    4688: "New Process Created",
    4697: "Service Installed",
    7045: "Service Installed (SCM)",
    1102: "Audit Log Cleared"
}

# Threat severity levels
SEVERITY_LEVELS = {
    "Critical": "#e74c3c",
    "High": "#e67e22",
    "Medium": "#f39c12",
    "Low": "#2ecc71",
    "Info": "#3498db"
}

# File paths to monitor (sensitive directories)
import os
MONITOR_PATHS = [
    "C:\\Windows\\System32",
    "C:\\Windows\\SysWOW64",
    os.path.expanduser("~\\Documents")
]

# Threat signatures
THREAT_SIGNATURES = {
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