# User Guide: KRISH-SOC Security Tool

## Installation

1. Ensure Python 3.8+ is installed on Windows
2. Install dependencies: `pip install -r requirements.txt`
3. Run as Administrator: `python main.py`

## Using Each Module

### Dashboard Tab
- View real-time statistics (Total Events, Total Alerts, Critical/High/Medium/Low)
- See threat detections as they happen

### Alerts Tab
- View all generated alerts with severity levels
- Refresh or clear alerts

### Processes Tab
- View all running processes with PID, Name, User, CPU%, Memory%
- Suspicious processes are flagged in the Activity Log

### Network Tab
- View active network connections with Local/Remote addresses and Status
- Suspicious connections are flagged in the Activity Log

## Safety Warnings

- **Run as Administrator** required for Windows Event Log access
- **Educational use only** — not for production environments
- Some antivirus software may flag monitoring activity

## Troubleshooting

| Problem | Solution |
|---------|----------|
| `ModuleNotFoundError` | Run `pip install -r requirements.txt` |
| Permission denied | Run Command Prompt as Administrator |
| No events showing | Ensure Windows Event Logging is enabled |