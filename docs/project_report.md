# Project Report: KRISH-SOC — Security Operations Center Tool

## 1. Introduction

### 1.1 Project Title
KRISH-SOC — Security Operations Center Tool for Windows

### 1.2 Domain
Cyber Security

### 1.3 Academic Level
MCA (Master of Computer Applications) — Mini Project

### 1.4 Problem Statement
Security Operations Centers (SOCs) monitor, detect, and respond to security incidents. Enterprise SOC solutions are expensive. KRISH-SOC provides an accessible, educational SOC tool for Windows that monitors system events, processes, network connections, and file changes in real-time.

## 2. Objectives

1. Develop a Windows-compatible desktop SOC application
2. Monitor Windows Event Logs for security events
3. Detect suspicious process activity
4. Monitor network connections for suspicious behavior
5. Track file integrity in sensitive directories
6. Generate and manage security alerts
7. Provide an intuitive GUI dashboard

## 3. Scope

### 3.1 Included Features
- Windows Event Log monitoring (Security, System, Application)
- Process monitoring with suspicious activity detection
- Network connection monitoring
- File integrity monitoring
- Pattern-based threat detection
- Alert generation and management
- Real-time dashboard with statistics

### 3.2 Limitations
- Not a replacement for enterprise SOC solutions
- Requires administrator privileges
- Basic pattern matching, no AI/ML detection
- Windows-only platform

## 4. Methodology

### 4.1 Development Approach
- **Language:** Python 3.8+
- **GUI Framework:** Tkinter
- **Monitoring:** psutil, pywin32, watchdog
- **Platform:** Windows 10/11

### 4.2 Module Architecture
```
KRISH-SOC Application
├── main.py (GUI Controller)
├── config.py (Configuration)
├── modules/
│   ├── log_monitor.py
│   ├── process_monitor.py
│   ├── network_monitor.py
│   ├── file_monitor.py
│   ├── threat_detector.py
│   └── alert_system.py
├── data/
│   └── threat_signatures.json
└── logs/
```

## 5. Testing

### 5.1 Test Cases

| Test ID | Module | Test Case | Expected Result |
|---------|--------|-----------|-----------------|
| TC01 | Log Monitor | Security event logged | Event captured and displayed |
| TC02 | Process Monitor | New process started | Process detected and listed |
| TC03 | Network Monitor | Network connection made | Connection logged |
| TC04 | File Monitor | File created in Documents | File change detected |
| TC05 | Threat Detector | Multiple failed logins | Brute force alert generated |
| TC06 | Alert System | Threat detected | Alert created and logged |

## 6. Conclusion

KRISH-SOC provides a comprehensive, easy-to-use SOC toolkit for Windows. It addresses key cyber security monitoring concerns with a modular design that allows for easy extension.

## 7. References

1. Python psutil documentation
2. Microsoft Windows Event Log documentation
3. OWASP Security Monitoring Guidelines