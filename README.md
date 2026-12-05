# 🛡️ KRISH-SECURITY — Multi-Function Security Toolkit

**MCA Mini Project — Cyber Security**

A Windows-compatible cyber security toolkit with 5 integrated security modules for educational and demonstration purposes.

---

## 📋 Project Overview

| Detail | Information |
|--------|-------------|
| **Project Name** | KRISH-SECURITY — Multi-Function Security Toolkit |
| **Domain** | Cyber Security |
| **Level** | MCA Mini Project |
| **Platform** | Windows (Python 3.8+) |
| **GUI Framework** | Tkinter |
| **Encryption** | AES-256 (via cryptography library) |

---

## 🎯 Modules Included

| # | Module | Purpose |
|---|--------|---------|
| 1 | **Password Analyzer** | Analyzes password strength using entropy, pattern checks, and common password databases |
| 2 | **File Encryptor** | AES-256 encryption/decryption for files and folders |
| 3 | **Port Scanner** | TCP port scanning for localhost and remote hosts |
| 4 | **Secure Delete** | Permanent file deletion with multi-pass overwriting (DoD 5220.22-M style) |
| 5 | **Vulnerability Checker** | Scans for Windows security misconfigurations (firewall, updates, weak passwords, etc.) |

---

## 🚀 Installation & Setup

### Prerequisites
- Windows 10/11
- Python 3.8 or higher
- pip (Python package manager)

### Step 1: Clone or Extract
```bash
# Extract the project to a folder, e.g.:
C:\MCA_Projects\KRISH-SECURITY\
```

### Step 2: Install Dependencies
```bash
cd C:\MCA_Projects\KRISH-SECURITY\
pip install -r requirements.txt
```

### Step 3: Run the Application
```bash
python main.py
```

Or double-click `main.py` in Windows Explorer.

---

## 🔧 Module Details

### 1. Password Strength Analyzer
- Calculates password entropy (bits)
- Checks for: length, uppercase, lowercase, digits, special characters
- Detects common patterns (sequences, repetitions, keyboard patterns)
- Compares against common password lists
- Provides improvement suggestions

### 2. File Encryption/Decryption
- **Algorithm:** AES-256 in CBC mode
- **Key derivation:** PBKDF2 with SHA-256
- Encrypts single files or entire folders
- Generates `.encrypted` files
- Secure key handling (never stored on disk)

### 3. Network Port Scanner
- TCP connect scanning
- Scans common ports (21, 22, 23, 25, 53, 80, 110, 135, 139, 443, 445, 3389, etc.)
- Custom port range support
- Timeout configuration
- Displays open/closed/filtered status

### 4. Secure File Deletion
- Multi-pass data overwriting (3 passes: zeros, ones, random)
- Prevents forensic recovery
- Works on files and folders
- Verifies deletion completion

### 5. System Vulnerability Checker
- Checks Windows Firewall status
- Checks for automatic Windows Updates
- Scans for weak/blank local accounts
- Checks for SMBv1 protocol (deprecated, vulnerable)
- Checks for Remote Desktop settings
- Generates a risk report (Low/Medium/High/Critical)

---

## 📁 File Structure

```
KRISH-SECURITY_MCA_Project/
├── main.py                    # Application entry point
├── config.py                  # Configuration settings
├── requirements.txt           # Python dependencies
├── modules/
│   ├── password_analyzer.py
│   ├── file_encryptor.py
│   ├── port_scanner.py
│   ├── secure_delete.py
│   └── vuln_checker.py
├── assets/
│   └── icon.ico
├── docs/
│   ├── project_report.md
│   └── user_guide.md
└── tests/
    └── test_modules.py
```

---

## ⚠️ Disclaimer

**This project is for EDUCATIONAL PURPOSES ONLY.**

- Do not use port scanning on networks you do not own or have explicit permission to test
- Encryption keys are not recoverable if lost — back up important files before encrypting
- Secure deletion is irreversible
- The vulnerability checker is a basic scanner, not a professional security audit tool

---

## 📄 License

This project is developed for MCA academic purposes. Free to use and modify for educational use.

---

**Developed for:** MCA Cyber Security Mini Project  
**Platform:** Windows  
**Language:** Python 3