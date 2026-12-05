# Project Report: KRISH-SECURITY — Multi-Function Security Toolkit

## 1. Introduction

### 1.1 Project Title
KRISH-SECURITY — A Multi-Function Security Toolkit for Windows

### 1.2 Domain
Cyber Security

### 1.3 Academic Level
MCA (Master of Computer Applications) — Mini Project

### 1.4 Problem Statement
With the increasing number of cyber threats, individuals and small organizations need accessible tools to assess and improve their security posture. Existing professional security tools are often expensive, complex, or require advanced technical knowledge. KRISH-SECURITY provides an integrated, user-friendly toolkit with essential security functions for educational and personal use.

## 2. Objectives

1. Develop a Windows-compatible desktop application with multiple security modules
2. Implement password strength analysis with entropy calculation
3. Provide AES-256 file encryption/decryption capabilities
4. Build a TCP port scanner for network reconnaissance
5. Implement secure file deletion to prevent forensic recovery
6. Create a system vulnerability checker for Windows misconfigurations
7. Provide an intuitive GUI using Tkinter

## 3. Scope

### 3.1 Included Features
- Password strength analyzer with scoring and suggestions
- File/folder encryption using AES-256 (PBKDF2 key derivation)
- Multi-threaded TCP port scanner with service identification
- Secure file deletion with 3-pass overwriting (DoD-style)
- Windows vulnerability checker (firewall, updates, SMBv1, RDP, etc.)
- Activity logging and reporting

### 3.2 Limitations
- Not a replacement for professional security tools
- Port scanning limited to TCP connect scans
- Vulnerability checks are basic, not comprehensive
- Encryption keys are not recoverable if lost
- Requires administrator privileges for some vulnerability checks

## 4. Methodology

### 4.1 Development Approach
- **Language:** Python 3.8+
- **GUI Framework:** Tkinter (standard library)
- **Encryption:** cryptography library (AES-256, PBKDF2)
- **Networking:** socket module (standard library)
- **Platform:** Windows 10/11

### 4.2 Development Process
1. Requirements analysis
2. Module design and architecture
3. Individual module development
4. GUI integration
5. Testing and debugging
6. Documentation

### 4.3 Algorithm Details

#### Password Analysis
- Shannon entropy calculation
- Character set analysis
- Pattern detection (sequences, repetitions, keyboard walks)
- Comparison against common password database

#### File Encryption
- PBKDF2 with SHA-256 for key derivation
- AES-256 in CBC mode (via Fernet)
- Random salt generation per file
- 100,000 KDF iterations

#### Port Scanning
- TCP connect scanning
- Multi-threaded execution (ThreadPoolExecutor)
- Banner grabbing attempt
- Service name mapping

#### Secure Deletion
- 3-pass overwrite: zeros → ones → random
- File renaming before deletion
- fsync to ensure disk write

#### Vulnerability Checking
- Windows Registry queries via PowerShell
- netsh commands for firewall status
- net user commands for account enumeration
- Severity-based risk scoring

## 5. System Design

### 5.1 Architecture
```
KRISH-SECURITY Application
├── main.py (GUI Controller)
├── config.py (Configuration)
├── modules/
│   ├── password_analyzer.py
│   ├── file_encryptor.py
│   ├── port_scanner.py
│   ├── secure_delete.py
│   └── vuln_checker.py
└── assets/
```

### 5.2 Module Interfaces
Each module exposes simple functions/classes that the GUI calls:
- `analyze_password(password) → dict`
- `FileEncryptor().encrypt_file(path, password) → (bool, str)`
- `PortScanner().scan_common_ports(host) → list`
- `SecureDeleter().delete_file(path) → (bool, str)`
- `VulnerabilityChecker().check_all() → list`

## 6. Testing

### 6.1 Test Cases

| Test ID | Module | Test Case | Expected Result |
|---------|--------|-----------|-----------------|
| TC01 | Password | Strong password (12+ chars, mixed) | Score ≥ 80, "Very Strong" |
| TC02 | Password | Weak password ("123456") | Score ≤ 35, "Very Weak" |
| TC03 | Encryption | Encrypt then decrypt same file | Original content restored |
| TC04 | Encryption | Wrong password on decryption | Error returned |
| TC05 | Port Scanner | Scan localhost:22 (SSH) | Status: open/closed |
| TC06 | Secure Delete | Delete test file | File unrecoverable |
| TC07 | Vuln Check | Run full scan | Report generated |

### 6.2 Testing Procedure
1. Run `python main.py`
2. Navigate to each tab
3. Enter test inputs
4. Verify outputs match expected results
5. Check activity log for operation records

### 6.3 Sample Test (test_modules.py)
See `tests/test_modules.py` for automated unit tests.

## 7. Screenshots

*(To be added during demonstration)*

- Main window with all 5 tabs
- Password analyzer with strength meter
- File encryption success message
- Port scan results table
- Secure delete confirmation dialog
- Vulnerability assessment report

## 8. Conclusion

KRISH-SECURITY provides a comprehensive, easy-to-use security toolkit for Windows. It addresses key cyber security concerns: password security, data protection, network reconnaissance, secure data disposal, and system hardening. The modular design allows for easy extension with additional security features.

## 9. Future Enhancements

1. Add Wi-Fi security auditing
2. Integrate malware hash checking (VirusTotal API)
3. Add network traffic analysis
4. Create password generator
5. Add scheduled vulnerability scans
6. Export reports to PDF/HTML
7. Add command-line interface

## 10. References

1. Python cryptography documentation — https://cryptography.io
2. OWASP Password Storage Cheat Sheet
3. NIST SP 800-63B (Digital Identity Guidelines)
4. DoD 5220.22-M (National Industrial Security Program Operating Manual)
5. Microsoft Windows Security Baseline documentation

---

**Prepared by:** MCA Student  
**Project Type:** Mini Project  
**Domain:** Cyber Security  
**Platform:** Windows  