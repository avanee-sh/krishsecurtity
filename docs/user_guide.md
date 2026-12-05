# User Guide: KRISH-SECURITY Security Toolkit

## Installation

1. Ensure Python 3.8+ is installed on Windows
2. Install dependencies: `pip install -r requirements.txt`
3. Run: `python main.py`

## Using Each Module

### Password Analyzer
1. Click the "🔐 Password Analyzer" tab
2. Type a password in the input field
3. View real-time strength score, entropy, and suggestions
4. Check "Show password" to see what you typed

### File Encryptor
1. Click the "🔒 File Encryptor" tab
2. Click "Browse" to select a file
3. Enter an encryption password
4. Click "Encrypt File" or "Decrypt File"
5. Encrypted files get a `.encrypted` extension

### Port Scanner
1. Click the "🌐 Port Scanner" tab
2. Enter a target host (e.g., "localhost" or "192.168.1.1")
3. Choose "Common Ports" or "Custom Range"
4. Click "Start Scan"
5. View results in the output area

### Secure Delete
1. Click the "🗑️ Secure Delete" tab
2. Click "Browse" to select a file or folder
3. Click "Secure Delete"
4. Confirm the irreversible action
5. File is overwritten 3 times then deleted

### Vulnerability Checker
1. Click the "🔍 Vulnerability Checker" tab
2. Click "Run Security Scan"
3. Review the risk level and findings
4. Follow recommendations to fix issues

## Safety Warnings

- **Encryption:** If you forget your password, encrypted files cannot be recovered
- **Secure Delete:** Deleted files cannot be recovered by any means
- **Port Scanner:** Only scan networks you own or have permission to test
- **Vulnerability Checker:** Some checks require administrator privileges

## Troubleshooting

| Problem | Solution |
|---------|----------|
| `ModuleNotFoundError: cryptography` | Run `pip install cryptography` |
| Permission denied on scans | Run as Administrator |
| Encryption fails | Ensure file is not open in another program |
| Port scan shows all closed | Target may have firewall blocking scans |