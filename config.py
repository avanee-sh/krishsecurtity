# KRISH-SECURITY Configuration
APP_NAME = "KRISH-SECURITY"
APP_VERSION = "1.0.0"
APP_DESCRIPTION = "Multi-Function Security Toolkit for MCA Mini Project"

# Common ports for scanning
COMMON_PORTS = [
    21, 22, 23, 25, 53, 69, 80, 110, 111, 135,
    139, 143, 161, 389, 443, 445, 993, 995,
    1433, 1521, 3306, 3389, 5432, 5900, 8080
]

# Encryption settings
ENCRYPTION_ALGORITHM = "AES-256"
KDF_ITERATIONS = 100000

# Secure delete passes
SECURE_DELETE_PASSES = 3

# Password analysis thresholds
MIN_PASSWORD_LENGTH = 8
STRONG_ENTROPY_THRESHOLD = 60  # bits