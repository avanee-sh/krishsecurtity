"""
Password Strength Analyzer Module
Analyzes password strength using entropy, pattern detection, and common password checks.
"""

import re
import math
from typing import Dict, List, Tuple


# Common passwords list (top 100 for demo purposes)
COMMON_PASSWORDS = [
    "password", "123456", "123456789", "12345678", "12345", "1234567",
    "qwerty", "abc123", "monkey", "1234567890", "password1", "dragon",
    "baseball", "football", "letmein", "login", "princess", "admin",
    "welcome", "shadow", "sunshine", "trustno1", "iloveyou", "batman",
    "hello", "charlie", "access", "master", "michael", "robert",
    "superman", "hockey", "ranger", "thomas", "tigger", "soccer",
    "harley", "batman!1", "test123", "123abc", "abcdef", "111111",
    "000000", "qazwsx", "admin123", "root", "toor", "guest",
    "changeit", "summer", "george", "joshua", "matthew", "andrew",
    "amanda", "jennifer", "michelle", "samantha", "ashley", "jessica",
    "daniel", "christopher", "joshua", "matthew", "david", "james"
]

# Common keyboard patterns
KEYBOARD_PATTERNS = [
    "qwerty", "asdfgh", "zxcvbn", "123456", "abcdef",
    "qazwsx", "edcrfv", "1q2w3e4r", "1qaz2wsx"
]


def calculate_entropy(password: str) -> float:
    """
    Calculate Shannon entropy of a password in bits.
    Higher entropy = stronger password.
    """
    if not password:
        return 0.0

    # Count character frequencies
    freq = {}
    for char in password:
        freq[char] = freq.get(char, 0) + 1

    length = len(password)
    entropy = 0.0

    for count in freq.values():
        probability = count / length
        entropy -= probability * math.log2(probability)

    # Total entropy = entropy per character * length
    total_entropy = entropy * length
    return round(total_entropy, 2)


def get_charset_size(password: str) -> int:
    """Determine the size of the character set used in the password."""
    charset = 0
    if re.search(r'[a-z]', password):
        charset += 26
    if re.search(r'[A-Z]', password):
        charset += 26
    if re.search(r'[0-9]', password):
        charset += 10
    if re.search(r'[!@#$%^&*()_+\-=\[\]{};\':"\\|,.<>\/?]', password):
        charset += 32  # Approximate special characters
    return charset


def calculate_strength_score(password: str) -> int:
    """
    Calculate a strength score from 0-100.
    """
    score = 0
    length = len(password)

    # Length points (max 25)
    if length >= 12:
        score += 25
    elif length >= 8:
        score += 15
    elif length >= 6:
        score += 5

    # Character variety (max 30)
    if re.search(r'[a-z]', password):
        score += 8
    if re.search(r'[A-Z]', password):
        score += 8
    if re.search(r'[0-9]', password):
        score += 7
    if re.search(r'[!@#$%^&*()_+\-=\[\]{};\':"\\|,.<>\/?]', password):
        score += 7

    # Entropy bonus (max 25)
    entropy = calculate_entropy(password)
    if entropy >= 60:
        score += 25
    elif entropy >= 40:
        score += 15
    elif entropy >= 20:
        score += 8

    # Not in common passwords (max 20)
    if password.lower() not in COMMON_PASSWORDS:
        score += 20

    return min(score, 100)


def detect_patterns(password: str) -> List[str]:
    """Detect weak patterns in password."""
    patterns = []

    # Sequences
    if re.search(r'abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|jkl|klm|lmn|mno|nop|opq|pqr|qrs|rst|stu|tuv|uvw|vwx|wxy|xyz', password.lower()):
        patterns.append("Alphabetical sequence detected")

    if re.search(r'123|234|345|456|567|678|789|890', password):
        patterns.append("Numeric sequence detected")

    # Repetitions
    if re.search(r'(.)\1{2,}', password):
        patterns.append("Repeated characters detected")

    # Keyboard patterns
    for pattern in KEYBOARD_PATTERNS:
        if pattern in password.lower():
            patterns.append(f"Keyboard pattern detected ({pattern})")

    # All same case
    if password.isalpha() and (password.islower() or password.isupper()):
        patterns.append("Single case alphabetic only")

    # All digits
    if password.isdigit():
        patterns.append("Numeric only")

    return patterns


def analyze_password(password: str) -> Dict:
    """
    Complete password analysis.
    Returns a dictionary with strength metrics and suggestions.
    """
    if not password:
        return {
            "score": 0,
            "strength": "Empty",
            "entropy": 0.0,
            "length": 0,
            "charset_size": 0,
            "patterns": ["Password is empty"],
            "suggestions": ["Enter a password to analyze"],
            "is_common": False,
            "length_ok": False,
            "has_upper": False,
            "has_lower": False,
            "has_digit": False,
            "has_special": False
        }

    score = calculate_strength_score(password)
    entropy = calculate_entropy(password)
    patterns = detect_patterns(password)
    is_common = password.lower() in COMMON_PASSWORDS

    # Determine strength label
    if score >= 80:
        strength = "Very Strong"
    elif score >= 65:
        strength = "Strong"
    elif score >= 50:
        strength = "Moderate"
    elif score >= 35:
        strength = "Weak"
    else:
        strength = "Very Weak"

    # Generate suggestions
    suggestions = []
    length = len(password)

    if length < 8:
        suggestions.append("Use at least 8 characters (12+ recommended)")
    if not re.search(r'[A-Z]', password):
        suggestions.append("Add uppercase letters (A-Z)")
    if not re.search(r'[a-z]', password):
        suggestions.append("Add lowercase letters (a-z)")
    if not re.search(r'[0-9]', password):
        suggestions.append("Add digits (0-9)")
    if not re.search(r'[!@#$%^&*()_+\-=\[\]{};\':"\\|,.<>\/?]', password):
        suggestions.append("Add special characters (!@#$%^&*)")
    if is_common:
        suggestions.append("Avoid common passwords")
    if patterns:
        suggestions.append("Avoid predictable patterns (sequences, keyboard walks)")
    if entropy < 40:
        suggestions.append("Increase complexity for higher entropy")

    if not suggestions:
        suggestions.append("Password meets all strength criteria")

    return {
        "score": score,
        "strength": strength,
        "entropy": entropy,
        "length": length,
        "charset_size": get_charset_size(password),
        "patterns": patterns,
        "suggestions": suggestions,
        "is_common": is_common,
        "length_ok": length >= 8,
        "has_upper": bool(re.search(r'[A-Z]', password)),
        "has_lower": bool(re.search(r'[a-z]', password)),
        "has_digit": bool(re.search(r'[0-9]', password)),
        "has_special": bool(re.search(r'[!@#$%^&*()_+\-=\[\]{};\':"\\|,.<>\/?]', password))
    }


def get_strength_color(score: int) -> str:
    """Return hex color for strength score."""
    if score >= 80:
        return "#2ecc71"  # Green
    elif score >= 65:
        return "#27ae60"
    elif score >= 50:
        return "#f1c40f"  # Yellow
    elif score >= 35:
        return "#e67e22"  # Orange
    else:
        return "#e74c3c"  # Red