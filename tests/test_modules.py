"""
Unit Tests for KRISH-SECURITY Modules
Run with: python -m pytest tests/test_modules.py
Or: python tests/test_modules.py
"""

import sys
import os
import tempfile
import unittest

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from modules.password_analyzer import analyze_password, get_strength_color, calculate_entropy
from modules.file_encryptor import FileEncryptor
from modules.secure_delete import SecureDeleter


class TestPasswordAnalyzer(unittest.TestCase):
    """Tests for password strength analysis."""

    def test_weak_password(self):
        result = analyze_password("123456")
        self.assertLess(result["score"], 50)
        self.assertIn("Weak", result["strength"])

    def test_strong_password(self):
        result = analyze_password("Str0ng!Pass#2024")
        self.assertGreaterEqual(result["score"], 65)

    def test_common_password(self):
        result = analyze_password("password")
        self.assertTrue(result["is_common"])

    def test_empty_password(self):
        result = analyze_password("")
        self.assertEqual(result["score"], 0)

    def test_entropy_calculation(self):
        entropy = calculate_entropy("abc")
        self.assertGreater(entropy, 0)

    def test_strength_color(self):
        self.assertEqual(get_strength_color(90), "#2ecc71")  # Green
        self.assertEqual(get_strength_color(20), "#e74c3c")  # Red


class TestFileEncryptor(unittest.TestCase):
    """Tests for file encryption/decryption."""

    def setUp(self):
        self.encryptor = FileEncryptor()
        self.temp_dir = tempfile.mkdtemp()
        self.test_file = os.path.join(self.temp_dir, "test.txt")
        with open(self.test_file, "w") as f:
            f.write("Hello, KRISH-SECURITY!")

    def tearDown(self):
        import shutil
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_encrypt_decrypt_file(self):
        # Encrypt
        success, message = self.encryptor.encrypt_file(self.test_file, "TestPass123")
        self.assertTrue(success)

        encrypted_file = self.test_file + ".encrypted"
        self.assertTrue(os.path.exists(encrypted_file))

        # Decrypt
        success, message, output_path = self.encryptor.decrypt_file(encrypted_file, "TestPass123")
        self.assertTrue(success)

        # Verify content
        with open(output_path, "r") as f:
            content = f.read()
        self.assertEqual(content, "Hello, KRISH-SECURITY!")

    def test_wrong_password(self):
        self.encryptor.encrypt_file(self.test_file, "CorrectPass")
        encrypted_file = self.test_file + ".encrypted"
        success, message, _ = self.encryptor.decrypt_file(encrypted_file, "WrongPass")
        self.assertFalse(success)


class TestSecureDelete(unittest.TestCase):
    """Tests for secure file deletion."""

    def setUp(self):
        self.deleter = SecureDeleter(passes=1)
        self.temp_dir = tempfile.mkdtemp()
        self.test_file = os.path.join(self.temp_dir, "delete_me.txt")
        with open(self.test_file, "w") as f:
            f.write("This will be deleted")

    def tearDown(self):
        import shutil
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_secure_delete_file(self):
        self.assertTrue(os.path.exists(self.test_file))
        success, message = self.deleter.delete_file(self.test_file)
        self.assertTrue(success)
        self.assertFalse(os.path.exists(self.test_file))


if __name__ == "__main__":
    unittest.main()