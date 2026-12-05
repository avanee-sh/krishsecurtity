"""
File Encryption/Decryption Module
AES-256 encryption for files and folders using the cryptography library.
"""

import os
import shutil
from typing import Tuple, Optional
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import base64


class FileEncryptor:
    """Handles file encryption and decryption using AES-256."""

    def __init__(self):
        self.salt_length = 16

    def _derive_key(self, password: str, salt: bytes) -> bytes:
        """Derive a 256-bit key from password using PBKDF2."""
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=100000,
        )
        key = base64.urlsafe_b64encode(kdf.derive(password.encode()))
        return key

    def encrypt_file(self, input_path: str, password: str) -> Tuple[bool, str]:
        """
        Encrypt a file using AES-256.
        Returns (success, message).
        """
        try:
            if not os.path.exists(input_path):
                return False, "File not found"

            # Generate random salt
            salt = os.urandom(self.salt_length)

            # Derive key from password
            key = self._derive_key(password, salt)
            fernet = Fernet(key)

            # Read file
            with open(input_path, 'rb') as f:
                file_data = f.read()

            # Encrypt: salt + encrypted_data
            encrypted_data = fernet.encrypt(file_data)
            output_data = salt + encrypted_data

            # Write encrypted file (.encrypted extension)
            output_path = input_path + ".encrypted"
            with open(output_path, 'wb') as f:
                f.write(output_data)

            return True, f"File encrypted successfully: {os.path.basename(output_path)}"

        except Exception as e:
            return False, f"Encryption failed: {str(e)}"

    def decrypt_file(self, input_path: str, password: str) -> Tuple[bool, str]:
        """
        Decrypt a .encrypted file.
        Returns (success, message, output_path).
        """
        try:
            if not os.path.exists(input_path):
                return False, "File not found", None

            # Read encrypted file
            with open(input_path, 'rb') as f:
                file_data = f.read()

            if len(file_data) <= self.salt_length:
                return False, "Invalid encrypted file format", None

            # Extract salt and encrypted data
            salt = file_data[:self.salt_length]
            encrypted_data = file_data[self.salt_length:]

            # Derive key
            key = self._derive_key(password, salt)
            fernet = Fernet(key)

            # Decrypt
            decrypted_data = fernet.decrypt(encrypted_data)

            # Write decrypted file (remove .encrypted extension)
            if input_path.endswith('.encrypted'):
                output_path = input_path[:-10]  # Remove .encrypted
            else:
                output_path = input_path + ".decrypted"

            with open(output_path, 'wb') as f:
                f.write(decrypted_data)

            return True, f"File decrypted successfully: {os.path.basename(output_path)}", output_path

        except Exception as e:
            return False, f"Decryption failed: {str(e)}", None

    def encrypt_folder(self, folder_path: str, password: str) -> Tuple[bool, str]:
        """
        Encrypt all files in a folder (creates a ZIP-like structure).
        For simplicity, encrypts each file individually.
        """
        try:
            if not os.path.isdir(folder_path):
                return False, "Folder not found"

            encrypted_count = 0
            errors = []

            for root, dirs, files in os.walk(folder_path):
                for filename in files:
                    file_path = os.path.join(root, filename)
                    # Skip already encrypted files
                    if filename.endswith('.encrypted'):
                        continue

                    success, message = self.encrypt_file(file_path, password)
                    if success:
                        encrypted_count += 1
                    else:
                        errors.append(f"{filename}: {message}")

            if errors:
                return True, f"Encrypted {encrypted_count} files. Errors: {'; '.join(errors[:3])}"
            return True, f"Encrypted {encrypted_count} files successfully"

        except Exception as e:
            return False, f"Folder encryption failed: {str(e)}"

    def encrypt_string(self, text: str, password: str) -> Tuple[bool, str]:
        """Encrypt a text string."""
        try:
            salt = os.urandom(self.salt_length)
            key = self._derive_key(password, salt)
            fernet = Fernet(key)
            encrypted = fernet.encrypt(text.encode())
            output = salt + encrypted
            return True, base64.urlsafe_b64encode(output).decode()
        except Exception as e:
            return False, str(e)

    def decrypt_string(self, encrypted_text: str, password: str) -> Tuple[bool, str]:
        """Decrypt a text string."""
        try:
            data = base64.urlsafe_b64decode(encrypted_text.encode())
            salt = data[:self.salt_length]
            encrypted_data = data[self.salt_length:]
            key = self._derive_key(password, salt)
            fernet = Fernet(key)
            decrypted = fernet.decrypt(encrypted_data)
            return True, decrypted.decode()
        except Exception as e:
            return False, str(e)