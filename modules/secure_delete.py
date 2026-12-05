"""
Secure File Deletion Module
Permanently deletes files using multi-pass overwriting to prevent forensic recovery.
"""

import os
import random
import shutil
from typing import Tuple, List


class SecureDeleter:
    """Securely deletes files and folders using multi-pass overwriting."""

    def __init__(self, passes: int = 3):
        """
        Initialize secure deleter.
        :param passes: Number of overwrite passes (default 3, DoD 5220.22-M style)
        """
        self.passes = passes

    def _overwrite_file(self, file_path: str, pass_data: bytes) -> bool:
        """Overwrite a file with specific data."""
        try:
            file_size = os.path.getsize(file_path)
            with open(file_path, 'r+b') as f:
                f.write(pass_data * (file_size // len(pass_data) + 1))
                f.flush()
                os.fsync(f.fileno())
            return True
        except Exception:
            return False

    def _secure_delete_file(self, file_path: str) -> Tuple[bool, str]:
        """Securely delete a single file."""
        try:
            if not os.path.exists(file_path):
                return False, "File not found"

            file_size = os.path.getsize(file_path)

            # Multiple overwrite passes
            for pass_num in range(self.passes):
                if pass_num == 0:
                    # Pass 1: Overwrite with zeros
                    pass_data = b'\x00'
                elif pass_num == 1:
                    # Pass 2: Overwrite with ones (0xFF)
                    pass_data = b'\xff'
                else:
                    # Pass 3+: Overwrite with random data
                    pass_data = os.urandom(min(4096, max(1, file_size)))

                if not self._overwrite_file(file_path, pass_data):
                    return False, f"Overwrite pass {pass_num + 1} failed"

            # Rename file to obscure original name
            dir_name = os.path.dirname(file_path)
            temp_name = os.path.join(dir_name, f"deleted_{random.randint(100000, 999999)}.tmp")
            os.rename(file_path, temp_name)

            # Final removal
            os.remove(temp_name)

            return True, f"Securely deleted ({self.passes} passes): {os.path.basename(file_path)}"

        except Exception as e:
            return False, f"Secure delete failed: {str(e)}"

    def delete_file(self, file_path: str) -> Tuple[bool, str]:
        """Public method to securely delete a file."""
        return self._secure_delete_file(file_path)

    def delete_folder(self, folder_path: str) -> Tuple[bool, str]:
        """
        Securely delete all files in a folder, then the folder itself.
        """
        try:
            if not os.path.isdir(folder_path):
                return False, "Folder not found"

            deleted_files = []
            errors = []

            # Walk through all files and securely delete them
            for root, dirs, files in os.walk(folder_path, topdown=False):
                for filename in files:
                    file_path = os.path.join(root, filename)
                    success, message = self._secure_delete_file(file_path)
                    if success:
                        deleted_files.append(file_path)
                    else:
                        errors.append(f"{filename}: {message}")

                # Remove directories (now empty)
                for dirname in dirs:
                    dir_path = os.path.join(root, dirname)
                    try:
                        os.rmdir(dir_path)
                    except OSError:
                        pass  # Directory might not be empty

            # Try to remove the root folder
            try:
                os.rmdir(folder_path)
            except OSError:
                pass

            if errors:
                return True, f"Deleted {len(deleted_files)} files. Errors: {'; '.join(errors[:3])}"

            return True, f"Securely deleted folder with {len(deleted_files)} files"

        except Exception as e:
            return False, f"Folder deletion failed: {str(e)}"

    def wipe_free_space(self, path: str = None) -> Tuple[bool, str]:
        """
        Overwrite free space on a drive to prevent recovery of deleted files.
        WARNING: This can take a long time and fill the disk temporarily.
        """
        try:
            if path is None:
                path = os.path.expanduser("~")

            # Get disk usage
            total, used, free = shutil.disk_usage(path)

            # Create a large file to fill free space, then delete it
            wipe_file = os.path.join(path, "cyberguard_wipe.tmp")
            chunk_size = 1024 * 1024  # 1MB chunks
            written = 0

            try:
                with open(wipe_file, 'wb') as f:
                    while written < free - (100 * 1024 * 1024):  # Leave 100MB free
                        chunk = os.urandom(min(chunk_size, free - written - 100 * 1024 * 1024))
                        if not chunk:
                            break
                        f.write(chunk)
                        f.flush()
                        os.fsync(f.fileno())
                        written += len(chunk)
            finally:
                if os.path.exists(wipe_file):
                    os.remove(wipe_file)

            return True, f"Free space wiped: {written / (1024*1024):.2f} MB overwritten"

        except Exception as e:
            return False, f"Free space wipe failed: {str(e)}"

    @staticmethod
    def get_file_info(file_path: str) -> dict:
        """Get file information before deletion."""
        if not os.path.exists(file_path):
            return {}

        stat = os.stat(file_path)
        return {
            "name": os.path.basename(file_path),
            "path": file_path,
            "size": stat.st_size,
            "size_mb": round(stat.st_size / (1024 * 1024), 2),
            "is_file": os.path.isfile(file_path),
            "is_dir": os.path.isdir(file_path)
        }