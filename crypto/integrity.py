
import hashlib
import hmac
from pathlib import Path


class IntegrityChecker:

    CHUNK_SIZE = 1024 * 1024  # 1 MB

    @staticmethod
    def calculate_sha256(file_path):

        """Calculate SHA-256 hash without loading the entire file."""

        sha256 = hashlib.sha256()

        with open(file_path, "rb") as file:

            while True:
                chunk = file.read(
                    IntegrityChecker.CHUNK_SIZE
                )

                if not chunk:
                    break

                sha256.update(chunk)

        return sha256.hexdigest()

    @staticmethod
    def verify_sha256(file_path, expected_hash):

        """Compare actual and expected SHA-256 fingerprints."""

        actual_hash = IntegrityChecker.calculate_sha256(
            file_path
        )

        return hmac.compare_digest(
            actual_hash,
            expected_hash
        )
