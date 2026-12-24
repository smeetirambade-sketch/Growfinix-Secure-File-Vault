
from pathlib import Path

from crypto.integrity import IntegrityChecker


def test_sha256_integrity():

    file_path = Path("tests/sample_integrity.txt")

    original_data = b"Secure File Vault confidential data"

    file_path.write_bytes(original_data)

    # Calculate original hash
    original_hash = IntegrityChecker.calculate_sha256(
        file_path
    )

    # Verify original file
    assert IntegrityChecker.verify_sha256(
        file_path,
        original_hash
    )

    print("Original file integrity verified!")

    # Modify the file
    file_path.write_bytes(
        b"Modified confidential data"
    )

    # Verify tampering detection
    result = IntegrityChecker.verify_sha256(
        file_path,
        original_hash
    )

    assert result is False

    print("File modification detected!")
    print("SHA-256 tampering test successful!")

    file_path.unlink()
