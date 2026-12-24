
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization


class KeyManager:

    def __init__(self):
        self.key_directory = Path("keys")
        self.key_directory.mkdir(exist_ok=True)

    def protect_private_key(self, password: bytes):

        """Convert an existing RSA private key into encrypted PEM storage."""

        if len(password) < 12:
            raise ValueError(
                "Password must contain at least 12 bytes"
            )

        source = self.key_directory / "private_key.pem"
        destination = self.key_directory / "private_key_encrypted.pem"

        if not source.exists():
            raise FileNotFoundError(source)

        # Load existing private key
        private_key = serialization.load_pem_private_key(
            source.read_bytes(),
            password=None
        )

        # Serialize it using password-based encryption
        encrypted_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(
                password
            )
        )

        # Write to a temporary file first
        temporary = self.key_directory / "private_key.tmp"

        temporary.write_bytes(encrypted_pem)

        # Restrict permissions where supported
        try:
            os.chmod(temporary, 0o600)
        except OSError:
            pass

        # Atomically replace the destination
        os.replace(temporary, destination)

        # Verify the encrypted key can be opened
        verification_key = serialization.load_pem_private_key(
            destination.read_bytes(),
            password=password
        )

        if verification_key.public_key().public_numbers() != (
            private_key.public_key().public_numbers()
        ):
            raise ValueError("Private key verification failed")

        print("Password-protected private key created!")
        print("Encrypted key:", destination)
        print("Existing public key remains unchanged!")


if __name__ == "__main__":

    from getpass import getpass

    manager = KeyManager()

    password = getpass(
        "Create a password for your RSA private key: "
    )

    confirmation = getpass(
        "Confirm your password: "
    )

    if password != confirmation:
        raise ValueError("Passwords do not match")

    manager.protect_private_key(
        password.encode("utf-8")
    )
