
import base64
import hashlib
import hmac
import json

from pathlib import Path

from crypto.encryption import AESEncryption
from crypto.key_wrapper import RSAKeyWrapper


class FileVault:

    VERSION = 1
    AAD_PREFIX = b"SECURE-FILE-VAULT:v1:"

    def __init__(self, private_key_password=None):
        # Public key is required for encryption.
        self.public_key = RSAKeyWrapper.load_public_key()

        # Private key is loaded only when a password is provided.
        self.private_key = None

        if private_key_password is not None:
            self.private_key = RSAKeyWrapper.load_private_key(
                password=private_key_password
            )

    def encrypt_file(self, input_path, output_path):

        input_path = Path(input_path)
        output_path = Path(output_path)

        if not input_path.is_file():
            raise FileNotFoundError(input_path)

        file_data = input_path.read_bytes()
        file_hash = hashlib.sha256(file_data).hexdigest()

        aes_key = AESEncryption.generate_key()
        aad = self.AAD_PREFIX + file_hash.encode("ascii")

        nonce, ciphertext = AESEncryption.encrypt_data(
            file_data, aes_key, aad
        )

        encrypted_key = RSAKeyWrapper.wrap_key(
            aes_key, self.public_key
        )

        container = {
            "version": self.VERSION,
            "filename": input_path.name,
            "sha256": file_hash,
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "encrypted_key": base64.b64encode(encrypted_key).decode("ascii"),
            "ciphertext": base64.b64encode(ciphertext).decode("ascii")
        }

        output_path.parent.mkdir(parents=True, exist_ok=True)

        output_path.write_text(
            json.dumps(container, indent=4),
            encoding="utf-8"
        )

        print("File encrypted successfully!")
        print("SHA-256:", file_hash)
        print("Saved to:", output_path)

    def decrypt_file(self, input_path, output_path):

        if self.private_key is None:
            raise ValueError(
                "Private key is not loaded. Provide your RSA password "
                "when creating the FileVault object."
            )

        input_path = Path(input_path)
        output_path = Path(output_path)

        container = json.loads(
            input_path.read_text(encoding="utf-8")
        )

        if container["version"] != self.VERSION:
            raise ValueError("Unsupported vault format")

        nonce = base64.b64decode(
            container["nonce"], validate=True
        )

        encrypted_key = base64.b64decode(
            container["encrypted_key"], validate=True
        )

        ciphertext = base64.b64decode(
            container["ciphertext"], validate=True
        )

        file_hash = container["sha256"]

        if (
            not isinstance(file_hash, str)
            or len(file_hash) != 64
            or any(c not in "0123456789abcdef" for c in file_hash)
        ):
            raise ValueError("Invalid SHA-256 metadata")

        aes_key = RSAKeyWrapper.unwrap_key(
            encrypted_key, self.private_key
        )

        aad = self.AAD_PREFIX + file_hash.encode("ascii")

        decrypted_data = AESEncryption.decrypt_data(
            nonce, ciphertext, aes_key, aad
        )

        calculated_hash = hashlib.sha256(
            decrypted_data
        ).hexdigest()

        if not hmac.compare_digest(file_hash, calculated_hash):
            raise ValueError("File integrity verification failed")

        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_bytes(decrypted_data)

        print("File decrypted successfully!")
        print("SHA-256 integrity verified!")
        print("Saved to:", output_path)
