
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding


class RSAKeyWrapper:

    @staticmethod
    def load_public_key(path="keys/public_key.pem"):
        """Load the RSA public key."""
        with open(path, "rb") as file:
            return serialization.load_pem_public_key(file.read())

    @staticmethod
    def load_private_key(
        path="keys/private_key_encrypted.pem",
        password=None
    ):
        """Load the password-protected RSA private key."""

        if password is None:
            raise ValueError("Private key password is required")

        with open(path, "rb") as file:
            return serialization.load_pem_private_key(
                file.read(),
                password=password
            )

    @staticmethod
    def wrap_key(aes_key: bytes, public_key):
        """Encrypt the AES key using RSA-OAEP."""

        if len(aes_key) != 32:
            raise ValueError("Expected a 256-bit AES key")

        return public_key.encrypt(
            aes_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

    @staticmethod
    def unwrap_key(encrypted_key: bytes, private_key):
        """Decrypt the AES key using RSA-OAEP."""

        aes_key = private_key.decrypt(
            encrypted_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

        if len(aes_key) != 32:
            raise ValueError("Invalid AES key length")

        return aes_key
