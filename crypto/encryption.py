
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class AESEncryption:

    KEY_SIZE = 32
    NONCE_SIZE = 12

    @staticmethod
    def generate_key():
        return AESGCM.generate_key(bit_length=256)

    @staticmethod
    def encrypt_data(data: bytes, key: bytes, aad=None):

        if len(key) != 32:
            raise ValueError("AES key must be 32 bytes")

        nonce = os.urandom(12)

        aes = AESGCM(key)

        ciphertext = aes.encrypt(
            nonce,
            data,
            aad
        )

        return nonce, ciphertext

    @staticmethod
    def decrypt_data(nonce: bytes, ciphertext: bytes, key: bytes, aad=None):

        if len(key) != 32:
            raise ValueError("AES key must be 32 bytes")

        if len(nonce) != 12:
            raise ValueError("Nonce must be 12 bytes")

        aes = AESGCM(key)

        plaintext = aes.decrypt(
            nonce,
            ciphertext,
            aad
        )

        return plaintext
