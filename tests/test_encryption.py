
from crypto.encryption import AESEncryption


def test_aes_encryption_decryption():

    original_data = b"Secure File Vault - Confidential Data"

    # Generate AES-256 key
    key = AESEncryption.generate_key()

    # Encrypt
    nonce, ciphertext = AESEncryption.encrypt_data(
        original_data,
        key
    )

    # Decrypt
    decrypted_data = AESEncryption.decrypt_data(
        nonce,
        ciphertext,
        key
    )

    # Verify
    assert decrypted_data == original_data

    print("AES-256-GCM encryption successful!")
    print("AES-256-GCM decryption successful!")
    print("Original and decrypted data match!")


def test_tampering_detection():

    data = b"Confidential information"

    key = AESEncryption.generate_key()

    nonce, ciphertext = AESEncryption.encrypt_data(
        data,
        key
    )

    # Modify encrypted data
    modified = bytearray(ciphertext)
    modified[0] ^= 1

    try:
        AESEncryption.decrypt_data(
            nonce,
            bytes(modified),
            key
        )
        assert False, "Tampering was not detected"

    except Exception as error:
        from cryptography.exceptions import InvalidTag
        assert isinstance(error, InvalidTag)

    print("Tampering detected successfully!")
