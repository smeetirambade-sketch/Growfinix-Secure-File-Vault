
import json
import base64

import pytest

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import rsa

from vault.file_vault import FileVault


def create_test_vault():

    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )

    vault = FileVault.__new__(FileVault)
    vault.public_key = private_key.public_key()
    vault.private_key = private_key

    return vault


def test_ciphertext_tampering_detection(tmp_path):

    vault = create_test_vault()

    original_file = tmp_path / "secret.txt"
    encrypted_file = tmp_path / "secret.sfv"
    decrypted_file = tmp_path / "recovered.txt"

    original_file.write_bytes(b"Confidential security testing data.")

    vault.encrypt_file(original_file, encrypted_file)

    # Read encrypted container
    container = json.loads(
        encrypted_file.read_text(encoding="utf-8")
    )

    # Modify ciphertext
    ciphertext = bytearray(
        base64.b64decode(container["ciphertext"])
    )

    ciphertext[0] ^= 1

    container["ciphertext"] = base64.b64encode(
        ciphertext
    ).decode("ascii")

    encrypted_file.write_text(
        json.dumps(container),
        encoding="utf-8"
    )

    # Decryption must reject modified ciphertext
    with pytest.raises(InvalidTag):
        vault.decrypt_file(encrypted_file, decrypted_file)

    assert not decrypted_file.exists()

from crypto.key_wrapper import RSAKeyWrapper


def test_incorrect_rsa_password_rejected():

    with pytest.raises(ValueError):
        RSAKeyWrapper.load_private_key(
            password=b"DefinitelyWrongPassword123!"
        )

def test_unsupported_vault_version_rejected(tmp_path):

    vault = create_test_vault()

    encrypted_file = tmp_path / "invalid.sfv"
    decrypted_file = tmp_path / "recovered.txt"

    # Create a vault container with an unsupported version
    container = {
        "version": 999,
        "filename": "secret.txt",
        "sha256": "0" * 64,
        "nonce": "",
        "encrypted_key": "",
        "ciphertext": ""
    }

    encrypted_file.write_text(
        json.dumps(container),
        encoding="utf-8"
    )

    with pytest.raises(ValueError, match="Unsupported vault format"):
        vault.decrypt_file(encrypted_file, decrypted_file)

    assert not decrypted_file.exists()
