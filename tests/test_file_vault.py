
from cryptography.hazmat.primitives.asymmetric import rsa

from vault.file_vault import FileVault


def test_complete_file_encryption_decryption(tmp_path):

    # Generate temporary RSA keys for testing
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )

    public_key = private_key.public_key()

    original_file = tmp_path / "secret.txt"
    original_content = b"This is my confidential Secure File Vault data."

    original_file.write_bytes(original_content)

    encrypted_file = tmp_path / "secret.sfv"
    decrypted_file = tmp_path / "recovered.txt"

    # Inject temporary keys into the vault
    vault = FileVault.__new__(FileVault)
    vault.public_key = public_key
    vault.private_key = private_key

    vault.encrypt_file(original_file, encrypted_file)

    assert encrypted_file.exists()

    vault.decrypt_file(encrypted_file, decrypted_file)

    assert decrypted_file.exists()
    assert decrypted_file.read_bytes() == original_content
