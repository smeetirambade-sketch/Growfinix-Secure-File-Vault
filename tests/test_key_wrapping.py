
from cryptography.hazmat.primitives.asymmetric import rsa

from crypto.key_wrapper import RSAKeyWrapper
from crypto.encryption import AESEncryption


def test_rsa_key_wrapping():

    # Generate temporary RSA keys for testing
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )

    public_key = private_key.public_key()

    # Generate a temporary AES-256 key
    aes_key = AESEncryption.generate_key()

    # Wrap and unwrap the AES key
    encrypted_key = RSAKeyWrapper.wrap_key(
        aes_key, public_key
    )

    decrypted_key = RSAKeyWrapper.unwrap_key(
        encrypted_key, private_key
    )

    assert decrypted_key == aes_key
