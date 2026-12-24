
import os
import json
import hmac

from pathlib import Path
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt


class Authentication:

    USERS_FILE = Path("auth/users.json")

    SALT_SIZE = 16
    KEY_LENGTH = 32

    def __init__(self):
        self.USERS_FILE.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        if not self.USERS_FILE.exists():
            self.USERS_FILE.write_text(
                "{}",
                encoding="utf-8"
            )

    @staticmethod
    def hash_password(password, salt):

        kdf = Scrypt(
            salt=salt,
            length=Authentication.KEY_LENGTH,
            n=2**14,
            r=8,
            p=1
        )

        return kdf.derive(password.encode("utf-8"))

    def register_user(self, username, password):

        if not username or not username.strip():
            raise ValueError("Username cannot be empty")

        if len(password.encode("utf-8")) < 12:
            raise ValueError(
                "Password must contain at least 12 bytes"
            )

        users = json.loads(
            self.USERS_FILE.read_text(encoding="utf-8")
        )

        username = username.strip()

        if username in users:
            raise ValueError("Username already exists")

        salt = os.urandom(self.SALT_SIZE)

        password_hash = self.hash_password(
            password,
            salt
        )

        users[username] = {
            "salt": salt.hex(),
            "password_hash": password_hash.hex()
        }

        temporary_file = self.USERS_FILE.with_suffix(".tmp")

        temporary_file.write_text(
            json.dumps(users, indent=4),
            encoding="utf-8"
        )

        os.replace(temporary_file, self.USERS_FILE)

        print("User registered successfully!")

    def authenticate_user(self, username, password):

        users = json.loads(
            self.USERS_FILE.read_text(encoding="utf-8")
        )

        user = users.get(username)

        if user is None:
            return False

        salt = bytes.fromhex(user["salt"])
        stored_hash = bytes.fromhex(user["password_hash"])

        try:
            entered_hash = self.hash_password(
                password,
                salt
            )
        except Exception:
            return False

        return hmac.compare_digest(
            stored_hash,
            entered_hash
        )
