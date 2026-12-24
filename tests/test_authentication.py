
import json

from auth.authentication import Authentication


def test_user_registration_and_login(tmp_path):

    auth = Authentication()

    # Use a temporary users file for testing
    auth.USERS_FILE = tmp_path / "users.json"
    auth.USERS_FILE.write_text("{}", encoding="utf-8")

    username = "testuser"
    password = "MySecureTestPassword2026!"

    # Register user
    auth.register_user(username, password)

    # Verify successful login
    assert auth.authenticate_user(username, password)

    # Verify incorrect password is rejected
    assert not auth.authenticate_user(
        username,
        "WrongPassword123!"
    )

    # Verify password is not stored as plaintext
    users = json.loads(
        auth.USERS_FILE.read_text(encoding="utf-8")
    )

    assert users[username]["password_hash"] != password
    assert "salt" in users[username]

import pytest


def test_duplicate_username_rejected(tmp_path):

    auth = Authentication()
    auth.USERS_FILE = tmp_path / "users.json"
    auth.USERS_FILE.write_text("{}", encoding="utf-8")

    auth.register_user("testuser", "MySecureTestPassword2026!")

    with pytest.raises(ValueError, match="Username already exists"):
        auth.register_user("testuser", "AnotherSecurePassword2026!")


def test_short_password_rejected(tmp_path):

    auth = Authentication()
    auth.USERS_FILE = tmp_path / "users.json"
    auth.USERS_FILE.write_text("{}", encoding="utf-8")

    with pytest.raises(ValueError, match="at least 12 bytes"):
        auth.register_user("testuser", "short")
