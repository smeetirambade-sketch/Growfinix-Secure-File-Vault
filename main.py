
from getpass import getpass
from pathlib import Path

from auth.authentication import Authentication
from vault.file_vault import FileVault


def main():

    auth = Authentication()

    print("===== SECURE FILE VAULT =====")
    print("1. Register")
    print("2. Login")

    choice = input("Choose an option: ")

    if choice == "1":
        username = input("Create username: ")
        password = getpass("Create login password: ")

        auth.register_user(username, password)
        print("Please restart and log in.")
        return

    elif choice == "2":
        username = input("Username: ")
        password = getpass("Login password: ")

        if not auth.authenticate_user(username, password):
            print("Login failed! Access denied.")
            return

        print("\nLogin successful!")

    else:
        print("Invalid option.")
        return

    rsa_password = getpass(
        "Enter your RSA private key password: "
    ).encode("utf-8")

    vault = FileVault(private_key_password=rsa_password)

    original_file = Path("storage/test_secret.txt")
    encrypted_file = Path("storage/test_secret.sfv")
    decrypted_file = Path("storage/recovered_secret.txt")

    if not original_file.exists():
        print("Test file not found.")
        return

    print("\n--- ENCRYPTION ---")
    vault.encrypt_file(original_file, encrypted_file)

    print("\n--- DECRYPTION ---")
    vault.decrypt_file(encrypted_file, decrypted_file)

    print("\nVault operation completed successfully!")


if __name__ == "__main__":
    main()
