# SECURE FILE VAULT
### Enterprise-Grade Secure File Storage and Encryption System

## 1. Project Overview

Secure File Vault is a Python-based file encryption and protection system designed to securely store sensitive files using modern cryptographic techniques.

The system combines AES-256-GCM encryption, RSA-4096 key wrapping, SHA-256 integrity verification, and Scrypt-based password authentication to protect files against unauthorized access and tampering.

It also supports Docker containerization for consistent deployment.

## 2. Project Objectives

- Protect confidential files from unauthorized access.
- Implement strong symmetric and asymmetric encryption.
- Securely manage encryption keys.
- Authenticate users before allowing vault operations.
- Detect unauthorized modifications to encrypted files.
- Provide a containerized execution environment.
- Verify functionality through automated security tests.

## 3. Technologies Used

| Technology | Purpose |
|---|---|
| Python 3.13 | Core programming language |
| AES-256-GCM | File encryption and authentication |
| RSA-4096 | Secure AES key wrapping |
| RSA-OAEP | Asymmetric encryption padding |
| SHA-256 | File integrity verification |
| Scrypt | Password-based authentication |
| Cryptography | Cryptographic implementation |
| Pytest | Automated testing |
| Docker | Containerization |
| PowerShell | Development environment |

## 4. System Architecture

The project is organized into separate modules for authentication, encryption, key management, file operations, and testing.

```text
SECURE-FILE-VAULT/
│
├── auth/
│   ├── authentication.py
│   └── users.json
│
├── crypto/
│   ├── encryption.py
│   ├── integrity.py
│   └── key_wrapper.py
│
├── key_management/
│   └── key_manager.py
│
├── vault/
│   └── file_vault.py
│
├── tests/
│   ├── test_authentication.py
│   ├── test_encryption.py
│   ├── test_file_vault.py
│   ├── test_integrity.py
│   ├── test_key_wrapping.py
│   └── test_security.py
│
├── storage/
├── keys/
├── docs/
├── main.py
├── requirements.txt
├── Dockerfile
├── docker-compose.yml
└── README.md
```

## 5. Security Features

### AES-256-GCM Encryption
Uses AES with a 256-bit key to encrypt file contents. GCM provides confidentiality and authenticated encryption.

### RSA-4096 Key Wrapping
Uses RSA public-key cryptography with OAEP and SHA-256 to protect the randomly generated AES encryption key.

### SHA-256 Integrity Verification
Calculates a SHA-256 hash to verify the recovered file against its stored hash.

### Scrypt Password Authentication
Uses a salted Scrypt password derivation process rather than storing plaintext passwords.

### Tampering Detection
AES-GCM authentication detects unauthorized modifications to encrypted data.

### Encrypted Private Key
The RSA private key is password-protected before storage.

## 6. Working Process

1. The user launches the application.
2. The user registers or logs in.
3. The application requests the RSA private-key password.
4. A random AES-256 key is generated for file encryption.
5. The input file is encrypted using AES-256-GCM.
6. The AES key is wrapped using RSA-OAEP.
7. Encrypted data and metadata are stored in the vault file.
8. During decryption, the RSA private key unwraps the AES key.
9. AES-GCM authenticates and decrypts the data.
10. SHA-256 verifies the recovered file.

## 7. Installation and Setup

### Requirements
- Python 3.13 or compatible version
- pip
- Docker Desktop (optional)

### Clone or Open the Project

Open the project directory in VS Code.

### Create a Virtual Environment

```powershell
python -m venv venv
```

### Activate the Environment

```powershell
.\venv\Scripts\Activate.ps1
```

### Install Dependencies

```powershell
python -m pip install -r requirements.txt
```

## 8. Running the Application

Run:

```powershell
python main.py
```

Follow the displayed registration or login instructions.

The application performs file encryption and decryption using the configured storage and key directories.

## 9. Running Automated Tests

Execute:

```powershell
python -m pytest tests/ -v
```

The test suite checks:

- User registration and login.
- Duplicate username rejection.
- Password validation.
- AES encryption and decryption.
- Ciphertext tampering detection.
- Complete file encryption and decryption.
- SHA-256 integrity verification.
- RSA key wrapping.
- Incorrect private-key password rejection.
- Unsupported vault version rejection.

**Latest test result: 11 tests passed.**

## 10. Docker Deployment

Build the Docker image:

```powershell
docker compose build
```

Run the application:

```powershell
docker compose run --rm secure-file-vault
```

Docker provides an isolated environment for running the application.

## 11. Expected Output

After successful execution, the application should report successful authentication, encryption, decryption, and integrity verification.

Example:

```text
Encryption successful!
RSA key wrapping successful!
Decryption successful!
SHA-256 integrity verified!
Vault operation completed successfully!
```

## 12. Limitations and Future Enhancements

The current implementation is a functional security-focused prototype. Potential improvements include:

- Multi-factor authentication.
- Login rate limiting and account lockout.
- Role-based access control.
- Secure audit logging.
- Cloud storage integration.
- Web-based user interface.
- File streaming for large files.
- Key rotation and recovery mechanisms.
- Independent protection of integrity metadata.
- Production-grade secret and key management.

## 13. Conclusion

Secure File Vault demonstrates how modern cryptographic techniques can be combined to protect sensitive files. By integrating AES-256-GCM, RSA-4096, SHA-256, Scrypt authentication, and Docker, the project provides a modular foundation for secure file storage and retrieval.

Automated testing confirms that the implemented encryption, authentication, integrity, and security functions work as expected in the tested scenarios.

---

**Project:** Secure File Vault  
**Language:** Python  
**Category:** Cybersecurity / Cryptography / Secure Storage  
**Status:** Core implementation and automated tests completed.