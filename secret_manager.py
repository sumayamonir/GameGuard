
import os
from pathlib import Path
from cryptography.fernet import Fernet

KEY_FILE = Path(__file__).resolve().parent / ".mfa.key"


def load_key():

    if not KEY_FILE.exists():
        key = Fernet.generate_key()

        with open(
            KEY_FILE,
            "xb",
            opener=lambda path, flags: os.open(path, flags, 0o600)
        ) as file:
            file.write(key)

    return KEY_FILE.read_bytes()


def encrypt_secret(secret):

    cipher = Fernet(load_key())

    return cipher.encrypt(
        secret.encode("utf-8")
    ).decode("utf-8")


def decrypt_secret(encrypted_secret):

    cipher = Fernet(load_key())

    return cipher.decrypt(
        encrypted_secret.encode("utf-8")
    ).decode("utf-8")
