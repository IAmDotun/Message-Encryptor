import os
import stat
from pathlib import Path
from cryptography.fernet import Fernet, InvalidToken


def generate_and_save_key(key_path: Path) -> bytes:
    """Generate a new Fernet key and save it with owner-only permissions."""
    key = Fernet.generate_key()
    key_path.parent.mkdir(parents=True, exist_ok=True)

    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, key)
    finally:
        os.close(fd)

    if os.name != "nt":
        os.chmod(key_path, stat.S_IRUSR | stat.S_IWUSR)

    return key


def load_key(key_path: Path) -> bytes:
    """Load a Fernet key from disk and verify it is valid."""
    if not key_path.is_file():
        raise FileNotFoundError(f"Key file not found: {key_path}")

    key = key_path.read_bytes().strip()
    try:
        Fernet(key)
    except Exception as exc:
        raise ValueError(f"Stored key in {key_path} is not a valid Fernet key.") from exc

    return key


def get_or_create_key(key_path: Path) -> bytes:
    """Load an existing key, or generate and save one if none exists."""
    if key_path.exists():
        return load_key(key_path)
    return generate_and_save_key(key_path)


def encrypt_message(key: bytes, message: str) -> bytes:
    """Encrypt plain text into a Fernet token (bytes)."""
    if not isinstance(message, str):
        raise TypeError("Message must be a string.")
    cipher = Fernet(key)
    return cipher.encrypt(message.encode("utf-8"))


def decrypt_message(key: bytes, token: bytes | str) -> str | None:
    """Decrypt a Fernet token safely. Returns None if decryption or decoding fails."""
    if isinstance(token, str):
        token_bytes = token.strip().encode("utf-8")
    elif isinstance(token, (bytes, bytearray)):
        token_bytes = bytes(token).strip()
    else:
        print("Error: Token must be bytes or a string.")
        return None

    if not token_bytes:
        print("Error: Token is empty.")
        return None

    cipher = Fernet(key)
    try:
        plaintext_bytes = cipher.decrypt(token_bytes)
        return plaintext_bytes.decode("utf-8")
    except InvalidToken:
        print(
            "Error: Decryption failed. The token is invalid, altered, expired, "
            "or encrypted with a different key."
        )
        return None
    except UnicodeDecodeError:
        print("Error: Decrypted data is not valid UTF-8 text.")
        return None


def main() -> None:
    key_file = Path("secrets/fernet.key")

    try:
        key = get_or_create_key(key_file)
    except (OSError, ValueError) as exc:
        print(f"Key setup error: {exc}")
        raise SystemExit(1) from exc

    message = input("Enter a message to encrypt: ")
    token = encrypt_message(key, message)
    print(f"Encrypted Token: {token.decode('ascii')}")

    token_to_decrypt = input("Paste a token to decrypt (or press Enter to decrypt the one above): ").strip()
    if not token_to_decrypt:
        token_to_decrypt = token.decode("ascii")

    recovered = decrypt_message(key, token_to_decrypt)
    if recovered is not None:
        print(f"Decrypted Message: {recovered}")


if __name__ == "__main__":
    main()