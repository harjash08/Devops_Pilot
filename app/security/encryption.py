"""Symmetric encryption helpers for storing OAuth tokens and secrets at rest."""

from __future__ import annotations

from cryptography.fernet import Fernet, InvalidToken

from app.core.exceptions import ConfigurationError


class SecretEncryptor:
    """Fernet-based encryptor ensuring tokens are never stored in plaintext."""

    def __init__(self, key: str | None = None) -> None:
        if not key:
            raise ConfigurationError(
                "ENCRYPTION_KEY must be configured to encrypt or decrypt stored credentials."
            )
        try:
            self._fernet = Fernet(key.encode("utf-8"))
        except Exception as exc:
            raise ConfigurationError(
                "Invalid ENCRYPTION_KEY format; expected a URL-safe base64-encoded 32-byte key."
            ) from exc

    @staticmethod
    def generate_key() -> str:
        """Generate a new Fernet encryption key."""
        return Fernet.generate_key().decode("utf-8")

    def encrypt(self, plaintext: str) -> str:
        """Encrypt a plaintext string and return a UTF-8 token string."""
        return self._fernet.encrypt(plaintext.encode("utf-8")).decode("utf-8")

    def decrypt(self, ciphertext: str) -> str:
        """Decrypt a previously encrypted token string."""
        try:
            return self._fernet.decrypt(ciphertext.encode("utf-8")).decode("utf-8")
        except InvalidToken as exc:
            raise ConfigurationError("Failed to decrypt stored credential.") from exc
