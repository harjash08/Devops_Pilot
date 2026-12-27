"""Resolve GitHub credentials for authenticated DevOpsPilot users."""

from sqlalchemy import select

from app.database.models import GitHubAccount, OAuthCredential
from app.integrations.github.client import GitHubClient
from app.security.encryption import SecretEncryptor
import hashlib

from app.core.logging import get_logger

logger = get_logger(__name__)

class GitHubCredentialService:
    def __init__(self, db, settings):
        self.db = db
        self.settings = settings
        self.encryptor = SecretEncryptor(settings.encryption_key)

    def get_client(self, user_id: str) -> GitHubClient:
        with self.db.session() as session:
            account = session.scalar(
                select(GitHubAccount).where(
                    GitHubAccount.user_id == user_id
                )
            )

            if account is None:
                raise ValueError(
                    "No GitHub account is connected to this DevOpsPilot user."
                )

            credential = session.scalar(
                select(OAuthCredential).where(
                    OAuthCredential.github_account_id == account.id,
                    OAuthCredential.provider == "github",
                )
            )

            if credential is None:
                raise ValueError("GitHub credentials were not found.")

            if (
                credential.expires_at
                and credential.expires_at.timestamp()
                <= __import__("time").time()
            ):
                raise ValueError(
                    "GitHub access token has expired. Reconnect GitHub."
                )

            token = self.encryptor.decrypt(
                credential.encrypted_access_token
            )

            token_fingerprint = hashlib.sha256(
                token.encode()
            ).hexdigest()[:12]

            logger.info(
                "GitHub credential retrieved: user_id=%s fingerprint=%s",
                user_id,
                token_fingerprint,
            )

        return GitHubClient(
            token=token,
            base_url=self.settings.github_api_base_url,
            timeout_seconds=self.settings.github_timeout_seconds,
        )
