import hashlib
import secrets

from datetime import datetime, timedelta, timezone
from typing import Callable

from identity.models import AgentIdentity


class AuthenticationError(Exception):
    pass


class DevelopmentTokenStore:

    def __init__(
        self,
        clock: Callable[[], datetime] | None = None
    ):
        self._tokens: dict[str, AgentIdentity] = {}
        self._clock = clock or (
            lambda: datetime.now(timezone.utc)
        )

    def _hash_token(self, token: str) -> str:
        return hashlib.sha256(token.encode()).hexdigest()

    def issue_token(
        self,
        agent_id: str,
        subject: str,
        ttl_seconds: int = 300
    ) -> str:

        if ttl_seconds <= 0:
            raise ValueError("Token lifetime must be positive")

        token = secrets.token_urlsafe(32)

        identity = AgentIdentity(
            agent_id=agent_id,
            subject=subject,
            expires_at=self._clock() + timedelta(
                seconds=ttl_seconds
            )
        )

        token_hash = self._hash_token(token)

        self._tokens[token_hash] = identity

        return token

    def authenticate(
        self,
        token: str | None,
        expected_agent_id: str
    ) -> AgentIdentity:

        if token is not None and not isinstance(token, str):
            raise AuthenticationError("Invalid token")
        if not token:
            raise AuthenticationError("Missing token")

        token_hash = self._hash_token(token)

        identity = self._tokens.get(token_hash)

        if identity is None:
            raise AuthenticationError("Invalid token")

        if identity.expires_at <= self._clock():
            raise AuthenticationError("Expired token")

        if identity.agent_id != expected_agent_id:
            raise AuthenticationError("Agent identity mismatch")

        return identity