"""Short-lived email challenges that release a verification proof only once."""

import json
import re
import secrets
from typing import Protocol

from wiseacct_sso.infrastructure.mail import MailService
from wiseacct_sso.infrastructure.security import sha256_token

EMAIL_CODE_TTL_SECONDS = 600


class EmailCodeRedis(Protocol):
    async def set_if_absent(self, key: str, value: bytes, ttl_seconds: int) -> bool: ...
    async def get_raw(self, key: str) -> bytes | None: ...
    async def consume_if_exact(self, key: str, expected: bytes) -> bytes | None: ...
    async def increment_with_ttl(self, key: str, ttl_seconds: int) -> int: ...


class EmailCodeStore:
    def __init__(self, redis: EmailCodeRedis) -> None:
        self._redis = redis

    @staticmethod
    def _key(scope: str, challenge: str) -> str:
        return "wiseacct:email-code:" + sha256_token(f"{scope}\0{challenge}")

    async def send(
        self, mail: MailService, *, scope: str, email: str, proof: str,
        ttl: int = EMAIL_CODE_TTL_SECONDS,
    ) -> str:
        challenge = secrets.token_urlsafe(32)
        code = f"{secrets.randbelow(1_000_000):06d}"
        key = self._key(scope, challenge)
        record = json.dumps([code, proof]).encode()
        if not await self._redis.set_if_absent(key, record, ttl):
            raise RuntimeError("Could not create email code challenge")
        try:
            await mail.send_email_verification_code(to=email, code=code)
        except Exception:
            await self._redis.consume_if_exact(key, record)
            raise
        return challenge

    async def redeem(self, *, scope: str, challenge: str, code: str) -> str | None:
        if not re.fullmatch(r"[A-Za-z0-9_-]{43}", challenge) or not re.fullmatch(r"[0-9]{6}", code):
            return None
        key = self._key(scope, challenge)
        record = await self._redis.get_raw(key)
        if record is None:
            return None
        if await self._redis.increment_with_ttl(key + ":attempts", EMAIL_CODE_TTL_SECONDS) > 5:
            return None
        expected, proof = json.loads(record)
        if secrets.compare_digest(expected, code):
            if await self._redis.consume_if_exact(key, record) is not None:
                return str(proof)
        return None
