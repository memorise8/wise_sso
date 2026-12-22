from collections import Counter

import pytest

from wiseacct_sso.infrastructure.email_codes import EmailCodeStore
from wiseacct_sso.infrastructure.mail import FakeMailService


class FakeRedis:
    def __init__(self) -> None:
        self.records: dict[str, bytes] = {}
        self.counts: Counter[str] = Counter()

    async def set_if_absent(self, key: str, value: bytes, ttl_seconds: int) -> bool:
        assert 0 < ttl_seconds <= 600
        if key in self.records:
            return False
        self.records[key] = value
        return True

    async def get_raw(self, key: str) -> bytes | None:
        return self.records.get(key)

    async def consume_if_exact(self, key: str, expected: bytes) -> bytes | None:
        if self.records.get(key) == expected:
            return self.records.pop(key)
        return None

    async def increment_with_ttl(self, key: str, ttl_seconds: int) -> int:
        self.counts[key] += 1
        return self.counts[key]


@pytest.mark.anyio
async def test_email_code_only_releases_proof_once_and_within_its_scope() -> None:
    store = EmailCodeStore(FakeRedis())
    mail = FakeMailService()
    challenge = await store.send(mail, scope="signup-a", email="user@example.test", proof="proof")
    code = mail.messages[0].link
    assert code.isascii() and code.isdecimal() and len(code) == 6
    assert await store.redeem(scope="signup-b", challenge=challenge, code=code) is None
    assert await store.redeem(scope="signup-a", challenge=challenge, code=code) == "proof"
    assert await store.redeem(scope="signup-a", challenge=challenge, code=code) is None


@pytest.mark.anyio
async def test_email_code_stops_accepting_attempts_after_five_guesses() -> None:
    store = EmailCodeStore(FakeRedis())
    mail = FakeMailService()
    challenge = await store.send(mail, scope="signup", email="user@example.test", proof="proof")
    code = mail.messages[0].link
    wrong = "000000" if code != "000000" else "000001"
    for _ in range(5):
        assert await store.redeem(scope="signup", challenge=challenge, code=wrong) is None
    assert await store.redeem(scope="signup", challenge=challenge, code=code) is None
