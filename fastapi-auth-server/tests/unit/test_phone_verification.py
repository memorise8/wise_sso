import asyncio
from unittest.mock import AsyncMock, Mock

import pytest

from wiseacct_sso.application.phone_verification import PhoneVerification, PhoneVerificationError
from wiseacct_sso.infrastructure.redis import RedisStateStore


def _redis() -> AsyncMock:
    entries: dict[str, bytes] = {}

    async def create(key: str, value: bytes, _ttl: int) -> bool:
        if key in entries:
            return False
        entries[key] = value
        return True

    async def increment(key: str, _ttl: int) -> int:
        count = int(entries.get(key, b"0")) + 1
        entries[key] = str(count).encode()
        return count

    async def consume_exact(key: str, expected: bytes) -> bytes | None:
        if entries.get(key) == expected:
            return entries.pop(key)
        return None

    redis = AsyncMock(spec=RedisStateStore)
    redis.get_raw.side_effect = entries.get
    redis.set_if_absent.side_effect = create
    redis.consume.side_effect = lambda key: entries.pop(key, None)
    redis.consume_if_exact.side_effect = consume_exact
    redis.increment_with_ttl.side_effect = increment
    return redis


def test_lab_phone_only_delivers_to_same_session_and_consumes_once() -> None:
    async def run() -> None:
        redis = _redis()
        connection = AsyncMock()
        connection.execute.return_value = Mock()
        connection.execute.return_value.one_or_none.return_value = None
        phone = PhoneVerification("ab" * 32)
        with pytest.raises(PhoneVerificationError):
            await phone.issue(redis, "user", "session", "address", "form-1", "010-1234-5678")
        await phone.issue(redis, "user", "session", "address", "form-2", "010-0000-0003")
        view = await phone.view(connection, redis, "user", "session")
        assert view.pending == "010-****-0003"
        assert view.lab_code is not None
        assert (await phone.view(connection, redis, "user", "another-session")).lab_code is None

        await phone.issue(redis, "user", "session", "address", "form-2", "010-0000-0003")
        assert (await phone.view(connection, redis, "user", "session")).lab_code == view.lab_code
        with pytest.raises(PhoneVerificationError):
            await phone.verify(connection, redis, "user", "another-session", view.lab_code)
        await phone.verify(connection, redis, "user", "session", view.lab_code)
        statement = connection.execute.call_args.args[0]
        assert "ON CONFLICT" in str(statement)
        assert all("01000000003" not in str(value) for value in statement.compile().params.values())

        with pytest.raises(PhoneVerificationError):
            await phone.verify(connection, redis, "user", "session", view.lab_code)

    asyncio.run(run())


def test_resend_invalidates_old_code_and_preserves_failure_count() -> None:
    async def run() -> None:
        redis = _redis()
        connection = AsyncMock()
        connection.execute.return_value = Mock()
        connection.execute.return_value.one_or_none.return_value = None
        phone = PhoneVerification("cd" * 32)
        issued = ("user", "session", "address")
        await phone.issue(redis, *issued, "first", "010-0000-0004")
        old = (await phone.view(connection, redis, *issued[:2])).lab_code
        assert old is not None
        for _ in range(4):
            with pytest.raises(PhoneVerificationError):
                await phone.verify(connection, redis, *issued[:2], "invalid")

        with pytest.raises(PhoneVerificationError) as blocked:
            await phone.issue(redis, *issued, "too-soon", None)
        assert blocked.value.status == 429
        cooldown = next(
            call.args[0]
            for call in redis.set_if_absent.call_args_list
            if ":cooldown:" in call.args[0]
        )
        await redis.consume(cooldown)
        await phone.issue(redis, *issued, "resend", None)
        new = (await phone.view(connection, redis, *issued[:2])).lab_code
        assert new is not None and new != old
        with pytest.raises(PhoneVerificationError):
            await phone.verify(connection, redis, *issued[:2], old)
        with pytest.raises(PhoneVerificationError):
            await phone.verify(connection, redis, *issued[:2], new)

    asyncio.run(run())


def test_expired_code_cannot_change_registered_number() -> None:
    async def run() -> None:
        redis = _redis()
        connection = AsyncMock()
        connection.execute.return_value = Mock()
        connection.execute.return_value.one_or_none.return_value = None
        phone = PhoneVerification("ef" * 32)
        await phone.issue(redis, "user", "session", "address", "form-1", "010-0000-0003")
        view = await phone.view(connection, redis, "user", "session")
        assert view.lab_code is not None
        pending = next(
            call.args for call in redis.set_if_absent.call_args_list
            if ":pending:" in call.args[0]
        )
        assert pending[2] == 300
        # Model Redis evicting the pending challenge at the end of its TTL.
        await redis.consume(pending[0])
        connection.execute.reset_mock()
        with pytest.raises(PhoneVerificationError, match="만료"):
            await phone.verify(connection, redis, "user", "session", view.lab_code)
        connection.execute.assert_not_awaited()

    asyncio.run(run())


def test_sens_uses_browser_number_and_hides_inbox(monkeypatch) -> None:
    import base64
    import hmac
    import json

    import httpx

    from wiseacct_sso.infrastructure.sens_sms import SensSmsSender, SensSmsSettings

    async def run() -> None:
        requests = []

        def respond(request):
            requests.append(request)
            return httpx.Response(202)

        client_factory = httpx.AsyncClient
        monkeypatch.setattr(
            httpx, "AsyncClient",
            lambda **_: client_factory(transport=httpx.MockTransport(respond)),
        )
        redis = _redis()
        connection = AsyncMock()
        connection.execute.return_value = Mock()
        connection.execute.return_value.one_or_none.return_value = None
        sender = SensSmsSender(SensSmsSettings.model_validate({
            "service_id": "ncp:sms:kr:example:lab",
            "sender_number": "0621234567",
            "access_key": "dummy-access",
            "secret_key": "dummy-secret",
        }))
        phone = PhoneVerification("ef" * 32, sens=sender)
        issued = ("user", "session", "address")
        with pytest.raises(PhoneVerificationError, match="형식"):
            await phone.issue(redis, *issued, "invalid", "02-123-4567")
        assert not requests
        await phone.issue(redis, *issued, "approved", "010-1234-5678")
        request, = requests
        body = json.loads(request.content)
        assert body["messages"] == [{"to": "01012345678"}]
        assert body["from"] == "0621234567"
        assert body["type"] == "SMS"
        signing_input = (
            f"POST {request.url.path}\n{request.headers['x-ncp-apigw-timestamp']}\ndummy-access"
        )
        expected = base64.b64encode(hmac.digest(b"dummy-secret", signing_input.encode(), "sha256"))
        assert request.headers["x-ncp-apigw-signature-v2"] == expected.decode()
        view = await phone.view(connection, redis, "user", "session")
        assert view.sends_sms
        assert view.lab_code is None
        await phone.verify(connection, redis, "user", "session", body["content"].split()[-1])
        await phone.issue(
            redis, "another-user", "other-session", "address", "second", "01023456789"
        )
        assert json.loads(requests[-1].content)["messages"] == [{"to": "01023456789"}]

    asyncio.run(run())
