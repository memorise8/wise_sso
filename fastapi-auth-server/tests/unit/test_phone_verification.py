import asyncio
from unittest.mock import AsyncMock, Mock

import pytest

from wiseacct_sso.application.phone_verification import (
    PhoneAlreadyRegistered,
    PhoneVerification,
    PhoneVerificationError,
    mask_email,
)
from wiseacct_sso.domain.users import UserType
from wiseacct_sso.infrastructure.redis import RedisStateStore
from wiseacct_sso.persistence.models import UserStatus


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


def test_customer_phone_lookup_tag_normalizes_equivalent_numbers() -> None:
    phone = PhoneVerification("ab" * 32)
    tag = phone.lookup_tag("010-0000-0003")
    assert tag == phone.lookup_tag("+82 10 0000 0003")
    assert tag != phone.lookup_tag("010-0000-0004")
    assert len(tag) == 64


def test_verified_customer_phone_blocks_other_customer_before_write() -> None:
    async def run() -> None:
        phone = PhoneVerification("ab" * 32)
        connection = AsyncMock()
        connection.scalar.side_effect = [UserType.CUSTOMER, "credential"]
        query_result = Mock()
        query_result.scalars.return_value.all.return_value = ["other-customer"]
        owner = Mock()
        owner.one_or_none.return_value = Mock(
            email="customer@example.test", emailVerified=True, status=UserStatus.ACTIVE,
        )
        providers = Mock()
        providers.scalars.return_value.all.return_value = ["kakao", "kakao", "other"]
        connection.execute.side_effect = [Mock(), query_result, owner, providers]

        with pytest.raises(PhoneAlreadyRegistered) as result:
            await phone.save_verified(connection, "signup", "010-0000-0003")

        assert result.value.owner_user_id == "other-customer"
        assert "cu***@example.test" in str(result.value)
        assert "기존 로그인 방법 비밀번호, 카카오" in str(result.value)
        assert "customer@example.test" not in str(result.value)
        lock, lookup, owner_query, provider_query = connection.execute.await_args_list
        assert "other-customer" in owner_query.args[0].compile().params.values()
        assert "other-customer" in provider_query.args[0].compile().params.values()
        assert "pg_advisory_xact_lock" in str(lock.args[0])
        query = lookup.args[0]
        assert '"User"."userType"' in str(query)
        assert '"User".status !=' in str(query)
        assert "signup" in query.compile().params.values()

    asyncio.run(run())


def test_verified_employee_phone_does_not_claim_customer_number() -> None:
    async def run() -> None:
        phone = PhoneVerification("ab" * 32)
        connection = AsyncMock()
        connection.scalar.return_value = UserType.EMPLOYEE

        await phone.save_verified(connection, "employee", "010-0000-0003")

        connection.execute.assert_awaited_once()
        statement = connection.execute.await_args.args[0]
        assert statement.compile().params["numberTag"] is None

    asyncio.run(run())


def test_verified_customer_phone_saves_tag_after_lock_and_lookup() -> None:
    async def run() -> None:
        phone = PhoneVerification("ab" * 32)
        connection = AsyncMock()
        connection.scalar.return_value = UserType.CUSTOMER
        rows = Mock()
        rows.scalars.return_value.all.return_value = []
        connection.execute.return_value = rows

        await phone.save_verified(connection, "customer", "010-0000-0003")

        lock, lookup, upsert = connection.execute.await_args_list
        tag = phone.lookup_tag("010-0000-0003")
        assert lock.args[1] == {"number_tag": tag}
        assert tag in lookup.args[0].compile().params.values()
        assert upsert.args[0].compile().params["numberTag"] == tag

    asyncio.run(run())


@pytest.mark.parametrize(
    ("email", "masked"),
    [
        ("hong@example.test", "ho***@example.test"),
        ("ab@example.test", "a***@example.test"),
        ("a@example.test", "***@example.test"),
        (None, None),
        ("invalid", None),
    ],
)
def test_mask_duplicate_account_email(email: str | None, masked: str | None) -> None:
    assert mask_email(email) == masked


@pytest.mark.parametrize(("limit", "previous_count", "allowed"), [
    (5, 4, True), (5, 5, False), (100, 5, True), (100, 99, True), (100, 100, False),
])
def test_daily_send_limit_for_one_phone_number(limit, previous_count, allowed) -> None:
    async def run() -> None:
        redis = _redis()
        phone = PhoneVerification("ab" * 32, number_daily_limit=limit)
        number = "010-0000-0003"
        key = phone._key("number-day", "+821000000003")
        for _ in range(previous_count):
            await redis.increment_with_ttl(key, 86400)
        if allowed:
            await phone.issue(redis, "user", "session", "address", "request", number)
            assert (await phone.pending_view(redis, "user", "session")).pending is not None
        else:
            with pytest.raises(PhoneVerificationError, match="발송 한도"):
                await phone.issue(redis, "user", "session", "address", "request", number)

    asyncio.run(run())
