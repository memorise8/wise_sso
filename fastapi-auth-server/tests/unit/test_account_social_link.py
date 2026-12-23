from contextlib import asynccontextmanager
from unittest.mock import AsyncMock, Mock

import pytest

from wiseacct_sso.application.oidc import OidcRequestContext, OidcService, OidcServiceError
from wiseacct_sso.domain.oauth import OAuthProfile


def _service(*, enabled: bool, status: str = "linked") -> OidcService:
    service = object.__new__(OidcService)
    service._account_social_link_enabled = enabled
    service._account_session = AsyncMock(return_value=Mock(user_id="owner", auth_time=0))
    redis = Mock(consume_if_exact=AsyncMock(return_value=b"record"))
    service._redis = lambda: redis
    client = Mock(
        fetch_profile=AsyncMock(
            return_value=OAuthProfile("kakao", "kakao-subject", None, False, None, None)
        )
    )
    service._oauth_client = lambda: client
    service._resolve_provider_config = Mock()

    @asynccontextmanager
    async def begin():
        yield Mock()

    service._database = lambda: Mock(engine=Mock(begin=begin))
    service._account_user = AsyncMock(return_value=Mock(id="owner"))
    service._identities = Mock(link_social_provider_status=AsyncMock(return_value=status))
    service._create_audit = AsyncMock()
    service._write_failure_audit = AsyncMock()
    return service


async def _finish(service: OidcService) -> None:
    await service.finish_account_link(
        "session", "kakao", "link." + "A" * 43, "code", OidcRequestContext(None, None)
    )


@pytest.mark.anyio
async def test_account_link_success_is_audited_once() -> None:
    service = _service(enabled=True)
    await _finish(service)
    assert service._create_audit.await_args.kwargs["outcome"] == "success"
    service._write_failure_audit.assert_not_awaited()


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("status", "message"),
    [
        ("other_account", "다른 계정에 연결된 카카오 계정입니다"),
        ("provider_taken", "이 계정에는 이미 다른 카카오 계정이 연결돼 있습니다"),
    ],
)
async def test_account_link_refusals_say_why_and_are_audited(status: str, message: str) -> None:
    service = _service(enabled=True, status=status)
    with pytest.raises(OidcServiceError) as refused:
        await _finish(service)
    assert refused.value.status_code == 409
    assert message in refused.value.description
    service._create_audit.assert_not_awaited()
    audit = service._write_failure_audit.await_args.kwargs
    assert audit["reason_code"] == f"account_link_{status}"
    assert audit["user_id"] == "owner" and audit["provider"] == "kakao"


@pytest.mark.anyio
async def test_switch_off_refuses_account_link_start_and_finish() -> None:
    service = _service(enabled=False)
    with pytest.raises(OidcServiceError) as start:
        await service.start_account_link("session", "csrf", "kakao")
    assert start.value.status_code == 404
    with pytest.raises(OidcServiceError):
        await _finish(service)
    service._identities.link_social_provider_status.assert_not_awaited()


@pytest.mark.anyio
async def test_account_link_finish_does_not_reapply_login_age() -> None:
    # Start already required a login within 5 minutes; the 300-second state bounds the rest.
    service = _service(enabled=True)
    service._account_session = AsyncMock(return_value=Mock(user_id="owner", auth_time=-10_000))
    await _finish(service)
    service._identities.link_social_provider_status.assert_awaited_once()


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("result", "reason"), [("last_method", "last_method"), ("not_linked", "not_linked")]
)
async def test_refused_unlink_is_audited(result: str, reason: str) -> None:
    service = _service(enabled=True)
    service._has_account_welcome = AsyncMock(return_value=False)
    service._identities = Mock(unlink_social_provider=AsyncMock(return_value=result))
    with pytest.raises(OidcServiceError):
        await service.unlink_account_social(
            "session", "csrf", "kakao", ("kakao",), OidcRequestContext(None, None)
        )
    assert service._write_failure_audit.await_args.kwargs["reason_code"] == reason
    service._create_audit.assert_not_awaited()
