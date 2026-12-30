from contextlib import asynccontextmanager
from unittest.mock import AsyncMock, Mock

import pytest
from wiseacct_sso.application.oidc import OidcRequestContext, OidcService


@asynccontextmanager
async def _savepoint():
    yield


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("user_id", "binding", "tag", "can_link", "expected_outcome", "reason"),
    [
        ("owner", "bound-browser", "old-tag", True, "success", "phone_duplicate"),
        ("another", "bound-browser", "old-tag", True, "failure", "phone_link_wrong_account"),
        ("owner", "bound-browser", "new-tag", True, "failure", "phone_link_number_changed"),
        ("owner", "bound-browser", "old-tag", False, "failure", "phone_link_provider_taken"),
        ("owner", "other-browser", "old-tag", True, None, None),
    ],
)
async def test_complete_phone_link_checks_account_browser_and_current_phone(
    user_id, binding, tag, can_link, expected_outcome, reason
) -> None:
    service = object.__new__(OidcService)
    pending = {
        "owner_id": "owner",
        "client_id": "fantra-oidc",
        "binding": "bound-browser",
        "number_tag": "old-tag",
        "profile": {
            "provider": "kakao", "provider_user_id": "fixture", "email": None,
            "email_verified": False, "name": None, "profile_url": None,
        },
    }
    service._pending_phone_link = AsyncMock(return_value=pending)
    redis = Mock(
        consume=AsyncMock(), get_raw=AsyncMock(return_value=None),
        set_if_absent=AsyncMock(return_value=True),
    )
    service._redis = lambda: redis
    service._account_social_link_enabled = False
    service._identities = Mock(link_social_provider_status=AsyncMock(
        return_value="linked" if can_link else "provider_taken"
    ))
    service._create_audit = AsyncMock()
    transaction = Mock(client_id="fantra-oidc", browser_binding_hash=binding)
    connection = Mock(begin_nested=_savepoint, scalar=AsyncMock(return_value=tag))

    handled = await service._finish_phone_link(
        connection, user_id, transaction, OidcRequestContext(None, None, phone_link_token="L" * 43)
    )

    if expected_outcome is None:
        assert not handled
        redis.consume.assert_not_awaited()
        service._create_audit.assert_not_awaited()
    else:
        assert handled
        redis.consume.assert_not_awaited()
        assert service._create_audit.await_args.kwargs["outcome"] == expected_outcome
        assert service._create_audit.await_args.kwargs["reason_code"] == reason
        if expected_outcome == "failure":
            # The account the customer signed in to gets an explanation on its account page.
            assert redis.set_if_absent.await_args.args[1] == reason.removeprefix(
                "phone_link_"
            ).encode()
        else:
            redis.set_if_absent.assert_not_awaited()

    link = service._identities.link_social_provider_status
    if user_id == "owner" and binding == "bound-browser" and tag == "old-tag":
        link.assert_awaited_once()
        assert link.await_args.kwargs["user_id"] == "owner"
    else:
        link.assert_not_awaited()


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("required", "user_type", "allowed"),
    [(True, "CUSTOMER", False), (False, "CUSTOMER", False), (True, "EMPLOYEE", True)],
)
async def test_customer_phone_cannot_be_removed_regardless_of_signup_policy(
    required, user_type, allowed
) -> None:
    from wiseacct_sso.application.oidc import OidcServiceError

    service = object.__new__(OidcService)
    service._signup_phone_required = required
    service._phone_verification = Mock(remove=AsyncMock())
    service._redis = Mock()
    service._account_session = AsyncMock(return_value=Mock(csrf="csrf"))
    service._has_account_phone_notice = AsyncMock(return_value=False)
    service._account_user = AsyncMock(return_value=Mock(id="user", user_type=user_type))
    service._admin_eligible = Mock(return_value=True)
    service._database = lambda: Mock(engine=Mock(begin=_savepoint))

    if allowed:
        await service.account_phone("session", csrf="csrf", action="remove")
        service._phone_verification.remove.assert_awaited_once()
    else:
        with pytest.raises(OidcServiceError) as failure:
            await service.account_phone("session", csrf="csrf", action="remove")
        assert failure.value.status_code == 403
        service._phone_verification.remove.assert_not_awaited()


@pytest.mark.anyio
@pytest.mark.parametrize("commit_fails", [False, True])
async def test_phone_link_cookie_consumed_only_after_commit(commit_fails: bool) -> None:
    events = []
    service = object.__new__(OidcService)
    service._clock_ms = lambda: 0
    service._sessions = None
    service._signup_phone_required = False
    service._client = AsyncMock(return_value=Mock(allow_social_signup=True))
    service._eligible_identity = Mock(return_value=(None, None))
    service._identities = Mock(lock_user=AsyncMock(
        return_value=Mock(user_type="CUSTOMER", session_version=0)
    ))
    service._finish_phone_link = AsyncMock(return_value=True)
    service._create_audit = AsyncMock()
    service._codes = Mock(create=AsyncMock(return_value="code"))
    service._best_effort_consume_code = AsyncMock()
    connection = Mock()

    @asynccontextmanager
    async def transaction_context():
        yield connection
        if commit_fails:
            events.append("rollback")
            raise RuntimeError("commit failed")
        events.append("commit")

    async def consume(_key):
        events.append("consume")

    redis = Mock(
        set_if_absent=AsyncMock(return_value=True),
        consume=AsyncMock(side_effect=consume),
        consume_if_exact=AsyncMock(),
    )
    service._redis = lambda: redis
    service._database = lambda: Mock(engine=Mock(begin=transaction_context))
    transaction = Mock(
        client_id="fantra-oidc", browser_signup=False,
        redirect_uri="https://fantra.co.kr/auth/callback", state=None,
    )
    context = OidcRequestContext(None, None, phone_link_token="L" * 43)

    if commit_fails:
        with pytest.raises(RuntimeError, match="commit failed"):
            await service._complete_authorization(
                "owner", transaction, context, login_method="password", allow_phone_link=True,
            )
        assert events == ["rollback"]
        assert redis.set_if_absent.await_args.args[0].endswith(b":retry")
    else:
        result = await service._complete_authorization(
            "owner", transaction, context, login_method="password", allow_phone_link=True,
        )
        assert result.clear_phone_link
        assert events == ["commit", "consume"]
    redis.consume_if_exact.assert_awaited_once()


@pytest.mark.anyio
@pytest.mark.parametrize(("user_id", "email_owner", "can_link", "error_text"), [
    ("owner", "owner", True, None),
    ("different", "owner", True, "다른 계정으로 로그인"),
    ("owner", None, True, "계정 정보를 다시 확인"),
    ("owner", "owner", False, "같은 제공자의 다른 계정"),
])
async def test_email_duplicate_link_requires_matching_authenticated_account(
    user_id, email_owner, can_link, error_text,
) -> None:
    from wiseacct_sso.application.oidc import OidcServiceError

    service = object.__new__(OidcService)
    service._pending_phone_link = AsyncMock(return_value={
        "owner_id": "owner", "client_id": "lab-customer", "binding": "browser",
        "kind": "email", "email": "person@example.test",
        "profile": {
            "provider": "naver", "provider_user_id": "new-id", "email": "person@example.test",
            "email_verified": False, "name": None, "profile_url": None,
        },
    })
    service._redis = lambda: Mock()
    service._account_social_link_enabled = True
    service._signup_role_for_client = AsyncMock()
    service._identities = Mock(
        email_owner_for_social_signup=AsyncMock(return_value=(email_owner, True)),
        link_social_provider_status=AsyncMock(
            return_value="linked" if can_link else "provider_taken"
        ),
    )
    service._create_audit = AsyncMock()
    connection = Mock(begin_nested=_savepoint)
    transaction = Mock(client_id="lab-customer", browser_binding_hash="browser")
    context = OidcRequestContext(None, None, phone_link_token="L" * 43)
    if error_text:
        with pytest.raises(OidcServiceError, match=error_text):
            await service._finish_phone_link(connection, user_id, transaction, context)
    else:
        assert await service._finish_phone_link(connection, user_id, transaction, context)
    if user_id == "owner" and email_owner == "owner":
        service._identities.link_social_provider_status.assert_awaited_once()
    else:
        service._identities.link_social_provider_status.assert_not_awaited()
