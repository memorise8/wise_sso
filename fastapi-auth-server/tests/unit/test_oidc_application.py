from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import replace
from typing import cast

import pytest
from sqlalchemy.ext.asyncio import AsyncConnection

from wiseacct_sso.application.oidc import (
    AuthorizationRequest,
    AuthorizationStart,
    OidcRequestContext,
    OidcService,
    OidcServiceError,
    TokenExchangeInput,
    _url_with_query,
)
from wiseacct_sso.domain.oidc import project_groups
from wiseacct_sso.infrastructure.oidc_state import (
    OidcAuthorizationCodeStore,
    OidcAuthorizationTransaction,
    OidcAuthorizationTransactionCreateInput,
    OidcAuthorizationTransactionStore,
    OidcProviderStateStore,
    StoredOidcAuthorizationCode,
)
from wiseacct_sso.infrastructure.oidc_tokens import OidcAccessTokenStore, OidcIdTokenSigner
from wiseacct_sso.infrastructure.redis import RedisStateStore
from wiseacct_sso.infrastructure.security import DUMMY_PASSWORD_HASH, AsyncPasswordHasher
from wiseacct_sso.oidc_config import OidcClientPolicy, OidcClientRegistry
from wiseacct_sso.persistence.database import Database, DatabaseOnlyTransaction
from wiseacct_sso.persistence.models import UserStatus
from wiseacct_sso.persistence.oidc import OidcIdentityStore, OidcUserRecord
from wiseacct_sso.persistence.stores import AuditEventInsert, AuditStore, RoleAssignment


class FakeEngine:
    @asynccontextmanager
    async def begin(self) -> AsyncIterator[AsyncConnection]:
        yield cast(AsyncConnection, object())


class FakeDatabase:
    engine = FakeEngine()

    @asynccontextmanager
    async def connection(self) -> AsyncIterator[AsyncConnection]:
        yield cast(AsyncConnection, object())

    async def transaction[Result](
        self, work: DatabaseOnlyTransaction[Result], *, max_attempts: int = 3
    ) -> Result:
        del max_attempts
        return await work.callback(cast(AsyncConnection, object()))


class FakeHasher:
    def __init__(self, *, secret_valid: bool = True) -> None:
        self.secret_valid = secret_valid
        self.calls: list[tuple[str, str]] = []

    async def verify_password(self, password_hash: str, password: str) -> bool:
        self.calls.append((password_hash, password))
        return self.secret_valid


class FakeTransactions:
    def __init__(self) -> None:
        self.created: OidcAuthorizationTransactionCreateInput | None = None

    async def create(self, input: OidcAuthorizationTransactionCreateInput) -> str:
        self.created = input
        return "transaction-1"

    async def get(
        self, transaction_id: str, *, browser_binding: str
    ) -> OidcAuthorizationTransaction | None:
        if (
            transaction_id != "transaction-1"
            or self.created is None
            or browser_binding != self.created.browser_binding
        ):
            return None
        return OidcAuthorizationTransaction(
            client_id=self.created.client_id,
            redirect_uri=self.created.redirect_uri,
            scopes=self.created.scopes,
            state=self.created.state,
            nonce=self.created.nonce,
            code_challenge=self.created.code_challenge,
            code_challenge_method=self.created.code_challenge_method,
            browser_binding_hash="stored-by-real-store",
            csrf_hash="stored-by-real-store",
            expires_at_epoch_ms=2_000_000_000_000,
        )


class FakeCodes:
    def __init__(
        self, record: StoredOidcAuthorizationCode | None, *, fail_discard: bool = False
    ) -> None:
        self.record = record
        self.fail_discard = fail_discard
        self.consumed: list[tuple[str, str]] = []
        self.discarded: list[str] = []

    async def consume_for_client(
        self, code: str, client_id: str
    ) -> StoredOidcAuthorizationCode | None:
        self.consumed.append((code, client_id))
        record, self.record = self.record, None
        return record

    async def discard(self, code: str) -> None:
        self.discarded.append(code)
        if self.fail_discard:
            raise CleanupFailure("raw-code-sensitive")


class FakeProviderStates:
    def __init__(self) -> None:
        self.created: object | None = None

    async def create(self, input: object) -> str:
        self.created = input
        return "provider-state"

    async def consume_for_provider(self, state: str, provider: str, browser_binding: str) -> None:
        del state, provider, browser_binding
        return None


class FakeAccessTokens:
    def __init__(self, *, fail_revoke: bool = False) -> None:
        self.created = 0
        self.revoked: list[str] = []
        self.fail_revoke = fail_revoke

    async def create(self, input: object) -> str:
        del input
        self.created += 1
        return "oidc-access-token"

    async def revoke(self, token: str) -> bool:
        self.revoked.append(token)
        if self.fail_revoke:
            raise CleanupFailure("raw-token-sensitive")
        return True


class CleanupFailure(RuntimeError):
    pass


class FakeLogger:
    def __init__(self) -> None:
        self.events: list[tuple[str, dict[str, object]]] = []

    def warning(self, event: str, **metadata: object) -> None:
        self.events.append((event, metadata))


class FakeSigner:
    def issue(self, identity: object, *, client_id: str, nonce: str | None = None) -> str:
        del identity, client_id, nonce
        return "signed-id-token"


class FakeIdentities:
    def __init__(self, user: OidcUserRecord | None) -> None:
        self.user = user
        self.locked: list[str] = []

    async def lock_user(
        self, connection: AsyncConnection, *, user_id: str
    ) -> OidcUserRecord | None:
        del connection
        self.locked.append(user_id)
        return self.user


class FakeAudit:
    def __init__(self, *, fail: bool = False) -> None:
        self.fail = fail
        self.events: list[AuditEventInsert] = []

    async def create(self, connection: AsyncConnection, *, event: AuditEventInsert) -> None:
        del connection
        self.events.append(event)
        if self.fail:
            raise RuntimeError("audit unavailable")


class FakeRedisLimiter:
    def __init__(self, count: int) -> None:
        self.count = count
        self.keys: list[str | bytes] = []

    async def increment_with_ttl(self, key: str | bytes, ttl_seconds: int) -> int:
        del ttl_seconds
        self.keys.append(key)
        return self.count


def _client(*, allow_without_required_role: bool = False) -> OidcClientPolicy:
    return OidcClientPolicy.model_validate(
        {
            "clientId": "cloudflare-access-dash",
            "redirectUris": ["https://access.example.test/callback"],
            "clientSecretHash": DUMMY_PASSWORD_HASH,
            "allowedUserTypes": ["EMPLOYEE"],
            "requiredRoles": [{"serviceKey": "agent-hub", "name": "user"}],
            "groupsServiceKeys": ["agent-hub"],
            "allowWithoutRequiredRole": allow_without_required_role,
            "requirePkce": False,
        }
    )


def _user(*, authorized: bool = True) -> OidcUserRecord:
    roles = (
        (RoleAssignment(service_key="agent-hub", name="user"),)
        if authorized
        else (RoleAssignment(service_key="temis", name="user"),)
    )
    return OidcUserRecord(
        id="user-1",
        email="person@example.test",
        email_verified=True,
        name="Person",
        status=UserStatus.ACTIVE,
        roles=roles,
        user_type="EMPLOYEE",
    )


def _code() -> StoredOidcAuthorizationCode:
    return StoredOidcAuthorizationCode(
        client_id="cloudflare-access-dash",
        redirect_uri="https://access.example.test/callback",
        user_id="user-1",
        scopes=("openid", "email", "profile"),
        nonce="nonce-1",
        code_challenge=None,
        code_challenge_method=None,
        expires_at_epoch_ms=2_000_000_000_000,
    )


def build_fake_oidc_service(
    *,
    codes: FakeCodes | None = None,
    access: FakeAccessTokens | None = None,
    hasher: FakeHasher | None = None,
    limiter: FakeRedisLimiter | None = None,
    logger: FakeLogger | None = None,
) -> tuple[OidcService, FakeCodes, FakeAccessTokens, FakeHasher]:
    selected_codes = codes or FakeCodes(_code())
    selected_access = access or FakeAccessTokens()
    selected_hasher = hasher or FakeHasher()
    service = OidcService(
        database=lambda: cast(Database, FakeDatabase()),
        passwords=cast(AsyncPasswordHasher, selected_hasher),
        clients=OidcClientRegistry((_client(),)),
        transactions=cast(OidcAuthorizationTransactionStore, FakeTransactions()),
        provider_states=cast(OidcProviderStateStore, FakeProviderStates()),
        codes=cast(OidcAuthorizationCodeStore, selected_codes),
        access_tokens=cast(OidcAccessTokenStore, selected_access),
        id_tokens=cast(OidcIdTokenSigner, FakeSigner()),
        redis=(None if limiter is None else lambda: cast(RedisStateStore, limiter)),
        logger=logger,
    )
    return service, selected_codes, selected_access, selected_hasher


@pytest.mark.anyio
async def test_begin_authorization_creates_independent_browser_and_csrf_secrets() -> None:
    service, _, _, _ = build_fake_oidc_service()
    transactions = cast(FakeTransactions, service._transactions)
    start = await service.begin_authorization(
        AuthorizationRequest(
            client_id="cloudflare-access-dash",
            redirect_uri="https://access.example.test/callback",
            response_type="code",
            scopes=("openid", "email"),
            state="caller-state",
            nonce="caller-nonce",
            code_challenge=None,
            code_challenge_method=None,
        ),
        OidcRequestContext(None, None),
    )
    assert isinstance(start, AuthorizationStart)
    assert start.transaction_id == "transaction-1"
    assert start.browser_binding != start.csrf_token
    assert transactions.created is not None
    assert transactions.created.browser_binding == start.browser_binding
    assert transactions.created.csrf_token == start.csrf_token


@pytest.mark.anyio
async def test_token_exchange_rechecks_current_role_and_audits_denial() -> None:
    service, _, access, _ = build_fake_oidc_service()
    identities = FakeIdentities(_user(authorized=False))
    audit = FakeAudit()
    service._identities = cast(OidcIdentityStore, identities)
    service._audit = cast(AuditStore, audit)

    with pytest.raises(OidcServiceError) as caught:
        await service.exchange_code(
            TokenExchangeInput(
                client_id="cloudflare-access-dash",
                client_secret="secret",
                grant_type="authorization_code",
                code="code-1",
                redirect_uri="https://access.example.test/callback",
                code_verifier=None,
            ),
            OidcRequestContext("127.0.0.1", "test"),
        )

    assert caught.value.error == "invalid_grant"
    assert caught.value.status_code == 400
    assert access.created == 0
    assert audit.events[0].reason_code == "OIDC_REQUIRED_ROLE_MISSING"
    assert audit.events[0].details_json == {"clientId": "cloudflare-access-dash"}


def test_required_role_is_enforced_unless_client_opts_out() -> None:
    service, _, _, _ = build_fake_oidc_service()
    assert _client().allow_without_required_role is False

    denied, reason = service._eligible_identity(_user(authorized=False), _client())
    assert denied is None
    assert reason == "OIDC_REQUIRED_ROLE_MISSING"

    opted_out = _client(allow_without_required_role=True)
    identity, reason = service._eligible_identity(_user(authorized=False), opted_out)
    assert reason is None
    assert identity is not None
    assert project_groups(identity, opted_out) == ()


def test_opt_out_still_requires_active_verified_user() -> None:
    service, _, _, _ = build_fake_oidc_service()
    opted_out = _client(allow_without_required_role=True)
    unverified = replace(_user(authorized=False), email_verified=False)
    suspended = replace(_user(authorized=False), status=UserStatus.SUSPENDED)

    assert service._eligible_identity(unverified, opted_out) == (None, "OIDC_EMAIL_UNVERIFIED")
    assert service._eligible_identity(suspended, opted_out) == (None, "OIDC_USER_INACTIVE")


@pytest.mark.anyio
async def test_token_audit_failure_revokes_prepared_bearer_and_burns_code() -> None:
    service, codes, access, _ = build_fake_oidc_service()
    service._identities = cast(OidcIdentityStore, FakeIdentities(_user()))
    service._audit = cast(AuditStore, FakeAudit(fail=True))

    with pytest.raises(RuntimeError, match="audit unavailable"):
        await service.exchange_code(
            TokenExchangeInput(
                client_id="cloudflare-access-dash",
                client_secret="secret",
                grant_type="authorization_code",
                code="code-1",
                redirect_uri="https://access.example.test/callback",
                code_verifier=None,
            ),
            OidcRequestContext(None, None),
        )

    assert codes.record is None
    assert access.created == 1
    assert access.revoked == ["oidc-access-token"]


@pytest.mark.anyio
async def test_client_rate_limit_happens_before_secret_hashing() -> None:
    limiter = FakeRedisLimiter(21)
    hasher = FakeHasher()
    service, codes, _, _ = build_fake_oidc_service(hasher=hasher, limiter=limiter)

    with pytest.raises(OidcServiceError) as caught:
        await service.exchange_code(
            TokenExchangeInput(
                client_id="cloudflare-access-dash",
                client_secret="secret",
                grant_type="authorization_code",
                code="code-1",
                redirect_uri="https://access.example.test/callback",
                code_verifier=None,
            ),
            OidcRequestContext(None, None),
        )

    assert caught.value.status_code == 429
    assert hasher.calls == []
    assert codes.record is not None
    assert len(limiter.keys) == 1
    assert "cloudflare-access-dash" not in str(limiter.keys[0])


@pytest.mark.anyio
async def test_non_pkce_code_rejects_injected_verifier_after_single_use_consume() -> None:
    service, codes, access, _ = build_fake_oidc_service()
    audit = FakeAudit()
    service._audit = cast(AuditStore, audit)

    with pytest.raises(OidcServiceError) as caught:
        await service.exchange_code(
            TokenExchangeInput(
                client_id="cloudflare-access-dash",
                client_secret="secret",
                grant_type="authorization_code",
                code="code-1",
                redirect_uri="https://access.example.test/callback",
                code_verifier="a" * 43,
            ),
            OidcRequestContext(None, None),
        )

    assert caught.value.error == "invalid_grant"
    assert codes.record is None
    assert access.created == 0
    assert audit.events[0].reason_code == "OIDC_INVALID_GRANT"


@pytest.mark.anyio
async def test_provider_callback_consumes_bound_provider_state_before_network() -> None:
    service, _, _, _ = build_fake_oidc_service()
    oauth_getter_called = False

    def oauth_client() -> object:
        nonlocal oauth_getter_called
        oauth_getter_called = True
        return object()

    service._oauth_client = cast(object, oauth_client)  # type: ignore[assignment]

    with pytest.raises(OidcServiceError, match="Invalid provider state"):
        await service.provider_callback(
            provider="google",
            code="provider-code",
            state="wrong-provider-state",
            browser_binding="browser-binding",
            context=OidcRequestContext(None, None),
        )

    assert oauth_getter_called is False


@pytest.mark.anyio
async def test_cleanup_failure_logs_only_operation_and_type_and_preserves_original_error() -> None:
    logger = FakeLogger()
    access = FakeAccessTokens(fail_revoke=True)
    service, _, _, _ = build_fake_oidc_service(access=access, logger=logger)
    service._identities = cast(OidcIdentityStore, FakeIdentities(_user()))
    service._audit = cast(AuditStore, FakeAudit(fail=True))

    with pytest.raises(RuntimeError, match="audit unavailable"):
        await service.exchange_code(
            TokenExchangeInput(
                client_id="cloudflare-access-dash",
                client_secret="secret",
                grant_type="authorization_code",
                code="raw-code-sensitive",
                redirect_uri="https://access.example.test/callback",
                code_verifier=None,
            ),
            OidcRequestContext(None, None),
        )

    assert logger.events == [
        (
            "oidc_cleanup_failure",
            {"operation": "revoke_access_token", "error_type": "CleanupFailure"},
        )
    ]
    assert "raw-token-sensitive" not in repr(logger.events)


@pytest.mark.anyio
async def test_code_cleanup_failure_is_observable_without_code_or_error_text() -> None:
    logger = FakeLogger()
    codes = FakeCodes(_code(), fail_discard=True)
    service, _, _, _ = build_fake_oidc_service(codes=codes, logger=logger)

    await service._best_effort_consume_code("raw-code-sensitive", "client-sensitive")

    assert logger.events == [
        (
            "oidc_cleanup_failure",
            {"operation": "discard_authorization_code", "error_type": "CleanupFailure"},
        )
    ]
    assert "raw-code-sensitive" not in repr(logger.events)
    assert "client-sensitive" not in repr(logger.events)


def test_redirect_append_preserves_registered_uri_bytes_and_duplicate_query_order() -> None:
    redirect_uri = "https://access.example.test/callback?encoded=%41&item=1&item=2&space=%20"

    result = _url_with_query(redirect_uri, code="code/value", state="state value")

    assert result == (f"{redirect_uri}&code=code%2Fvalue&state=state+value")


@pytest.mark.parametrize("user_type", [None, "CUSTOMER"])
def test_internal_client_denies_non_employee_even_with_required_role(user_type: str | None) -> None:
    from dataclasses import replace

    service, _, _, _ = build_fake_oidc_service()
    identity, reason = service._eligible_identity(replace(_user(), user_type=user_type), _client())
    assert identity is None
    assert reason == "OIDC_USER_TYPE_DENIED"


@pytest.mark.parametrize("user_type", [None, "CUSTOMER", "EMPLOYEE"])
def test_public_client_explicitly_allows_unclassified_and_customer(user_type: str | None) -> None:
    from dataclasses import replace

    service, _, _, _ = build_fake_oidc_service()
    client = _client().model_copy(
        update={"allowed_user_types": ("EMPLOYEE", "CUSTOMER", "UNCLASSIFIED")}
    )
    identity, reason = service._eligible_identity(replace(_user(), user_type=user_type), client)
    assert identity is not None
    assert reason is None


@pytest.mark.anyio
@pytest.mark.parametrize("user_type", [None, "CUSTOMER"])
async def test_code_exchange_rejects_non_employee_after_role_granted(user_type: str | None) -> None:
    from dataclasses import replace

    service, _, access, _ = build_fake_oidc_service()
    audit = FakeAudit()
    service._identities = cast(
        OidcIdentityStore, FakeIdentities(replace(_user(), user_type=user_type))
    )
    service._audit = cast(AuditStore, audit)
    with pytest.raises(OidcServiceError) as caught:
        await service.exchange_code(
            TokenExchangeInput(
                client_id="cloudflare-access-dash",
                client_secret="secret",
                grant_type="authorization_code",
                code="code-1",
                redirect_uri="https://access.example.test/callback",
                code_verifier=None,
            ),
            OidcRequestContext(None, None),
        )
    assert caught.value.error == "invalid_grant"
    assert access.created == 0
    assert audit.events[0].reason_code == "OIDC_USER_TYPE_DENIED"


@pytest.mark.anyio
@pytest.mark.parametrize("user_type", [None, "CUSTOMER"])
async def test_userinfo_revokes_existing_bearer_after_employee_type_removed(
    user_type: str | None,
) -> None:
    from dataclasses import replace

    from wiseacct_sso.infrastructure.oidc_tokens import StoredOidcAccessToken

    class ReadableAccess(FakeAccessTokens):
        async def get(self, token: str) -> StoredOidcAccessToken:
            return StoredOidcAccessToken(
                "cloudflare-access-dash", "user-1", ("openid", "email"), 2_000_000_000_000
            )

    access = ReadableAccess()
    service, _, _, _ = build_fake_oidc_service(access=access)
    identities = FakeIdentities(_user())
    service._identities = cast(OidcIdentityStore, identities)
    service._audit = cast(AuditStore, FakeAudit())
    await service.exchange_code(
        TokenExchangeInput(
            client_id="cloudflare-access-dash",
            client_secret="secret",
            grant_type="authorization_code",
            code="code-1",
            redirect_uri="https://access.example.test/callback",
            code_verifier=None,
        ),
        OidcRequestContext(None, None),
    )
    assert access.created == 1
    identities.user = replace(_user(), user_type=user_type)
    with pytest.raises(OidcServiceError) as caught:
        await service.userinfo("oidc-access-token")
    assert caught.value.error == "invalid_token"
    assert access.revoked == ["oidc-access-token"]


def _external_client() -> OidcClientPolicy:
    return _client(allow_without_required_role=True).model_copy(
        update={"allowed_user_types": ("EMPLOYEE", "EXTERNAL")}
    )


def test_external_account_identity_carries_type_and_expiry_until_the_term_ends() -> None:
    from datetime import UTC, datetime, timedelta

    service, _, _, _ = build_fake_oidc_service()
    now = datetime(2026, 11, 10, 3, 0)
    service._clock_ms = lambda: int(now.replace(tzinfo=UTC).timestamp() * 1000)
    expires = now + timedelta(days=30)
    guest = replace(_user(authorized=False), user_type="EXTERNAL", account_expires_at=expires)

    assert service._eligible_identity(guest, _client(allow_without_required_role=True)) == (
        None,
        "OIDC_USER_TYPE_DENIED",
    )
    identity, reason = service._eligible_identity(guest, _external_client())
    assert reason is None and identity is not None
    assert identity.account_type == "external"
    assert identity.account_expires_at == int(expires.replace(tzinfo=UTC).timestamp())

    expired = replace(guest, account_expires_at=now)
    assert service._eligible_identity(expired, _external_client()) == (
        None,
        "OIDC_ACCOUNT_EXPIRED",
    )
    employee, _ = service._eligible_identity(_user(), _client())
    assert employee is not None
    assert (employee.account_type, employee.account_expires_at) == ("employee", None)


@pytest.mark.anyio
async def test_userinfo_reports_external_term_and_stops_once_it_ends() -> None:
    from datetime import UTC, datetime, timedelta

    from wiseacct_sso.infrastructure.oidc_tokens import StoredOidcAccessToken

    class ReadableAccess(FakeAccessTokens):
        async def get(self, token: str) -> StoredOidcAccessToken:
            return StoredOidcAccessToken(
                "cloudflare-access-dash", "user-1", ("openid", "email"), 2_000_000_000_000
            )

    access = ReadableAccess()
    service, _, _, _ = build_fake_oidc_service(access=access)
    service._clients = OidcClientRegistry((_external_client(),))
    now = [datetime(2026, 11, 10, 3, 0)]
    service._clock_ms = lambda: int(now[0].replace(tzinfo=UTC).timestamp() * 1000)
    expires = now[0] + timedelta(days=90)
    identities = FakeIdentities(
        replace(_user(authorized=False), user_type="EXTERNAL", account_expires_at=expires)
    )
    service._identities = cast(OidcIdentityStore, identities)
    service._audit = cast(AuditStore, FakeAudit())
    await service.exchange_code(
        TokenExchangeInput(
            client_id="cloudflare-access-dash",
            client_secret="secret",
            grant_type="authorization_code",
            code="code-1",
            redirect_uri="https://access.example.test/callback",
            code_verifier=None,
        ),
        OidcRequestContext(None, None),
    )
    info = await service.userinfo("oidc-access-token")
    assert info.account_type == "external"
    assert info.account_expires_at == int(expires.replace(tzinfo=UTC).timestamp())
    assert info.groups == ()

    now[0] = expires
    with pytest.raises(OidcServiceError) as caught:
        await service.userinfo("oidc-access-token")
    assert caught.value.error == "invalid_token"
    assert access.revoked == ["oidc-access-token"]


@pytest.mark.anyio
@pytest.mark.parametrize(("provider", "email", "in_use", "owner", "trust"), [
    ("naver", "person@example.test", False, None, True),
    ("naver", "person@example.test", True, "owner", True),
    ("naver", "person@example.test", True, None, True),
    ("naver", None, False, None, False),
    ("kakao", "person@example.test", True, "owner", True),
    ("google", "person@gmail.com", True, "owner", True),
    ("google", "person@example.test", True, "owner", False),
])
async def test_provider_email_can_skip_code_or_offer_existing_login(
    monkeypatch: pytest.MonkeyPatch, provider: str, email: str | None, in_use: bool,
    owner: str | None, trust: bool,
) -> None:
    from types import SimpleNamespace

    from wiseacct_sso.application.oidc import SocialEmailDuplicate, SocialSignupRequired
    from wiseacct_sso.domain.oauth import OAuthProfile

    service, _, _, _ = build_fake_oidc_service()
    records: dict[bytes, bytes] = {}

    async def consume_state(*args: object) -> object:
        return SimpleNamespace(transaction_id="transaction-1")

    async def bound_transaction(*args: object) -> object:
        return SimpleNamespace(
            admin_browser=False, client_id="lab-customer", browser_signup=True,
            code_challenge=None,
            expires_at_epoch_ms=service._clock_ms() + 120_000,
        )

    async def fetch_profile(*args: object) -> OAuthProfile:
        return OAuthProfile(
            provider, "new-id", email, provider == "google", None, None,
            signup_email_verified=provider == "kakao",
        )

    async def find_identity(*args: object, **kwargs: object) -> None:
        return None

    async def find_owner(*args: object, **kwargs: object) -> tuple[str, bool] | None:
        assert kwargs["email"] == email
        return (owner or "ineligible", owner is not None) if in_use else None

    async def consume_record(key: bytes) -> bytes | None:
        return records.pop(key, None)

    async def audit(**kwargs: object) -> None:
        return None

    async def set_record(key: bytes, value: bytes, ttl: int) -> bool:
        records[key] = value
        return True

    monkeypatch.setattr(service, "_provider_states", SimpleNamespace(consume_for_provider=consume_state))
    monkeypatch.setattr(service, "_bound_transaction", bound_transaction)

    async def resolved_client(_: str) -> object:
        return SimpleNamespace(
            allow_social_signup=True,
            required_roles=(SimpleNamespace(service_key="lab-customer", name="user"),),
        )

    monkeypatch.setattr(service, "_client", resolved_client)
    monkeypatch.setattr(service, "_write_failure_audit", audit)
    service._account_social_link_enabled = True
    monkeypatch.setattr(service, "_signup_mail", object())
    monkeypatch.setattr(service, "_resolve_provider_config", lambda _: None)
    monkeypatch.setattr(service, "_oauth_client", lambda: SimpleNamespace(fetch_profile=fetch_profile))
    monkeypatch.setattr(service, "_redis", lambda: SimpleNamespace(set_if_absent=set_record, consume=consume_record))
    monkeypatch.setattr(service, "_identities", SimpleNamespace(
        find_existing_social_user_id=find_identity, email_owner_for_social_signup=find_owner,
    ))

    arguments = {
        "provider": provider, "code": "code", "state": "state", "browser_binding": "browser",
    }
    if in_use and trust:
        with pytest.raises(SocialEmailDuplicate) as blocked:
            await service.provider_callback(**arguments, context=OidcRequestContext(None, None))
        assert blocked.value.offer_link is (owner is not None)
        assert blocked.value.proof_token is not None
        assert email not in blocked.value.description
        masked = f"{email[:2]}***@{email.rsplit('@', 1)[1]}"
        assert masked in blocked.value.description
        if owner:
            assert any(b'"owner_id": "owner"' in record for record in records.values())
    else:
        result = await service.provider_callback(**arguments, context=OidcRequestContext(None, None))
        assert isinstance(result, SocialSignupRequired)
        assert result.email == email
        assert bool(result.verified_email_token) == trust


@pytest.mark.anyio
async def test_userinfo_reads_customer_phone_verification_on_each_request(monkeypatch) -> None:
    from contextlib import asynccontextmanager
    from types import SimpleNamespace
    from unittest.mock import AsyncMock

    from wiseacct_sso.infrastructure.oidc_tokens import StoredOidcAccessToken

    class ReadableAccess(FakeAccessTokens):
        async def get(self, token: str) -> StoredOidcAccessToken:
            return StoredOidcAccessToken(
                "fantra-oidc", "user-1", ("openid",), 2_000_000_000_000
            )

    service, _, _, _ = build_fake_oidc_service(access=ReadableAccess())
    service._clients = OidcClientRegistry((OidcClientPolicy.model_validate({
        "clientId": "fantra-oidc",
        "clientSecretHash": DUMMY_PASSWORD_HASH,
        "redirectUris": ["https://fantra.example.test/auth/callback"],
        "allowedUserTypes": ["CUSTOMER"],
        "requiredRoles": [{"serviceKey": "fantra", "name": "user"}],
        "groupsServiceKeys": ["fantra"],
        "allowSocialSignup": True,
    }),))
    user = replace(_user(), user_type="CUSTOMER", roles=(RoleAssignment("fantra", "user"),))
    service._identities = cast(OidcIdentityStore, FakeIdentities(user))
    monkeypatch.setattr(service, "_phone_verification", object())
    connection = SimpleNamespace(scalar=AsyncMock(side_effect=[None, object(), None]))

    @asynccontextmanager
    async def begin():
        yield connection

    service._database = lambda: cast(Database, SimpleNamespace(engine=SimpleNamespace(begin=begin)))
    assert (await service.userinfo("token")).phone_verified is False
    assert (await service.userinfo("token")).phone_verified is True
    assert (await service.userinfo("token")).phone_verified is False
