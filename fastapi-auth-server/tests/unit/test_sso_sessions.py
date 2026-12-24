from __future__ import annotations

import json
import re
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import asdict, replace
from typing import cast
from urllib.parse import parse_qs, urlsplit

import jwt
import pytest
from fastapi.testclient import TestClient
from httpx import Response
from sqlalchemy.ext.asyncio import AsyncConnection

from wiseacct_sso.api.dependencies import Phase6Services
from wiseacct_sso.api.middleware import SecurityHeadersMiddleware
from wiseacct_sso.api.oidc import build_oidc_app
from wiseacct_sso.application.oidc import FANTRA_CALLBACK, OidcRequestContext, OidcService
from wiseacct_sso.config import Settings
from wiseacct_sso.domain.admin import AdminUserListInput, AdminUserPage, AdminUserProfile
from wiseacct_sso.domain.users import UserStatus as DomainUserStatus
from wiseacct_sso.infrastructure.auth_state import (
    AuthHandoffConsumeInput,
    AuthHandoffStore,
    sha256_base64url,
)
from wiseacct_sso.infrastructure.oidc_state import (
    OidcAuthorizationCodeStore,
    OidcAuthorizationTransactionStore,
    OidcProviderStateStore,
)
from wiseacct_sso.infrastructure.oidc_tokens import (
    OidcAccessTokenStore,
    OidcIdTokenIdentity,
    OidcIdTokenSigner,
)
from wiseacct_sso.infrastructure.redis import RedisStateStore
from wiseacct_sso.infrastructure.security import DUMMY_PASSWORD_HASH, AsyncPasswordHasher
from wiseacct_sso.infrastructure.sso_sessions import (
    SSO_COOKIE_NAME,
    SSO_SESSION_TTL_SECONDS,
    SsoSessionStore,
    session_key,
)
from wiseacct_sso.oidc_config import OidcClientPolicy, OidcClientRegistry
from wiseacct_sso.persistence.database import Database, DatabaseOnlyTransaction
from wiseacct_sso.persistence.models import UserStatus
from wiseacct_sso.persistence.oidc import OidcIdentityStore, OidcUserRecord
from wiseacct_sso.persistence.stores import (
    AuditEventInsert,
    AuditStore,
    FailedLoginStore,
    PasswordAuthStore,
    PasswordCredentialRecord,
    RoleAssignment,
)

ORIGIN = "https://sso.example.test"
VERIFIER = "v" * 43


class Redis:
    def __init__(self) -> None:
        self.values: dict[str | bytes, bytes] = {}
        self.ttls: list[int] = []
        self.broken = False

    async def set_if_absent(self, key: str | bytes, value: bytes, ttl_seconds: int) -> bool:
        if self.broken:
            raise RuntimeError("Redis unavailable")
        if key in self.values:
            return False
        self.values[key] = value
        self.ttls.append(ttl_seconds)
        return True

    async def get_raw(self, key: str | bytes) -> bytes | None:
        if self.broken:
            raise RuntimeError("Redis unavailable")
        return self.values.get(key)

    async def increment_with_ttl(self, key: str, ttl_seconds: int) -> int:
        count = int(self.values.get(key, b"0")) + 1
        self.values[key] = str(count).encode()
        return count

    async def consume(self, key: str | bytes) -> bytes | None:
        return self.values.pop(key, None)

    async def consume_if_exact(self, key: str | bytes, expected: bytes) -> bytes | None:
        return await self.consume(key) if self.values.get(key) == expected else None


class Db:
    @property
    def engine(self) -> Db:
        return self

    @asynccontextmanager
    async def begin(self) -> AsyncIterator[AsyncConnection]:
        yield cast(AsyncConnection, object())

    connection = begin

    async def transaction[T](self, work: DatabaseOnlyTransaction[T], *, max_attempts: int = 3) -> T:
        return await work.callback(cast(AsyncConnection, object()))


class Hasher:
    async def verify_password(self, hashed: str, password: str) -> bool:
        return (hashed, password) in {("hash", "password"), (DUMMY_PASSWORD_HASH, "client-secret")}


class Identities:
    def __init__(self) -> None:
        self.user = OidcUserRecord(
            "user-1",
            "employee@example.test",
            True,
            "Employee",
            UserStatus.ACTIVE,
            (RoleAssignment("customer", "user"), RoleAssignment("staff", "user")),
            user_type="EMPLOYEE",
        )
        self.lookups = 0

    async def social_providers(self, connection: AsyncConnection, user_id: str) -> tuple[()]:
        return ()

    async def lock_user(self, connection: AsyncConnection, *, user_id: str) -> OidcUserRecord:
        self.lookups += 1
        return self.user


class Passwords:
    def __init__(self, identities: Identities) -> None:
        self.identities = identities
        self.hash = "hash"

    async def find_credential_by_email(
        self, connection: AsyncConnection, *, email: str
    ) -> PasswordCredentialRecord:
        return PasswordCredentialRecord(
            "user-1", email, self.hash, 0, None, self.identities.user.status
        )

    async def mark_login_success(self, connection: AsyncConnection, **values: object) -> None:
        pass


class Audit:
    def __init__(self) -> None:
        self.fail = False
        self.events: list[AuditEventInsert] = []

    async def create(self, connection: AsyncConnection, *, event: AuditEventInsert) -> None:
        if self.fail:
            raise RuntimeError("Audit unavailable")
        self.events.append(event)


class Signer:
    def __init__(self) -> None:
        self.auth_time: int | None = None

    def issue(
        self,
        identity: object,
        *,
        client_id: str,
        nonce: str | None = None,
        auth_time: int | None = None,
    ) -> str:
        self.auth_time = auth_time
        return "signed-token"


class Failures:
    def __init__(self) -> None:
        self.count = 0

    async def record_failure(self, connection: AsyncConnection, **values: object) -> None:
        self.count += 1


class PortalApi:
    def __init__(self, identities: Identities) -> None:
        self.identities = identities
        self.calls: list[tuple[str, object]] = []
        self.catalog: dict[str, OidcUserRecord] = {}
        self.noop = False

    async def authenticate_admin(self, *args: object, **kwargs: object) -> str:
        raise AssertionError("Browser endpoint must not accept a Bearer-token shortcut")

    async def list_roles(self, *, page: int, page_size: int) -> dict[str, object]:
        self.calls.append(("roles", (page, page_size)))
        return {
            "items": [{"id": "role-staff", "serviceKey": "staff", "name": "user"}],
            "total": 1,
            "page": page,
            "pageSize": page_size,
        }

    async def summary(self) -> dict[str, object]:
        self.calls.append(("summary", None))
        return {
            "usersByType": {"EMPLOYEE": 1, "CUSTOMER": 0, "EXTERNAL": 0, "UNCLASSIFIED": 0},
            "usersByStatus": {
                "ACTIVE": 1,
                "PENDING_EMAIL_VERIFICATION": 0,
                "SUSPENDED": 0,
                "DELETED": 0,
            },
            "externalExpiring": {"within7Days": 0, "within30Days": 0},
            "invitations": {"pending": 0, "expired": 0},
            "logins24h": {"success": 1, "failure": 0},
            "lockedAccounts": 0,
            "serviceLoginUsers7d": {"staff": 1},
        }

    async def list_users(self, input: AdminUserListInput) -> AdminUserPage:
        from datetime import UTC, datetime

        self.calls.append(("list", input))
        user = self.catalog.get(input.email or "", self.identities.user)
        return AdminUserPage(
            (
                AdminUserProfile(
                    user.id,
                    user.email,
                    user.name,
                    DomainUserStatus(user.status),
                    datetime.now(UTC),
                    (),
                    user_type=user.user_type,
                ),
            ),
            1,
            1,
            50,
        )

    async def set_user_types(self, **values: object) -> tuple[int, int]:
        self.calls.append(("types", values))
        return (0, 1) if self.noop else (1, 0)


class Rig:
    def __init__(self, *, portal: bool = False) -> None:
        self.now = 1_800_000_000
        self.redis = Redis()
        self.sessions = SsoSessionStore(self.redis, clock=lambda: self.now)
        self.identities = Identities()
        self.audit = Audit()
        self.passwords = Passwords(self.identities)
        self.signer = Signer()
        self.failures = Failures()
        self.portal = PortalApi(self.identities)
        clients = tuple(
            OidcClientPolicy.model_validate(
                {
                    "clientId": kind,
                    "clientSecretHash": DUMMY_PASSWORD_HASH,
                    "redirectUris": [f"https://{kind}.example.test/callback"],
                    "requiredRoles": [{"serviceKey": kind, "name": "user"}],
                    "groupsServiceKeys": [kind],
                    "allowedUserTypes": ["EMPLOYEE"]
                    if kind == "staff"
                    else ["EMPLOYEE", "CUSTOMER", "UNCLASSIFIED"],
                    "ssoAutoLogin": True,
                }
            )
            for kind in ("customer", "staff")
        )
        self.service = OidcService(
            database=lambda: cast(Database, Db()),
            passwords=cast(AsyncPasswordHasher, Hasher()),
            clients=OidcClientRegistry(clients),
            transactions=OidcAuthorizationTransactionStore(
                self.redis, now_epoch_ms=lambda: self.now * 1000
            ),
            provider_states=OidcProviderStateStore(
                self.redis, now_epoch_ms=lambda: self.now * 1000
            ),
            codes=OidcAuthorizationCodeStore(self.redis, now_epoch_ms=lambda: self.now * 1000),
            access_tokens=OidcAccessTokenStore(self.redis, now_epoch_ms=lambda: self.now * 1000),
            id_tokens=cast(OidcIdTokenSigner, self.signer),
            sessions=self.sessions,
            clock_ms=lambda: self.now * 1000,
        )
        self.service._identities = cast(OidcIdentityStore, self.identities)
        self.service._password_store = cast(PasswordAuthStore, self.passwords)
        self.service._audit = cast(AuditStore, self.audit)
        self.service._failed_logins = cast(FailedLoginStore, self.failures)
        self.client = TestClient(
            SecurityHeadersMiddleware(
                build_oidc_app(
                    service=self.service,
                    public_origin=ORIGIN,
                    account_service=self.service,
                    portal_service=self.service if portal else None,
                    admin_services=cast(Phase6Services, self.portal) if portal else None,
                )
            ),
            base_url=ORIGIN,
            follow_redirects=False,
        )

    def authorize(self, kind: str = "customer", **changes: str) -> Response:
        params = {
            "client_id": kind,
            "redirect_uri": f"https://{kind}.example.test/callback",
            "response_type": "code",
            "scope": "openid email profile",
            "state": "state-1",
            "nonce": "nonce-1",
            "code_challenge": sha256_base64url(VERIFIER),
            "code_challenge_method": "S256",
        }
        params.update(changes)
        return cast(Response, self.client.get("/oauth2/authorize", params=params))

    def login(self) -> Response:
        started = self.authorize(prompt="login")
        assert started.status_code == 303
        page = self.client.get(started.headers["location"])
        transaction = re.search(r'name="transaction" value="([^"]+)"', page.text)
        csrf = re.search(r'name="csrf_token" value="([^"]+)"', page.text)
        assert transaction is not None and csrf is not None
        response = self.client.post(
            "/oauth2/login",
            headers={"origin": ORIGIN},
            data={
                "transaction": transaction[1],
                "csrf_token": csrf[1],
                "email": "employee@example.test",
                "password": "password",
            },
        )
        return cast(Response, response)

    def exchange(self, response: Response, kind: str = "customer") -> Response:
        code = parse_qs(urlsplit(response.headers["location"]).query)["code"][0]
        response = self.client.post(
            "/oauth2/token",
            auth=(kind, "client-secret"),
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": f"https://{kind}.example.test/callback",
                "code_verifier": VERIFIER,
            },
        )
        return response


@pytest.mark.parametrize("verified", [False, True])
def test_lab_phone_notice_precedes_service_callback(verified: bool) -> None:
    class PhoneDatabase(Db):
        @asynccontextmanager
        async def begin(self) -> AsyncIterator[AsyncConnection]:
            yield cast(AsyncConnection, self)

        async def scalar(self, statement: object) -> object | None:
            return object() if verified else None

    rig = Rig()
    client_policy = rig.service._clients.get("customer")
    assert client_policy is not None
    rig.service._clients = OidcClientRegistry(
        (client_policy.model_copy(update={"allow_social_signup": True}),)
    )
    rig.service._signup_phone_required = True
    rig.service._redis = lambda: cast(RedisStateStore, rig.redis)
    rig.service._database = lambda: cast(Database, PhoneDatabase())
    rig.identities.user = replace(rig.identities.user, user_type="CUSTOMER")

    response = rig.login()
    assert response.status_code == 303
    if not verified:
        assert response.headers["location"] == "/oauth2/account#phone-notice"
        page = rig.client.get(response.headers["location"])
        assert '<h1 id="auth-title">휴대전화 번호 등록</h1>' in page.text
        assert "나중에 하기" in page.text
        assert "현재 로그인한 계정" not in page.text
        assert "로그인 방법 관리" not in page.text
        assert "employee@example.test" not in page.text
        csrf = re.search(r'name="csrf_token" value="([^"]+)"', page.text)
        assert csrf is not None
        response = rig.client.post(
            "/oauth2/account/continue",
            headers={"origin": ORIGIN},
            data={"csrf_token": csrf[1]},
        )
        assert response.status_code == 303
        assert rig.client.post(
            "/oauth2/account/continue",
            headers={"origin": ORIGIN},
            data={"csrf_token": csrf[1]},
        ).status_code == 400

    assert response.headers["location"].startswith("https://customer.example.test/callback?")
    assert rig.exchange(response).status_code == 200


def test_interactive_cookie_is_secure_opaque_and_sso_does_not_reprompt() -> None:
    rig = Rig()
    response = rig.login()
    assert response.status_code == 303
    token = rig.client.cookies[SSO_COOKIE_NAME]
    cookies = response.headers.get_list("set-cookie")
    central = next(v for v in cookies if v.startswith(SSO_COOKIE_NAME + "="))
    assert all(
        x in central for x in ("HttpOnly", "Secure", "SameSite=lax", "Path=/", "Max-Age=28800")
    )
    assert "Domain=" not in central
    assert token not in response.headers["location"]
    assert token.encode() not in session_key(token)
    assert b'"version":0' in rig.redis.values[session_key(token)]
    assert SSO_SESSION_TTL_SECONDS in rig.redis.ttls
    first_auth = rig.now
    rig.now += 30
    reused = rig.authorize("staff")
    assert reused.status_code == 303
    assert reused.headers["location"].startswith("https://staff.example.test/callback?code=")
    assert rig.identities.lookups >= 2
    assert rig.audit.events[-1].details_json == {"clientId": "staff", "loginMethod": "sso"}
    assert not reused.headers.get_list("set-cookie")  # No sliding expiry.
    assert rig.exchange(reused, "staff").status_code == 200
    assert rig.signer.auth_time == first_auth


@pytest.mark.parametrize(
    "change", [{"prompt": "login"}, {"prompt": "select_account"}, {"max_age": "0"}]
)
def test_force_reauthentication_even_with_central_session(change: dict[str, str]) -> None:
    rig = Rig()
    rig.login()
    response = rig.authorize(**change)
    assert response.headers["location"].startswith("/oauth2/login?")


def test_prompt_none_returns_login_required_without_ui_and_preserves_state() -> None:
    rig = Rig()
    response = rig.authorize(prompt="none")
    values = parse_qs(urlsplit(response.headers["location"]).query)
    assert values["error"] == ["login_required"]
    assert values["state"] == ["state-1"]
    assert not rig.redis.values
    rig.login()
    assert "?code=" in rig.authorize("staff", prompt="none").headers["location"]


def test_max_age_uses_original_authentication_and_absolute_expiry() -> None:
    rig = Rig()
    rig.login()
    rig.now += 61
    assert rig.authorize(max_age="60").headers["location"].startswith("/oauth2/login?")
    assert "error=login_required" in rig.authorize(max_age="60", prompt="none").headers["location"]
    assert "?code=" in rig.authorize().headers["location"]
    rig.now += SSO_SESSION_TTL_SECONDS
    assert "error=login_required" in rig.authorize(prompt="none").headers["location"]


@pytest.mark.parametrize("kind", [None, "CUSTOMER"])
def test_customer_with_mistaken_staff_role_is_denied_by_sso(kind: str | None) -> None:
    rig = Rig()
    rig.identities.user = replace(rig.identities.user, user_type=kind)
    rig.login()
    result = rig.authorize("staff")
    assert "error=access_denied" in result.headers["location"]
    assert "?code=" in rig.authorize("customer").headers["location"]


@pytest.mark.parametrize("change", ["role", "type", "suspend", "version"])
def test_sso_rechecks_live_identity_and_revocation_version(change: str) -> None:
    rig = Rig()
    rig.login()
    user = rig.identities.user
    if change == "role":
        user = replace(user, roles=())
    elif change == "type":
        user = replace(user, user_type="CUSTOMER")
    elif change == "suspend":
        user = replace(user, status=UserStatus.SUSPENDED)
    else:
        user = replace(user, session_version=1)
    rig.identities.user = user
    response = rig.authorize("staff", prompt="none")
    expected = "login_required" if change in {"version", "suspend"} else "access_denied"
    assert "error=" + expected in response.headers["location"]


def test_admin_revocation_blocks_unexchanged_code_and_issued_userinfo_bearer() -> None:
    rig = Rig()
    issued = rig.exchange(rig.login()).json()
    code = rig.authorize()
    rig.identities.user = replace(rig.identities.user, session_version=1)
    assert rig.exchange(code).json()["error"] == "invalid_grant"
    result = rig.client.get(
        "/oauth2/userinfo", headers={"authorization": "Bearer " + issued["access_token"]}
    )
    assert result.status_code == 401


def test_interactive_login_rotates_previous_central_session() -> None:
    rig = Rig()
    rig.login()
    old = rig.client.cookies[SSO_COOKIE_NAME]
    rig.login()
    assert rig.client.cookies[SSO_COOKIE_NAME] != old
    assert session_key(old) not in rig.redis.values


def test_audit_failure_discards_new_session_and_code() -> None:
    rig = Rig()
    rig.audit.fail = True
    response = rig.login()
    assert response.status_code == 500
    assert SSO_COOKIE_NAME not in rig.client.cookies
    assert not any(
        key.startswith((b"wiseacct:sso:session:", b"wiseacct:oidc:code:"))
        for key in rig.redis.values
        if isinstance(key, bytes)
    )


def test_logout_requires_same_origin_and_csrf_and_get_does_not_logout() -> None:
    rig = Rig()
    rig.login()
    token = rig.client.cookies[SSO_COOKIE_NAME]
    page = rig.client.get("/oauth2/session")
    csrf = re.search(r'name="csrf_token" value="([^"]+)"', page.text)
    assert page.headers["referrer-policy"] == "same-origin"
    assert page.headers["cache-control"] == "no-store"
    assert csrf is not None
    assert session_key(token) in rig.redis.values
    for headers, value in [
        ({}, csrf[1]),
        ({"origin": "https://evil.example.test"}, csrf[1]),
        ({"origin": ORIGIN}, "wrong"),
    ]:
        response = rig.client.post(
            "/oauth2/session/logout", headers=headers, data={"csrf_token": value}
        )
        assert response.status_code == 400
        assert session_key(token) in rig.redis.values
    response = rig.client.post(
        "/oauth2/session/logout", headers={"origin": ORIGIN}, data={"csrf_token": csrf[1]}
    )
    assert response.status_code == 200
    assert session_key(token) not in rig.redis.values
    assert SSO_COOKIE_NAME not in rig.client.cookies
    assert "error=login_required" in rig.authorize(prompt="none").headers["location"]
    assert rig.audit.events[-1].event_type == "oidc_session_logout"


@pytest.mark.parametrize("age", ["-1", "1.5", "abc", "2147483648", "\u0661"])
def test_bad_max_age_does_not_create_transaction(age: str) -> None:
    rig = Rig()
    assert rig.authorize(max_age=age).status_code == 400
    assert not rig.redis.values


def test_invalid_redirect_is_never_used_even_with_valid_session() -> None:
    rig = Rig()
    rig.login()
    response = rig.authorize(redirect_uri="https://evil.example.test/")
    assert response.status_code == 400
    assert "location" not in response.headers


def test_redis_outage_does_not_fall_back_to_authorized_redirect() -> None:
    rig = Rig()
    rig.login()
    rig.redis.broken = True
    response = rig.authorize("staff")
    assert response.status_code == 500
    assert "location" not in response.headers


@pytest.mark.anyio
async def test_session_store_rejects_tampered_records_and_revoked_tokens() -> None:
    redis = Redis()
    store = SsoSessionStore(redis, clock=lambda: 100)
    token = await store.create("user-1", 0, 99)
    assert await store.get(token) is not None
    original = json.loads(redis.values[session_key(token)])
    for changes in (
        {"authTime": 101},
        {"version": True},
        {"expiresAt": 100},
        {"csrf": "bad"},
        {"extra": 1},
    ):
        redis.values[session_key(token)] = json.dumps(original | changes).encode()
        assert await store.get(token) is None
    redis.values[session_key(token)] = json.dumps(original).encode()
    await store.revoke(token)
    assert await store.get(token) is None
    assert await store.get("not-a-session") is None


def test_password_changed_during_authentication_cannot_mint_central_session() -> None:
    rig = Rig()

    class ConcurrentResetHasher:
        async def verify_password(self, hashed: str, password: str) -> bool:
            rig.passwords.hash = "changed-by-password-reset"
            return True

    rig.service._passwords = cast(AsyncPasswordHasher, ConcurrentResetHasher())
    response = rig.login()
    assert response.status_code == 400
    assert SSO_COOKIE_NAME not in rig.client.cookies
    assert not any(
        isinstance(key, bytes) and key.startswith(b"wiseacct:sso:session:")
        for key in rig.redis.values
    )


def test_signed_id_token_preserves_original_authentication_time(
    synthetic_settings: Settings,
) -> None:
    signer = OidcIdTokenSigner.from_settings(synthetic_settings)
    auth_time = int(time.time()) - 120
    identity = OidcIdTokenIdentity("user-1", "employee@example.test", True, None, ("staff:user",))
    token = signer.issue(identity, client_id="staff", nonce="nonce-1", auth_time=auth_time)
    claims = jwt.decode(
        token,
        jwt.PyJWK.from_dict(synthetic_settings.jwt_access_public_jwk.model_dump()).key,
        algorithms=["RS256"],
        audience="staff",
        issuer=synthetic_settings.jwt_issuer,
    )
    assert claims["auth_time"] == auth_time < claims["iat"]
    assert claims["nonce"] == "nonce-1"
    with pytest.raises(ValueError, match="authentication time"):
        signer.issue(identity, client_id="staff", auth_time=True)


@pytest.mark.parametrize("change", ["version", "suspended"])
def test_central_session_page_does_not_report_revoked_identity_as_logged_in(change: str) -> None:
    rig = Rig()
    rig.login()
    token = rig.client.cookies[SSO_COOKIE_NAME]
    rig.identities.user = replace(
        rig.identities.user,
        session_version=1 if change == "version" else 0,
        status=UserStatus.SUSPENDED if change == "suspended" else UserStatus.ACTIVE,
    )
    response = rig.client.get("/oauth2/session")
    assert "세션이 없습니다" in response.text
    assert "csrf_token" not in response.text
    assert SSO_COOKIE_NAME not in rig.client.cookies
    assert session_key(token) not in rig.redis.values


def admin_rig() -> Rig:
    rig = Rig(portal=True)
    rig.identities.user = replace(
        rig.identities.user, roles=(*rig.identities.user.roles, RoleAssignment("sso", "admin"))
    )
    return rig


def admin_form(rig: Rig) -> dict[str, str]:
    page = rig.client.get("/oauth2/admin/login?reauth=1")
    assert page.status_code == 200
    assert page.headers["referrer-policy"] == "same-origin"
    assert 'action="/oauth2/admin/login"' in page.text
    assert "관리자 로그인</h1>" in page.text
    tx = re.search(r'name="transaction" value="([^"]+)"', page.text)
    csrf = re.search(r'name="csrf_token" value="([^"]+)"', page.text)
    assert tx is not None and csrf is not None
    return {
        "transaction": tx[1],
        "csrf_token": csrf[1],
        "email": "employee@example.test",
        "password": "password",
    }


def admin_login(rig: Rig) -> Response:
    return cast(
        Response,
        rig.client.post("/oauth2/admin/login", headers={"origin": ORIGIN}, data=admin_form(rig)),
    )


def admin_csrf(rig: Rig) -> str:
    page = rig.client.get("/oauth2/admin/dashboard")
    assert page.status_code == 200
    match = re.search(r'name="admin-session-csrf" content="([^"]+)"', page.text)
    assert match is not None
    return match[1]


def test_admin_password_login_enters_dashboard_without_browser_bearer_token() -> None:
    rig = admin_rig()
    assert rig.client.get("/oauth2/admin/dashboard").headers["location"] == "/oauth2/admin/login"
    response = admin_login(rig)
    assert response.status_code == 303
    assert response.headers["location"] == ORIGIN + "/oauth2/admin/dashboard"
    token = rig.client.cookies[SSO_COOKIE_NAME]
    page = rig.client.get(response.headers["location"])
    assert page.status_code == 200
    assert page.headers["cache-control"] == "no-store"
    assert 'name="admin-auth-mode" content="session"' in page.text
    assert 'content="/oauth2/admin/api"' in page.text
    assert "Bearer token" not in page.text and "관리자 Access Token" not in page.text
    assert token not in page.text and token not in response.headers["location"]
    assert rig.audit.events[-1].event_type == "admin_browser_login"
    users = rig.client.get("/oauth2/admin/api/users")
    assert users.status_code == 200
    assert users.json()["items"][0]["id"] == "user-1"
    assert users.headers["cache-control"] == "no-store"
    assert (
        "?code=" in rig.authorize("staff").headers["location"]
    )  # Admin login also creates central SSO.


def test_admin_summary_requires_live_admin_session() -> None:
    rig = admin_rig()
    url = "/oauth2/admin/api/summary"

    assert rig.client.get(url).status_code == 401
    assert not rig.portal.calls

    assert admin_login(rig).status_code == 303
    response = rig.client.get(url)
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.json() == {
        "usersByType": {"EMPLOYEE": 1, "CUSTOMER": 0, "EXTERNAL": 0, "UNCLASSIFIED": 0},
        "usersByStatus": {
            "ACTIVE": 1,
            "PENDING_EMAIL_VERIFICATION": 0,
            "SUSPENDED": 0,
            "DELETED": 0,
        },
        "externalExpiring": {"within7Days": 0, "within30Days": 0},
        "invitations": {"pending": 0, "expired": 0},
        "logins24h": {"success": 1, "failure": 0},
        "lockedAccounts": 0,
        "serviceLoginUsers7d": {"staff": 1},
    }
    assert rig.portal.calls == [("summary", None)]

    rig.identities.user = replace(rig.identities.user, roles=(RoleAssignment("staff", "user"),))
    assert rig.client.get(url).status_code == 403
    assert rig.portal.calls == [("summary", None)]


def test_admin_client_access_uses_live_admin_session(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rig = admin_rig()
    roles = [{"id": "role-staff", "serviceKey": "staff", "name": "user"}]
    user = replace(rig.identities.user, roles=(RoleAssignment("staff", "user"),))
    without_role = replace(user, id="no-role", roles=())
    wrong_type = replace(user, id="wrong-type", user_type="CUSTOMER")
    invalid_group = replace(
        user, id="invalid-group", roles=(*user.roles, RoleAssignment("staff", "bad:role"))
    )

    async def candidates(
        _connection: AsyncConnection,
    ) -> AsyncIterator[tuple[OidcUserRecord, list[dict[str, str]]]]:
        yield user, roles
        yield without_role, []
        yield wrong_type, roles
        yield invalid_group, roles

    monkeypatch.setattr("wiseacct_sso.application.oidc.iter_admin_access_users", candidates)

    clients_url = "/oauth2/admin/api/clients"
    members_url = f"{clients_url}/staff/members"
    roles_url = "/oauth2/admin/api/roles"
    for url in (clients_url, members_url, roles_url):
        assert rig.client.get(url).status_code == 401

    assert admin_login(rig).status_code == 303

    clients = rig.client.get(clients_url)
    assert clients.status_code == 200
    assert clients.headers["cache-control"] == "no-store"
    staff = next(item for item in clients.json()["items"] if item["clientId"] == "staff")
    assert staff == {
        "clientId": "staff",
        "allowedUserTypes": ["EMPLOYEE"],
        "requiredRoles": [{"serviceKey": "staff", "name": "user"}],
        "allowWithoutRequiredRole": False,
        "ssoAutoLogin": True,
        "eligibleCount": 1,
    }

    members = rig.client.get(members_url, params={"pageSize": 1})
    assert members.status_code == 200
    assert members.headers["cache-control"] == "no-store"
    assert members.json()["total"] == 1
    assert members.json()["items"] == [
        {
            "id": user.id,
            "email": user.email,
            "name": user.name,
            "userType": "EMPLOYEE",
            "requiredRoleMatched": True,
            "matchedRoles": roles,
        }
    ]
    assert rig.client.get(members_url, params={"page": 2}).json()["items"] == []
    assert rig.client.get(f"{clients_url}/missing/members").status_code == 404

    catalog = rig.client.get(roles_url, params={"pageSize": 100})
    assert catalog.status_code == 200
    assert catalog.json() == {"items": roles, "total": 1, "page": 1, "pageSize": 100}
    assert rig.portal.calls == [("roles", (1, 100))]

    for url in (clients_url, members_url, roles_url):
        assert rig.client.get(url, params={"pageSize": 101}).status_code == 400

    rig.identities.user = replace(rig.identities.user, roles=(RoleAssignment("staff", "user"),))
    for url in (clients_url, members_url, roles_url):
        assert rig.client.get(url).status_code == 403


def test_admin_reuses_recent_central_session_without_password_prompt() -> None:
    rig = admin_rig()
    rig.login()
    token = rig.client.cookies[SSO_COOKIE_NAME]
    assert rig.client.get("/oauth2/admin/login").headers["location"] == "/oauth2/admin/dashboard"
    assert rig.client.get("/oauth2/admin/dashboard").status_code == 200
    assert rig.client.cookies[SSO_COOKIE_NAME] == token


@pytest.mark.parametrize("kind,admin_role", [("CUSTOMER", True), (None, True), ("EMPLOYEE", False)])
def test_admin_login_denies_non_employees_and_users_without_admin_role(
    kind: str | None, admin_role: bool
) -> None:
    rig = admin_rig()
    rig.identities.user = replace(
        rig.identities.user,
        user_type=kind,
        roles=rig.identities.user.roles if admin_role else (RoleAssignment("staff", "user"),),
    )
    response = admin_login(rig)
    assert response.status_code == 403
    assert SSO_COOKIE_NAME not in rig.client.cookies
    assert not rig.portal.calls
    assert rig.audit.events[-1].event_type == "admin_authorization_failure"


def test_admin_wrong_password_preserves_retry_but_does_not_mint_cookie() -> None:
    rig = admin_rig()
    data = admin_form(rig)
    response = rig.client.post(
        "/oauth2/admin/login", headers={"origin": ORIGIN}, data=data | {"password": "wrong"}
    )
    assert response.status_code == 401
    assert "이메일 또는 비밀번호" in response.text
    assert SSO_COOKIE_NAME not in rig.client.cookies
    assert rig.failures.count == 1
    assert (
        rig.client.post("/oauth2/admin/login", headers={"origin": ORIGIN}, data=data).status_code
        == 303
    )


def test_admin_session_needs_fresh_authentication_and_live_permissions() -> None:
    rig = admin_rig()
    admin_login(rig)
    rig.now += 900
    assert rig.client.get("/oauth2/admin/api/users").status_code == 401
    assert rig.client.get("/oauth2/admin/dashboard").status_code == 303
    assert rig.client.get("/oauth2/admin/login").status_code == 200
    admin_login(rig)
    rig.identities.user = replace(rig.identities.user, roles=(RoleAssignment("staff", "user"),))
    assert rig.client.get("/oauth2/admin/api/users").status_code == 403
    assert rig.client.get("/oauth2/admin/dashboard").status_code == 403
    assert not rig.portal.calls


@pytest.mark.parametrize("change", ["suspend", "version", "type", "email"])
def test_admin_cookie_does_not_bypass_updated_database_policy(change: str) -> None:
    rig = admin_rig()
    admin_login(rig)
    original = rig.identities.user
    rig.identities.user = {
        "suspend": replace(original, status=UserStatus.SUSPENDED),
        "version": replace(original, session_version=1),
        "type": replace(original, user_type="CUSTOMER"),
        "email": replace(original, email_verified=False),
    }[change]
    response = rig.client.get("/oauth2/admin/api/users")
    assert response.status_code in (401, 403)
    assert not rig.portal.calls


def test_admin_browser_api_requires_cookie_even_if_bearer_header_is_supplied() -> None:
    rig = admin_rig()
    response = rig.client.get(
        "/oauth2/admin/api/users", headers={"authorization": "Bearer forged-or-valid-legacy-token"}
    )
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "ADMIN_LOGIN_REQUIRED"


def test_admin_browser_mutations_need_same_origin_csrf_and_bounded_json() -> None:
    rig = admin_rig()
    admin_login(rig)
    csrf = admin_csrf(rig)
    data = {
        "userIds": ["target"],
        "userType": "EMPLOYEE",
        "reasonCode": "ADMIN_BULK_USER_TYPE_CHANGE",
    }
    url = "/oauth2/admin/api/users/type"
    for headers in (
        {},
        {"origin": "https://evil.example.test", "x-admin-csrf": csrf},
        {"origin": ORIGIN},
        {"origin": ORIGIN, "x-admin-csrf": "wrong"},
    ):
        assert rig.client.patch(url, headers=headers, json=data).status_code == 403
    headers = {"origin": ORIGIN, "x-admin-csrf": csrf}
    assert (
        rig.client.patch(
            url, headers=headers | {"content-type": "text/plain"}, content="{}"
        ).status_code
        == 400
    )
    assert (
        rig.client.patch(
            url, headers=headers | {"content-type": "application/json"}, content="x" * 32769
        ).status_code
        == 413
    )
    assert not rig.portal.calls
    response = rig.client.patch(url, headers=headers, json=data)
    assert response.status_code == 200
    assert rig.portal.calls[-1][1] == {
        "actor_user_id": "user-1",
        "target_user_ids": ("target",),
        "user_type": "EMPLOYEE",
        "reason_code": "ADMIN_BULK_USER_TYPE_CHANGE",
    }


def test_admin_logout_is_csrf_protected_and_clears_central_authentication() -> None:
    rig = admin_rig()
    admin_login(rig)
    csrf = admin_csrf(rig)
    token = rig.client.cookies[SSO_COOKIE_NAME]
    assert rig.client.get("/oauth2/admin/logout").status_code == 405
    assert rig.client.post("/oauth2/admin/logout", data={"csrf_token": csrf}).status_code == 400
    response = rig.client.post(
        "/oauth2/admin/logout", headers={"origin": ORIGIN}, data={"csrf_token": csrf}
    )
    assert response.status_code == 303
    assert SSO_COOKIE_NAME not in rig.client.cookies
    assert session_key(token) not in rig.redis.values
    assert rig.client.get("/oauth2/admin/api/users").status_code == 401


def test_admin_login_and_regular_oidc_transactions_cannot_be_substituted() -> None:
    rig = admin_rig()
    admin = admin_form(rig)
    assert (
        rig.client.post("/oauth2/login", headers={"origin": ORIGIN}, data=admin).status_code == 400
    )
    response = rig.authorize()
    page = rig.client.get(response.headers["location"])
    tx = re.search(r'name="transaction" value="([^"]+)"', page.text)
    csrf = re.search(r'name="csrf_token" value="([^"]+)"', page.text)
    assert tx is not None and csrf is not None
    body = {
        "transaction": tx[1],
        "csrf_token": csrf[1],
        "email": "employee@example.test",
        "password": "password",
    }
    assert (
        rig.client.post("/oauth2/admin/login", headers={"origin": ORIGIN}, data=body).status_code
        == 400
    )
    assert SSO_COOKIE_NAME not in rig.client.cookies
    assert admin_login(rig).status_code == 303


def test_admin_audit_failure_cleans_prepared_session() -> None:
    rig = admin_rig()
    rig.audit.fail = True
    response = admin_login(rig)
    assert response.status_code == 500
    assert SSO_COOKIE_NAME not in rig.client.cookies
    assert not any(
        isinstance(k, bytes) and k.startswith(b"wiseacct:sso:session:") for k in rig.redis.values
    )


def test_admin_login_has_no_open_redirect_and_escapes_identity(
    synthetic_settings: Settings,
) -> None:
    from wiseacct_sso.main import create_app

    rig = admin_rig()
    assert (
        rig.client.get("/oauth2/admin/login?return_to=https://evil.example.test").status_code == 400
    )
    admin_login(rig)
    rig.identities.user = replace(rig.identities.user, email='<img src=x onerror="bad()">')
    page = rig.client.get("/oauth2/admin/dashboard")
    assert "<img src=x" not in page.text
    assert "&lt;img" in page.text
    app = create_app(
        settings=synthetic_settings.model_copy(
            update={"oidc_enabled": True, "oidc_public_origin": ORIGIN}
        ),
        oidc_app=rig.client.app,
    )
    with TestClient(app, base_url="http://untrusted.example", follow_redirects=False) as client:
        response = client.get("/manage/dashboard")
    assert response.status_code == 303
    assert response.headers["location"] == ORIGIN + "/oauth2/admin/dashboard"
    assert response.headers["cache-control"] == "no-store"


def test_admin_login_origin_csrf_and_single_use_transaction() -> None:
    rig = admin_rig()
    form = admin_form(rig)
    cookies = dict(rig.client.cookies)
    assert rig.client.post("/oauth2/admin/login", data=form).status_code == 400
    assert (
        rig.client.post(
            "/oauth2/admin/login", data=form, headers={"origin": "https://evil.example.test"}
        ).status_code
        == 400
    )
    assert (
        rig.client.post(
            "/oauth2/admin/login", data=form | {"csrf_token": "bad"}, headers={"origin": ORIGIN}
        ).status_code
        == 400
    )
    assert SSO_COOKIE_NAME not in rig.client.cookies
    assert (
        rig.client.post("/oauth2/admin/login", data=form, headers={"origin": ORIGIN}).status_code
        == 303
    )
    rig.client.cookies.update(cookies)
    assert (
        rig.client.post("/oauth2/admin/login", data=form, headers={"origin": ORIGIN}).status_code
        == 400
    )


def test_admin_browser_api_authenticates_before_reading_invalid_json() -> None:
    rig = admin_rig()
    response = rig.client.patch(
        "/oauth2/admin/api/users/type",
        content="invalid-json",
        headers={"content-type": "application/json"},
    )
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "ADMIN_LOGIN_REQUIRED"
    assert not rig.portal.calls


def test_admin_login_transaction_expires_without_creating_a_session() -> None:
    rig = admin_rig()
    form = admin_form(rig)
    rig.now += 601
    assert (
        rig.client.post("/oauth2/admin/login", data=form, headers={"origin": ORIGIN}).status_code
        == 400
    )
    assert SSO_COOKIE_NAME not in rig.client.cookies


@pytest.mark.anyio
async def test_live_admin_login_check_exercises_cookie_flow_without_tokens(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    synthetic_settings: Settings,
) -> None:
    import importlib.util
    from pathlib import Path
    from types import SimpleNamespace

    import httpx

    from wiseacct_sso.main import create_app

    rig = admin_rig()
    employee = rig.identities.user
    customer = replace(
        employee,
        id="customer-id",
        email="customer@example.test",
        user_type="CUSTOMER",
        roles=(RoleAssignment("customer", "user"),),
    )
    unapproved = replace(employee, id="unapproved-id", email="unapproved@example.test", roles=())
    catalog = {user.email or "": user for user in (employee, customer, unapproved)}
    rig.portal.catalog = catalog
    rig.portal.noop = True

    class MultiPasswords(Passwords):
        async def find_credential_by_email(
            self, connection: AsyncConnection, *, email: str
        ) -> PasswordCredentialRecord:
            user = catalog[email]
            self.identities.user = user
            return PasswordCredentialRecord(user.id, email, "hash", 0, None, user.status)

    rig.service._password_store = cast(PasswordAuthStore, MultiPasswords(rig.identities))
    app = create_app(
        settings=synthetic_settings.model_copy(
            update={"oidc_enabled": True, "oidc_public_origin": ORIGIN}
        ),
        oidc_app=rig.client.app,
    )
    script = Path(__file__).parents[3] / "integration-lab/admin-login-check.py"
    spec = importlib.util.spec_from_file_location("admin_login_check", script)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "ORIGIN", ORIGIN)
    fixtures = [
        {"name": name, "email": user.email, "password": "password"}
        for name, user in [
            ("employee", employee),
            ("customer", customer),
            ("unapproved", unapproved),
        ]
    ]
    monkeypatch.setattr(
        module, "Path", lambda _: SimpleNamespace(read_text=lambda: json.dumps(fixtures))
    )
    monkeypatch.setattr(
        module.Loopback,
        "__init__",
        lambda self: setattr(self, "transport", httpx.ASGITransport(app=app)),
    )
    for key, value in {
        "DATABASE_URL": "postgresql://synthetic@postgres/fastapi_sso_dev",
        "NODE_ENV": "development",
        "JWT_ISSUER": ORIGIN,
    }.items():
        monkeypatch.setenv(key, value)
    await module.main()
    assert capsys.readouterr().out.count("PASS:") == 7


def test_client_can_disable_central_session_auto_login() -> None:
    rig = Rig()
    rig.login()
    rig.service._clients = OidcClientRegistry(
        tuple(
            client.model_copy(update={"sso_auto_login": False})
            if client.client_id == "staff"
            else client
            for client in rig.service._clients.clients
        )
    )
    result = rig.authorize("staff", prompt="none")
    assert "error=login_required" in result.headers["location"]
    result = rig.authorize("staff")
    assert result.headers["location"].startswith("/oauth2/login?")
    # The other client still reuses the same session.
    assert "code=" in rig.authorize("customer", prompt="none").headers["location"]


def test_admin_user_detail_requires_live_admin_session(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rig = admin_rig()
    page_url = "/oauth2/admin/users/f3-customer"
    api_url = "/oauth2/admin/api/users/f3-customer"
    sessions_url = f"{api_url}/sessions"
    calls: list[tuple[str, dict[str, int]]] = []

    async def detail(_service: object, user_id: str, **query: int) -> dict[str, object] | None:
        calls.append(("detail", query))
        return {"id": user_id} if user_id == "f3-customer" else None

    async def sessions(_service: object, user_id: str, **query: int) -> dict[str, object] | None:
        calls.append(("sessions", query))
        if user_id != "f3-customer":
            return None
        return {"activeSessionCount": 0, "items": []}

    monkeypatch.setattr("wiseacct_sso.application.oidc.OidcService.admin_user_detail", detail)
    monkeypatch.setattr("wiseacct_sso.application.oidc.OidcService.admin_user_sessions", sessions)

    assert rig.client.get(page_url, follow_redirects=False).headers["location"] == (
        "/oauth2/admin/login"
    )
    for url in (api_url, sessions_url):
        assert rig.client.get(url).status_code == 401
    assert not calls

    assert admin_login(rig).status_code == 303
    page = rig.client.get(page_url)
    assert page.status_code == 200
    assert page.headers["cache-control"] == "no-store"
    assert "/assets/admin-user-detail.js" in page.text

    profile = rig.client.get(api_url, params={"pageSize": 1, "rolePage": 2})
    assert profile.status_code == 200
    assert profile.headers["cache-control"] == "no-store"
    assert profile.json()["id"] == "f3-customer"
    assert calls[0][1]["role_page"] == 2
    assert calls[0][1]["page_size"] == 1

    live = rig.client.get(sessions_url)
    assert live.status_code == 200
    assert live.headers["cache-control"] == "no-store"
    assert live.json()["activeSessionCount"] == 0

    for url in (api_url, sessions_url):
        assert rig.client.get(url, params={"pageSize": 101}).status_code == 400
        assert rig.client.get(url.replace("f3-customer", "f3-missing")).status_code == 404
    assert rig.client.get(api_url, params={"rolePage": 0}).status_code == 400

    calls.clear()
    rig.identities.user = replace(rig.identities.user, roles=(RoleAssignment("staff", "user"),))
    for url in (page_url, api_url, sessions_url):
        assert rig.client.get(url).status_code == 403
    assert not calls


def test_login_page_offers_password_reset_in_a_new_tab() -> None:
    # Services moving to /oauth2 lost the legacy portal's reset link; the reset page
    # opens separately so the pending sign-in in this tab is kept.
    rig = Rig()
    started = rig.authorize(prompt="login")
    page = rig.client.get(started.headers["location"])
    assert page.status_code == 200
    assert '<a href="/password-reset" target="_blank" rel="noopener">' in page.text


@pytest.mark.parametrize("view", ["failure-ip", "failure-account", "locked", "inactive"])
def test_admin_security_page_requires_live_admin_session(
    monkeypatch: pytest.MonkeyPatch, view: str
) -> None:
    rig = admin_rig()
    url = f"/oauth2/admin/api/security/{view}"
    calls: list[tuple[str, int]] = []
    ip_address = "192.0.2.10"
    items = [{"ipAddress": ip_address}] if view == "failure-ip" else []

    async def security_page(_service: object, *, view: str, page: int) -> dict[str, object]:
        calls.append((view, page))
        return {"items": items, "page": page, "pageSize": 25, "hasMore": False}

    monkeypatch.setattr(type(rig.portal), "security_page", security_page, raising=False)

    response = rig.client.get(url)
    assert response.status_code == 401
    assert ip_address not in response.text and "items" not in response.json()
    assert not calls

    assert admin_login(rig).status_code == 303
    response = rig.client.get(url, params={"page": 2})
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.json() == {"items": items, "page": 2, "pageSize": 25, "hasMore": False}
    assert calls == [(view, 2)]

    rig.identities.user = replace(rig.identities.user, roles=(RoleAssignment("staff", "user"),))
    response = rig.client.get(url)
    assert response.status_code == 403
    assert ip_address not in response.text and "items" not in response.json()
    assert calls == [(view, 2)]


def test_admin_unlock_requires_origin_csrf_and_reason(monkeypatch: pytest.MonkeyPatch) -> None:
    rig = admin_rig()
    url = "/oauth2/admin/api/users/f5-customer/unlock"
    calls: list[dict[str, str]] = []

    async def unlock_user(_service: object, **values: str) -> bool:
        calls.append(values)
        return True

    monkeypatch.setattr(type(rig.portal), "unlock_user", unlock_user, raising=False)
    body = {"reasonCode": "테스트 계정 잠금 해제"}

    assert rig.client.post(url, json=body).status_code == 401
    assert admin_login(rig).status_code == 303
    csrf = admin_csrf(rig)
    headers = {"origin": ORIGIN, "x-admin-csrf": csrf}

    for denied_headers in (
        {"origin": ORIGIN},
        headers | {"x-admin-csrf": "wrong"},
        headers | {"origin": "https://evil.example.test"},
    ):
        assert rig.client.post(url, headers=denied_headers, json=body).status_code == 403

    for invalid_body in ({}, {"reasonCode": ""}, {"reasonCode": "a" * 129}):
        response = rig.client.post(url, headers=headers, json=invalid_body)
        assert response.status_code == 400
    assert not calls

    response = rig.client.post(url, headers=headers, json=body)
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.json() == {"unlocked": True}
    assert calls == [
        {
            "actor_user_id": rig.identities.user.id,
            "target_user_id": "f5-customer",
            "reason_code": body["reasonCode"],
        }
    ]

    rig.identities.user = replace(rig.identities.user, roles=(RoleAssignment("staff", "user"),))
    assert rig.client.post(url, headers=headers, json=body).status_code == 403
    assert len(calls) == 1


def test_admin_operations_requires_live_admin_session(monkeypatch: pytest.MonkeyPatch) -> None:
    rig = admin_rig()
    url = "/oauth2/admin/api/operations"
    revision = "a" * 40
    runs = [{"completedAt": "2026-11-15T12:00:00+00:00", "processedCount": 0}]
    calls: list[None] = []

    async def last_expiry_cleanup(_service: object) -> dict[str, object] | None:
        calls.append(None)
        return runs[0] if runs else None

    monkeypatch.setattr(type(rig.portal), "last_expiry_cleanup", last_expiry_cleanup, raising=False)
    monkeypatch.setenv("WISE_SSO_SOURCE_REVISION", revision)

    response = rig.client.get(url)
    assert response.status_code == 401
    assert revision not in response.text
    assert not calls

    assert admin_login(rig).status_code == 303
    response = rig.client.get(url)
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.json() == {"sourceRevision": revision, "lastExpiryCleanup": runs[0]}

    runs.clear()
    monkeypatch.setenv("WISE_SSO_SOURCE_REVISION", "unavailable")
    response = rig.client.get(url)
    assert response.status_code == 200
    assert response.json() == {"sourceRevision": None, "lastExpiryCleanup": None}

    rig.identities.user = replace(rig.identities.user, roles=(RoleAssignment("staff", "user"),))
    assert rig.client.get(url).status_code == 403
    assert len(calls) == 2


def viewer_rig() -> Rig:
    rig = admin_rig()
    rig.identities.user = replace(
        rig.identities.user,
        roles=(RoleAssignment("staff", "user"), RoleAssignment("sso", "viewer")),
    )
    return rig


def test_viewer_browser_can_read_users_and_summary() -> None:
    rig = viewer_rig()
    assert admin_login(rig).status_code == 303
    assert rig.client.get("/oauth2/admin/dashboard").status_code == 200
    assert rig.client.get("/oauth2/admin/api/users").status_code == 200
    assert rig.client.get("/oauth2/admin/api/summary").status_code == 200


@pytest.mark.parametrize(
    "path",
    [
        "/operations",
        "/security/failure-ip",
        "/security/failure-account",
        "/security/locked",
        "/security/inactive",
        "/external-accounts",
        "/invitations",
        "/audit-logs/export",
    ],
)
def test_viewer_browser_denies_unapproved_reads(path: str) -> None:
    rig = viewer_rig()
    assert admin_login(rig).status_code == 303
    response = rig.client.get("/oauth2/admin/api" + path)
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "FORBIDDEN"
    assert not rig.portal.calls
    assert rig.audit.events[-1].event_type == "admin_authorization_failure"


@pytest.mark.parametrize(
    "method,path",
    [
        ("PATCH", "/users/customer/status"),
        ("PATCH", "/users/customer/type"),
        ("PATCH", "/users/type"),
        ("POST", "/users/customer/roles"),
        ("DELETE", "/users/customer/roles/role-id"),
        ("POST", "/users/customer/revoke-sessions"),
        ("POST", "/users/customer/unlock"),
        ("POST", "/audit-logs/export"),
        ("POST", "/external-accounts/customer/extend"),
        ("POST", "/invitations"),
    ],
)
def test_viewer_browser_denies_mutations_before_parsing(method: str, path: str) -> None:
    rig = viewer_rig()
    assert admin_login(rig).status_code == 303
    csrf = admin_csrf(rig)
    before = len(rig.audit.events)
    response = rig.client.request(
        method,
        "/oauth2/admin/api" + path,
        headers={
            "origin": ORIGIN,
            "x-admin-csrf": csrf,
            "content-type": "application/json",
        },
        content="invalid-json",
    )
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "FORBIDDEN"
    assert not rig.portal.calls
    assert len(rig.audit.events) == before + 1
    assert rig.audit.events[-1].event_type == "admin_authorization_failure"
    assert rig.audit.events[-1].outcome == "failure"


@pytest.mark.parametrize("change", ["role", "suspend", "type", "email", "version"])
def test_viewer_browser_rechecks_live_database_policy(change: str) -> None:
    rig = viewer_rig()
    assert admin_login(rig).status_code == 303
    original = rig.identities.user
    rig.identities.user = {
        "role": replace(original, roles=(RoleAssignment("staff", "user"),)),
        "suspend": replace(original, status=UserStatus.SUSPENDED),
        "type": replace(original, user_type="CUSTOMER"),
        "email": replace(original, email_verified=False),
        "version": replace(original, session_version=original.session_version + 1),
    }[change]
    response = rig.client.get("/oauth2/admin/api/users")
    assert response.status_code in (401, 403)
    assert not rig.portal.calls


def test_admin_downgrade_to_viewer_takes_effect_without_new_login() -> None:
    rig = admin_rig()
    assert admin_login(rig).status_code == 303
    csrf = admin_csrf(rig)
    rig.identities.user = replace(
        rig.identities.user,
        roles=(RoleAssignment("staff", "user"), RoleAssignment("sso", "viewer")),
    )
    response = rig.client.post(
        "/oauth2/admin/api/users/customer/unlock",
        headers={"origin": ORIGIN, "x-admin-csrf": csrf},
        json={"reasonCode": "권한 변경 검증"},
    )
    assert response.status_code == 403
    assert not rig.portal.calls
    assert rig.client.get("/oauth2/admin/api/users").status_code == 200


@pytest.mark.parametrize(
    "path",
    [
        "/oauth2/admin/dashboard",
        "/oauth2/admin/users/user-1",
    ],
)
def test_viewer_pages_receive_read_only_access_and_hide_restricted_navigation(
    path: str,
) -> None:
    rig = viewer_rig()
    assert admin_login(rig).status_code == 303
    response = rig.client.get(path)
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert '<meta name="admin-access" content="viewer">' in response.text
    for forbidden in (
        'data-nav="invites"',
        'data-nav="external"',
        'data-nav="security"',
        'href="/oauth2/admin/dashboard#invites"',
        'href="/oauth2/admin/dashboard#external"',
        "data-employee-invite",
        "data-external-create",
    ):
        assert forbidden not in response.text


def test_admin_and_viewer_roles_together_keep_admin_access() -> None:
    rig = admin_rig()
    rig.identities.user = replace(
        rig.identities.user,
        roles=(*rig.identities.user.roles, RoleAssignment("sso", "viewer")),
    )
    assert admin_login(rig).status_code == 303
    response = rig.client.get("/oauth2/admin/dashboard")
    assert response.status_code == 200
    assert '<meta name="admin-access" content="admin">' in response.text
    assert 'data-nav="external"' in response.text


@pytest.mark.anyio
async def test_fantra_browser_signup_returns_one_use_legacy_pkce_handoff() -> None:
    rig = Rig()
    client = rig.service._clients.get("customer")
    assert client is not None
    rig.service._clients = OidcClientRegistry((client.model_copy(update={
        "allow_social_signup": True,
        "redirect_uris": (FANTRA_CALLBACK,),
    }),))
    rig.service._signup_phone_required = False
    rig.service._redis = lambda: cast(RedisStateStore, rig.redis)
    rig.identities.user = replace(rig.identities.user, user_type="CUSTOMER")

    started = await rig.service.browser_signup_start(
        state="fantra-state", code_challenge=sha256_base64url(VERIFIER)
    )
    transaction = await rig.service._transactions.consume(
        started.transaction_id, browser_binding=started.browser_binding
    )
    assert transaction is not None and transaction.browser_signup
    result = await rig.service._complete_authorization(
        rig.identities.user.id, transaction, OidcRequestContext(None, None),
        login_method="oauth", provider="naver", show_phone_notice=False,
    )
    assert result.session_token
    assert result.redirect_url.startswith(FANTRA_CALLBACK + "?")
    params = parse_qs(urlsplit(result.redirect_url).query)
    assert params["state"] == ["fantra-state"]

    store = AuthHandoffStore(rig.redis)
    code = params["code"][0]
    assert await store.consume(
        AuthHandoffConsumeInput("temis", FANTRA_CALLBACK, code, "x" * 43)
    ) is None
    handoff = AuthHandoffConsumeInput("temis", FANTRA_CALLBACK, code, VERIFIER)
    consumed = await store.consume(handoff)
    assert consumed is not None and consumed.user_id == rig.identities.user.id
    assert await store.consume(handoff) is None


@pytest.mark.anyio
async def test_lab_browser_signup_starts_customer_oidc_login_after_signup() -> None:
    rig = Rig()
    client = rig.service._clients.get("customer")
    assert client is not None
    rig.service._clients = OidcClientRegistry((client.model_copy(update={
        "client_id": "lab-customer", "allow_social_signup": True, "sso_auto_login": False,
        "redirect_uris": ("https://customer-test.wiseaccounting.co.kr/callback",),
    }),))
    rig.service._signup_origin = "https://auth-lab.wiseaccounting.co.kr"
    rig.service._signup_phone_required = True
    rig.service._redis = lambda: cast(RedisStateStore, rig.redis)
    rig.identities.user = replace(rig.identities.user, user_type="CUSTOMER")
    started = await rig.service.browser_signup_start()
    transaction = await rig.service._transactions.consume(
        started.transaction_id, browser_binding=started.browser_binding
    )
    assert transaction is not None and transaction.client_id == "lab-customer"
    token = await rig.sessions.create(rig.identities.user.id, rig.identities.user.session_version, rig.now)
    session = await rig.sessions.get(token)
    assert session is not None
    rig.client.cookies.set(SSO_COOKIE_NAME, token)
    await rig.redis.set_if_absent(
        rig.service._account_welcome_key(token), json.dumps([asdict(transaction), "naver"]).encode(), 90
    )
    result = await rig.service.continue_social_signup(
        token, session.csrf, OidcRequestContext(None, None, token),
    )
    assert result.redirect_url == "https://customer-test.wiseaccounting.co.kr/login"

    callback = "https://customer-test.wiseaccounting.co.kr/callback"
    interactive = rig.authorize("lab-customer", redirect_uri=callback, prompt="login")
    assert interactive.headers["location"].startswith("/oauth2/login?")
    destination = rig.authorize("lab-customer", redirect_uri=callback).headers["location"]
    assert destination.startswith(callback + "?")
    assert "code" in parse_qs(urlsplit(destination).query)
    assert rig.authorize("lab-customer", redirect_uri=callback).headers["location"].startswith(
        "/oauth2/login?"
    )


@pytest.mark.anyio
async def test_optional_phone_signup_does_not_allow_customer_to_remove_registered_phone(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from unittest.mock import AsyncMock

    from wiseacct_sso.application.oidc import OidcServiceError

    rig = Rig()
    service = rig.service
    service._signup_phone_required = False
    service._redis = lambda: cast(RedisStateStore, rig.redis)
    user = replace(rig.identities.user, user_type="CUSTOMER")
    phone_remove = AsyncMock()
    monkeypatch.setattr(service, "_phone_verification", type("Phone", (), {"remove": phone_remove})())
    monkeypatch.setattr(service, "_account_session", AsyncMock())
    monkeypatch.setattr(service, "_account_user", AsyncMock(return_value=user))

    with pytest.raises(OidcServiceError, match="등록 번호는 삭제할 수 없습니다") as denied:
        await service.account_phone("session", action="remove")

    assert denied.value.status_code == 403
    phone_remove.assert_not_awaited()
