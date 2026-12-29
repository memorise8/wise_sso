"""Opt-in black-box OIDC proof against disposable PostgreSQL and Redis targets."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import re
import signal
import sys
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from urllib.parse import parse_qs, urlparse
from uuid import uuid4

import httpx
import jwt
import pytest
from dotenv import dotenv_values
from sqlalchemy import delete, func, insert, select, update

from wiseacct_sso.application.admin import Phase6AdminService
from wiseacct_sso.application.oidc import (
    AuthorizationRequest,
    AuthorizationResult,
    AuthorizationStart,
    OidcRequestContext,
    OidcService,
    OidcServiceError,
    SocialEmailDuplicate,
    SocialSignupRequired,
)
from wiseacct_sso.application.oidc_policy_resolver import OidcPolicyResolver
from wiseacct_sso.domain.oauth import OAuthProfile
from wiseacct_sso.domain.oidc_policy_changes import EditableOidcPolicy
from wiseacct_sso.domain.users import DomainError
from wiseacct_sso.infrastructure.oauth_providers import OAuthProviderConfig
from wiseacct_sso.infrastructure.oidc_state import (
    OidcAuthorizationCodeStore,
    OidcAuthorizationTransactionStore,
    OidcProviderStateStore,
    OidcSocialEmailProofStore,
)
from wiseacct_sso.infrastructure.oidc_tokens import OidcAccessTokenStore, OidcIdTokenSigner
from wiseacct_sso.infrastructure.redis import RedisOptions, RedisStateStore
from wiseacct_sso.infrastructure.security import AsyncPasswordHasher
from wiseacct_sso.oidc_config import OidcClientPolicy, OidcClientRegistry
from wiseacct_sso.persistence.database import Database
from wiseacct_sso.persistence.models import (
    AuditLog,
    PasswordCredential,
    RefreshToken,
    Role,
    SocialAccount,
    User,
    UserRole,
    UserStatus,
    utc_now_ms,
)
from wiseacct_sso.persistence.oidc import OidcIdentityStore, SocialEmailAlreadyRegistered
from wiseacct_sso.persistence.oidc_policy_changes import register_policy
from wiseacct_sso.persistence.stores import OAuthProfileRecord

ENABLED = os.getenv("WISEACCT_OIDC_RUNTIME_INTEGRATION") == "1"
DATABASE_URL = os.getenv("WISEACCT_OIDC_RUNTIME_DATABASE_URL", "")
REDIS_URL = os.getenv("WISEACCT_OIDC_RUNTIME_REDIS_URL", "")
HTTP_PORT_TEXT = os.getenv("WISEACCT_OIDC_RUNTIME_HTTP_PORT", "")
RUN_ID = os.getenv("WISEACCT_OIDC_RUNTIME_RUN_ID", "")

ENV_FILE = Path(__file__).parents[2] / ".env.example"
PUBLIC_ORIGIN = "https://auth.oidc-runtime.invalid"
CLIENT_SECRET = "oidc-runtime-client-secret"
CLIENT_SECRET_HASH = (
    "$argon2id$v=19$m=19456,t=2,p=1$CjHmYITMY8aZFKbiLQO3wA$"
    "iaIIV9u53MAEtTDwvhtNMxVnbW1DSrwukKKjimiv06c"
)
PASSWORD = "express-fixture-password"
PASSWORD_HASH = (
    "$argon2id$v=19$m=19456,t=2,p=1$ABEiM0RVZneImaq7zN3u/w$"
    "zeuaFYFAbBFiUM3IwmEtHtc4d61aWWRsUGaZIOShyuI"
)
VERIFIER = "oidc-runtime-verifier-that-is-long-enough-00000001"
CHALLENGE = (
    base64.urlsafe_b64encode(sha256(VERIFIER.encode()).digest()).rstrip(b"=").decode("ascii")
)
_DISALLOWED_PORTS = {4000, 4001, 5432, 5433, 6379, 6380}


@dataclass(frozen=True)
class OidcRuntimeProfile:
    name: str
    client_id: str
    redirect_uri: str
    required_service: str
    required_role: str


PROFILES = (
    OidcRuntimeProfile(
        name="cloudflare",
        client_id="cloudflare-access-oidc-runtime",
        redirect_uri="https://oidc-runtime.cloudflareaccess.invalid/cdn-cgi/access/callback",
        required_service="agent-hub",
        required_role="user",
    ),
    OidcRuntimeProfile(
        name="gitlab",
        client_id="gitlab-temis",
        redirect_uri="https://git.temis.me/users/auth/openid_connect/callback",
        required_service="gitlab",
        required_role="user",
    ),
)


def _guarded_targets() -> int:
    database = urlparse(DATABASE_URL)
    redis = urlparse(REDIS_URL)
    try:
        http_port = int(HTTP_PORT_TEXT)
    except ValueError:
        http_port = 0
    database_name = database.path.removeprefix("/").lower()
    disposable_name = any(marker in database_name for marker in ("test", "contract", "fixture"))
    ports = {database.port, redis.port, http_port}
    if (
        database.scheme != "postgresql+asyncpg"
        or database.hostname != "127.0.0.1"
        or database.port is None
        or not disposable_name
        or not (database.username or "").startswith("oidc_runtime_")
        or redis.scheme != "redis"
        or redis.hostname != "127.0.0.1"
        or redis.port is None
        or redis.path != "/15"
        or redis.username is not None
        or redis.password is not None
        or not 10_000 <= http_port <= 65_535
        or any(port in _DISALLOWED_PORTS for port in ports)
        or len(ports) != 3
        or re.fullmatch(r"[A-Za-z0-9_]+", RUN_ID) is None
    ):
        raise RuntimeError("OIDC integration requires unique guarded loopback-only test targets")
    return http_port


HTTP_PORT = _guarded_targets() if ENABLED else 0
pytestmark = [
    pytest.mark.anyio,
    pytest.mark.skipif(not ENABLED, reason="OIDC isolated runtime integration only"),
]


def _runtime_environment(profile: OidcRuntimeProfile) -> dict[str, str]:
    environment = {
        key: value for key, value in dotenv_values(ENV_FILE).items() if value is not None
    }
    environment.update(
        {
            "PATH": os.environ.get("PATH", ""),
            # The server must import this checkout's source, as the test process does.
            "PYTHONPATH": os.environ.get("PYTHONPATH", ""),
            "NODE_ENV": "test",
            "DATABASE_URL": DATABASE_URL,
            "REDIS_URL": REDIS_URL,
            "PORT": str(HTTP_PORT),
            "OIDC_ENABLED": "true",
            "OIDC_PUBLIC_ORIGIN": PUBLIC_ORIGIN,
            "OIDC_CLIENTS_JSON": json.dumps(
                [
                    {
                        "clientId": profile.client_id,
                        "redirectUris": [profile.redirect_uri],
                        "clientSecretHash": CLIENT_SECRET_HASH,
                        "allowedUserTypes": ["EMPLOYEE"],
                        "requiredRoles": [
                            {
                                "serviceKey": profile.required_service,
                                "name": profile.required_role,
                            }
                        ],
                        "groupsServiceKeys": [profile.required_service],
                        "requirePkce": True,
                        "allowedScopes": ["openid", "email", "profile"],
                    }
                ],
                separators=(",", ":"),
            ),
            "OAUTH_ENABLED_PROVIDERS": "",
        }
    )
    return environment


async def _wait_until_ready(client: httpx.AsyncClient, process: asyncio.subprocess.Process) -> None:
    for _ in range(150):
        if process.returncode is not None:
            stdout, stderr = await process.communicate()
            pytest.fail(
                "guarded OIDC runtime exited before becoming ready:\n"
                + (stdout + stderr).decode(errors="replace")
            )
        try:
            response = await client.get("/readyz")
            if response.status_code == 200:
                return
        except httpx.TransportError:
            pass
        await asyncio.sleep(0.05)
    pytest.fail("guarded OIDC runtime did not become ready")


def _transaction_cookies(response: httpx.Response) -> tuple[str, str]:
    cookies = dict(response.cookies.items())
    assert any("_binding_" in name for name in cookies)
    csrf = next(value for name, value in cookies.items() if "_csrf_" in name)
    return "; ".join(f"{name}={value}" for name, value in cookies.items()), csrf


async def _authorization_code(
    client: httpx.AsyncClient,
    *,
    profile: OidcRuntimeProfile,
    email: str,
    state: str,
    nonce: str,
) -> str:
    start = await client.get(
        "/oauth2/authorize",
        params={
            "response_type": "code",
            "client_id": profile.client_id,
            "redirect_uri": profile.redirect_uri,
            "scope": "openid email profile",
            "state": state,
            "nonce": nonce,
            "code_challenge": CHALLENGE,
            "code_challenge_method": "S256",
        },
        follow_redirects=False,
    )
    assert start.status_code == 303
    login_location = start.headers["location"]
    transaction = parse_qs(urlparse(login_location).query)["transaction"][0]
    cookie_header, csrf = _transaction_cookies(start)
    login = await client.post(
        "/oauth2/login",
        data={
            "transaction": transaction,
            "csrf_token": csrf,
            "email": email,
            "password": PASSWORD,
        },
        headers={"origin": PUBLIC_ORIGIN, "cookie": cookie_header},
        follow_redirects=False,
    )
    assert login.status_code == 303, login.text
    callback = urlparse(login.headers["location"])
    values = parse_qs(callback.query)
    assert values["state"] == [state]
    return values["code"][0]


async def _exchange(
    client: httpx.AsyncClient,
    code: str,
    *,
    profile: OidcRuntimeProfile,
    method: str = "basic",
    client_secret: str = CLIENT_SECRET,
    redirect_uri: str | None = None,
    code_verifier: str = VERIFIER,
) -> httpx.Response:
    form = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": redirect_uri or profile.redirect_uri,
        "code_verifier": code_verifier,
    }
    if method == "post":
        form.update({"client_id": profile.client_id, "client_secret": client_secret})
        return await client.post("/oauth2/token", data=form)
    return await client.post(
        "/oauth2/token",
        data=form,
        auth=httpx.BasicAuth(profile.client_id, client_secret),
    )


async def _authorization_login_response(
    client: httpx.AsyncClient,
    *,
    profile: OidcRuntimeProfile,
    email: str,
    state: str,
) -> httpx.Response:
    start = await client.get(
        "/oauth2/authorize",
        params={
            "response_type": "code",
            "client_id": profile.client_id,
            "redirect_uri": profile.redirect_uri,
            "scope": "openid email profile",
            "state": state,
            "code_challenge": CHALLENGE,
            "code_challenge_method": "S256",
        },
        follow_redirects=False,
    )
    assert start.status_code == 303
    transaction = parse_qs(urlparse(start.headers["location"]).query)["transaction"][0]
    cookie_header, csrf = _transaction_cookies(start)
    return await client.post(
        "/oauth2/login",
        data={
            "transaction": transaction,
            "csrf_token": csrf,
            "email": email,
            "password": PASSWORD,
        },
        headers={"origin": PUBLIC_ORIGIN, "cookie": cookie_header},
        follow_redirects=False,
    )


async def _set_role(database: Database, *, user_id: str, role_id: str, present: bool) -> None:
    async with database.engine.begin() as connection:
        await connection.execute(
            delete(UserRole).where(UserRole.c.userId == user_id, UserRole.c.roleId == role_id)
        )
        if present:
            await connection.execute(
                insert(UserRole).values(id=f"ur-{uuid4()}", userId=user_id, roleId=role_id)
            )


async def _seed_password_user(
    database: Database,
    *,
    suffix: str,
    email: str,
    status: UserStatus,
    verified: bool,
    role_id: str,
) -> str:
    user_id = f"oidc-runtime-{suffix}-{RUN_ID}"
    now = utc_now_ms()
    async with database.engine.begin() as connection:
        await connection.execute(
            insert(User).values(
                id=user_id,
                email=email,
                name=f"OIDC {suffix} User",
                userType="EMPLOYEE",
                status=status,
                emailVerified=verified,
                createdAt=now,
                updatedAt=now,
            )
        )
        await connection.execute(
            insert(PasswordCredential).values(
                id=f"oidc-runtime-{suffix}-credential-{RUN_ID}",
                userId=user_id,
                email=email,
                passwordHash=PASSWORD_HASH,
                createdAt=now,
                updatedAt=now,
            )
        )
        await connection.execute(
            insert(UserRole).values(
                id=f"oidc-runtime-{suffix}-user-role-{RUN_ID}",
                userId=user_id,
                roleId=role_id,
            )
        )
    return user_id


@pytest.mark.parametrize("profile", PROFILES, ids=lambda profile: profile.name)
async def test_oidc_password_code_token_userinfo_and_revocation_runtime(
    profile: OidcRuntimeProfile,
) -> None:
    database = Database(DATABASE_URL)
    user_id = f"oidc-runtime-{profile.name}-user-{RUN_ID}"
    role_id = f"oidc-runtime-{profile.name}-role-{RUN_ID}"
    email = f"oidc-runtime-{profile.name}-{RUN_ID}@integration.invalid"
    now = utc_now_ms()
    async with database.engine.begin() as connection:
        await connection.execute(
            insert(User).values(
                id=user_id,
                email=email,
                name="OIDC Runtime User",
                userType="EMPLOYEE",
                status=UserStatus.ACTIVE,
                emailVerified=True,
                createdAt=now,
                updatedAt=now,
            )
        )
        await connection.execute(
            insert(PasswordCredential).values(
                id=f"oidc-runtime-{profile.name}-credential-{RUN_ID}",
                userId=user_id,
                email=email,
                passwordHash=PASSWORD_HASH,
                createdAt=now,
                updatedAt=now,
            )
        )
        existing_role_id = await connection.scalar(
            select(Role.c.id).where(
                Role.c.serviceKey == profile.required_service,
                Role.c.name == profile.required_role,
            )
        )
        if existing_role_id is None:
            await connection.execute(
                insert(Role).values(
                    id=role_id,
                    serviceKey=profile.required_service,
                    name=profile.required_role,
                )
            )
        else:
            role_id = existing_role_id
        await connection.execute(
            insert(UserRole).values(
                id=f"oidc-runtime-{profile.name}-user-role-{RUN_ID}",
                userId=user_id,
                roleId=role_id,
            )
        )

    gitlab_denied_logins: list[tuple[str, int]] = []
    if profile.name == "gitlab":
        async with database.engine.begin() as connection:
            agent_hub_role_id = await connection.scalar(
                select(Role.c.id).where(Role.c.serviceKey == "agent-hub", Role.c.name == "user")
            )
            if agent_hub_role_id is None:
                agent_hub_role_id = f"oidc-runtime-agent-hub-role-{RUN_ID}"
                await connection.execute(
                    insert(Role).values(id=agent_hub_role_id, serviceKey="agent-hub", name="user")
                )
        denial_profiles = (
            ("gitlab-agent-only", UserStatus.ACTIVE, True, agent_hub_role_id, 403),
            ("gitlab-unverified", UserStatus.ACTIVE, False, role_id, 403),
            ("gitlab-suspended", UserStatus.SUSPENDED, True, role_id, 401),
        )
        for suffix, status, verified, denied_role_id, expected_status in denial_profiles:
            denied_email = f"{suffix}-{RUN_ID}@integration.invalid"
            await _seed_password_user(
                database,
                suffix=suffix,
                email=denied_email,
                status=status,
                verified=verified,
                role_id=denied_role_id,
            )
            gitlab_denied_logins.append((denied_email, expected_status))

    # As in a deployment, register the access policy before the server starts.
    environment = _runtime_environment(profile)
    async with database.engine.begin() as connection:
        for item in json.loads(environment["OIDC_CLIENTS_JSON"]):
            client_policy = OidcClientPolicy.model_validate(item)
            await register_policy(
                connection,
                client_id=client_policy.client_id,
                policy=EditableOidcPolicy.from_client(client_policy),
                now=utc_now_ms(),
            )

    process = await asyncio.create_subprocess_exec(
        sys.executable,
        "-m",
        "uvicorn",
        "wiseacct_sso.main:create_runtime_app",
        "--factory",
        "--host",
        "127.0.0.1",
        "--port",
        str(HTTP_PORT),
        "--no-access-log",
        "--no-server-header",
        "--no-proxy-headers",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=environment,
    )
    observed_tokens: list[str] = []
    try:
        async with httpx.AsyncClient(
            base_url=f"http://127.0.0.1:{HTTP_PORT}", timeout=3.0
        ) as client:
            await _wait_until_ready(client, process)

            if profile.name == "gitlab":
                unknown_client = await client.get(
                    "/oauth2/authorize",
                    params={
                        "response_type": "code",
                        "client_id": "gitlab-unknown",
                        "redirect_uri": profile.redirect_uri,
                        "scope": "openid email profile",
                        "code_challenge": CHALLENGE,
                        "code_challenge_method": "S256",
                    },
                    follow_redirects=False,
                )
                assert unknown_client.status_code == 400
                assert "location" not in unknown_client.headers

                wrong_callback = await client.get(
                    "/oauth2/authorize",
                    params={
                        "response_type": "code",
                        "client_id": profile.client_id,
                        "redirect_uri": f"{profile.redirect_uri}/wrong",
                        "scope": "openid email profile",
                        "code_challenge": CHALLENGE,
                        "code_challenge_method": "S256",
                    },
                    follow_redirects=False,
                )
                assert wrong_callback.status_code == 400
                assert "location" not in wrong_callback.headers

                for denied_email, expected_status in gitlab_denied_logins:
                    denied_login = await _authorization_login_response(
                        client,
                        profile=profile,
                        email=denied_email,
                        state=f"denied-{denied_email.split('@', 1)[0]}",
                    )
                    assert denied_login.status_code == expected_status
                    assert "code=" not in denied_login.headers.get("location", "")

            basic_code = await _authorization_code(
                client,
                profile=profile,
                email=email,
                state="basic-state",
                nonce="basic-nonce",
            )
            basic = await _exchange(client, basic_code, profile=profile)
            assert basic.status_code == 200, basic.text
            basic_payload = basic.json()
            observed_tokens.extend([basic_payload["access_token"], basic_payload["id_token"]])

            jwks = (await client.get("/.well-known/jwks.json")).json()
            key = jwt.PyJWK.from_dict(jwks["keys"][0], algorithm="RS256").key
            claims = jwt.decode(
                basic_payload["id_token"],
                key,
                algorithms=["RS256"],
                audience=profile.client_id,
                issuer="https://fastapi-dev.invalid",
            )
            assert claims["sub"] == user_id
            assert claims["nonce"] == "basic-nonce"
            assert claims["groups"] == [f"{profile.required_service}:{profile.required_role}"]
            assert claims["email_verified"] is True

            userinfo = await client.get(
                "/oauth2/userinfo",
                headers={"authorization": f"Bearer {basic_payload['access_token']}"},
            )
            assert userinfo.status_code == 200
            assert userinfo.json() == {
                "sub": user_id,
                "email": email,
                "email_verified": True,
                "name": "OIDC Runtime User",
                "account_type": "employee",
                "groups": [f"{profile.required_service}:{profile.required_role}"],
            }

            if profile.name == "gitlab":
                wrong_secret_code = await _authorization_code(
                    client,
                    profile=profile,
                    email=email,
                    state="wrong-secret-state",
                    nonce="wrong-secret-nonce",
                )
                wrong_secret = await _exchange(
                    client,
                    wrong_secret_code,
                    profile=profile,
                    client_secret="wrong-gitlab-secret",
                )
                assert wrong_secret.status_code == 401
                assert wrong_secret.json()["error"] == "invalid_client"
                recovered = await _exchange(client, wrong_secret_code, profile=profile)
                assert recovered.status_code == 200
                observed_tokens.extend(
                    [recovered.json()["access_token"], recovered.json()["id_token"]]
                )

                wrong_pkce_code = await _authorization_code(
                    client,
                    profile=profile,
                    email=email,
                    state="wrong-pkce-state",
                    nonce="wrong-pkce-nonce",
                )
                wrong_pkce = await _exchange(
                    client,
                    wrong_pkce_code,
                    profile=profile,
                    code_verifier="wrong-verifier-that-is-long-enough-000000001",
                )
                assert wrong_pkce.status_code == 400
                assert wrong_pkce.json()["error"] == "invalid_grant"
                consumed_after_wrong_pkce = await _exchange(
                    client, wrong_pkce_code, profile=profile
                )
                assert consumed_after_wrong_pkce.status_code == 400
                assert consumed_after_wrong_pkce.json()["error"] == "invalid_grant"

                stable_code = await _authorization_code(
                    client,
                    profile=profile,
                    email=email,
                    state="stable-sub-state",
                    nonce="stable-sub-nonce",
                )
                updated_email = f"gitlab-renamed-{RUN_ID}@integration.invalid"
                updated_name = "Renamed GitLab User"
                async with database.engine.begin() as connection:
                    await connection.execute(
                        update(User)
                        .where(User.c.id == user_id)
                        .values(email=updated_email, name=updated_name, updatedAt=utc_now_ms())
                    )
                    await connection.execute(
                        update(PasswordCredential)
                        .where(PasswordCredential.c.userId == user_id)
                        .values(email=updated_email, updatedAt=utc_now_ms())
                    )
                stable = await _exchange(client, stable_code, profile=profile)
                assert stable.status_code == 200
                stable_payload = stable.json()
                observed_tokens.extend([stable_payload["access_token"], stable_payload["id_token"]])
                stable_claims = jwt.decode(
                    stable_payload["id_token"],
                    key,
                    algorithms=["RS256"],
                    audience=profile.client_id,
                    issuer="https://fastapi-dev.invalid",
                )
                assert stable_claims["sub"] == claims["sub"] == user_id
                assert stable_claims["email"] == updated_email
                assert stable_claims["name"] == updated_name
                email = updated_email

            post_code = await _authorization_code(
                client,
                profile=profile,
                email=email,
                state="post-state",
                nonce="post-nonce",
            )
            post = await _exchange(client, post_code, profile=profile, method="post")
            assert post.status_code == 200, post.text
            observed_tokens.extend([post.json()["access_token"], post.json()["id_token"]])

            race_code = await _authorization_code(
                client,
                profile=profile,
                email=email,
                state="replay-state",
                nonce="replay-nonce",
            )
            replay_responses = await asyncio.gather(
                *(_exchange(client, race_code, profile=profile) for _ in range(6))
            )
            assert [response.status_code for response in replay_responses].count(200) == 1
            assert [response.status_code for response in replay_responses].count(400) == 5
            assert all(
                response.json().get("error") == "invalid_grant"
                for response in replay_responses
                if response.status_code == 400
            )
            replay_success = next(
                response.json() for response in replay_responses if response.status_code == 200
            )
            observed_tokens.extend([replay_success["access_token"], replay_success["id_token"]])

            revoke_code = await _authorization_code(
                client,
                profile=profile,
                email=email,
                state="lock-state",
                nonce="lock-nonce",
            )
            async with database.engine.connect() as connection:
                transaction = await connection.begin()
                await connection.execute(
                    select(User.c.id).where(User.c.id == user_id).with_for_update()
                )
                await connection.execute(
                    delete(UserRole).where(
                        UserRole.c.userId == user_id, UserRole.c.roleId == role_id
                    )
                )
                blocked_exchange = asyncio.create_task(
                    _exchange(client, revoke_code, profile=profile)
                )
                await asyncio.sleep(0.15)
                assert not blocked_exchange.done(), "token exchange bypassed the user-row lock"
                await transaction.commit()
            denied = await asyncio.wait_for(blocked_exchange, timeout=3)
            assert denied.status_code == 400
            assert denied.json()["error"] == "invalid_grant"
            replay = await _exchange(client, revoke_code, profile=profile)
            assert replay.status_code == 400
            assert replay.json()["error"] == "invalid_grant"

            await _set_role(database, user_id=user_id, role_id=role_id, present=True)
            revocable_code = await _authorization_code(
                client,
                profile=profile,
                email=email,
                state="userinfo-state",
                nonce="userinfo-nonce",
            )
            revocable = await _exchange(client, revocable_code, profile=profile)
            assert revocable.status_code == 200
            revocable_access = revocable.json()["access_token"]
            observed_tokens.extend([revocable_access, revocable.json()["id_token"]])
            await _set_role(database, user_id=user_id, role_id=role_id, present=False)
            revoked_userinfo = await client.get(
                "/oauth2/userinfo",
                headers={"authorization": f"Bearer {revocable_access}"},
            )
            assert revoked_userinfo.status_code == 401
            assert revoked_userinfo.json()["error"] == "invalid_token"
            assert (
                await client.get(
                    "/oauth2/userinfo",
                    headers={"authorization": f"Bearer {revocable_access}"},
                )
            ).status_code == 401
    finally:
        if process.returncode is None:
            process.send_signal(signal.SIGINT)
        try:
            stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=5)
        except TimeoutError:
            process.kill()
            stdout, stderr = await process.communicate()

    runtime_output = stdout + stderr
    assert process.returncode == 0, runtime_output.decode(errors="replace")
    assert PASSWORD.encode() not in runtime_output
    assert CLIENT_SECRET.encode() not in runtime_output
    assert all(token.encode() not in runtime_output for token in observed_tokens)

    async with database.connection() as connection:
        refresh_count = await connection.scalar(select(func.count()).select_from(RefreshToken))
        audit_rows = (
            await connection.execute(
                select(
                    AuditLog.c.eventType,
                    AuditLog.c.outcome,
                    AuditLog.c.reasonCode,
                    AuditLog.c.serviceKey,
                    AuditLog.c.detailsJson,
                )
                .where(AuditLog.c.userId == user_id)
                .order_by(AuditLog.c.createdAt, AuditLog.c.id)
            )
        ).all()
    await database.close()

    assert refresh_count == 0
    expected_authorize_successes = 8 if profile.name == "gitlab" else 5
    expected_token_successes = 6 if profile.name == "gitlab" else 4
    assert (
        sum(row.eventType == "oidc_authorize" and row.outcome == "success" for row in audit_rows)
        == expected_authorize_successes
    )
    assert (
        sum(row.eventType == "oidc_token" and row.outcome == "success" for row in audit_rows)
        == expected_token_successes
    )
    assert any(
        row.eventType == "oidc_token"
        and row.outcome == "failure"
        and row.reasonCode == "OIDC_REQUIRED_ROLE_MISSING"
        for row in audit_rows
    )
    if profile.name == "gitlab":
        assert any(
            row.eventType == "oidc_token"
            and row.outcome == "failure"
            and row.reasonCode == "OIDC_INVALID_GRANT"
            for row in audit_rows
        )
    assert all(row.serviceKey is None for row in audit_rows)
    assert all(
        row.detailsJson is not None and row.detailsJson.get("clientId") == profile.client_id
        for row in audit_rows
    )
    serialized_audits = json.dumps(
        [dict(row._mapping) for row in audit_rows], default=str, sort_keys=True
    )
    for sensitive in (PASSWORD, CLIENT_SECRET, VERIFIER, *observed_tokens):
        assert sensitive not in serialized_audits


async def test_verified_social_signup_links_customer_and_preserves_privileged_users() -> None:
    database = Database(DATABASE_URL)
    identities = OidcIdentityStore()
    unique = uuid4().hex
    email = f"oidc-social-{unique}@integration.invalid"
    now = utc_now_ms()

    def profile(provider: str, suffix: str) -> OAuthProfileRecord:
        return OAuthProfileRecord(provider, f"{unique}-{suffix}", None, False, "Customer", None)

    async with database.engine.connect() as connection, connection.begin() as transaction:
        enrollment = await identities.enroll_verified_social_user(
            connection,
            profile=profile("kakao", "new"),
            email=email,
            now=now,
        )
        assert enrollment is not None
        customer, created = enrollment
        assert created
        record = await identities.lock_user(connection, user_id=customer)
        assert record is not None and record.email_verified and record.email == email
        assert record.user_type == "CUSTOMER"
        assert ("fantra", "user") in {(role.service_key, role.name) for role in record.roles}
        # Signup never links an existing account; the customer must sign in first.
        async with connection.begin_nested() as savepoint:
            with pytest.raises(SocialEmailAlreadyRegistered):
                await identities.enroll_verified_social_user(
                    connection, profile=profile("naver", "link"), email=email, now=now
                )
            await savepoint.rollback()
        assert (
            await identities.find_existing_social_user_id(
                connection,
                provider="naver",
                provider_user_id=f"{unique}-link",
            )
            is None
        )
        assert await identities.link_social_provider(
            connection, user_id=customer, profile=profile("naver", "link"), now=now
        )

        await connection.execute(
            update(User).where(User.c.id == customer).values(userType="EMPLOYEE")
        )
        denied = profile("naver", "employee")
        assert (
            await identities.enroll_verified_social_user(
                connection, profile=denied, email=email, now=now
            )
            is None
        )

        await connection.execute(
            update(User).where(User.c.id == customer).values(userType="CUSTOMER")
        )
        admin_role_id = (
            await connection.execute(
                select(Role.c.id).where(Role.c.serviceKey == "sso", Role.c.name == "admin")
            )
        ).scalar_one()
        await connection.execute(
            insert(UserRole).values(id=uuid4().hex, userId=customer, roleId=admin_role_id)
        )
        assert (
            await identities.enroll_verified_social_user(
                connection,
                profile=profile("naver", "admin"),
                email=email,
                now=now,
            )
            is None
        )
        second = await identities.enroll_verified_social_user(
            connection,
            profile=profile("google", "second"),
            email=f"oidc-other-{unique}@integration.invalid",
            now=now,
        )
        assert second is not None
        other, created = second
        assert created and other != customer
        assert not await identities.link_social_provider(
            connection, user_id=other, profile=profile("naver", "link"), now=now
        )
        owner = await identities.lock_user(connection, user_id=customer)
        assert owner is not None
        assert (
            await identities.unlink_social_provider(
                connection, user=owner, provider="naver", active_providers=("kakao", "naver")
            )
            == "unlinked"
        )
        assert (
            await identities.unlink_social_provider(
                connection, user=owner, provider="kakao", active_providers=("kakao", "naver")
            )
            == "last_method"
        )
        assert (
            await identities.unlink_social_provider(
                connection, user=owner, provider="naver", active_providers=("kakao", "naver")
            )
            == "not_linked"
        )
        assert await identities.link_social_provider(
            connection, user_id=other, profile=profile("naver", "link"), now=now
        )
        assert (
            await identities.find_existing_social_user_id(
                connection, provider="naver", provider_user_id=f"{unique}-link"
            )
            == other
        )
        assert (
            await identities.find_existing_social_user_id(
                connection, provider="kakao", provider_user_id=f"{unique}-new"
            )
            == customer
        )
        count = (
            await connection.execute(
                select(func.count())
                .select_from(SocialAccount)
                .where(SocialAccount.c.userId == customer)
            )
        ).scalar_one()
        assert count == 1
        await transaction.rollback()
    await database.close()


async def test_oidc_social_email_proof_expires_and_rejects_replay() -> None:
    redis = RedisStateStore.from_options(RedisOptions(url=REDIS_URL))
    await redis.start()
    try:
        proofs = OidcSocialEmailProofStore(redis)
        binding = {"signup_id": f"test-{RUN_ID}", "browser_binding": "test-browser"}
        email = "oidc-redis-proof@integration.invalid"
        expired = await proofs.create(**binding, email=email, ttl_seconds=1)
        await asyncio.sleep(1.1)
        assert await proofs.consume(expired, **binding) is None

        token = await proofs.create(**binding, email=email, ttl_seconds=30)
        results = await asyncio.gather(
            proofs.consume(token, **binding), proofs.consume(token, **binding)
        )
        assert results.count(email) == results.count(None) == 1
    finally:
        await redis.close()


async def test_social_signup_client_admits_linked_employee_without_auto_linking() -> None:
    database = Database(DATABASE_URL)
    redis = RedisStateStore.from_options(RedisOptions(url=REDIS_URL))
    identities = OidcIdentityStore()
    unique = uuid4().hex
    employee_email = f"employee-{unique}@integration.invalid"
    customer_email = f"customer-{unique}@integration.invalid"
    linked_subject = f"{unique}-linked"
    client = OidcClientPolicy.model_validate(
        {
            "clientId": "social-signup-runtime",
            "redirectUris": ["https://customer.integration.invalid/callback"],
            "clientSecretHash": CLIENT_SECRET_HASH,
            "allowedUserTypes": ["CUSTOMER", "EMPLOYEE"],
            "allowSocialSignup": True,
            "requiredRoles": [{"serviceKey": "fantra", "name": "user"}],
            "groupsServiceKeys": ["fantra"],
            "requirePkce": True,
        }
    )
    redirect_uri = client.redirect_uris[0]
    provider_config = OAuthProviderConfig(
        authorize_endpoint="https://provider.integration.invalid/authorize",
        token_endpoint="https://provider.integration.invalid/token",
        user_info_endpoint="https://provider.integration.invalid/profile",
        client_id="fixture",
        client_secret="fixture",
        redirect_uri=f"{PUBLIC_ORIGIN}/oauth2/providers/kakao/callback",
        scope="profile_nickname",
    )
    proofs: dict[str, str] = {}

    class FakeProvider:
        async def fetch_profile(self, provider, _config, code):
            return OAuthProfile(provider, code, None, False, "Social fixture", None)

    class CaptureMail:
        async def send_email_verification(self, *, to: str, verification_url: str) -> None:
            proofs[to] = parse_qs(urlparse(verification_url).query)["token"][0]

    codes = OidcAuthorizationCodeStore(redis)
    service = OidcService(
        database=lambda: database,
        passwords=AsyncPasswordHasher(),
        clients=OidcClientRegistry((client,)),
        transactions=OidcAuthorizationTransactionStore(redis),
        provider_states=OidcProviderStateStore(redis),
        codes=codes,
        access_tokens=OidcAccessTokenStore(redis),
        id_tokens=OidcIdTokenSigner(
            private_key=dotenv_values(ENV_FILE)["JWT_ACCESS_PRIVATE_KEY"],
            key_id="fixture",
            issuer=PUBLIC_ORIGIN,
        ),
        provider_config=lambda _provider: provider_config,
        oauth_client=FakeProvider,
        redis=lambda: redis,
        signup_mail=CaptureMail(),
        signup_origin=PUBLIC_ORIGIN,
    )
    context = OidcRequestContext(ip_address=None, user_agent=None)

    async def sign_in(subject: str):
        start = await service.begin_authorization(
            AuthorizationRequest(
                client_id=client.client_id,
                redirect_uri=redirect_uri,
                response_type="code",
                scopes=("openid",),
                state="runtime-state",
                nonce=None,
                code_challenge=CHALLENGE,
                code_challenge_method="S256",
            ),
            context,
        )
        assert isinstance(start, AuthorizationStart)
        provider_url = await service.provider_start(
            transaction_id=start.transaction_id,
            browser_binding=start.browser_binding,
            provider="kakao",
        )
        result = await service.provider_callback(
            provider="kakao",
            code=subject,
            state=parse_qs(urlparse(provider_url).query)["state"][0],
            browser_binding=start.browser_binding,
            context=context,
        )
        return start, result

    async def verify_email(start: AuthorizationStart, email: str) -> AuthorizationResult:
        binding = {
            "transaction_id": start.transaction_id,
            "browser_binding": start.browser_binding,
            "csrf_token": start.csrf_token,
        }
        await service.send_social_signup_email(**binding, email=email)
        return await service.confirm_social_signup(**binding, token=proofs[email], context=context)

    async def authorized_user(result: AuthorizationResult) -> str:
        assert result.redirect_url.startswith(f"{redirect_uri}?")
        code = parse_qs(urlparse(result.redirect_url).query)["code"][0]
        record = await codes.consume_for_client(code, client.client_id)
        assert record is not None
        return record.user_id

    try:
        await redis.start()
        async with database.engine.begin() as connection:
            employee = await identities.enroll_verified_social_user(
                connection,
                profile=OAuthProfileRecord("kakao", linked_subject, None, False, "Employee", None),
                email=employee_email,
                now=utc_now_ms(),
            )
            assert employee is not None
            employee_id, created = employee
            assert created
            await connection.execute(
                update(User).where(User.c.id == employee_id).values(userType="EMPLOYEE")
            )

        _, linked_result = await sign_in(linked_subject)
        assert isinstance(linked_result, AuthorizationResult)
        assert await authorized_user(linked_result) == employee_id

        unlinked_subject = f"{unique}-unlinked"
        denied_start, denied_result = await sign_in(unlinked_subject)
        assert isinstance(denied_result, SocialSignupRequired)
        with pytest.raises(SocialEmailDuplicate) as denied:
            await verify_email(denied_start, employee_email)
        assert denied.value.status_code == 409
        assert denied.value.error == "social_email_registered"
        assert not denied.value.offer_link
        async with database.connection() as connection:
            assert (
                await identities.find_existing_social_user_id(
                    connection, provider="kakao", provider_user_id=unlinked_subject
                )
                is None
            )

        customer_start, signup_result = await sign_in(f"{unique}-customer")
        assert isinstance(signup_result, SocialSignupRequired)
        customer_id = await authorized_user(await verify_email(customer_start, customer_email))
        assert customer_id != employee_id
        async with database.engine.begin() as connection:
            customer = await identities.lock_user(connection, user_id=customer_id)
            assert customer is not None
            assert customer.user_type == "CUSTOMER"
            assert customer.email == customer_email and customer.email_verified
    finally:
        await redis.close()
        await database.close()


async def test_social_signup_on_existing_email_links_only_after_signing_in() -> None:
    database = Database(DATABASE_URL)
    redis = RedisStateStore.from_options(RedisOptions(url=REDIS_URL))
    identities = OidcIdentityStore()
    unique = uuid4().hex
    owner_email = f"owner-{unique}@integration.invalid"
    other_email = f"other-{unique}@integration.invalid"
    client = OidcClientPolicy.model_validate(
        {
            "clientId": "social-link-runtime",
            "redirectUris": ["https://customer.integration.invalid/callback"],
            "clientSecretHash": CLIENT_SECRET_HASH,
            "allowedUserTypes": ["CUSTOMER", "EMPLOYEE"],
            "allowSocialSignup": True,
            "requiredRoles": [{"serviceKey": "fantra", "name": "user"}],
            "groupsServiceKeys": ["fantra"],
            "requirePkce": True,
        }
    )
    redirect_uri = client.redirect_uris[0]
    proofs: dict[str, str] = {}
    email_codes: dict[str, str] = {}

    def provider_config(provider: str) -> OAuthProviderConfig:
        return OAuthProviderConfig(
            authorize_endpoint="https://provider.integration.invalid/authorize",
            token_endpoint="https://provider.integration.invalid/token",
            user_info_endpoint="https://provider.integration.invalid/profile",
            client_id="fixture",
            client_secret="fixture",
            redirect_uri=f"{PUBLIC_ORIGIN}/oauth2/providers/{provider}/callback",
            scope="profile",
        )

    class FakeProvider:
        async def fetch_profile(self, provider, _config, code):
            return OAuthProfile(provider, code, None, False, "Social fixture", None)

    class CaptureMail:
        async def send_email_verification_code(self, *, to: str, code: str) -> None:
            email_codes[to] = code

    codes = OidcAuthorizationCodeStore(redis)
    service = OidcService(
        database=lambda: database,
        passwords=AsyncPasswordHasher(),
        clients=OidcClientRegistry((client,)),
        transactions=OidcAuthorizationTransactionStore(redis),
        provider_states=OidcProviderStateStore(redis),
        codes=codes,
        access_tokens=OidcAccessTokenStore(redis),
        id_tokens=OidcIdTokenSigner(
            private_key=dotenv_values(ENV_FILE)["JWT_ACCESS_PRIVATE_KEY"],
            key_id="fixture",
            issuer=PUBLIC_ORIGIN,
        ),
        provider_config=provider_config,
        oauth_client=FakeProvider,
        redis=lambda: redis,
        signup_mail=CaptureMail(),
        signup_origin=PUBLIC_ORIGIN,
        account_social_link_enabled=True,
    )
    plain = OidcRequestContext(ip_address=None, user_agent=None)

    async def begin() -> AuthorizationStart:
        start = await service.begin_authorization(
            AuthorizationRequest(
                client_id=client.client_id,
                redirect_uri=redirect_uri,
                response_type="code",
                scopes=("openid",),
                state="runtime-state",
                nonce=None,
                code_challenge=CHALLENGE,
                code_challenge_method="S256",
            ),
            plain,
        )
        assert isinstance(start, AuthorizationStart)
        return start

    async def social(start: AuthorizationStart, provider: str, subject: str, context=plain):
        provider_url = await service.provider_start(
            transaction_id=start.transaction_id,
            browser_binding=start.browser_binding,
            provider=provider,
        )
        return await service.provider_callback(
            provider=provider,
            code=subject,
            state=parse_qs(urlparse(provider_url).query)["state"][0],
            browser_binding=start.browser_binding,
            context=context,
        )

    def binding(start: AuthorizationStart) -> dict[str, str]:
        return {
            "transaction_id": start.transaction_id,
            "browser_binding": start.browser_binding,
            "csrf_token": start.csrf_token,
        }

    async def offer(start: AuthorizationStart, email: str) -> SocialEmailDuplicate:
        challenge = await service.send_social_signup_email(**binding(start), email=email, use_code=True)
        assert challenge is not None
        token = await service.redeem_social_signup_email(
            **binding(start), challenge=challenge, code=email_codes[email],
        )
        assert token is not None
        proofs[email] = token
        with pytest.raises(SocialEmailDuplicate) as blocked:
            await service.confirm_social_signup(
                **binding(start), token=proofs[email], context=plain
            )
        return blocked.value

    async def authorized_user(result: object) -> str:
        assert isinstance(result, AuthorizationResult)
        assert result.redirect_url.startswith(f"{redirect_uri}?")
        code = parse_qs(urlparse(result.redirect_url).query)["code"][0]
        record = await codes.consume_for_client(code, client.client_id)
        assert record is not None
        return record.user_id

    async def linked_owner(provider: str, subject: str) -> str | None:
        async with database.connection() as connection:
            return await identities.find_existing_social_user_id(
                connection, provider=provider, provider_user_id=subject
            )

    try:
        await redis.start()
        async with database.engine.begin() as connection:
            created = []
            for email, subject in ((owner_email, "owner"), (other_email, "other")):
                enrolled = await identities.enroll_verified_social_user(
                    connection,
                    profile=OAuthProfileRecord(
                        "kakao", f"{unique}-{subject}", None, False, "Customer", None
                    ),
                    email=email,
                    now=utc_now_ms(),
                )
                assert enrolled is not None and enrolled[1]
                created.append(enrolled[0])
        owner_id, other_id = created

        # 1. Google signup with the owner's email is blocked and only offers sign-in-then-link.
        start = await begin()
        assert isinstance(await social(start, "google", f"{unique}-google"), SocialSignupRequired)
        blocked = await offer(start, owner_email)
        assert blocked.offer_link and blocked.status_code == 409
        assert owner_email not in blocked.description
        assert await linked_owner("google", f"{unique}-google") is None
        link = await service.start_phone_link(
            **binding(start), token=proofs[owner_email], context=plain
        )
        pending_link = await service.phone_link_for_login(
            start.transaction_id, start.browser_binding, link.cookie
        )
        assert pending_link == f"{owner_email[:2]}***@{owner_email.rsplit('@', 1)[1]}"

        # 2. Signing in to the owner account links Google to the same subject.
        linked_context = OidcRequestContext(None, None, phone_link_token=link.cookie)
        result = await social(start, "kakao", f"{unique}-owner", linked_context)
        assert isinstance(result, AuthorizationResult) and result.clear_phone_link
        assert await authorized_user(result) == owner_id
        assert await linked_owner("google", f"{unique}-google") == owner_id
        assert await authorized_user(await social(await begin(), "google", f"{unique}-google")) == (
            owner_id
        )

        # 3. Signing in to a different account links nothing and leaves an explanation there.
        start = await begin()
        assert isinstance(await social(start, "naver", f"{unique}-naver"), SocialSignupRequired)
        await offer(start, owner_email)
        link = await service.start_phone_link(
            **binding(start), token=proofs[owner_email], context=plain
        )
        wrong_context = OidcRequestContext(None, None, phone_link_token=link.cookie)
        with pytest.raises(OidcServiceError) as failed:
            await social(start, "kakao", f"{unique}-other", wrong_context)
        assert failed.value.error == "social_email_link_failed"
        assert await linked_owner("naver", f"{unique}-naver") is None
        await service.cancel_email_link(link.cookie)
        assert await authorized_user(await social(await begin(), "kakao", f"{unique}-other")) == other_id

        # 4. With the switch off the same signup is blocked without any link offer.
        service._account_social_link_enabled = False
        start = await begin()
        assert isinstance(await social(start, "naver", f"{unique}-naver2"), SocialSignupRequired)
        assert not (await offer(start, owner_email)).offer_link
        assert await linked_owner("naver", f"{unique}-naver2") is None
    finally:
        await redis.close()
        await database.close()


async def test_approved_db_policy_gates_authorization_after_initial_registration() -> None:
    """Login fails closed until the policy is registered; an approved change applies at once."""
    database = Database(DATABASE_URL)
    redis = RedisStateStore.from_options(RedisOptions(url=REDIS_URL))
    unique = uuid4().hex
    client = OidcClientPolicy.model_validate(
        {
            "clientId": f"policy-runtime-{unique[:12]}",
            "redirectUris": ["https://policy.integration.invalid/callback"],
            "clientSecretHash": CLIENT_SECRET_HASH,
            "allowedUserTypes": ["EMPLOYEE"],
            "requiredRoles": [{"serviceKey": "agent-hub", "name": "user"}],
            "groupsServiceKeys": ["agent-hub"],
            "requirePkce": True,
        }
    )
    service = OidcService(
        database=lambda: database,
        passwords=AsyncPasswordHasher(),
        clients=OidcClientRegistry((client,)),
        policy_resolver=OidcPolicyResolver(database=lambda: database),
        transactions=OidcAuthorizationTransactionStore(redis),
        provider_states=OidcProviderStateStore(redis),
        codes=OidcAuthorizationCodeStore(redis),
        access_tokens=OidcAccessTokenStore(redis),
        id_tokens=OidcIdTokenSigner(
            private_key=dotenv_values(ENV_FILE)["JWT_ACCESS_PRIVATE_KEY"],
            key_id="fixture",
            issuer=PUBLIC_ORIGIN,
        ),
    )
    policies = Phase6AdminService(
        database=lambda: database,
        tokens=None,  # type: ignore[arg-type]
        policy_two_person_approval=True,
    ).oidc_policy_change_service(client_ids=(client.client_id,))
    single_admin_policies = Phase6AdminService(
        database=lambda: database,
        tokens=None,  # type: ignore[arg-type]
    ).oidc_policy_change_service(client_ids=(client.client_id,))
    now = utc_now_ms()
    admins = (f"policy-admin-a-{unique}", f"policy-admin-b-{unique}")
    async with database.engine.begin() as connection:
        admin_role = await connection.scalar(
            select(Role.c.id).where(Role.c.serviceKey == "sso", Role.c.name == "admin")
        )
        if admin_role is None:
            admin_role = f"policy-sso-admin-{unique}"
            await connection.execute(
                insert(Role).values(id=admin_role, serviceKey="sso", name="admin")
            )
        for admin_id in admins:
            await connection.execute(
                insert(User).values(
                    id=admin_id,
                    email=f"{admin_id}@integration.invalid",
                    name="Policy Admin",
                    userType="EMPLOYEE",
                    status=UserStatus.ACTIVE,
                    emailVerified=True,
                    createdAt=now,
                    updatedAt=now,
                )
            )
            await connection.execute(
                insert(UserRole).values(id=f"ur-{admin_id}", userId=admin_id, roleId=admin_role)
            )

    async def begin() -> AuthorizationStart | AuthorizationResult:
        return await service.begin_authorization(
            AuthorizationRequest(
                client_id=client.client_id,
                redirect_uri=client.redirect_uris[0],
                response_type="code",
                scopes=("openid",),
                state="policy-state",
                nonce=None,
                code_challenge=CHALLENGE,
                code_challenge_method="S256",
            ),
            OidcRequestContext(ip_address=None, user_agent=None),
        )

    await redis.start()
    try:
        # 1. Without a registered policy the environment policy is not used as a fallback.
        with pytest.raises(DomainError) as missing:
            await begin()
        assert missing.value.code == "POLICY_NOT_INITIALIZED"

        # 2. Initial registration copies the environment policy once and is safe to re-run.
        first = await policies.initialize(
            actor_id=admins[0], clients=(client,), reason="integration initial registration"
        )
        assert (first["initializedCount"], first["retainedCount"]) == (1, 0)
        assert isinstance(await begin(), AuthorizationStart)

        # 3. With two-person approval on, a change needs a second administrator,
        #    then applies without a restart.
        proposed = EditableOidcPolicy.from_client(client).model_copy(
            update={
                "required_roles": (
                    client.required_roles[0].model_copy(update={"service_key": "gitlab"}),
                ),
                "groups_service_keys": ("gitlab",),
            }
        )
        change = await policies.request(
            actor_id=admins[0],
            client_id=client.client_id,
            expected_version=1,
            proposed=proposed,
            reason="integration change",
        )
        with pytest.raises(DomainError) as self_approval:
            await policies.decide(
                actor_id=admins[0],
                client_id=client.client_id,
                request_id=str(change["id"]),
                decision="APPROVE",
                reason="self approval",
            )
        assert self_approval.value.code == "POLICY_SELF_APPROVAL_FORBIDDEN"
        assert (await service._client(client.client_id)).required_roles[0].service_key == (
            "agent-hub"
        )
        await policies.decide(
            actor_id=admins[1],
            client_id=client.client_id,
            request_id=str(change["id"]),
            decision="APPROVE",
            reason="integration approval",
        )
        applied = await service._client(client.client_id)
        assert [(role.service_key, role.name) for role in applied.required_roles] == [
            ("gitlab", "user")
        ]
        assert applied.redirect_uris == client.redirect_uris
        assert applied.client_secret_hash == client.client_secret_hash

        # 3b. By default the requesting administrator may approve their own change;
        #     the database no longer rejects requester == decider.
        own = await single_admin_policies.request(
            actor_id=admins[0],
            client_id=client.client_id,
            expected_version=2,
            proposed=EditableOidcPolicy.from_client(applied).model_copy(
                update={"sso_auto_login": not applied.sso_auto_login}
            ),
            reason="integration single-admin change",
        )
        decided = await single_admin_policies.decide(
            actor_id=admins[0],
            client_id=client.client_id,
            request_id=str(own["id"]),
            decision="APPROVE",
            reason="integration self approval",
        )
        assert decided["status"] == "APPLIED"
        assert (await service._client(client.client_id)).sso_auto_login is (
            not applied.sso_auto_login
        )

        # 4. Re-running the registration keeps the approved policy.
        again = await policies.initialize(
            actor_id=admins[0], clients=(client,), reason="integration re-run"
        )
        assert (again["initializedCount"], again["retainedCount"]) == (0, 1)
        assert (await service._client(client.client_id)).required_roles[0].service_key == (
            "gitlab"
        )
    finally:
        await redis.close()
        await database.close()


async def test_access_review_keeps_all_pending_items_against_postgres() -> None:
    """Bulk keep marks a removed assignment ALREADY_REMOVED and lets the review complete."""
    database = Database(DATABASE_URL)
    unique = uuid4().hex
    service_key = f"review-{unique[:12]}"
    now = utc_now_ms()
    admin_id = f"review-admin-{unique}"
    members = (f"review-member-a-{unique}", f"review-member-b-{unique}")
    role_id = f"review-role-{unique}"
    try:
        async with database.engine.begin() as connection:
            admin_role = await connection.scalar(
                select(Role.c.id).where(Role.c.serviceKey == "sso", Role.c.name == "admin")
            )
            if admin_role is None:
                admin_role = f"review-sso-admin-{unique}"
                await connection.execute(
                    insert(Role).values(id=admin_role, serviceKey="sso", name="admin")
                )
            await connection.execute(
                insert(Role).values(id=role_id, serviceKey=service_key, name="user")
            )
            for user_id in (admin_id, *members):
                await connection.execute(
                    insert(User).values(
                        id=user_id,
                        email=f"{user_id}@integration.invalid",
                        name="Review User",
                        userType="EMPLOYEE",
                        status=UserStatus.ACTIVE,
                        emailVerified=True,
                        createdAt=now,
                        updatedAt=now,
                    )
                )
            await connection.execute(
                insert(UserRole).values(id=f"ur-{admin_id}", userId=admin_id, roleId=admin_role)
            )
            for user_id in members:
                await connection.execute(
                    insert(UserRole).values(id=f"ur-{user_id}", userId=user_id, roleId=role_id)
                )

        reviews = Phase6AdminService(
            database=lambda: database,
            tokens=None,  # type: ignore[arg-type]
        ).access_review_service()
        review = await reviews.start(
            actor_id=admin_id,
            title="integration review",
            reason="integration",
            service_keys=(service_key,),
        )
        assert review["total"] == 2
        with pytest.raises(DomainError) as not_ready:
            await reviews.complete(
                actor_id=admin_id, review_id=str(review["id"]), reason="too early"
            )
        assert not_ready.value.code == "ACCESS_REVIEW_NOT_READY"

        # One assignment disappears after the snapshot was taken.
        async with database.engine.begin() as connection:
            await connection.execute(delete(UserRole).where(UserRole.c.id == f"ur-{members[1]}"))

        kept = await reviews.keep_pending(actor_id=admin_id, review_id=str(review["id"]))
        assert kept == {"kept": 1, "alreadyRemoved": 1}
        again = await reviews.keep_pending(actor_id=admin_id, review_id=str(review["id"]))
        assert again == {"kept": 0, "alreadyRemoved": 0}

        items = await reviews.items(actor_id=admin_id, review_id=str(review["id"]))
        decided = {
            item["userId"]: (item["decision"], item["decidedById"], item["reasonCode"])
            for item in items["items"]  # type: ignore[attr-defined]
        }
        assert decided == {
            members[0]: ("KEEP", admin_id, "미결정 항목 일괄 유지(변경 없음)"),
            members[1]: ("ALREADY_REMOVED", admin_id, "미결정 항목 일괄 유지(변경 없음)"),
        }
        async with database.engine.connect() as connection:
            still_assigned = await connection.scalar(
                select(func.count()).select_from(UserRole).where(UserRole.c.roleId == role_id)
            )
        assert still_assigned == 1

        completed = await reviews.complete(
            actor_id=admin_id, review_id=str(review["id"]), reason="integration done"
        )
        assert completed["status"] == "COMPLETED"
        with pytest.raises(DomainError) as closed:
            await reviews.keep_pending(actor_id=admin_id, review_id=str(review["id"]))
        assert closed.value.code == "ACCESS_REVIEW_CLOSED"
    finally:
        await database.close()
