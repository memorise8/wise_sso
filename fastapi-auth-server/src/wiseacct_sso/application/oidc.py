"""Application orchestration for the opt-in OIDC provider."""

from __future__ import annotations

import hmac
import json
import re
import secrets
import time
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Literal, NoReturn, NotRequired, Protocol, TypedDict, cast
from urllib.parse import urlencode
from uuid import uuid4

import structlog
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncConnection

from wiseacct_sso.application.oidc_policy_resolver import OidcPolicyResolver
from wiseacct_sso.application.phone_verification import (
    PhoneAlreadyRegistered,
    PhoneVerification,
    PhoneView,
    mask_email,
)
from wiseacct_sso.domain.auth import (
    PasswordAuthFailure,
    PasswordAuthReason,
    normalize_email,
)
from wiseacct_sso.domain.external_accounts import is_expired
from wiseacct_sso.domain.oauth import OAuthProfile, OAuthProvider
from wiseacct_sso.domain.oidc import (
    OidcIdentity,
    has_required_role,
    parse_requested_scopes,
    project_groups,
    validate_pkce_request,
    verify_pkce,
)
from wiseacct_sso.domain.users import Role
from wiseacct_sso.infrastructure.auth_state import (
    AuthHandoffCreateInput,
    AuthHandoffStore,
)
from wiseacct_sso.infrastructure.email_codes import EMAIL_CODE_TTL_SECONDS, EmailCodeStore
from wiseacct_sso.infrastructure.mail import MailService
from wiseacct_sso.infrastructure.oauth_providers import (
    OAuthProviderClient,
    OAuthProviderConfig,
    OAuthProviderConfigurationError,
    OAuthProviderInfrastructureError,
    OAuthProviderInvalidResponseError,
    authorization_url,
)
from wiseacct_sso.infrastructure.oidc_state import (
    OidcAuthorizationCodeCreateInput,
    OidcAuthorizationCodeStore,
    OidcAuthorizationTransaction,
    OidcAuthorizationTransactionCreateInput,
    OidcAuthorizationTransactionStore,
    OidcProviderStateCreateInput,
    OidcProviderStateStore,
    OidcSocialEmailProofStore,
    oidc_secret_digest,
)
from wiseacct_sso.infrastructure.oidc_tokens import (
    OidcAccessTokenCreateInput,
    OidcAccessTokenStore,
    OidcIdTokenIdentity,
    OidcIdTokenSigner,
)
from wiseacct_sso.infrastructure.redis import RedisStateStore
from wiseacct_sso.infrastructure.security import (
    DUMMY_PASSWORD_HASH,
    AsyncPasswordHasher,
    sha256_token,
)
from wiseacct_sso.infrastructure.sso_sessions import (
    SSO_SESSION_TTL_SECONDS,
    SsoSession,
    SsoSessionStore,
)
from wiseacct_sso.oidc_config import OidcClientPolicy, OidcClientRegistry
from wiseacct_sso.persistence.admin_user_detail import (
    read_user_detail,
    read_user_login_activity,
    read_user_sessions,
)
from wiseacct_sso.persistence.database import Database, database_only_transaction
from wiseacct_sso.persistence.models import CustomerPhone, utc_now_ms
from wiseacct_sso.persistence.models import UserStatus as PersistenceUserStatus
from wiseacct_sso.persistence.oidc import (
    OidcIdentityStore,
    OidcUserRecord,
    SocialEmailAlreadyRegistered,
    SocialProviderAlreadyLinked,
    SocialSignupConflict,
    iter_admin_access_users,
)
from wiseacct_sso.persistence.stores import (
    AuditEventInsert,
    AuditStore,
    DefaultRole,
    FailedLoginStore,
    OAuthProfileRecord,
    PasswordAuthStore,
    PasswordCredentialRecord,
)

DatabaseProvider = Callable[[], Database]
RedisProvider = Callable[[], RedisStateStore]
ProviderConfigResolver = Callable[[OAuthProvider], OAuthProviderConfig]
OAuthClientProvider = Callable[[], OAuthProviderClient]
ClockMs = Callable[[], int]


class CleanupLogger(Protocol):
    def warning(self, event: str, **metadata: object) -> object: ...


@dataclass(frozen=True, slots=True)
class OidcRequestContext:
    ip_address: str | None
    user_agent: str | None
    session_token: str | None = field(default=None, repr=False)
    phone_link_token: str | None = field(default=None, repr=False)


@dataclass(frozen=True, slots=True)
class AuthorizationRequest:
    client_id: str
    redirect_uri: str
    response_type: str
    scopes: tuple[str, ...]
    state: str | None
    nonce: str | None
    code_challenge: str | None
    code_challenge_method: str | None
    prompt: str | None = None
    max_age: int | None = None


@dataclass(frozen=True, slots=True)
class AuthorizationStart:
    transaction_id: str
    csrf_token: str
    browser_binding: str
    clear_session: bool = False


@dataclass(frozen=True, slots=True)
class AuthorizationResult:
    redirect_url: str
    session_token: str | None = field(default=None, repr=False)
    session_max_age: int = 0
    clear_phone_link: bool = False


PHONE_LINK_TTL_SECONDS = 600
PHONE_LINK_COOKIE = "wa_phone_link"


class _PhoneLinkProfile(TypedDict):
    provider: OAuthProvider
    provider_user_id: str
    email: str | None
    email_verified: bool
    name: str | None
    profile_url: str | None


class _PendingPhoneLink(TypedDict):
    owner_id: str
    number_tag: NotRequired[str]
    client_id: str
    binding: str | None
    profile: _PhoneLinkProfile
    email_proof_digest: str
    # "email" offers come from a signup email that already belongs to an account.
    kind: NotRequired[Literal["phone", "email"]]
    email: NotRequired[str]
    target: NotRequired[str | None]


@dataclass(frozen=True, slots=True)
class PhoneLinkStart:
    redirect_url: str
    cookie: str = field(repr=False)


class PhoneSignupDuplicate(PhoneAlreadyRegistered):
    def __init__(self, duplicate: PhoneAlreadyRegistered) -> None:
        super().__init__(duplicate.owner_user_id)


ACCOUNT_LINK_NOTICE_TTL_SECONDS = 24 * 60 * 60
_LINK_FAILURE_NOTICES = {
    "wrong_account": "가입하려던 계정과 다른 계정으로 로그인해서 연결하지 않았습니다.",
    "number_changed": "그 사이 휴대전화 번호가 바뀌어 연결하지 않았습니다.",
    "email_changed": "그 사이 계정 이메일이 바뀌어 연결하지 않았습니다.",
    "other_account": "그 소셜 계정이 이미 다른 계정에 연결돼 있어 연결하지 않았습니다.",
    "provider_taken": (
        "이 계정에는 이미 같은 제공자의 다른 소셜 계정이 연결돼 있어 연결하지 않았습니다."
    ),
    "disabled": "지금은 로그인 방법 연결을 사용할 수 없어 연결하지 않았습니다.",
}


@dataclass(frozen=True, slots=True)
class SocialSignupRequired:
    email: str | None
    verified_email_token: str | None = field(default=None, repr=False)


@dataclass(frozen=True, slots=True)
class TokenExchangeInput:
    client_id: str
    client_secret: str
    grant_type: str
    code: str
    redirect_uri: str
    code_verifier: str | None


@dataclass(frozen=True, slots=True)
class TokenResponse:
    access_token: str
    expires_in: int
    id_token: str
    token_type: Literal["Bearer"] = "Bearer"  # noqa: S105 - OAuth token type, not a secret


@dataclass(frozen=True, slots=True)
class UserInfo:
    sub: str
    email: str | None
    email_verified: bool
    name: str | None
    groups: tuple[str, ...]
    account_type: str | None = None
    account_expires_at: int | None = None
    phone_verified: bool | None = None


ADMIN_AUTH_MAX_AGE_SECONDS = 15 * 60
FANTRA_HOME = "https://fantra.co.kr/"
LAB_CUSTOMER_ORIGINS = {
    "https://auth-lab.wiseaccounting.co.kr": "https://customer-test.wiseaccounting.co.kr",
    "https://localhost:4444": "https://localhost:4445",
}
FANTRA_CALLBACK = "https://fantra.co.kr/auth/callback"
ACCOUNT_BROWSER_CLIENT = "wise-sso-account"
ACCOUNT_BROWSER_DESTINATION = "/oauth2/account"
ADMIN_BROWSER_CLIENT = "wise-sso-admin"


@dataclass(frozen=True, slots=True)
class AdminBrowserIdentity:
    user_id: str
    email: str
    csrf_token: str = field(repr=False)
    auth_time: int
    can_manage: bool = False


class OidcServiceError(Exception):
    """Protocol-safe error consumed by the isolated OIDC HTTP boundary."""

    def __init__(
        self,
        error: str,
        description: str,
        *,
        status_code: int = 400,
        redirect_uri: str | None = None,
        state: str | None = None,
        www_authenticate: bool = False,
    ) -> None:
        super().__init__(description)
        self.error = error
        self.description = description
        self.status_code = status_code
        self.redirect_uri = redirect_uri
        self.state = state
        self.www_authenticate = www_authenticate


class SocialEmailDuplicate(OidcServiceError):
    """Social signup used an email that already belongs to an account."""

    def __init__(self, masked_email: str | None, *, offer_link: bool) -> None:
        shown = f" ({masked_email})" if masked_email else ""
        if offer_link:
            description = (
                f"이미 가입된 이메일입니다{shown}. 기존 계정으로 로그인하면 "
                "방금 사용한 소셜 계정이 이 계정에 연결됩니다."
            )
        else:
            description = f"이미 가입된 이메일입니다{shown}. 기존 계정으로 로그인해 주세요."
        super().__init__("social_email_registered", description, status_code=409)
        self.offer_link = offer_link
        self.proof_token: str | None = None


class SocialEmailLinkFailed(OidcServiceError):
    def __init__(self, reason: str, provider: OAuthProvider) -> None:
        messages = {
            "wrong_account": "연결 대상과 다른 계정으로 로그인했습니다.",
            "email_changed": "연결 대상 계정 정보를 다시 확인할 수 없습니다.",
            "disabled": "현재 소셜 계정 연결을 이용할 수 없습니다.",
            "other_account": "다른 계정에 연결된 소셜 계정입니다.",
            "provider_taken": "이 계정에는 이미 같은 제공자의 다른 계정이 연결돼 있습니다.",
        }
        super().__init__(
            "social_email_link_failed", messages.get(reason, "소셜 계정을 연결할 수 없습니다."),
            status_code=409,
        )
        self.reason = reason
        self.provider = provider


@dataclass(frozen=True, slots=True)
class AccountOverview:
    csrf: str = field(repr=False)
    providers: tuple[str, ...]
    welcome: bool
    name: str | None = field(repr=False)
    email: str | None = field(repr=False)
    phone_notice: bool = False
    phone_removal_blocked: bool = False
    link_enabled: bool = False
    link_notice: str | None = None


class OidcService:
    """OIDC provider service with explicitly enabled customer signup."""

    def __init__(
        self,
        *,
        database: DatabaseProvider,
        passwords: AsyncPasswordHasher,
        clients: OidcClientRegistry,
        policy_resolver: OidcPolicyResolver | None = None,
        transactions: OidcAuthorizationTransactionStore,
        provider_states: OidcProviderStateStore,
        codes: OidcAuthorizationCodeStore,
        access_tokens: OidcAccessTokenStore,
        id_tokens: OidcIdTokenSigner,
        sessions: SsoSessionStore | None = None,
        provider_config: ProviderConfigResolver | None = None,
        oauth_client: OAuthClientProvider | None = None,
        redis: RedisProvider | None = None,
        signup_mail: MailService | None = None,
        signup_origin: str | None = None,
        phone_verification: PhoneVerification | None = None,
        signup_phone_required: bool = False,
        account_social_link_enabled: bool = False,
        client_rate_limit_window_seconds: int = 60,
        client_rate_limit_max_requests: int = 20,
        access_token_ttl_seconds: int = 300,
        clock_ms: ClockMs | None = None,
        logger: CleanupLogger | None = None,
    ) -> None:
        if client_rate_limit_window_seconds <= 0 or client_rate_limit_max_requests <= 0:
            raise ValueError("OIDC client rate-limit settings must be positive")
        if access_token_ttl_seconds <= 0:
            raise ValueError("OIDC access-token expiry must be positive")
        self._sessions = sessions
        self._database = database
        self._passwords = passwords
        self._clients = clients
        self._policy_resolver = policy_resolver
        self._transactions = transactions
        self._provider_states = provider_states
        self._codes = codes
        self._access_tokens = access_tokens
        self._id_tokens = id_tokens
        self._provider_config = provider_config
        self._oauth_client = oauth_client
        self._redis = redis
        self._signup_mail = signup_mail
        self._signup_origin = signup_origin
        self._phone_verification = phone_verification
        self._signup_phone_required = signup_phone_required
        self._account_social_link_enabled = account_social_link_enabled
        self._client_rate_limit_window_seconds = client_rate_limit_window_seconds
        self._client_rate_limit_max_requests = client_rate_limit_max_requests
        self._access_token_ttl_seconds = access_token_ttl_seconds
        self._clock_ms = clock_ms or (lambda: int(time.time() * 1000))
        self._logger = logger or structlog.get_logger()
        self._password_store = PasswordAuthStore()
        self._failed_logins = FailedLoginStore()
        self._identities = OidcIdentityStore()
        self._audit = AuditStore()

    async def begin_authorization(
        self, request: AuthorizationRequest, context: OidcRequestContext
    ) -> AuthorizationStart | AuthorizationResult:
        client = await self._client(request.client_id)
        redirect_uri = self._validated_redirect(client, request.redirect_uri)
        if request.response_type != "code":
            self._raise_authorization_error(
                "unsupported_response_type",
                "Only the authorization code flow is supported",
                redirect_uri,
                request.state,
            )
        if request.prompt not in (None, "none", "login", "consent", "select_account"):
            self._raise_authorization_error(
                "invalid_request", "Unsupported prompt", redirect_uri, request.state
            )
        if request.max_age is not None and (
            type(request.max_age) is not int or not 0 <= request.max_age <= 2_147_483_647
        ):
            self._raise_authorization_error(
                "invalid_request", "Invalid max_age", redirect_uri, request.state
            )
        try:
            scopes = parse_requested_scopes(" ".join(request.scopes), client.allowed_scopes)
            validate_pkce_request(
                request.code_challenge,
                request.code_challenge_method,
                required=client.require_pkce,
            )
        except ValueError as error:
            code = "invalid_scope" if "scope" in str(error).lower() else "invalid_request"
            self._raise_authorization_error(code, str(error), redirect_uri, request.state)

        clear_session = False
        session = (
            await self._sessions.get(context.session_token) if self._sessions is not None else None
        )
        if context.session_token and session is None:
            clear_session = True
        pending_link = await self._pending_phone_link(context.phone_link_token)
        session_can_continue = (
            session is not None
            and (pending_link is None or pending_link["client_id"] != client.client_id)
            and request.prompt in (None, "none")
            and request.max_age != 0
            and (
                request.max_age is None
                or self._clock_ms() // 1000 - session.auth_time <= request.max_age
            )
        )
        signup_continuation = False
        lab_home = LAB_CUSTOMER_ORIGINS.get(self._signup_origin or "")
        if (
            session_can_continue
            and not client.sso_auto_login
            and self._redis is not None
            and context.session_token is not None
            and client.client_id == "lab-customer"
            and lab_home
            and redirect_uri == lab_home + "/callback"
            and request.prompt is None
        ):
            signup_continuation = (
                await self._redis().consume(self._lab_signup_continue_key(context.session_token))
                == b"1"
            )
        if session_can_continue and session is not None and (
            client.sso_auto_login or signup_continuation
        ):
            # Reuse authentication only: the target client's DB authorization is checked afresh.
            transaction = OidcAuthorizationTransaction(
                client_id=client.client_id,
                redirect_uri=redirect_uri,
                scopes=scopes,
                state=request.state,
                nonce=request.nonce,
                code_challenge=request.code_challenge,
                code_challenge_method="S256" if request.code_challenge is not None else None,
                browser_binding_hash="",
                csrf_hash="",
                expires_at_epoch_ms=self._clock_ms() + 300_000,
            )
            try:
                return await self._complete_authorization(
                    session.user_id,
                    transaction,
                    context,
                    login_method="sso",
                    existing_session=session,
                    show_phone_notice=request.prompt != "none" and not signup_continuation,
                )
            except OidcServiceError as error:
                if error.error != "login_required":
                    self._raise_authorization_error(
                        error.error, error.description, redirect_uri, request.state
                    )
                if self._sessions is not None:
                    await self._sessions.revoke(context.session_token)
                clear_session = True
        if request.prompt == "none":
            self._raise_authorization_error(
                "login_required", "Interactive login is required", redirect_uri, request.state
            )

        csrf_token = secrets.token_urlsafe(32)
        browser_binding = secrets.token_urlsafe(32)
        record = OidcAuthorizationTransactionCreateInput(
            client_id=client.client_id,
            redirect_uri=redirect_uri,
            scopes=scopes,
            state=request.state,
            nonce=request.nonce,
            code_challenge=request.code_challenge,
            code_challenge_method="S256" if request.code_challenge is not None else None,
            browser_binding=browser_binding,
            csrf_token=csrf_token,
        )
        transaction_id = await self._transactions.create(record)
        return AuthorizationStart(transaction_id, csrf_token, browser_binding, clear_session)

    async def password_login(
        self,
        *,
        transaction_id: str,
        browser_binding: str,
        csrf_token: str,
        email: str,
        password: str,
        context: OidcRequestContext,
    ) -> AuthorizationResult:
        transaction = await self._bound_transaction(transaction_id, browser_binding)
        if not transaction.csrf_matches(csrf_token):
            raise OidcServiceError("invalid_request", "Invalid login transaction")

        credential = await self._authenticate_password(
            email, password, context, transaction.client_id
        )

        consumed = await self._transactions.consume(transaction_id, browser_binding=browser_binding)
        if consumed is None or consumed != transaction:
            raise OidcServiceError("invalid_request", "Invalid login transaction")
        return await self._complete_authorization(
            credential.user_id,
            consumed,
            context,
            login_method="password",
            allow_phone_link=True,
            reset_password_login=True,
            verified_password_hash=credential.password_hash,
        )

    async def _authenticate_password(
        self, email: str, password: str, context: OidcRequestContext, client_id: str
    ) -> PasswordCredentialRecord:
        normalized_email = normalize_email(email)
        async with self._database().connection() as connection:
            credential = await self._password_store.find_credential_by_email(
                connection, email=normalized_email
            )
        password_hash = credential.password_hash if credential is not None else DUMMY_PASSWORD_HASH
        verified = await self._passwords.verify_password(password_hash, password)
        now = utc_now_ms()
        locked = (
            credential is not None
            and credential.locked_until is not None
            and credential.locked_until > now
        )
        can_login = (
            credential is not None
            and credential.user_status is PersistenceUserStatus.ACTIVE
            and not locked
            and verified
        )
        if not can_login:
            if (
                credential is not None
                and credential.user_status is PersistenceUserStatus.ACTIVE
                and not locked
            ):

                async def record_failure(connection: AsyncConnection) -> None:
                    await self._failed_logins.record_failure(
                        connection,
                        user_id=credential.user_id,
                        locked_until=now + timedelta(minutes=15),
                        updated_at=now,
                    )

                await self._database().transaction(database_only_transaction(record_failure))
            reason: PasswordAuthReason = (
                "ACCOUNT_LOCKED"
                if locked
                else "EMAIL_VERIFICATION_REQUIRED"
                if credential is not None
                and credential.user_status is PersistenceUserStatus.PENDING_EMAIL_VERIFICATION
                and verified
                else "INVALID_CREDENTIALS"
                if credential is not None and credential.user_status is PersistenceUserStatus.ACTIVE
                else "USER_INACTIVE"
            )
            failure = PasswordAuthFailure(
                user_id=None if credential is None else credential.user_id,
                reason_code=reason,
            )
            await self._write_failure_audit(
                event_type="oidc_authorize",
                user_id=failure.user_id,
                client_id=client_id,
                reason_code=reason,
                context=context,
            )
            raise failure
        if credential is None:
            raise RuntimeError("successful OIDC authentication lost its credential")
        return credential

    async def browser_signup_start(
        self, *, state: str | None = None, code_challenge: str | None = None
    ) -> AuthorizationStart:
        lab_home = LAB_CUSTOMER_ORIGINS.get(self._signup_origin or "")
        if lab_home:
            client = self._clients.get("lab-customer")
            if state is not None or code_challenge is not None:
                raise OidcServiceError("invalid_request", "가입 요청을 확인할 수 없습니다.")
        else:
            client = next(
                (client for client in self._clients.clients
                 if client.allow_social_signup and FANTRA_CALLBACK in client.redirect_uris),
                None,
            )
        if client is None or not client.allow_social_signup:
            raise OidcServiceError(
                "invalid_request", "소셜 가입을 사용할 수 없습니다.", status_code=404
            )
        try:
            validate_pkce_request(
                code_challenge, "S256" if code_challenge is not None else None,
                required=state is not None,
            )
        except ValueError as error:
            raise OidcServiceError("invalid_request", "가입 요청을 확인할 수 없습니다.") from error
        csrf, binding = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        transaction = await self._transactions.create(
            OidcAuthorizationTransactionCreateInput(
                client_id=client.client_id,
                redirect_uri=(
                    FANTRA_CALLBACK if code_challenge is not None else (lab_home or FANTRA_HOME)
                ),
                scopes=("openid",),
                state=state,
                nonce=None,
                code_challenge=code_challenge,
                code_challenge_method="S256" if code_challenge is not None else None,
                browser_binding=binding,
                csrf_token=csrf,
                browser_signup=True,
            )
        )
        return AuthorizationStart(transaction, csrf, binding)

    async def account_login_start(self) -> AuthorizationStart:
        csrf, binding = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        transaction = await self._transactions.create(
            OidcAuthorizationTransactionCreateInput(
                client_id=ACCOUNT_BROWSER_CLIENT,
                redirect_uri=ACCOUNT_BROWSER_DESTINATION,
                scopes=("openid",),
                state=None,
                nonce=None,
                code_challenge=None,
                code_challenge_method=None,
                browser_binding=binding,
                csrf_token=csrf,
            )
        )
        return AuthorizationStart(transaction, csrf, binding)

    async def admin_login_start(self, redirect_uri: str) -> AuthorizationStart:
        csrf, binding = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        transaction = await self._transactions.create(
            OidcAuthorizationTransactionCreateInput(
                client_id=ADMIN_BROWSER_CLIENT,
                redirect_uri=redirect_uri,
                scopes=("openid",),
                state=None,
                nonce=None,
                code_challenge=None,
                code_challenge_method=None,
                browser_binding=binding,
                csrf_token=csrf,
                admin_browser=True,
            )
        )
        return AuthorizationStart(transaction, csrf, binding)

    @staticmethod
    def _admin_eligible(user: OidcUserRecord | None) -> bool:
        return (
            user is not None
            and user.status is PersistenceUserStatus.ACTIVE
            and bool(user.email)
            and user.email_verified
            and user.user_type == "EMPLOYEE"
            and any(role.service_key == "sso" and role.name == "admin" for role in user.roles)
        )

    @staticmethod
    def _admin_reader_eligible(user: OidcUserRecord | None) -> bool:
        return (
            user is not None
            and user.status is PersistenceUserStatus.ACTIVE
            and bool(user.email)
            and user.email_verified
            and user.user_type == "EMPLOYEE"
            and any(
                role.service_key == "sso" and role.name in {"admin", "viewer"}
                for role in user.roles
            )
        )

    async def record_admin_browser_denial(
        self, identity: AdminBrowserIdentity, context: OidcRequestContext
    ) -> None:
        await self._write_failure_audit(
            event_type="admin_authorization_failure",
            user_id=identity.user_id,
            client_id=ADMIN_BROWSER_CLIENT,
            reason_code="FORBIDDEN",
            context=context,
        )

    async def admin_browser_identity(self, context: OidcRequestContext) -> AdminBrowserIdentity:
        session = (
            await self._sessions.get(context.session_token) if self._sessions is not None else None
        )
        if (
            session is None
            or self._clock_ms() // 1000 - session.auth_time >= ADMIN_AUTH_MAX_AGE_SECONDS
        ):
            raise OidcServiceError(
                "login_required", "Administrator reauthentication is required", status_code=401
            )
        async with self._database().engine.begin() as connection:
            user = await self._identities.lock_user(connection, user_id=session.user_id)
            if (
                user is None
                or user.status is not PersistenceUserStatus.ACTIVE
                or user.session_version != session.version
            ):
                raise OidcServiceError(
                    "login_required", "Administrator session is no longer valid", status_code=401
                )
            if not self._admin_reader_eligible(user):
                await self._create_audit(
                    connection,
                    event_type="admin_authorization_failure",
                    outcome="failure",
                    user_id=session.user_id,
                    client_id=ADMIN_BROWSER_CLIENT,
                    reason_code="FORBIDDEN",
                    context=context,
                )
            else:
                return AdminBrowserIdentity(
                    user.id,
                    user.email or "",
                    session.csrf,
                    session.auth_time,
                    can_manage=self._admin_eligible(user),
                )
        raise OidcServiceError(
            "access_denied", "Active employee SSO admin role is required", status_code=403
        )

    async def admin_password_login(
        self,
        *,
        transaction_id: str,
        browser_binding: str,
        csrf_token: str,
        email: str,
        password: str,
        redirect_uri: str,
        context: OidcRequestContext,
    ) -> AuthorizationResult:
        transaction = await self._bound_transaction(
            transaction_id, browser_binding, admin_browser=True
        )
        if (
            transaction.client_id != ADMIN_BROWSER_CLIENT
            or transaction.redirect_uri != redirect_uri
            or not transaction.csrf_matches(csrf_token)
        ):
            raise OidcServiceError("invalid_request", "Invalid admin login transaction")
        await self._enforce_client_rate_limit(ADMIN_BROWSER_CLIENT)
        credential = await self._authenticate_password(
            email, password, context, ADMIN_BROWSER_CLIENT
        )
        consumed = await self._transactions.consume(transaction_id, browser_binding=browser_binding)
        if consumed is None or consumed != transaction:
            raise OidcServiceError("invalid_request", "Invalid admin login transaction")
        prepared: str | None = None
        denied = False
        try:
            async with self._database().engine.begin() as connection:
                user = await self._identities.lock_user(connection, user_id=credential.user_id)
                current = await self._password_store.find_credential_by_email(
                    connection, email=credential.email
                )
                if (
                    current is None
                    or current.user_id != credential.user_id
                    or not hmac.compare_digest(current.password_hash, credential.password_hash)
                ):
                    raise OidcServiceError(
                        "login_required", "Credentials changed; authenticate again"
                    )
                if not self._admin_reader_eligible(user):
                    denied = True
                    await self._create_audit(
                        connection,
                        event_type="admin_authorization_failure",
                        outcome="failure",
                        user_id=credential.user_id,
                        client_id=ADMIN_BROWSER_CLIENT,
                        reason_code="FORBIDDEN",
                        context=context,
                    )
                else:
                    if self._sessions is None or user is None:
                        raise OidcServiceError(
                            "temporarily_unavailable",
                            "Session store is unavailable",
                            status_code=503,
                        )
                    await self._password_store.mark_login_success(
                        connection, user_id=user.id, updated_at=utc_now_ms()
                    )
                    prepared = await self._sessions.create(
                        user.id, user.session_version, self._clock_ms() // 1000
                    )
                    await self._create_audit(
                        connection,
                        event_type="admin_browser_login",
                        outcome="success",
                        user_id=user.id,
                        client_id=ADMIN_BROWSER_CLIENT,
                        reason_code=None,
                        context=context,
                    )
                    await self._sessions.revoke(context.session_token)
        except Exception:
            if prepared is not None and self._sessions is not None:
                try:
                    await self._sessions.revoke(prepared)
                except Exception as error:
                    self._report_cleanup_failure("revoke_admin_login_session", error)
            raise
        if denied or prepared is None:
            raise OidcServiceError(
                "access_denied", "Active employee SSO admin role is required", status_code=403
            )
        return AuthorizationResult(
            redirect_uri, session_token=prepared, session_max_age=SSO_SESSION_TTL_SECONDS
        )

    async def provider_start(
        self,
        *,
        transaction_id: str,
        browser_binding: str,
        provider: OAuthProvider,
    ) -> str:
        await self._bound_transaction(transaction_id, browser_binding)
        config = self._resolve_provider_config(provider)
        provider_state = await self._provider_states.create(
            OidcProviderStateCreateInput(
                provider=provider,
                transaction_id=transaction_id,
                browser_binding=browser_binding,
            )
        )
        return authorization_url(config, provider_state)

    async def provider_callback(
        self,
        *,
        provider: OAuthProvider,
        code: str,
        state: str,
        browser_binding: str,
        context: OidcRequestContext,
    ) -> AuthorizationResult | SocialSignupRequired:
        provider_state = await self._provider_states.consume_for_provider(
            state, provider, browser_binding
        )
        if provider_state is None:
            raise OidcServiceError("invalid_request", "Invalid provider state")
        transaction = await self._bound_transaction(provider_state.transaction_id, browser_binding)
        if not code:
            raise OidcServiceError("invalid_request", "Authorization code is required")
        if self._oauth_client is None:
            raise OidcServiceError(
                "temporarily_unavailable", "OAuth provider is unavailable", status_code=503
            )
        try:
            profile = await self._oauth_client().fetch_profile(
                provider, self._resolve_provider_config(provider), code
            )
        except OAuthProviderInvalidResponseError:
            raise OidcServiceError("access_denied", "Provider profile is invalid") from None
        except OAuthProviderInfrastructureError:
            raise OidcServiceError(
                "temporarily_unavailable", "OAuth provider is unavailable", status_code=503
            ) from None

        async with self._database().connection() as connection:
            user_id = await self._identities.find_existing_social_user_id(
                connection,
                provider=profile.provider,
                provider_user_id=profile.provider_user_id,
            )
        if user_id is None and context.phone_link_token is not None:
            pending = await self._pending_phone_link(context.phone_link_token)
            if (
                pending is not None and pending.get("kind") == "email"
                and await self._phone_link_matches(context.phone_link_token, pending, transaction)
            ):
                name = {"kakao": "카카오", "naver": "네이버", "google": "Google"}[profile.provider]
                raise OidcServiceError(
                    "social_email_link_failed",
                    f"이 {name} 계정으로는 기존 계정에 로그인할 수 없습니다. "
                    "기존 로그인 방법을 사용해 주세요.",
                    status_code=409,
                )
        signup_enabled = (
            not transaction.admin_browser
            and transaction.client_id != ACCOUNT_BROWSER_CLIENT
            and (await self._client(transaction.client_id)).allow_social_signup
            and self._redis is not None
            and self._signup_mail is not None
        )
        needs_email = user_id is None
        if (
            signup_enabled
            and user_id is not None
            and not transaction.browser_signup
            and transaction.client_id != "fantra-oidc"
        ):
            async with self._database().connection() as connection:
                needs_email = (
                    await self._identities.can_verify_social_email(
                        connection, user_id=user_id, now=utc_now_ms(),
                        signup_role=await self._signup_role_for_client(transaction.client_id),
                    )
                    is not None
                )
        if signup_enabled and needs_email and self._redis is not None:
            ttl = (transaction.expires_at_epoch_ms - self._clock_ms()) // 1000
            if ttl <= 0 or not await self._redis().set_if_absent(
                self._signup_key(provider_state.transaction_id),
                json.dumps(asdict(profile)).encode(),
                ttl,
            ):
                raise OidcServiceError("invalid_request", "Invalid signup transaction")
            email = normalize_email(profile.email or "")
            valid_email = re.fullmatch(r"[^@\s<>,;]+@[^@\s<>,;]+\.[^@\s<>,;]+", email)
            # Wise SSO accepts the email returned by Naver for new enrollment.
            trusted_email = provider == "naver" or profile.signup_email_verified or (
                provider == "google" and profile.email_verified and email.endswith("@gmail.com")
            )
            if user_id is None and trusted_email and valid_email and len(email) <= 254:
                proof = await OidcSocialEmailProofStore(self._redis()).create(
                    signup_id=provider_state.transaction_id,
                    browser_binding=browser_binding,
                    email=email,
                    ttl_seconds=ttl,
                    provider_verified=True,
                )
                await self._guard_existing_email(
                    transaction_id=provider_state.transaction_id, transaction=transaction,
                    profile=profile, email=email, token=proof, context=context,
                )
                return SocialSignupRequired(email, proof)
            return SocialSignupRequired(email if valid_email and len(email) <= 254 else None)

        consumed = await self._transactions.consume(
            provider_state.transaction_id, browser_binding=browser_binding
        )
        if consumed is None or consumed != transaction:
            raise OidcServiceError("invalid_request", "Invalid login transaction")
        if user_id is None:
            await self._write_failure_audit(
                event_type="oidc_authorize",
                user_id=None,
                client_id=consumed.client_id,
                reason_code="OIDC_IDENTITY_NOT_LINKED",
                context=context,
                provider=provider,
            )
            raise OidcServiceError("access_denied", "Account is not eligible", status_code=403)
        return await self._complete_authorization(
            user_id,
            consumed,
            context,
            login_method="oauth",
            allow_phone_link=True,
            provider=provider,
        )

    @staticmethod
    def _signup_key(transaction_id: str) -> bytes:
        return b"wiseacct:oidc:social-signup:" + oidc_secret_digest(transaction_id).encode()

    async def _signup_profile(
        self, transaction_id: str, browser_binding: str, csrf_token: str
    ) -> tuple[OidcAuthorizationTransaction, OAuthProfile]:
        transaction = await self._bound_transaction(transaction_id, browser_binding)
        if (
            self._redis is None
            or transaction.admin_browser
            or not transaction.csrf_matches(csrf_token)
            or not (await self._client(transaction.client_id)).allow_social_signup
        ):
            raise OidcServiceError("invalid_request", "Invalid signup transaction")
        raw = await self._redis().get_raw(self._signup_key(transaction_id))
        if raw is None:
            raise OidcServiceError("invalid_request", "Signup request expired")
        return transaction, OAuthProfile(**json.loads(raw))

    async def send_social_signup_email(
        self, *, transaction_id: str, browser_binding: str, csrf_token: str, email: str,
        use_code: bool = False,
    ) -> str | None:
        transaction, _ = await self._signup_profile(transaction_id, browser_binding, csrf_token)
        email = normalize_email(email)
        if len(email) > 254 or re.fullmatch(r"[^@\s<>,;]+@[^@\s<>,;]+\.[^@\s<>,;]+", email) is None:
            raise OidcServiceError("invalid_request", "이메일 주소를 확인해 주세요.")
        if self._redis is None or self._signup_mail is None or self._signup_origin is None:
            raise OidcServiceError(
                "temporarily_unavailable", "Signup mail unavailable", status_code=503
            )
        ttl = (transaction.expires_at_epoch_ms - self._clock_ms()) // 1000
        if ttl <= 0:
            raise OidcServiceError("invalid_request", "Signup request expired")
        redis = self._redis()
        for key in (
            self._signup_key(transaction_id) + b":send",
            b"wiseacct:oidc:signup-mail:" + oidc_secret_digest(email).encode(),
        ):
            if await redis.increment_with_ttl(key, 600) > 3:
                raise OidcServiceError(
                    "invalid_request", "인증 메일 요청 횟수를 초과했습니다.", status_code=429
                )
        token = await OidcSocialEmailProofStore(redis).create(
            signup_id=transaction_id,
            browser_binding=browser_binding,
            email=email,
            ttl_seconds=ttl,
        )
        if use_code:
            return await EmailCodeStore(redis).send(
                self._signup_mail,
                scope=f"social-signup:{transaction_id}:{browser_binding}",
                email=email,
                proof=token,
                ttl=min(ttl, EMAIL_CODE_TTL_SECONDS),
            )
        query = urlencode({"transaction": transaction_id, "token": token})
        await self._signup_mail.send_email_verification(
            to=email, verification_url=f"{self._signup_origin}/oauth2/social-signup/confirm?{query}"
        )
        return None

    async def redeem_social_signup_email(
        self, *, transaction_id: str, browser_binding: str, csrf_token: str,
        challenge: str, code: str,
    ) -> str | None:
        await self._signup_profile(transaction_id, browser_binding, csrf_token)
        if self._redis is None:
            raise OidcServiceError("temporarily_unavailable", "Signup unavailable", status_code=503)
        return await EmailCodeStore(self._redis()).redeem(
            scope=f"social-signup:{transaction_id}:{browser_binding}",
            challenge=challenge,
            code=code,
        )

    async def social_signup_phone(
        self,
        *,
        transaction_id: str,
        browser_binding: str,
        csrf_token: str,
        token: str,
        context: OidcRequestContext,
        request_id: str | None = None,
        number: str | None = None,
    ) -> PhoneView:
        transaction, profile = await self._signup_profile(
            transaction_id, browser_binding, csrf_token
        )
        phone = self._phone_verification
        if not self._signup_phone_required or self._redis is None or phone is None:
            raise OidcServiceError("invalid_request", "가입 문자 인증을 사용할 수 없습니다.")
        redis = self._redis()
        email = await OidcSocialEmailProofStore(redis).peek(
            token, signup_id=transaction_id, browser_binding=browser_binding
        )
        if email is None:
            raise OidcServiceError("invalid_request", "이메일 인증 요청이 만료되었습니다.")
        async with self._database().connection() as connection:
            already_linked = await self._identities.has_other_social_identity_for_email(
                connection, email=email, provider=profile.provider,
                provider_user_id=profile.provider_user_id,
            )
        if already_linked:
            raise self._social_provider_already_linked(profile.provider)
        await self._guard_existing_email(
            transaction_id=transaction_id, transaction=transaction, profile=profile,
            email=email, token=token, context=context,
        )
        key = f"signup:{transaction_id}"
        if request_id is not None:
            await redis.consume(self._phone_link_offer_key(transaction_id))
            await phone.issue(
                redis, key, token, context.ip_address or "unknown", request_id, number
            )
        return await phone.pending_view(redis, key, token)

    @staticmethod
    def _social_provider_already_linked(provider: str) -> OidcServiceError:
        name = {"kakao": "카카오", "naver": "네이버", "google": "Google"}[provider]
        return OidcServiceError(
            "social_provider_already_linked",
            f"이 계정에는 이미 다른 {name} 계정이 연결돼 있습니다. "
            "기존 로그인 방법으로 로그인해 주세요.",
            status_code=409,
        )

    async def _guard_existing_email(
        self,
        *,
        transaction_id: str,
        transaction: OidcAuthorizationTransaction,
        profile: OAuthProfile,
        email: str,
        token: str,
        context: OidcRequestContext,
    ) -> None:
        """Stop signup on an existing account's email; offer sign-in-then-link instead."""

        async with self._database().engine.begin() as connection:
            found = await self._identities.email_owner_for_social_signup(
                connection,
                email=email,
                profile=OAuthProfileRecord(
                    profile.provider, profile.provider_user_id, profile.email,
                    False, profile.name, profile.profile_url,
                ),
                now=utc_now_ms(),
                signup_role=await self._signup_role_for_client(transaction.client_id),
            )
        if found is None:
            return
        owner_id, linkable = found
        masked = mask_email(email)
        redis_provider = self._redis
        offer_link = linkable and self._account_social_link_enabled and redis_provider is not None
        if offer_link and redis_provider is not None:
            offer: _PendingPhoneLink = {
                "kind": "email",
                "owner_id": owner_id,
                "number_tag": "",
                "email": email,
                "target": masked,
                "client_id": transaction.client_id,
                "binding": (
                    None
                    if transaction.browser_signup and transaction.code_challenge is None
                    else transaction.browser_binding_hash
                ),
                "profile": cast(_PhoneLinkProfile, asdict(profile)),
                "email_proof_digest": oidc_secret_digest(token),
            }
            ttl = min(
                PHONE_LINK_TTL_SECONDS,
                (transaction.expires_at_epoch_ms - self._clock_ms()) // 1000,
            )
            key = self._phone_link_offer_key(transaction_id)
            redis = redis_provider()
            await redis.consume(key)
            offer_link = ttl > 0 and await redis.set_if_absent(
                key, json.dumps(offer).encode(), ttl
            )
        await self._write_failure_audit(
            event_type="social_email_registered",
            user_id=owner_id,
            client_id=transaction.client_id,
            reason_code="email_link_offered" if offer_link else "email_registered",
            context=context,
            provider=profile.provider,
        )
        error = SocialEmailDuplicate(masked, offer_link=offer_link)
        error.proof_token = token
        raise error

    @staticmethod
    def _phone_link_offer_key(transaction_id: str) -> bytes:
        return b"wiseacct:oidc:phone-link-offer:" + oidc_secret_digest(transaction_id).encode()

    @staticmethod
    def _phone_link_key(token: str) -> bytes:
        return b"wiseacct:oidc:phone-link:" + oidc_secret_digest(token).encode()

    async def _pending_phone_link(self, token: str | None) -> _PendingPhoneLink | None:
        if (
            token is None or self._redis is None
            or re.fullmatch(r"[A-Za-z0-9_-]{43}", token) is None
        ):
            return None
        raw = await self._redis().get_raw(self._phone_link_key(token))
        return cast(_PendingPhoneLink, json.loads(raw)) if raw is not None else None

    async def _phone_link_matches(
        self, token: str, pending: _PendingPhoneLink, transaction: OidcAuthorizationTransaction,
    ) -> bool:
        if pending["client_id"] != transaction.client_id:
            return False
        if pending["binding"] in (None, transaction.browser_binding_hash):
            return True
        return self._redis is not None and await self._redis().get_raw(
            self._phone_link_key(token) + b":retry"
        ) == b"1"

    async def phone_link_for_login(
        self, transaction_id: str, browser_binding: str, cookie: str
    ) -> str | None:
        """Return the masked target account ("" if unknown) when a link waits for login."""

        try:
            transaction = await self._bound_transaction(transaction_id, browser_binding)
            pending = await self._pending_phone_link(cookie)
        except OidcServiceError:
            return None
        if pending is None or not await self._phone_link_matches(cookie, pending, transaction):
            return None
        return (pending.get("target") or "") if pending.get("kind") == "email" else ""

    @staticmethod
    def _account_link_notice_key(user_id: str) -> bytes:
        return b"wiseacct:oidc:account-link-notice:" + oidc_secret_digest(user_id).encode()

    async def _remember_link_failure(self, user_id: str, reason: str) -> None:
        if self._redis is None:
            return
        try:
            # The first unread notice wins; the account page consumes it.
            await self._redis().set_if_absent(
                self._account_link_notice_key(user_id), reason.encode(),
                ACCOUNT_LINK_NOTICE_TTL_SECONDS,
            )
        except Exception as error:
            self._report_cleanup_failure("account_link_notice", error)

    async def cancel_email_link(self, token: str | None) -> None:
        pending = await self._pending_phone_link(token)
        if token is None or pending is None or self._redis is None:
            return
        if pending.get("kind") == "email":
            await self._redis().consume(self._phone_link_key(token))

    async def start_phone_link(
        self, *, transaction_id: str, browser_binding: str, csrf_token: str, token: str,
        context: OidcRequestContext,
    ) -> PhoneLinkStart:
        transaction, _ = await self._signup_profile(transaction_id, browser_binding, csrf_token)
        if self._redis is None:
            raise OidcServiceError(
                "temporarily_unavailable", "계정 연결을 이용할 수 없습니다.", status_code=503
            )
        redis = self._redis()
        proofs = OidcSocialEmailProofStore(redis)
        binding = {"signup_id": transaction_id, "browser_binding": browser_binding}
        email = await proofs.peek(token, signup_id=transaction_id, browser_binding=browser_binding)
        if email is None:
            raise OidcServiceError("invalid_request", "이메일 인증 요청이 만료되었습니다.")
        offer_key = self._phone_link_offer_key(transaction_id)
        offer = await redis.get_raw(offer_key)
        if (
            offer is None
            or (
                json.loads(offer).get("kind") == "email"
                and not self._account_social_link_enabled
            )
            or json.loads(offer)["email_proof_digest"] != oidc_secret_digest(token)
            or await redis.consume_if_exact(offer_key, offer) is None
            or await proofs.consume(token, **binding) is None
        ):
            raise OidcServiceError("invalid_request", "연결 요청을 다시 시작해 주세요.")

        return await self._start_pending_social_link(transaction_id, transaction, offer, context)

    async def _start_pending_social_link(
        self, transaction_id: str, transaction: OidcAuthorizationTransaction,
        offer: bytes, context: OidcRequestContext,
    ) -> PhoneLinkStart:
        if self._redis is None:
            raise OidcServiceError(
                "temporarily_unavailable", "계정 연결을 이용할 수 없습니다.", status_code=503
            )
        redis = self._redis()
        ttl = min(
            PHONE_LINK_TTL_SECONDS,
            (transaction.expires_at_epoch_ms - self._clock_ms()) // 1000,
        )
        cookie = secrets.token_urlsafe(32)
        if ttl <= 0 or not await redis.set_if_absent(self._phone_link_key(cookie), offer, ttl):
            raise OidcServiceError("invalid_request", "연결 요청을 다시 시작해 주세요.")
        await redis.consume(self._signup_key(transaction_id))
        if context.phone_link_token is not None:
            await redis.consume(self._phone_link_key(context.phone_link_token))
        browser_origin = LAB_CUSTOMER_ORIGINS.get(self._signup_origin or "", FANTRA_HOME)
        destination = (
            browser_origin.rstrip("/") + "/login"
            if transaction.browser_signup and transaction.code_challenge is None
            else _url_with_query("/oauth2/login", transaction=transaction_id)
        )
        return PhoneLinkStart(destination, cookie)

    async def _finish_phone_link(
        self,
        connection: AsyncConnection,
        user_id: str,
        transaction: OidcAuthorizationTransaction,
        context: OidcRequestContext,
    ) -> bool:
        token = context.phone_link_token
        pending = await self._pending_phone_link(token)
        if (
            token is None or pending is None or self._redis is None
            or not await self._phone_link_matches(token, pending, transaction)
        ):
            return False
        profile = OAuthProfile(**pending["profile"])
        kind = pending.get("kind", "phone")
        prefix = "email_link" if kind == "email" else "phone_link"
        failure: str | None = None
        try:
            async with connection.begin_nested():
                if pending["owner_id"] != user_id:
                    failure = "wrong_account"
                elif kind == "email" and not self._account_social_link_enabled:
                    failure = "disabled"
                elif kind == "email" and (
                    await self._identities.email_owner_for_social_signup(
                        connection, email=pending["email"],
                        profile=OAuthProfileRecord(
                            profile.provider, profile.provider_user_id, profile.email,
                            False, profile.name, profile.profile_url,
                        ),
                        now=utc_now_ms(),
                        signup_role=await self._signup_role_for_client(transaction.client_id),
                        allow_existing_provider=True,
                    )
                    != (user_id, True)
                ):
                    failure = "email_changed"
                elif kind == "phone" and await connection.scalar(
                    select(CustomerPhone.c.numberTag).where(CustomerPhone.c.userId == user_id)
                ) != pending["number_tag"]:
                    failure = "number_changed"
                else:
                    status = await self._identities.link_social_provider_status(
                        connection, user_id=user_id,
                        profile=OAuthProfileRecord(
                            profile.provider, profile.provider_user_id, profile.email,
                            False, profile.name, profile.profile_url,
                        ),
                        now=utc_now_ms(),
                    )
                    if status not in ("linked", "already_linked"):
                        failure = status
                await self._create_audit(
                    connection, event_type="oidc_social_link",
                    outcome="failure" if failure else "success", user_id=user_id,
                    client_id=transaction.client_id,
                    reason_code=(
                        f"{prefix}_{failure}" if failure
                        else "email_duplicate" if kind == "email" else "phone_duplicate"
                    ),
                    context=context, provider=profile.provider,
                )
        except IntegrityError:
            failure = "other_account"
            async with connection.begin_nested():
                await self._create_audit(
                    connection, event_type="oidc_social_link",
                    outcome="failure", user_id=user_id, client_id=transaction.client_id,
                    reason_code=f"{prefix}_other_account",
                    context=context, provider=profile.provider,
                )
        if failure is not None:
            if kind == "email":
                raise SocialEmailLinkFailed(failure, profile.provider)
            await self._remember_link_failure(user_id, failure)
        return True

    async def confirm_social_signup(
        self,
        *,
        transaction_id: str,
        browser_binding: str,
        csrf_token: str,
        token: str,
        context: OidcRequestContext,
        phone_code: str | None = None,
    ) -> AuthorizationResult | PhoneView:
        transaction, profile = await self._signup_profile(
            transaction_id, browser_binding, csrf_token
        )
        if self._redis is None:
            raise OidcServiceError("temporarily_unavailable", "Signup unavailable", status_code=503)
        phone = self._phone_verification
        verified_number = None
        if self._signup_phone_required:
            view = await self.social_signup_phone(
                transaction_id=transaction_id,
                browser_binding=browser_binding,
                csrf_token=csrf_token,
                token=token,
                context=context,
            )
            if phone_code is None:
                return view
            if phone is None:
                raise RuntimeError("Signup phone verification is unavailable")
            verified_number = await phone.consume_verified(
                self._redis(), f"signup:{transaction_id}", token, phone_code
            )
        proofs = OidcSocialEmailProofStore(self._redis())
        proof_binding = {"signup_id": transaction_id, "browser_binding": browser_binding}
        email = await proofs.peek(token, signup_id=transaction_id, browser_binding=browser_binding)
        if email is None:
            raise OidcServiceError(
                "invalid_request", "인증 요청이 만료되었거나 이미 처리되었습니다."
            )
        if not self._signup_phone_required:
            await self._guard_existing_email(
                transaction_id=transaction_id, transaction=transaction, profile=profile,
                email=email, token=token, context=context,
            )
        mailbox_proof = await proofs.peek(
            token, signup_id=transaction_id, browser_binding=browser_binding, mailbox_required=True
        )
        try:
            async with self._database().engine.begin() as connection:
                enrollment = await self._identities.enroll_verified_social_user(
                    connection,
                    profile=OAuthProfileRecord(
                        profile.provider,
                        profile.provider_user_id,
                        profile.email,
                        False,
                        profile.name,
                        profile.profile_url,
                    ),
                    email=email,
                    now=utc_now_ms(),
                    signup_role=await self._signup_role_for_client(transaction.client_id),
                    require_new_user=mailbox_proof is None,
                )
                if enrollment and enrollment[1] and verified_number is not None and phone:
                    await phone.save_verified(connection, enrollment[0], verified_number)
                elif enrollment and verified_number is not None and phone:
                    owner = await phone.find_customer_owner(
                        connection, verified_number, exclude_user_id=enrollment[0]
                    )
                    if owner is not None:
                        raise PhoneAlreadyRegistered(owner)
                # A duplicate rolls back enrollment and leaves these proofs usable for a new SMS.
                if (
                    await proofs.consume(token, **proof_binding) != email
                    or await self._transactions.consume(
                        transaction_id, browser_binding=browser_binding
                    ) != transaction
                ):
                    raise OidcServiceError(
                        "invalid_request", "인증 요청이 만료되었거나 이미 처리되었습니다."
                    )
        except PhoneAlreadyRegistered as duplicate:
            if duplicate.owner_user_id is not None and verified_number is not None and phone:
                offer = {
                    "kind": "phone",
                    "owner_id": duplicate.owner_user_id,
                    "number_tag": phone.lookup_tag(verified_number),
                    "client_id": transaction.client_id,
                    "binding": (
                        None if transaction.browser_signup else transaction.browser_binding_hash
                    ),
                    "profile": asdict(profile),
                    "email_proof_digest": oidc_secret_digest(token),
                }
                ttl = min(
                    PHONE_LINK_TTL_SECONDS,
                    (transaction.expires_at_epoch_ms - self._clock_ms()) // 1000,
                )
                if ttl > 0 and await self._redis().set_if_absent(
                    self._phone_link_offer_key(transaction_id), json.dumps(offer).encode(), ttl
                ):
                    try:
                        async with self._database().engine.begin() as connection:
                            await self._create_audit(
                                connection, event_type="phone_duplicate_blocked",
                                outcome="link_pending", user_id=duplicate.owner_user_id,
                                client_id=transaction.client_id, reason_code="phone_duplicate",
                                context=context, provider=profile.provider,
                            )
                    except Exception as error:
                        self._report_cleanup_failure("audit_phone_link_offer", error)
                    raise PhoneSignupDuplicate(duplicate) from None
            raise
        except SocialProviderAlreadyLinked:
            raise self._social_provider_already_linked(profile.provider) from None
        except SocialEmailAlreadyRegistered:
            raise SocialEmailDuplicate(mask_email(email), offer_link=False) from None
        except (IntegrityError, SocialSignupConflict):
            raise OidcServiceError("invalid_request", "가입 요청을 다시 시작해 주세요.") from None
        if enrollment is None:
            raise OidcServiceError(
                "access_denied", "기존 로그인 방법으로 먼저 로그인해 주세요.", status_code=403
            )
        user_id, created = enrollment
        if created and self._signup_phone_required and self._sessions is not None:
            ttl = (transaction.expires_at_epoch_ms - self._clock_ms()) // 1000
            if ttl > 0:
                now = self._clock_ms() // 1000
                async with self._database().engine.begin() as connection:
                    user = await self._identities.lock_user(connection, user_id=user_id)
                    identity, _ = self._eligible_identity(user, await self._client(transaction.client_id))
                    if user is None or identity is None:
                        raise OidcServiceError("access_denied", "가입 계정을 확인할 수 없습니다.")
                    session_token = await self._sessions.create(user.id, user.session_version, now)
                pending = json.dumps([asdict(transaction), profile.provider]).encode()
                if not await self._redis().set_if_absent(
                    self._account_welcome_key(session_token), pending, ttl
                ):
                    await self._sessions.revoke(session_token)
                    raise OidcServiceError(
                        "temporarily_unavailable", "가입을 계속할 수 없습니다.", status_code=503
                    )
                return AuthorizationResult(
                    "/oauth2/account", session_token, SSO_SESSION_TTL_SECONDS
                )
        result = await self._complete_authorization(
            user_id, transaction, context, login_method="oauth", provider=profile.provider
        )
        if not self._signup_phone_required and result.session_token is not None:
            await self._allow_lab_signup_service_return(transaction, result, result.session_token)
        return result

    async def provider_error(
        self,
        *,
        provider: OAuthProvider,
        state: str,
        browser_binding: str,
        context: OidcRequestContext,
    ) -> NoReturn:
        provider_state = await self._provider_states.consume_for_provider(
            state, provider, browser_binding
        )
        if provider_state is None:
            raise OidcServiceError("invalid_request", "Invalid provider state")
        transaction = await self._transactions.consume(
            provider_state.transaction_id, browser_binding=browser_binding
        )
        if transaction is None:
            raise OidcServiceError("invalid_request", "Invalid login transaction")
        await self._write_failure_audit(
            event_type="oidc_authorize",
            user_id=None,
            client_id=transaction.client_id,
            reason_code="OIDC_PROVIDER_DENIED",
            context=context,
            provider=provider,
        )
        raise OidcServiceError("access_denied", "Provider authorization was denied")

    async def exchange_code(
        self, input: TokenExchangeInput, context: OidcRequestContext
    ) -> TokenResponse:
        if input.grant_type != "authorization_code":
            raise OidcServiceError("unsupported_grant_type", "Unsupported grant type")
        await self._enforce_client_rate_limit(input.client_id)
        client = await self._resolved_client_or_none(input.client_id)
        expected_hash = DUMMY_PASSWORD_HASH if client is None else client.client_secret_hash
        authenticated = await self._passwords.verify_password(expected_hash, input.client_secret)
        if client is None or not authenticated:
            raise OidcServiceError(
                "invalid_client",
                "Client authentication failed",
                status_code=401,
                www_authenticate=True,
            )

        stored = await self._codes.consume_for_client(input.code, client.client_id)
        if stored is None:
            raise OidcServiceError("invalid_grant", "Invalid authorization code")
        if stored.redirect_uri != input.redirect_uri:
            await self._audit_token_failure(stored.user_id, client.client_id, context)
            raise OidcServiceError("invalid_grant", "Invalid authorization code")
        if stored.code_challenge is not None:
            if input.code_verifier is None or not verify_pkce(
                input.code_verifier, stored.code_challenge
            ):
                await self._audit_token_failure(stored.user_id, client.client_id, context)
                raise OidcServiceError("invalid_grant", "Invalid authorization code")
        elif client.require_pkce:
            await self._audit_token_failure(stored.user_id, client.client_id, context)
            raise OidcServiceError("invalid_grant", "Invalid authorization code")
        elif not verify_pkce(input.code_verifier, None):
            await self._audit_token_failure(stored.user_id, client.client_id, context)
            raise OidcServiceError("invalid_grant", "Invalid authorization code")

        prepared_access_token: str | None = None
        denial: str | None = None
        response: TokenResponse | None = None
        try:
            async with self._database().engine.begin() as connection:
                user = await self._identities.lock_user(connection, user_id=stored.user_id)
                identity, denial = self._eligible_identity(user, client)
                if (
                    user is not None
                    and stored.session_version is not None
                    and user.session_version != stored.session_version
                ):
                    identity, denial = None, "OIDC_SESSION_REVOKED"
                if identity is None:
                    await self._create_audit(
                        connection,
                        event_type="oidc_token",
                        outcome="failure",
                        user_id=stored.user_id,
                        client_id=client.client_id,
                        reason_code=denial,
                        context=context,
                    )
                else:
                    prepared_access_token = await self._access_tokens.create(
                        OidcAccessTokenCreateInput(
                            client_id=client.client_id,
                            user_id=identity.user_id,
                            scopes=stored.scopes,
                            session_version=user.session_version if user is not None else None,
                        )
                    )
                    groups = project_groups(identity, client)
                    id_token = self._id_tokens.issue(
                        OidcIdTokenIdentity(
                            user_id=identity.user_id,
                            email=identity.email if identity.email_verified else None,
                            email_verified=identity.email_verified,
                            name=identity.name,
                            groups=groups,
                            account_type=identity.account_type,
                            account_expires_at=identity.account_expires_at,
                        ),
                        client_id=client.client_id,
                        nonce=stored.nonce,
                        **({"auth_time": stored.auth_time} if stored.auth_time is not None else {}),
                    )
                    await self._create_audit(
                        connection,
                        event_type="oidc_token",
                        outcome="success",
                        user_id=identity.user_id,
                        client_id=client.client_id,
                        reason_code=None,
                        context=context,
                    )
                    response = TokenResponse(
                        access_token=prepared_access_token,
                        expires_in=self._access_token_ttl_seconds,
                        id_token=id_token,
                    )
        except Exception:
            if prepared_access_token is not None:
                await self._best_effort_revoke_access(prepared_access_token)
            raise
        if response is None:
            raise OidcServiceError("invalid_grant", "Invalid authorization code")
        return response

    async def userinfo(self, access_token: str) -> UserInfo:
        stored = await self._access_tokens.get(access_token)
        if stored is None:
            raise OidcServiceError(
                "invalid_token", "Invalid access token", status_code=401, www_authenticate=True
            )
        client = await self._resolved_client_or_none(stored.client_id)
        if client is None:
            await self._best_effort_revoke_access(access_token)
            raise OidcServiceError(
                "invalid_token", "Invalid access token", status_code=401, www_authenticate=True
            )
        async with self._database().engine.begin() as connection:
            user = await self._identities.lock_user(connection, user_id=stored.user_id)
            identity, _ = self._eligible_identity(user, client)
            if (
                user is not None
                and stored.session_version is not None
                and user.session_version != stored.session_version
            ):
                identity = None
            if identity is None:
                await self._best_effort_revoke_access(access_token)
                raise OidcServiceError(
                    "invalid_token",
                    "Invalid access token",
                    status_code=401,
                    www_authenticate=True,
                )
            phone_verified = None
            if (
                self._phone_verification is not None
                and client.allow_social_signup
                and identity.account_type == "customer"
            ):
                phone_verified = (await connection.scalar(
                    select(CustomerPhone.c.verifiedAt).where(
                        CustomerPhone.c.userId == identity.user_id
                    )
                )) is not None
            return UserInfo(
                sub=identity.user_id,
                email=identity.email if identity.email_verified else None,
                email_verified=identity.email_verified,
                name=identity.name,
                groups=project_groups(identity, client),
                account_type=identity.account_type,
                account_expires_at=identity.account_expires_at,
                phone_verified=phone_verified,
            )

    async def _complete_authorization(
        self,
        user_id: str,
        transaction: OidcAuthorizationTransaction,
        context: OidcRequestContext,
        *,
        login_method: str,
        reset_password_login: bool = False,
        provider: str | None = None,
        existing_session: SsoSession | None = None,
        verified_password_hash: str | None = None,
        show_phone_notice: bool = True,
        allow_phone_link: bool = False,
    ) -> AuthorizationResult:
        account_login = transaction.client_id == ACCOUNT_BROWSER_CLIENT
        client = None if account_login else await self._client(transaction.client_id)
        prepared_code: str | None = None
        prepared_session: str | None = None
        browser_redirect: str | None = None
        clear_phone_link = False
        link_token = context.phone_link_token
        link_redis = self._redis() if allow_phone_link and link_token and self._redis else None
        link_key = self._phone_link_key(link_token) if link_redis and link_token else None
        link_claim: bytes | None = None
        auth_time = (
            existing_session.auth_time if existing_session is not None else self._clock_ms() // 1000
        )
        denial: str | None = None
        try:
            async with self._database().engine.begin() as connection:
                user = await self._identities.lock_user(connection, user_id=user_id)
                if existing_session is not None and (
                    user is None
                    or user.status is not PersistenceUserStatus.ACTIVE
                    or user.session_version != existing_session.version
                ):
                    raise OidcServiceError("login_required", "Interactive login is required")
                if (
                    verified_password_hash is not None
                    and user is not None
                    and user.email is not None
                ):
                    current = await self._password_store.find_credential_by_email(
                        connection, email=user.email
                    )
                    if (
                        current is None
                        or current.user_id != user.id
                        or not hmac.compare_digest(current.password_hash, verified_password_hash)
                    ):
                        raise OidcServiceError(
                            "login_required", "Credentials changed; authenticate again"
                        )
                if client is None:
                    denial = self._login_denial(user)
                    if (
                        denial is None
                        and login_method == "oauth"
                        and self._admin_reader_eligible(user)
                    ):
                        raise OidcServiceError(
                            "access_denied", "관리자 계정은 이메일과 비밀번호로 로그인해 주세요.",
                            status_code=403,
                        )
                else:
                    _, denial = self._eligible_identity(
                        user,
                        client,
                        allow_unverified_email=(
                            transaction.browser_signup
                            and login_method == "oauth"
                            and provider is not None
                            and user is not None
                            and user.user_type == "CUSTOMER"
                        ),
                    )
                if denial is not None:
                    await self._create_audit(
                        connection,
                        event_type="oidc_authorize",
                        outcome="failure",
                        user_id=user_id,
                        client_id=transaction.client_id,
                        reason_code=denial,
                        context=context,
                        provider=provider,
                    )
                else:
                    if reset_password_login:
                        await self._password_store.mark_login_success(
                            connection, user_id=user_id, updated_at=utc_now_ms()
                        )
                    if self._sessions is not None and existing_session is None:
                        if user is None:
                            raise RuntimeError("Missing authenticated user")
                        prepared_session = await self._sessions.create(
                            user.id, user.session_version, auth_time
                        )
                    if (
                        allow_phone_link
                        and existing_session is None
                        and client is not None
                        and client.allow_social_signup
                        and user is not None
                        and user.user_type == "CUSTOMER"
                        and link_redis is not None
                        and link_key is not None
                    ):
                        try:
                            claim = secrets.token_urlsafe(32).encode()
                            if await link_redis.set_if_absent(
                                link_key + b":claim", claim, PHONE_LINK_TTL_SECONDS
                            ):
                                link_claim = claim
                                clear_phone_link = await self._finish_phone_link(
                                    connection, user_id, transaction, context
                                )
                        except OidcServiceError:
                            raise
                        except Exception as error:
                            self._report_cleanup_failure("finish_phone_link", error)
                            clear_phone_link = False
                    notice_token = context.session_token if existing_session else prepared_session
                    if (
                        show_phone_notice
                        and notice_token is not None
                        and self._signup_phone_required
                        and client is not None
                        and client.allow_social_signup
                        and user is not None
                        and user.user_type == "CUSTOMER"
                        and self._clock_ms() // 1000 - auth_time < 300
                        and self._redis is not None
                    ):
                        ttl = (transaction.expires_at_epoch_ms - self._clock_ms()) // 1000
                        if ttl > 0 and await connection.scalar(
                            select(CustomerPhone.c.verifiedAt).where(
                                CustomerPhone.c.userId == user_id
                            )
                        ) is None:
                            saved = await self._redis().set_if_absent(
                                self._account_phone_notice_key(notice_token),
                                json.dumps([asdict(transaction), login_method, provider]).encode(),
                                min(ttl, 300),
                            )
                            if saved:
                                if prepared_session is not None and self._sessions is not None:
                                    await self._sessions.revoke(context.session_token)
                                return AuthorizationResult(
                                    "/oauth2/account#phone-notice",
                                    prepared_session,
                                    SSO_SESSION_TTL_SECONDS if prepared_session is not None else 0,
                                    clear_phone_link=clear_phone_link,
                                )
                    if client is not None and not transaction.browser_signup:
                        prepared_code = await self._codes.create(
                            OidcAuthorizationCodeCreateInput(
                                client_id=transaction.client_id,
                                redirect_uri=transaction.redirect_uri,
                                user_id=user_id,
                                scopes=transaction.scopes,
                                nonce=transaction.nonce,
                                code_challenge=transaction.code_challenge,
                                code_challenge_method=transaction.code_challenge_method,
                                auth_time=auth_time,
                                session_version=user.session_version if user is not None else None,
                            )
                        )
                    await self._create_audit(
                        connection,
                        event_type="oidc_authorize",
                        outcome="success",
                        user_id=user_id,
                        client_id=transaction.client_id,
                        reason_code=None,
                        context=context,
                        provider=provider,
                        details={"loginMethod": login_method},
                    )
                    if transaction.browser_signup:
                        browser_redirect = transaction.redirect_uri
                        lab_home = LAB_CUSTOMER_ORIGINS.get(self._signup_origin or "")
                        if lab_home and transaction.client_id == "lab-customer":
                            # The dummy service must start OIDC to create its own session.
                            browser_redirect = lab_home + "/login"
                        if transaction.code_challenge is not None:
                            if self._redis is None or transaction.redirect_uri != FANTRA_CALLBACK:
                                raise RuntimeError("Invalid FANTRA signup handoff")
                            handoff = await AuthHandoffStore(self._redis()).create(
                                AuthHandoffCreateInput(
                                    client_id="temis",
                                    audience="temis",
                                    redirect_uri=FANTRA_CALLBACK,
                                    user_id=user_id,
                                    login_method="oauth",
                                    code_challenge=transaction.code_challenge,
                                    code_challenge_method="S256",
                                    state=transaction.state,
                                )
                            )
                            browser_redirect = _url_with_query(
                                FANTRA_CALLBACK, code=handoff,
                                **({"state": transaction.state} if transaction.state else {}),
                            )
                    if prepared_session is not None and self._sessions is not None:
                        await self._sessions.revoke(context.session_token)
        except BaseException as error:
            if isinstance(error, SocialEmailLinkFailed):
                await self._write_failure_audit(
                    event_type="oidc_social_link", user_id=user_id,
                    client_id=transaction.client_id, reason_code=f"email_link_{error.reason}",
                    context=context, provider=error.provider,
                )
            if clear_phone_link and link_redis is not None and link_key is not None:
                try:
                    await link_redis.set_if_absent(
                        link_key + b":retry", b"1", PHONE_LINK_TTL_SECONDS
                    )
                except Exception as error:
                    self._report_cleanup_failure("keep_phone_link_retry", error)
            clear_phone_link = False
            if prepared_code is not None:
                await self._best_effort_consume_code(prepared_code, transaction.client_id)
            if prepared_session is not None and self._sessions is not None:
                try:
                    await self._sessions.revoke(prepared_session)
                except Exception as error:
                    self._report_cleanup_failure("revoke_sso_session", error)
            raise
        finally:
            if link_claim is not None and link_redis is not None and link_key is not None:
                try:
                    if clear_phone_link:
                        await link_redis.consume(link_key)
                    await link_redis.consume_if_exact(link_key + b":claim", link_claim)
                except Exception as error:
                    self._report_cleanup_failure("finish_phone_link_cleanup", error)
        if browser_redirect is not None:
            return AuthorizationResult(
                browser_redirect, session_token=prepared_session,
                session_max_age=SSO_SESSION_TTL_SECONDS if prepared_session is not None else 0,
                clear_phone_link=clear_phone_link,
            )
        if account_login and prepared_session is not None:
            return AuthorizationResult(
                ACCOUNT_BROWSER_DESTINATION,
                session_token=prepared_session,
                session_max_age=SSO_SESSION_TTL_SECONDS,
            )
        if prepared_code is None:
            raise OidcServiceError("access_denied", "Account is not eligible", status_code=403)
        return AuthorizationResult(
            _url_with_query(
                transaction.redirect_uri,
                code=prepared_code,
                **({"state": transaction.state} if transaction.state is not None else {}),
            ),
            session_token=prepared_session,
            session_max_age=SSO_SESSION_TTL_SECONDS if prepared_session is not None else 0,
            clear_phone_link=clear_phone_link,
        )

    async def _account_session(
        self, token: str | None, csrf: str | None = None, *, mutation: bool = False
    ) -> SsoSession:
        session = await self._sessions.get(token) if self._sessions is not None else None
        if session is None:
            raise OidcServiceError(
                "login_required", "서비스에서 먼저 로그인해 주세요.", status_code=401
            )
        if mutation and (csrf is None or not hmac.compare_digest(session.csrf, csrf)):
            raise OidcServiceError("invalid_request", "요청을 확인할 수 없습니다.")
        if mutation and self._clock_ms() // 1000 - session.auth_time > 300:
            raise OidcServiceError(
                "login_required", "기존 로그인 방법으로 다시 인증해 주세요.", status_code=401
            )
        return session

    async def _account_user(
        self, connection: AsyncConnection, session: SsoSession, *, phone_notice: bool = False
    ) -> OidcUserRecord:
        user = await self._identities.lock_user(connection, user_id=session.user_id)
        if (
            user is None
            or user.status != PersistenceUserStatus.ACTIVE
            or (
                (not user.email_verified or not user.email)
                and not (phone_notice and user.user_type == "CUSTOMER")
            )
            or user.session_version != session.version
            or is_expired(user.account_expires_at, utc_now_ms())
        ):
            raise OidcServiceError("login_required", "계정 세션이 만료되었습니다.", status_code=401)
        return user

    @property
    def phone_verification_enabled(self) -> bool:
        return self._phone_verification is not None

    async def account_phone(
        self,
        token: str | None,
        *,
        csrf: str | None = None,
        action: str | None = None,
        value: str = "",
        request_id: str = "",
        address: str = "",
    ) -> tuple[str, PhoneView]:
        phone = self._phone_verification
        if phone is None or self._redis is None:
            raise OidcServiceError(
                "invalid_request", "휴대전화 인증을 사용할 수 없습니다.", status_code=404
            )
        if token is None:
            raise OidcServiceError(
                "login_required", "서비스에서 먼저 로그인해 주세요.", status_code=401
            )
        session = await self._account_session(token, csrf, mutation=action is not None)
        phone_notice = await self._has_account_phone_notice(token)
        async with self._database().engine.begin() as connection:
            user = await self._account_user(connection, session, phone_notice=phone_notice)
            if user.user_type != "CUSTOMER" and not self._admin_eligible(user):
                raise OidcServiceError(
                    "access_denied",
                    "고객 또는 관리자 계정에서 사용할 수 있습니다.",
                    status_code=403,
                )
            redis = self._redis()
            if action in {"send", "resend"}:
                await phone.issue(
                    redis, user.id, token, address, request_id, value if action == "send" else None
                )
            elif action == "verify":
                await phone.verify(connection, redis, user.id, token, value)
            elif action == "remove":
                if user.user_type == "CUSTOMER":
                    raise OidcServiceError(
                        "access_denied",
                        "등록 번호는 삭제할 수 없습니다. 새 번호를 인증해 변경해 주세요.",
                        status_code=403,
                    )
                await phone.remove(connection, redis, user.id)
            view = (
                await phone.view(connection, redis, user.id, token)
                if action is None else PhoneView()
            )
            return session.csrf, view

    @staticmethod
    def _account_welcome_key(token: str) -> bytes:
        return b"wiseacct:oidc:signup-welcome:" + oidc_secret_digest(token).encode()

    @staticmethod
    def _account_phone_notice_key(token: str) -> bytes:
        return b"wiseacct:oidc:phone-notice:" + oidc_secret_digest(token).encode()

    async def _has_account_welcome(self, token: str | None) -> bool:
        return (
            token is not None
            and self._redis is not None
            and await self._redis().get_raw(self._account_welcome_key(token)) is not None
        )

    async def _has_account_phone_notice(self, token: str | None) -> bool:
        return (
            token is not None
            and self._redis is not None
            and await self._redis().get_raw(self._account_phone_notice_key(token)) is not None
        )

    async def account_social_methods(self, token: str | None) -> AccountOverview:
        session = await self._account_session(token)
        phone_notice = await self._has_account_phone_notice(token)
        async with self._database().engine.begin() as connection:
            user = await self._account_user(connection, session, phone_notice=phone_notice)
            providers = await self._identities.social_providers(connection, user.id)
        link_notice = None
        if self._redis is not None:
            raw = await self._redis().consume(self._account_link_notice_key(user.id))
            if raw is not None:
                link_notice = _LINK_FAILURE_NOTICES.get(raw.decode(), None)
        return AccountOverview(
            csrf=session.csrf,
            providers=providers,
            welcome=await self._has_account_welcome(token),
            name=user.name,
            email=user.email,
            phone_notice=phone_notice,
            phone_removal_blocked=user.user_type == "CUSTOMER",
            link_enabled=self._account_social_link_enabled,
            link_notice=link_notice,
        )

    @staticmethod
    def _lab_signup_continue_key(token: str) -> bytes:
        return b"wiseacct:oidc:lab-signup-continue:" + oidc_secret_digest(token).encode()

    async def continue_social_signup(
        self, token: str | None, csrf: str, context: OidcRequestContext
    ) -> AuthorizationResult:
        session = await self._account_session(token, csrf, mutation=True)
        if token is None or self._redis is None:
            raise OidcServiceError("invalid_request", "가입 요청이 만료됐습니다.")
        raw = await self._redis().consume(self._account_phone_notice_key(token))
        if raw is not None:
            values, login_method, provider = json.loads(raw)
        else:
            raw = await self._redis().consume(self._account_welcome_key(token))
            if raw is None:
                raise OidcServiceError("invalid_request", "로그인 요청이 만료됐습니다.")
            values, provider = json.loads(raw)
            login_method = "oauth"
        values["scopes"] = tuple(values["scopes"])
        transaction = OidcAuthorizationTransaction(**values)
        if (
            transaction.expires_at_epoch_ms <= self._clock_ms()
            or not (await self._client(transaction.client_id)).allow_social_signup
        ):
            raise OidcServiceError("invalid_request", "가입 요청이 만료됐습니다.")
        result = await self._complete_authorization(
            session.user_id,
            transaction,
            context,
            login_method=login_method,
            provider=provider,
            existing_session=session,
            show_phone_notice=False,
        )
        await self._allow_lab_signup_service_return(transaction, result, token)
        return result

    async def _allow_lab_signup_service_return(
        self, transaction: OidcAuthorizationTransaction, result: AuthorizationResult, token: str
    ) -> None:
        lab_home = LAB_CUSTOMER_ORIGINS.get(self._signup_origin or "")
        if (
            self._redis is not None
            and transaction.browser_signup
            and transaction.client_id == "lab-customer"
            and lab_home
            and result.redirect_url == lab_home + "/login"
            and not (await self._client(transaction.client_id)).sso_auto_login
        ):
            await self._redis().set_if_absent(self._lab_signup_continue_key(token), b"1", 90)

    @staticmethod
    def _account_link_key(state: str) -> bytes:
        return b"wiseacct:oidc:account-link:" + oidc_secret_digest(state).encode()

    async def start_account_link(
        self,
        token: str | None,
        csrf: str,
        provider: OAuthProvider,
    ) -> str:
        if not self._account_social_link_enabled:
            raise OidcServiceError(
                "invalid_request", "지금은 로그인 방법 연결을 사용할 수 없습니다.", status_code=404
            )
        session = await self._account_session(token, csrf, mutation=True)
        if self._redis is None or token is None:
            raise OidcServiceError(
                "temporarily_unavailable", "연결을 시작할 수 없습니다.", status_code=503
            )
        config = self._resolve_provider_config(provider)
        async with self._database().engine.begin() as connection:
            await self._account_user(connection, session)
        state = "link." + secrets.token_urlsafe(32)
        record = json.dumps([provider, oidc_secret_digest(token)]).encode()
        if not await self._redis().set_if_absent(self._account_link_key(state), record, 300):
            raise OidcServiceError(
                "temporarily_unavailable", "연결을 시작할 수 없습니다.", status_code=503
            )
        return authorization_url(config, state)

    async def finish_account_link(
        self,
        token: str | None,
        provider: OAuthProvider,
        state: str,
        code: str | None,
        context: OidcRequestContext,
    ) -> None:
        session = await self._account_session(token)
        if not self._account_social_link_enabled or self._redis is None or token is None:
            raise OidcServiceError("invalid_request", "연결 요청이 만료됐습니다.")
        # The 5-minute recent-login check ran at start; the 300-second state bounds the rest.
        expected = json.dumps([provider, oidc_secret_digest(token)]).encode()
        if await self._redis().consume_if_exact(self._account_link_key(state), expected) is None:
            raise OidcServiceError("invalid_request", "연결 요청이 만료됐습니다.")
        if not code or self._oauth_client is None:
            raise OidcServiceError("access_denied", "소셜 인증이 완료되지 않았습니다.")
        try:
            profile = await self._oauth_client().fetch_profile(
                provider,
                self._resolve_provider_config(provider),
                code,
            )
        except OAuthProviderInvalidResponseError:
            raise OidcServiceError(
                "access_denied", "소셜 계정 정보를 확인할 수 없습니다."
            ) from None
        except OAuthProviderInfrastructureError:
            raise OidcServiceError(
                "temporarily_unavailable",
                "소셜 인증을 일시적으로 사용할 수 없습니다.",
                status_code=503,
            ) from None
        name = {"kakao": "카카오", "naver": "네이버", "google": "Google"}[provider]
        status: str
        try:
            async with self._database().engine.begin() as connection:
                user = await self._account_user(connection, session)
                status = await self._identities.link_social_provider_status(
                    connection,
                    user_id=user.id,
                    profile=OAuthProfileRecord(
                        profile.provider,
                        profile.provider_user_id,
                        profile.email,
                        False,
                        profile.name,
                        profile.profile_url,
                    ),
                    now=utc_now_ms(),
                )
                if status == "linked":
                    await self._create_audit(
                        connection,
                        event_type="oidc_social_link",
                        outcome="success",
                        user_id=user.id,
                        client_id="sso",
                        reason_code=None,
                        context=context,
                        provider=provider,
                    )
        except IntegrityError:
            status = "other_account"
        if status in ("linked", "already_linked"):
            return
        await self._write_failure_audit(
            event_type="oidc_social_link",
            user_id=session.user_id,
            client_id="sso",
            reason_code=f"account_link_{status}",
            context=context,
            provider=provider,
        )
        if status == "other_account":
            raise OidcServiceError(
                "access_denied",
                f"다른 계정에 연결된 {name} 계정입니다. 그 계정에서 먼저 연결을 해제해 주세요.",
                status_code=409,
            )
        raise OidcServiceError(
            "access_denied",
            f"이 계정에는 이미 다른 {name} 계정이 연결돼 있습니다. "
            "기존 연결을 먼저 해제해 주세요.",
            status_code=409,
        )

    async def unlink_account_social(
        self,
        token: str | None,
        csrf: str,
        provider: OAuthProvider,
        active_providers: tuple[str, ...],
        context: OidcRequestContext,
    ) -> None:
        session = await self._account_session(token, csrf, mutation=True)
        if await self._has_account_welcome(token):
            raise OidcServiceError("invalid_request", "가입을 완료한 뒤 연결을 해제해 주세요.")
        async with self._database().engine.begin() as connection:
            user = await self._account_user(connection, session)
            result = await self._identities.unlink_social_provider(
                connection,
                user=user,
                provider=provider,
                active_providers=active_providers,
            )
            if result == "unlinked":
                await self._create_audit(
                    connection,
                    event_type="oidc_social_unlink",
                    outcome="success",
                    user_id=user.id,
                    client_id="sso",
                    reason_code=None,
                    context=context,
                    provider=provider,
                )
        if result == "unlinked":
            return
        await self._write_failure_audit(
            event_type="oidc_social_unlink",
            user_id=session.user_id,
            client_id="sso",
            reason_code=result,
            context=context,
            provider=provider,
        )
        if result == "last_method":
            raise OidcServiceError(
                "invalid_request",
                "마지막 로그인 방법은 해제할 수 없습니다. 다른 로그인 방법을 먼저 연결해 주세요.",
                status_code=409,
            )
        raise OidcServiceError(
            "invalid_request",
            "이미 해제됐거나 연결된 로그인 방법이 없습니다.",
            status_code=409,
        )

    async def session_logout_token(self, token: str | None) -> str | None:
        session = await self._sessions.get(token) if self._sessions is not None else None
        if session is None:
            return None
        async with self._database().engine.begin() as connection:
            user = await self._identities.lock_user(connection, user_id=session.user_id)
            if (
                user is None
                or user.status is not PersistenceUserStatus.ACTIVE
                or user.session_version != session.version
            ):
                if self._sessions is not None:
                    await self._sessions.revoke(token)
                return None
        return session.csrf

    async def end_session(
        self, token: str | None, csrf_token: str, context: OidcRequestContext
    ) -> None:
        session = await self._sessions.get(token) if self._sessions is not None else None
        if session is None or not hmac.compare_digest(session.csrf, csrf_token):
            raise OidcServiceError("invalid_request", "Invalid logout request")
        if self._sessions is None:
            raise OidcServiceError("invalid_request", "No central session")
        await self._sessions.revoke(token)
        async with self._database().engine.begin() as connection:
            await self._create_audit(
                connection,
                event_type="oidc_session_logout",
                outcome="success",
                user_id=session.user_id,
                client_id="sso",
                reason_code=None,
                context=context,
            )

    async def _bound_transaction(
        self, transaction_id: str, browser_binding: str, *, admin_browser: bool = False
    ) -> OidcAuthorizationTransaction:
        transaction = await self._transactions.get(transaction_id, browser_binding=browser_binding)
        if transaction is None or transaction.admin_browser != admin_browser:
            raise OidcServiceError("invalid_request", "Invalid login transaction")
        if transaction.expires_at_epoch_ms <= self._clock_ms():
            await self._transactions.discard(transaction_id)
            raise OidcServiceError("invalid_request", "Invalid login transaction")
        return transaction

    async def admin_client_page(self, *, page: int, page_size: int) -> dict[str, object]:
        clients = sorted(await self._resolved_clients(), key=lambda client: client.client_id)
        start = (page - 1) * page_size
        selected = clients[start : start + page_size]
        counts = dict.fromkeys((client.client_id for client in selected), 0)

        if selected:
            async with self._database().connection() as connection:
                async for user, _ in iter_admin_access_users(connection):
                    for client in selected:
                        identity, _ = self._eligible_identity(user, client)
                        if identity is not None:
                            counts[client.client_id] += 1

        items = [
            {
                "clientId": client.client_id,
                "allowedUserTypes": client.allowed_user_types,
                "requiredRoles": [
                    {"serviceKey": role.service_key, "name": role.name}
                    for role in client.required_roles
                ],
                "allowWithoutRequiredRole": client.allow_without_required_role,
                "ssoAutoLogin": client.sso_auto_login,
                "eligibleCount": counts[client.client_id],
            }
            for client in selected
        ]
        return {"items": items, "total": len(clients), "page": page, "pageSize": page_size}

    async def admin_client_member_page(
        self, client_id: str, *, page: int, page_size: int
    ) -> dict[str, object] | None:
        client = await self._resolved_client_or_none(client_id)
        if client is None:
            return None

        start = (page - 1) * page_size
        total = 0
        items: list[dict[str, object]] = []
        required_roles = {(role.service_key, role.name) for role in client.required_roles}
        async with self._database().connection() as connection:
            async for user, roles in iter_admin_access_users(connection):
                identity, _ = self._eligible_identity(user, client)
                if identity is None:
                    continue
                if start <= total < start + page_size:
                    items.append(
                        {
                            "id": user.id,
                            "email": identity.email,
                            "name": user.name,
                            "userType": user.user_type,
                            "requiredRoleMatched": has_required_role(identity, client),
                            "matchedRoles": [
                                role
                                for role in roles
                                if (role["serviceKey"], role["name"]) in required_roles
                            ],
                        }
                    )
                total += 1

        return {"items": items, "total": total, "page": page, "pageSize": page_size}

    async def admin_user_detail(
        self,
        user_id: str,
        *,
        page: int,
        page_size: int,
        history_page: int = 1,
        service_page: int = 1,
        role_page: int = 1,
    ) -> dict[str, object] | None:
        async with self._database().connection() as connection:
            record = await read_user_detail(
                connection, user_id, role_page=role_page, page_size=page_size
            )
            if record is None:
                return None
            activity = await read_user_login_activity(
                connection,
                user_id,
                history_page=history_page,
                service_page=service_page,
                page_size=page_size,
            )

        user, profile = record
        profile.update(activity)
        eligible = []
        for client in sorted(await self._resolved_clients(), key=lambda item: item.client_id):
            identity, _ = self._eligible_identity(user, client)
            if identity is not None:
                eligible.append(
                    {
                        "clientId": client.client_id,
                        "requiredRoleMatched": has_required_role(identity, client),
                    }
                )

        start = (page - 1) * page_size
        profile["eligibleServices"] = {
            "items": eligible[start : start + page_size],
            "total": len(eligible),
            "page": page,
            "pageSize": page_size,
        }
        return profile

    async def admin_user_sessions(
        self, user_id: str, *, page: int, page_size: int
    ) -> dict[str, object] | None:
        async with self._database().connection() as connection:
            return await read_user_sessions(connection, user_id, page=page, page_size=page_size)

    async def admin_service_access(self, user_ids: Sequence[str]) -> dict[str, object]:
        """Per user, which OIDC services the login gate lets through right now.

        A service that admits users without its role (the hub gates by its own
        invitations) only counts as usable when the user holds that role.
        """
        wanted = set(user_ids)
        found: dict[str, OidcUserRecord] = {}
        async with self._database().connection() as connection:
            async for record, _ in iter_admin_access_users(connection):
                if record.id in wanted:
                    found[record.id] = record
        clients = sorted(await self._resolved_clients(), key=lambda item: item.client_id)
        result: dict[str, list[dict[str, object]]] = {}
        for user_id in user_ids:
            user = found.get(user_id)
            entries: list[dict[str, object]] = []
            for client in clients:
                if user is None:
                    entries.append(
                        {
                            "clientId": client.client_id,
                            "allowed": False,
                            "reason": "OIDC_USER_INACTIVE",
                        }
                    )
                    continue
                identity, denial = self._eligible_identity(user, client)
                matched = identity is not None and has_required_role(identity, client)
                allowed = identity is not None and (matched or not client.required_roles)
                reason = (
                    denial
                    if identity is None
                    else (None if allowed else "OIDC_INVITATION_REQUIRED")
                )
                entries.append({"clientId": client.client_id, "allowed": allowed, "reason": reason})
            result[user_id] = entries
        return {"users": result}

    def _login_denial(
        self, user: OidcUserRecord | None, *, allow_unverified_email: bool = False
    ) -> str | None:
        if user is None or user.status is not PersistenceUserStatus.ACTIVE:
            return "OIDC_USER_INACTIVE"
        now = datetime.fromtimestamp(self._clock_ms() / 1000, UTC).replace(tzinfo=None)
        if is_expired(user.account_expires_at, now):
            return "OIDC_ACCOUNT_EXPIRED"
        if not allow_unverified_email and (not user.email or not user.email_verified):
            return "OIDC_EMAIL_UNVERIFIED"
        return None

    def _eligible_identity(
        self,
        user: OidcUserRecord | None,
        client: OidcClientPolicy,
        *,
        allow_unverified_email: bool = False,
    ) -> tuple[OidcIdentity | None, str | None]:
        fantra_customer = (
            client.client_id == "fantra-oidc"
            and FANTRA_CALLBACK in client.redirect_uris
            and user is not None
            and user.user_type == "CUSTOMER"
        )
        denial = self._login_denial(
            user, allow_unverified_email=allow_unverified_email or fantra_customer
        )
        if denial is not None or user is None:
            return None, denial or "OIDC_EMAIL_UNVERIFIED"
        if (
            client.allowed_user_types is not None
            and (user.user_type or "UNCLASSIFIED") not in client.allowed_user_types
        ):
            return None, "OIDC_USER_TYPE_DENIED"
        identity = OidcIdentity(
            user_id=user.id,
            email=user.email or "",
            email_verified=user.email_verified,
            name=user.name,
            roles=tuple(Role(role.service_key, role.name) for role in user.roles),
            account_type=user.user_type.lower() if user.user_type else None,
            account_expires_at=(
                int(user.account_expires_at.replace(tzinfo=UTC).timestamp())
                if user.account_expires_at is not None
                else None
            ),
        )
        if not client.allow_without_required_role and not has_required_role(identity, client):
            return None, "OIDC_REQUIRED_ROLE_MISSING"
        try:
            project_groups(identity, client)
        except ValueError:
            return None, "OIDC_GROUPS_INVALID"
        return identity, None

    async def _signup_role_for_client(self, client_id: str) -> DefaultRole:
        role = (await self._client(client_id)).required_roles[0]
        return DefaultRole(role.service_key, role.name)

    async def _resolved_client_or_none(self, client_id: str) -> OidcClientPolicy | None:
        client = self._clients.get(client_id)
        if client is None:
            return None
        if self._policy_resolver is None:
            return client
        return await self._policy_resolver.resolve(client)

    async def _resolved_clients(self) -> tuple[OidcClientPolicy, ...]:
        if self._policy_resolver is None:
            return self._clients.clients
        return tuple(
            [await self._policy_resolver.resolve(client) for client in self._clients.clients]
        )

    async def _client(self, client_id: str) -> OidcClientPolicy:
        if client_id == ACCOUNT_BROWSER_CLIENT:
            raise OidcServiceError("invalid_request", "Unknown client")
        client = await self._resolved_client_or_none(client_id)
        if client is None:
            raise OidcServiceError("invalid_request", "Unknown client")
        return client

    @staticmethod
    def _validated_redirect(client: OidcClientPolicy, redirect_uri: str) -> str:
        if redirect_uri not in client.redirect_uris:
            raise OidcServiceError("invalid_request", "Invalid redirect URI")
        return redirect_uri

    @staticmethod
    def _raise_authorization_error(
        error: str, description: str, redirect_uri: str, state: str | None
    ) -> NoReturn:
        raise OidcServiceError(error, description, redirect_uri=redirect_uri, state=state)

    def _resolve_provider_config(self, provider: OAuthProvider) -> OAuthProviderConfig:
        if self._provider_config is None:
            raise OidcServiceError(
                "temporarily_unavailable", "OAuth provider is unavailable", status_code=503
            )
        try:
            return self._provider_config(provider)
        except OAuthProviderConfigurationError:
            raise OidcServiceError(
                "temporarily_unavailable", "OAuth provider is unavailable", status_code=503
            ) from None

    async def _audit_token_failure(
        self, user_id: str, client_id: str, context: OidcRequestContext
    ) -> None:
        await self._write_failure_audit(
            event_type="oidc_token",
            user_id=user_id,
            client_id=client_id,
            reason_code="OIDC_INVALID_GRANT",
            context=context,
        )

    async def _enforce_client_rate_limit(self, client_id: str) -> None:
        if self._redis is None:
            return
        key = f"wiseacct:oidc:rate-limit:client:{sha256_token(client_id)}"
        count = await self._redis().increment_with_ttl(key, self._client_rate_limit_window_seconds)
        if count > self._client_rate_limit_max_requests:
            raise OidcServiceError(
                "temporarily_unavailable",
                "Too many token requests",
                status_code=429,
            )

    async def _write_failure_audit(
        self,
        *,
        event_type: str,
        user_id: str | None,
        client_id: str,
        reason_code: str,
        context: OidcRequestContext,
        provider: str | None = None,
    ) -> None:
        async def write(connection: AsyncConnection) -> None:
            await self._create_audit(
                connection,
                event_type=event_type,
                outcome="failure",
                user_id=user_id,
                client_id=client_id,
                reason_code=reason_code,
                context=context,
                provider=provider,
            )

        await self._database().transaction(database_only_transaction(write))

    async def _create_audit(
        self,
        connection: AsyncConnection,
        *,
        event_type: str,
        outcome: str,
        user_id: str | None,
        client_id: str,
        reason_code: str | None,
        context: OidcRequestContext,
        provider: str | None = None,
        details: dict[str, object] | None = None,
    ) -> None:
        safe_details: dict[str, object] = {"clientId": client_id}
        if details:
            safe_details.update(details)
        await self._audit.create(
            connection,
            event=AuditEventInsert(
                id=str(uuid4()),
                event_type=event_type,
                outcome=outcome,
                created_at=utc_now_ms(),
                user_id=user_id,
                provider=provider,
                ip_address=context.ip_address,
                user_agent=context.user_agent,
                reason_code=reason_code,
                details_json=safe_details,
            ),
        )

    async def _best_effort_consume_code(self, code: str, client_id: str) -> None:
        del client_id
        try:
            await self._codes.discard(code)
        except Exception as error:
            self._report_cleanup_failure("discard_authorization_code", error)

    async def _best_effort_revoke_access(self, token: str) -> None:
        try:
            await self._access_tokens.revoke(token)
        except Exception as error:
            self._report_cleanup_failure("revoke_access_token", error)

    def _report_cleanup_failure(self, operation: str, error: Exception) -> None:
        try:
            self._logger.warning(
                "oidc_cleanup_failure",
                operation=operation,
                error_type=type(error).__name__[:64],
            )
        except Exception:
            return


def _url_with_query(url: str, **values: str) -> str:
    base, fragment_marker, fragment = url.partition("#")
    separator = "?" if "?" not in base else "" if base.endswith(("?", "&")) else "&"
    rendered = f"{base}{separator}{urlencode(values)}"
    return rendered if not fragment_marker else f"{rendered}#{fragment}"
