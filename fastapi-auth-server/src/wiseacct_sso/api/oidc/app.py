"""Self-contained OIDC HTTP application dispatched ahead of legacy compatibility middleware."""

from __future__ import annotations

import hashlib
import html
import json
import secrets
import sys
import time
from collections.abc import Awaitable, Callable
from datetime import datetime
from pathlib import Path
from typing import NoReturn, Protocol, TypedDict, cast
from urllib.parse import quote, urlencode, urlsplit
from zoneinfo import ZoneInfo

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.exceptions import HTTPException as StarletteHttpException

from wiseacct_sso.api.dependencies import Phase6Services, audit_context
from wiseacct_sso.api.middleware import OIDC_SERVICE_FORM_HEADER
from wiseacct_sso.application.auth import PASSWORD_SIGNUP_PHONE_PATH, Phase5AuthService
from wiseacct_sso.application.invitations import EmployeeInvitationService
from wiseacct_sso.application.oidc import (
    FANTRA_CALLBACK,
    LAB_CUSTOMER_ORIGINS,
    PHONE_LINK_COOKIE,
    PHONE_LINK_TTL_SECONDS,
    AuthorizationRequest,
    AuthorizationResult,
    AuthorizationStart,
    OidcRequestContext,
    OidcService,
    OidcServiceError,
    PhoneLinkStart,
    PhoneSignupDuplicate,
    SocialEmailDuplicate,
    SocialSignupRequired,
    TokenExchangeInput,
    TokenResponse,
    UserInfo,
)
from wiseacct_sso.application.phone_verification import (
    PhoneAlreadyRegistered,
    PhoneVerificationError,
    PhoneView,
)
from wiseacct_sso.application.service_clients import ServiceAuthError, ServiceClientAuth
from wiseacct_sso.application.service_invitations import ServiceInvitationService
from wiseacct_sso.application.service_password_change import (
    ServicePasswordChangeService,
)
from wiseacct_sso.domain.oauth import OAUTH_PROVIDERS, OAuthProvider
from wiseacct_sso.domain.users import DomainError
from wiseacct_sso.domain.verification import InvalidVerificationTokenError
from wiseacct_sso.infrastructure.oidc_state import provider_state_transaction_id
from wiseacct_sso.infrastructure.oidc_tokens import account_claims
from wiseacct_sso.infrastructure.sso_sessions import SSO_COOKIE_NAME

from .parsing import (
    MAX_FORM_BYTES,
    MAX_QUERY_BYTES,
    ClientAuthenticationError,
    ClientCredentials,
    ParseError,
    extract_client_credentials,
    parse_urlencoded,
)

_STATIC_ROOT = Path(__file__).parents[2] / "static" / "oidc"
_COOKIE_MAX_AGE_SECONDS = 600
_COOKIE_PATH = "/oauth2"
_AUTHORIZE_FIELDS = frozenset(
    {
        "response_type",
        "client_id",
        "redirect_uri",
        "scope",
        "state",
        "nonce",
        "code_challenge",
        "code_challenge_method",
        "response_mode",
        "prompt",
        "max_age",
    }
)
_TOKEN_FIELDS = frozenset(
    {
        "grant_type",
        "code",
        "redirect_uri",
        "code_verifier",
        "client_id",
        "client_secret",
        "scope",
    }
)
_PROVIDER_CALLBACK_FIELDS = frozenset({"code", "state", "error", "error_description"})
# Google appends these to every callback; they are accepted but never trusted or used.
_PROVIDER_INFORMATIONAL_FIELDS = frozenset({"scope", "authuser", "prompt", "hd", "iss"})


class OidcHttpService(Protocol):
    async def begin_authorization(
        self, request: AuthorizationRequest, context: OidcRequestContext
    ) -> AuthorizationStart | AuthorizationResult: ...

    async def password_login(
        self,
        *,
        transaction_id: str,
        browser_binding: str,
        csrf_token: str,
        email: str,
        password: str,
        context: OidcRequestContext,
    ) -> AuthorizationResult: ...

    async def provider_start(
        self,
        *,
        transaction_id: str,
        browser_binding: str,
        provider: OAuthProvider,
    ) -> str: ...

    async def provider_callback(
        self,
        *,
        provider: OAuthProvider,
        code: str,
        state: str,
        browser_binding: str,
        context: OidcRequestContext,
    ) -> AuthorizationResult | SocialSignupRequired: ...

    async def provider_error(
        self,
        *,
        provider: OAuthProvider,
        state: str,
        browser_binding: str,
        context: OidcRequestContext,
    ) -> NoReturn: ...

    async def exchange_code(
        self, input: TokenExchangeInput, context: OidcRequestContext
    ) -> TokenResponse: ...

    async def userinfo(self, access_token: str) -> UserInfo: ...

    async def session_logout_token(self, token: str | None) -> str | None: ...

    async def end_session(
        self, token: str | None, csrf_token: str, context: OidcRequestContext
    ) -> None: ...


class _SignupPhoneContext(TypedDict):
    transaction_id: str
    browser_binding: str
    csrf_token: str
    token: str
    context: OidcRequestContext


class OidcSignupHttpService(Protocol):
    async def send_social_signup_email(
        self, *, transaction_id: str, browser_binding: str, csrf_token: str, email: str,
        use_code: bool = False,
    ) -> str | None: ...

    async def redeem_social_signup_email(
        self, *, transaction_id: str, browser_binding: str, csrf_token: str,
        challenge: str, code: str,
    ) -> str | None: ...

    async def confirm_social_signup(
        self,
        *,
        transaction_id: str,
        browser_binding: str,
        csrf_token: str,
        token: str,
        context: OidcRequestContext,
        phone_code: str | None = None,
    ) -> AuthorizationResult | PhoneView: ...

    async def phone_link_for_login(
        self, transaction_id: str, browser_binding: str, cookie: str
    ) -> str | None: ...

    async def cancel_email_link(self, token: str | None) -> None: ...

    async def start_phone_link(
        self, *, transaction_id: str, browser_binding: str, csrf_token: str, token: str,
        context: OidcRequestContext,
    ) -> PhoneLinkStart: ...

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
    ) -> PhoneView: ...


def build_oidc_app(
    *,
    service: OidcHttpService,
    public_origin: str,
    providers: tuple[OAuthProvider, ...] = (),
    static_root: Path | None = None,
    invitation_service: EmployeeInvitationService | None = None,
    portal_service: OidcService | None = None,
    signup_service: OidcSignupHttpService | None = None,
    password_signup_service: Phase5AuthService | None = None,
    account_service: OidcService | None = None,
    admin_services: Phase6Services | None = None,
    service_auth: ServiceClientAuth | None = None,
    service_invitations: ServiceInvitationService | None = None,
    service_password_change: ServicePasswordChangeService | None = None,
) -> FastAPI:
    """Build the full-path OIDC application used by the outer dispatch middleware."""

    origin = _canonical_origin(public_origin)
    lab_customer_origin = LAB_CUSTOMER_ORIGINS.get(origin)
    if len(set(providers)) != len(providers) or any(
        provider not in OAUTH_PROVIDERS for provider in providers
    ):
        raise ValueError("OIDC providers must be unique supported providers")
    assets = static_root or _STATIC_ROOT
    login_template = (assets / "login.html").read_text(encoding="utf-8")
    login_css = (assets / "login.css").read_bytes()
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False)

    @app.middleware("http")
    async def response_policy(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        try:
            response = await call_next(request)
        except Exception as error:
            _report_internal_error(error, request)
            response = _oauth_error("server_error", "The request could not be completed", 500)
        response.headers["cache-control"] = "no-store"
        response.headers["pragma"] = "no-cache"
        response.headers["x-content-type-options"] = "nosniff"
        return response

    @app.exception_handler(OidcServiceError)
    async def service_error_handler(request: Request, error: OidcServiceError) -> Response:
        del request
        return _service_error_response(error)

    @app.exception_handler(StarletteHttpException)
    async def http_error_handler(request: Request, error: StarletteHttpException) -> Response:
        del request
        status = error.status_code
        return _oauth_error(
            "invalid_request",
            "The requested OIDC endpoint or method is not available",
            status,
        )

    @app.get("/oauth2/assets/login.css", include_in_schema=False)
    async def login_stylesheet() -> Response:
        return Response(login_css, media_type="text/css; charset=utf-8")

    @app.get("/oauth2/authorize", include_in_schema=False)
    async def authorize(request: Request) -> Response:
        try:
            values = _query(request, allowed=_AUTHORIZE_FIELDS)
            required = _required_fields(
                values, ("response_type", "client_id", "redirect_uri", "scope")
            )
            _bounded(required["response_type"], 32)
            _bounded(required["client_id"], 128)
            _bounded(required["redirect_uri"], 2_048)
            _bounded(required["scope"], 1_024)
            state = _optional_bounded(values, "state", 512)
            nonce = _optional_bounded(values, "nonce", 512)
            challenge = _optional_bounded(values, "code_challenge", 128)
            challenge_method = _optional_bounded(values, "code_challenge_method", 16)
            prompt = _optional_bounded(values, "prompt", 64)
            max_age_raw = _optional_bounded(values, "max_age", 10)
            if max_age_raw is not None and (
                not max_age_raw.isascii()
                or not max_age_raw.isdecimal()
                or int(max_age_raw) > 2_147_483_647
            ):
                raise ParseError("invalid max_age")
            max_age = int(max_age_raw) if max_age_raw is not None else None
            response_mode = _optional_bounded(values, "response_mode", 16)
            if response_mode not in (None, "query"):
                raise ParseError("unsupported response mode")
            start = await service.begin_authorization(
                AuthorizationRequest(
                    client_id=required["client_id"],
                    redirect_uri=required["redirect_uri"],
                    response_type=required["response_type"],
                    scopes=tuple(required["scope"].split()),
                    state=state,
                    nonce=nonce,
                    code_challenge=challenge,
                    code_challenge_method=challenge_method,
                    prompt=prompt,
                    max_age=max_age,
                ),
                _context(request),
            )
        except ParseError:
            return _oauth_error("invalid_request", "Invalid authorization request", 400)
        except OidcServiceError as error:
            return _service_error_response(error)
        if isinstance(start, AuthorizationResult):
            return RedirectResponse(start.redirect_url, status_code=303)
        response = RedirectResponse(
            f"/oauth2/login?{urlencode({'transaction': start.transaction_id})}",
            status_code=303,
        )
        _set_transaction_cookies(response, start)
        if start.clear_session:
            _clear_session_cookie(response)
        return response

    @app.get("/oauth2/portal/login/{provider}", include_in_schema=False)
    @app.get("/oauth2/signup/{provider}", include_in_schema=False)
    async def browser_signup(provider: str, request: Request) -> Response:
        login_entry = request.url.path.startswith("/oauth2/portal/login/")
        if login_entry and origin not in LAB_CUSTOMER_ORIGINS:
            return _login_error_page("소셜 로그인을 사용할 수 없습니다.", 404)
        return_path = "/login" if login_entry else "/signup"
        title = "로그인" if login_entry else "회원가입"
        if account_service is None:
            return _login_error_page("소셜 가입을 사용할 수 없습니다.", 404)
        try:
            selected = _provider(provider)
            if selected not in providers:
                raise ParseError("disabled provider")
            required = ("client_id", "redirect_uri", "state", "code_challenge", "code_challenge_method")
            query = _query(request, allowed=frozenset(required))
            state = challenge = None
            if query:
                values = _required_fields(query, required)
                if (
                    values["client_id"] != "temis"
                    or values["redirect_uri"] != FANTRA_CALLBACK
                    or values["code_challenge_method"] != "S256"
                ):
                    raise ParseError("unsupported signup handoff")
                state = _bounded(values["state"], 512)
                challenge = _bounded(values["code_challenge"], 128)
            start = await account_service.browser_signup_start(
                state=state, code_challenge=challenge
            )
        except ParseError:
            return _account_error_page(
                title, "가입 요청을 확인할 수 없습니다.", 400,
                reauth_url=return_path, login_label=f"{title} 화면으로 돌아가기",
            )
        except OidcServiceError as error:
            return _account_error_page(
                title, error.description, error.status_code,
                reauth_url=return_path, login_label=f"{title} 화면으로 돌아가기",
            )
        response = RedirectResponse(
            f"/oauth2/providers/{selected}/start?"
            f"{urlencode({'transaction': start.transaction_id})}",
            status_code=303,
        )
        _set_transaction_cookies(response, start)
        return response

    @app.get("/oauth2/login", include_in_schema=False)
    async def login_page(request: Request) -> Response:
        try:
            values = _query(request, allowed=frozenset({"transaction"}))
            transaction = _required_fields(values, ("transaction",))["transaction"]
            _bounded(transaction, 512)
            binding, csrf = _transaction_cookies(request, transaction)
            if not binding or not csrf:
                raise ParseError("missing transaction cookie")
        except ParseError:
            return _login_error_page("로그인 요청이 만료되었거나 올바르지 않습니다.", 400)
        cookie = request.cookies.get(PHONE_LINK_COOKIE)
        link_target = (
            await signup_service.phone_link_for_login(transaction, binding, cookie)
            if cookie and signup_service is not None else None
        )
        return _render_login(
            login_template, transaction, csrf, providers=providers,
            phone_link=link_target is not None, link_target=link_target or None,
        )

    @app.post("/oauth2/login", include_in_schema=False)
    async def password_login(request: Request) -> Response:
        transaction: str | None = None
        csrf: str | None = None
        try:
            _require_origin(request, origin)
            values = await _form(
                request,
                allowed=frozenset({"transaction", "csrf_token", "email", "password"}),
            )
            required = _required_fields(values, ("transaction", "csrf_token", "email", "password"))
            transaction = _bounded(required["transaction"], 512)
            csrf = _bounded(required["csrf_token"], 512)
            email = _bounded(required["email"], 320)
            password = _nonempty_sized(required["password"], 1_024)
            binding, cookie_csrf = _transaction_cookies(request, transaction)
            if not binding or not cookie_csrf or cookie_csrf != csrf:
                raise ParseError("invalid browser transaction")
            result = await service.password_login(
                transaction_id=transaction,
                browser_binding=binding,
                csrf_token=csrf,
                email=email,
                password=password,
                context=_context(request),
            )
        except ParseError:
            return _login_error_page("로그인 요청이 만료되었거나 올바르지 않습니다.", 400)
        except DomainError:
            if transaction is not None and csrf is not None:
                return _render_login(
                    login_template,
                    transaction,
                    csrf,
                    providers=providers,
                    error="이메일 또는 비밀번호를 확인해 주세요.",
                    status_code=401,
                )
            return _login_error_page("로그인 요청이 만료되었거나 올바르지 않습니다.", 400)
        except OidcServiceError as error:
            if error.error == "social_email_link_failed":
                return existing_account_link_error(error)
            if error.error == "access_denied" and error.status_code == 403:
                message = "이 서비스 사용 권한이 없습니다. 관리자에게 요청하세요."
            elif error.status_code >= 500:
                message = "로그인 서비스를 일시적으로 사용할 수 없습니다."
            else:
                message = "로그인 요청이 만료되었거나 올바르지 않습니다."
            error_response = _login_error_page(message, error.status_code)
            if transaction is not None:
                _clear_transaction_cookies(error_response, transaction)
            return error_response
        if transaction is None:
            raise RuntimeError("OIDC login completed without a transaction")
        response = RedirectResponse(result.redirect_url, status_code=303)
        _set_session_cookie(response, result)
        _clear_transaction_cookies(response, transaction)
        return response

    @app.get("/oauth2/providers/{provider}/start", include_in_schema=False)
    async def provider_start(provider: str, request: Request) -> Response:
        try:
            selected = _provider(provider)
            values = _query(request, allowed=frozenset({"transaction"}))
            transaction = _required_fields(values, ("transaction",))["transaction"]
            _bounded(transaction, 512)
            binding, _ = _transaction_cookies(request, transaction)
            if not binding:
                raise ParseError("missing browser binding")
            destination = await service.provider_start(
                transaction_id=transaction,
                browser_binding=binding,
                provider=selected,
            )
        except ParseError:
            return _login_error_page("소셜 로그인 요청이 올바르지 않습니다.", 400)
        except OidcServiceError as error:
            return _login_error_page(error.description, error.status_code)
        return RedirectResponse(destination, status_code=302)

    def existing_account_link_error(error: OidcServiceError) -> HTMLResponse:
        return HTMLResponse(
            '<!doctype html><html lang="ko"><meta charset="utf-8">'
            f'{_AUTH_CSS}<title>소셜 계정 연결</title><main class="auth-shell">'
            '<section class="auth-panel"><h1>소셜 계정을 연결할 수 없습니다</h1>'
            f'<p role="alert">{html.escape(error.description)}</p>'
            '<form method="post" action="/oauth2/social-signup/cancel-link">'
            '<button class="primary-button" type="submit">연결 요청 취소하고 로그인</button>'
            '</form></section></main></html>',
            status_code=error.status_code,
            headers={"cache-control": "no-store", "referrer-policy": "origin",
                     OIDC_SERVICE_FORM_HEADER: "1"},
        )

    @app.get("/oauth2/providers/{provider}/callback", include_in_schema=False)
    async def provider_callback(provider: str, request: Request) -> Response:
        transaction: str | None = None
        try:
            selected = _provider(provider)
            values = _query(
                request,
                allowed=_PROVIDER_CALLBACK_FIELDS | _PROVIDER_INFORMATIONAL_FIELDS,
            )
            state = _required_fields(values, ("state",))["state"]
            _bounded(state, 512)
            if state.startswith("link.") and account_service is not None:
                code = _optional_bounded(values, "code", 4_096)
                if ("error" in values) == (code is not None):
                    raise ParseError("invalid link response")
                try:
                    await account_service.finish_account_link(
                        request.cookies.get(SSO_COOKIE_NAME),
                        selected,
                        state,
                        code,
                        _context(request),
                    )
                except OidcServiceError as error:
                    relogin = error.error == "login_required"
                    return _account_error_page(
                        "로그인 방법을 연결할 수 없습니다", error.description, error.status_code,
                        reauth_url="/oauth2/account/login" if relogin else None,
                    )
                return RedirectResponse("/oauth2/account", status_code=303)
            transaction = provider_state_transaction_id(state)
            if transaction is None:
                raise ParseError("invalid provider state")
            binding, csrf = _transaction_cookies(request, transaction)
            if not binding:
                raise ParseError("missing browser binding")
            provider_error = values.get("error")
            if provider_error is not None:
                _bounded(provider_error, 128)
                _optional_bounded(values, "error_description", 512)
                if "code" in values:
                    raise ParseError("invalid provider callback")
                await service.provider_error(
                    provider=selected,
                    state=state,
                    browser_binding=binding,
                    context=_context(request),
                )
                raise RuntimeError("provider_error returned")
            if "error_description" in values:
                raise ParseError("invalid provider callback")
            code = _required_fields(values, ("code",))["code"]
            _bounded(code, 4_096)
            result = await service.provider_callback(
                provider=selected,
                code=code,
                state=state,
                browser_binding=binding,
                context=_context(request),
            )
        except ParseError:
            return _login_error_page("소셜 로그인 응답이 올바르지 않습니다.", 400)
        except SocialEmailDuplicate as error:
            if transaction is None or not csrf or error.proof_token is None:
                return _login_error_page("가입 요청을 확인할 수 없습니다.", 400)
            return _social_email_registered_page(
                transaction, csrf, error.proof_token, error,
                login_url="https://fantra.co.kr/login" if origin == "https://auth.wiseaccounting.co.kr"
                else "/login",
            )
        except OidcServiceError as error:
            if error.error == "social_email_link_failed":
                error_response = existing_account_link_error(error)
            else:
                error_response = _login_error_page(error.description, error.status_code)
            if transaction is not None:
                _clear_transaction_cookies(error_response, transaction)
            return error_response
        if transaction is None:
            raise RuntimeError("OIDC provider callback completed without a transaction")
        if isinstance(result, SocialSignupRequired):
            if not csrf:
                return _login_error_page("가입 요청을 확인할 수 없습니다.", 400)
            if result.verified_email_token:
                return await complete_social_email(
                    request, transaction, binding, csrf, result.verified_email_token
                )
            if result.email and signup_service is not None:
                try:
                    challenge = await signup_service.send_social_signup_email(
                        transaction_id=transaction,
                        browser_binding=binding,
                        csrf_token=csrf,
                        email=result.email,
                        use_code=True,
                    )
                except OidcServiceError as error:
                    return _login_error_page(error.description, error.status_code)
                return _social_signup_email_sent_page(transaction, csrf, result.email, challenge)
            return _social_signup_page(transaction, csrf, email=result.email or "")
        response = RedirectResponse(result.redirect_url, status_code=303)
        _set_session_cookie(response, result)
        _clear_transaction_cookies(response, transaction)
        return response

    @app.post("/oauth2/social-signup/cancel-link", include_in_schema=False)
    async def cancel_social_email_link(request: Request) -> Response:
        if signup_service is None:
            return _login_error_page("가입 서비스를 사용할 수 없습니다.", 404)
        try:
            _require_origin(request, origin)
        except ParseError:
            return _login_error_page("연결 요청을 확인할 수 없습니다.", 400)
        await signup_service.cancel_email_link(request.cookies.get(PHONE_LINK_COOKIE))
        destination = "https://fantra.co.kr/login" if origin == "https://auth.wiseaccounting.co.kr" else "/login"
        response = RedirectResponse(destination, status_code=303)
        response.delete_cookie(
            PHONE_LINK_COOKIE, path="/oauth2", secure=True, httponly=True, samesite="lax"
        )
        return response

    @app.post("/oauth2/social-signup/email", include_in_schema=False)
    async def social_signup_email(request: Request) -> Response:
        if signup_service is None:
            return _login_error_page("가입 서비스를 사용할 수 없습니다.", 404)
        try:
            transaction, binding, csrf, email = await _social_signup_form(request, origin, "email")
            challenge = await signup_service.send_social_signup_email(
                transaction_id=transaction, browser_binding=binding, csrf_token=csrf, email=email,
                use_code=True,
            )
        except ParseError:
            return _login_error_page("가입 요청을 확인할 수 없습니다.", 400)
        except OidcServiceError as error:
            return _login_error_page(error.description, error.status_code)
        return _social_signup_email_sent_page(transaction, csrf, email, challenge)

    @app.get("/oauth2/social-signup/confirm", include_in_schema=False)
    async def social_signup_confirmation_page(request: Request) -> Response:
        try:
            values = _query(request, allowed=frozenset({"transaction", "token"}))
            required = _required_fields(values, ("transaction", "token"))
            transaction = _bounded(required["transaction"], 512)
            token = _bounded(required["token"], 512)
            binding, csrf = _transaction_cookies(request, transaction)
            if not binding or not csrf:
                raise ParseError("missing signup cookies")
        except ParseError:
            return _login_error_page("가입을 시작한 브라우저에서 링크를 열어 주세요.", 400)
        # GET only renders confirmation so scanners cannot consume a proof.
        return _social_signup_page(transaction, csrf, token=token)

    @app.post("/oauth2/social-signup/confirm", include_in_schema=False)
    async def social_signup_confirm(request: Request) -> Response:
        try:
            transaction, binding, csrf, token = await _social_signup_form(request, origin, "token")
        except ParseError:
            return _login_error_page("가입 요청을 확인할 수 없습니다.", 400)
        return await complete_social_email(request, transaction, binding, csrf, token)

    @app.post("/oauth2/social-signup/code", include_in_schema=False)
    async def social_signup_code(request: Request) -> Response:
        if signup_service is None:
            return _login_error_page("가입 서비스를 사용할 수 없습니다.", 404)
        try:
            _require_origin(request, origin)
            fields = ("transaction", "csrf_token", "challenge", "code", "email")
            values = _required_fields(await _form(request, allowed=frozenset(fields)), fields)
            transaction = _bounded(values["transaction"], 512)
            csrf = _bounded(values["csrf_token"], 512)
            challenge = _bounded(values["challenge"], 64)
            email = _bounded(values["email"], 254)
            binding, cookie_csrf = _transaction_cookies(request, transaction)
            if not binding or cookie_csrf != csrf:
                raise ParseError("invalid signup browser binding")
            token = await signup_service.redeem_social_signup_email(
                transaction_id=transaction, browser_binding=binding, csrf_token=csrf,
                challenge=challenge, code=values["code"],
            )
        except ParseError:
            return _login_error_page("가입 요청을 확인할 수 없습니다.", 400)
        except OidcServiceError as error:
            return _login_error_page(error.description, error.status_code)
        if token is None:
            return _social_signup_email_sent_page(
                transaction, csrf, email, challenge,
                error="인증번호가 올바르지 않거나 만료되었습니다. 필요하면 다시 보내 주세요.",
            )
        return await complete_social_email(request, transaction, binding, csrf, token)

    async def complete_social_email(
        request: Request, transaction: str, binding: str, csrf: str, token: str,
    ) -> Response:
        if signup_service is None:
            return _login_error_page("가입 서비스를 사용할 수 없습니다.", 404)
        try:
            result = await signup_service.confirm_social_signup(
                transaction_id=transaction,
                browser_binding=binding,
                csrf_token=csrf,
                token=token,
                context=_context(request),
            )
        except ParseError:
            return _login_error_page("가입 요청을 확인할 수 없습니다.", 400)
        except SocialEmailDuplicate as error:
            return _social_email_registered_page(
                transaction, csrf, token, error, login_url=_signup_login_url(origin)
            )
        except OidcServiceError as error:
            if error.error == "social_provider_already_linked":
                login_url = (
                    "https://fantra.co.kr/login"
                    if origin == "https://auth.wiseaccounting.co.kr" else "/login"
                )
                return _account_error_page(
                    "이미 연결된 로그인 방법", error.description, error.status_code,
                    reauth_url=login_url, login_label="로그인 화면으로 돌아가기",
                )
            return _login_error_page(error.description, error.status_code)
        if isinstance(result, PhoneView):
            return _signup_phone_page(transaction, csrf, token, result)
        response = RedirectResponse(result.redirect_url, status_code=303)
        _set_session_cookie(response, result)
        _clear_transaction_cookies(response, transaction)
        return response

    @app.post("/oauth2/social-signup/phone", include_in_schema=False)
    async def social_signup_phone(request: Request) -> Response:
        login_url = (
            "https://fantra.co.kr/" if origin == "https://auth.wiseaccounting.co.kr" else "/login"
        )
        if signup_service is None:
            return _login_error_page("가입 서비스를 사용할 수 없습니다.", 404)
        try:
            _require_origin(request, origin)
            fields = ("transaction", "csrf_token", "token", "action", "value")
            values = _required_fields(await _form(request, allowed=frozenset(fields)), fields[:-1])
            transaction = _bounded(values["transaction"], 512)
            csrf = _bounded(values["csrf_token"], 512)
            token = _bounded(values["token"], 512)
            binding, cookie_csrf = _transaction_cookies(request, transaction)
            if not binding or cookie_csrf != csrf:
                raise ParseError("invalid signup browser binding")
            action = values["action"]
            if action not in {"send", "resend", "verify", "link"}:
                raise ParseError("invalid signup phone action")
            arguments: _SignupPhoneContext = {
                "transaction_id": transaction,
                "browser_binding": binding,
                "csrf_token": csrf,
                "token": token,
                "context": _context(request),
            }
            if action == "link":
                start = await signup_service.start_phone_link(**arguments)
                return _social_link_redirect(start)
            try:
                if action in {"send", "resend"}:
                    view = await signup_service.social_signup_phone(
                        **arguments,
                        request_id=secrets.token_urlsafe(18),
                        number=_bounded(values.get("value", ""), 32) if action == "send" else None,
                    )
                    return _signup_phone_page(
                        transaction, csrf, token, view,
                        message="인증번호를 다시 보냈습니다." if action == "resend" else "",
                        message_tone="success",
                    )
                result = await signup_service.confirm_social_signup(
                    **arguments, phone_code=_bounded(values.get("value", ""), 6)
                )
            except PhoneVerificationError as error:
                view = await signup_service.social_signup_phone(**arguments)
                return _signup_phone_page(
                    transaction, csrf, token, view, message=str(error), status=error.status,
                    code_error=action == "verify" and not isinstance(error, PhoneAlreadyRegistered),
                    existing_login_url=(
                        login_url if isinstance(error, PhoneAlreadyRegistered) else None
                    ),
                    offer_phone_link=isinstance(error, PhoneSignupDuplicate),
                )
        except ParseError:
            return _account_error_page(
                "가입 휴대전화 인증",
                "가입 요청을 확인할 수 없습니다. 로그인 화면에서 다시 시작해 주세요.",
                400,
                reauth_url=login_url,
                login_label="로그인 화면으로 돌아가기",
            )
        except SocialEmailDuplicate as error:
            return _social_email_registered_page(
                transaction, csrf, token, error, login_url=_signup_login_url(origin)
            )
        except OidcServiceError as error:
            return _account_error_page(
                "가입 휴대전화 인증", error.description, error.status_code,
                reauth_url=login_url, login_label="로그인 화면으로 돌아가기",
            )
        if isinstance(result, PhoneView):
            return _signup_phone_page(transaction, csrf, token, result)
        response = RedirectResponse(result.redirect_url, status_code=303)
        _set_session_cookie(response, result)
        _clear_transaction_cookies(response, transaction)
        return response

    if password_signup_service is not None:
        password_service = password_signup_service

        @app.api_route(PASSWORD_SIGNUP_PHONE_PATH, methods=["GET", "POST"], include_in_schema=False)
        async def password_signup_phone(request: Request) -> Response:
            error_page = "이메일 인증 링크가 만료됐거나 이미 사용됐습니다. 가입을 다시 시작해 주세요."
            context = audit_context(request)
            try:
                if request.method == "GET":
                    query = _query(request, allowed=frozenset({"token"}))
                    token = _bounded(_required_fields(query, ("token",))["token"], 256)
                    result = await password_service.password_signup_phone(token, context)
                else:
                    _require_origin(request, origin)
                    keys = ("token", "action", "value")
                    values = _required_fields(await _form(request, allowed=frozenset(keys)), keys[:-1])
                    token = _bounded(values["token"], 256)
                    action = values["action"]
                    if action in {"send", "resend"}:
                        number = _bounded(values.get("value", ""), 64) if action == "send" else None
                        result = await password_service.password_signup_phone(
                            token, context, number=number, request_id=secrets.token_urlsafe(18)
                        )
                    elif action == "verify":
                        result = await password_service.password_signup_phone(
                            token, context, code=_bounded(values.get("value", ""), 6)
                        )
                    elif action == "cancel":
                        await password_service.cancel_password_signup(token)
                        destination = (
                            "https://fantra.co.kr/login"
                            if origin == "https://auth.wiseaccounting.co.kr" else "/login"
                        )
                        return RedirectResponse(destination, status_code=303)
                    else:
                        raise ParseError("invalid phone action")
            except (ParseError, InvalidVerificationTokenError):
                return _account_error_page(
                    "가입 휴대전화 인증", error_page, 400, reauth_url="/signup",
                    login_label="회원가입으로 돌아가기",
                )
            except PhoneVerificationError as error:
                try:
                    view = await password_service.password_signup_phone(token, context)
                except InvalidVerificationTokenError:
                    return _account_error_page("가입 휴대전화 인증", error_page, 400)
                if not isinstance(view, PhoneView):
                    raise RuntimeError("Unexpected phone signup response")
                return _signup_phone_page(
                    None, None, token, view, message=str(error), status=error.status,
                    action_url=PASSWORD_SIGNUP_PHONE_PATH,
                    code_error=(
                        request.method == "POST" and action == "verify"
                        and not isinstance(error, PhoneAlreadyRegistered)
                    ),
                    offer_cancel_password_signup=isinstance(error, PhoneAlreadyRegistered),
                )
            if isinstance(result, PhoneView):
                resent = request.method == "POST" and action == "resend"
                return _signup_phone_page(
                    None, None, token, result, action_url=PASSWORD_SIGNUP_PHONE_PATH,
                    message="인증번호를 다시 보냈습니다." if resent else "",
                    message_tone="success",
                )
            if result.redirect_url:
                return RedirectResponse(result.redirect_url, status_code=303)
            destination = "https://fantra.co.kr/" if origin == "https://auth.wiseaccounting.co.kr" else "/login"
            return _account_error_page(
                "가입 완료", "이메일과 휴대전화 인증이 완료됐습니다.", 200,
                reauth_url=destination, login_label="로그인하기",
            )

    @app.get("/oauth2/account", include_in_schema=False)
    async def account_methods(request: Request) -> Response:
        return await render_account(request)

    @app.get("/oauth2/account/login", include_in_schema=False)
    async def account_login(request: Request) -> Response:
        if account_service is None:
            return _login_error_page("계정 설정을 사용할 수 없습니다.", 404)
        try:
            _query(request, allowed=frozenset())
            start = await account_service.account_login_start()
        except ParseError:
            return _account_error_page("내 정보", "올바르지 않은 로그인 요청입니다.", 400)
        except OidcServiceError as error:
            return _account_error_page(
                "내 정보", "잠시 후 로그인해 주세요.", error.status_code,
                reauth_url="/oauth2/account/login",
            )
        response = RedirectResponse(
            f"/oauth2/login?{urlencode({'transaction': start.transaction_id})}", status_code=303,
        )
        _set_transaction_cookies(response, start)
        return response

    def phone_notice_expired() -> Response:
        login_url = (
            "https://fantra.co.kr/" if origin == "https://auth.wiseaccounting.co.kr"
            else "/oauth2/account/login"
        )
        return _account_error_page(
            "휴대전화 인증", "로그인 요청이 만료됐습니다. 서비스에서 다시 로그인해 주세요.",
            401, reauth_url=login_url,
        )

    async def render_account(
        request: Request, *, message: str = "", status: int = 200, code_error: bool = False,
        duplicate_phone: bool = False,
    ) -> Response:
        from_phone_notice = request.query_params.get("notice") == "1"
        if account_service is None:
            return _login_error_page("계정 설정을 사용할 수 없습니다.", 404)
        try:
            account = await account_service.account_social_methods(
                request.cookies.get(SSO_COOKIE_NAME)
            )
        except OidcServiceError as error:
            if error.error == "login_required":
                if from_phone_notice:
                    return phone_notice_expired()
                return _account_error_page(
                    "내 정보", "로그인하면 내 정보를 확인할 수 있습니다.", error.status_code,
                    reauth_url="/oauth2/account/login",
                    login_label="로그인",
                )
            return _login_error_page(error.description, error.status_code)
        if from_phone_notice and not account.phone_notice:
            return phone_notice_expired()
        csrf, connected, welcome = account.csrf, account.providers, account.welcome
        social_rows: list[str] = []
        phone_section = ""
        phone_registered = False
        phone_view: PhoneView | None = None
        phone_csrf = csrf
        for provider in OAUTH_PROVIDERS:
            if provider not in connected and provider not in providers:
                continue
            if welcome and provider in connected:
                continue
            if provider not in connected and not account.link_enabled:
                continue
            action = "unlink" if provider in connected else "link"
            label = "연결 해제" if action == "unlink" else "연결"
            name = {"google": "Google", "naver": "네이버", "kakao": "카카오"}[provider]
            state = (
                '<span class="badge" data-status="ACTIVE">연결됨</span>'
                if provider in connected else '<span class="badge">연결 안 됨</span>'
            )
            social_rows.append(
                f'<form class="account-row" method="post" action="/oauth2/account/{action}">'
                f'<div class="account-provider"><strong>{name}</strong>{state}</div>'
                f'<input type="hidden" name="csrf_token" value="{html.escape(csrf, quote=True)}">'
                f'<input type="hidden" name="provider" value="{provider}">'
                f'<button class="secondary-button" type="submit">{name} {label}</button></form>'
            )
        if not welcome and getattr(account_service, "phone_verification_enabled", False):
            try:
                phone_csrf, phone = await account_service.account_phone(
                    request.cookies.get(SSO_COOKIE_NAME)
                )
            except OidcServiceError as error:
                if error.status_code != 403:
                    phone_section = (
                        '<p class="attention" role="alert">'
                        '휴대전화 인증 정보를 불러올 수 없습니다.</p>'
                    )
            else:
                phone_registered = phone.registered is not None
                phone_view = phone
                phone_section = _phone_section(
                    phone_csrf, phone, message=message, code_error=code_error,
                    phone_removal_blocked=account.phone_removal_blocked,
                    duplicate_phone=duplicate_phone,
                )
        welcome_note = ""
        continue_form = ""
        if welcome and account.link_enabled:
            welcome_note = (
                '<p class="panel-lead">Google·네이버·카카오 중 다른 방법으로 가입한 적이 있나요? '
                "이미 다른 계정에 연결된 방법은 그 계정에서 먼저 해제해 주세요.</p>"
            )
        if welcome:
            continue_form = (
                '<form method="post" action="/oauth2/account/continue">'
                f'<input type="hidden" name="csrf_token" value="{html.escape(csrf, quote=True)}">'
                '<button class="primary-button" type="submit">서비스로 계속하기</button></form>'
            )
        if account.phone_notice:
            return _phone_notice_page(
                phone_csrf, phone_view, registered=phone_registered, message=message,
                code_error=code_error, status=status,
            )
        back_link = ""
        if lab_customer_origin and not welcome and not account.phone_notice:
            back_link = (
                f'<a class="secondary-button account-back" '
                f'href="{html.escape(lab_customer_origin, quote=True)}/">'
                '외부 고객용 더미로 돌아가기</a>'
            )
        elif origin == "https://auth.wiseaccounting.co.kr" and not welcome and not account.phone_notice:
            back_link = (
                '<a class="secondary-button account-back" href="https://fantra.co.kr/">'
                'FANTRA로 돌아가기</a>'
            )
        social = "".join(social_rows) or '<p class="panel-lead">관리할 소셜 계정이 없습니다.</p>'
        link_notice = (
            '<p class="attention" role="alert">소셜 계정을 연결하지 못했습니다: '
            f"{html.escape(account.link_notice)}"
            + (" 연결하려면 아래에서 다시 연결해 주세요." if account.link_enabled else "")
            + "</p>"
            if account.link_notice else ""
        )
        return HTMLResponse(
            '<!doctype html><html lang="ko"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            '<link rel="stylesheet" href="/assets/admin-dashboard.css?v=20261115-security-highlight">'
            '<link rel="stylesheet" href="/assets/account.css?v=3">'
            f"{_PHONE_JS}"
            '<title>내 정보 · Wise Accounting</title></head><body>'
            '<main class="account-shell"><header class="topbar account-topbar">'
            '<div><p class="eyebrow">Wise Accounting 통합계정</p><h1>내 정보</h1></div>'
            f'{back_link}</header>'
            '<section class="panel account-card" aria-labelledby="account-identity-heading">'
            '<h2 id="account-identity-heading">현재 로그인한 계정</h2>'
            '<dl class="account-identity">'
            f'<div><dt>이름</dt><dd>{html.escape(account.name or "미등록")}</dd></div>'
            f'<div><dt>이메일</dt><dd>{html.escape(account.email or "미등록")}</dd></div>'
            '</dl></section>'
            '<section class="panel account-card" aria-labelledby="account-social-heading">'
            '<h2 id="account-social-heading">로그인 방법 관리</h2>'
            f'{link_notice}{welcome_note}<div class="account-rows">{social}</div>'
            f"{continue_form}</section>"
            f'{phone_section}</main></body></html>',
            status_code=status,
        )

    @app.get("/oauth2/account/phone", include_in_schema=False)
    async def account_phone() -> Response:
        return RedirectResponse("/oauth2/account#phone", status_code=303)

    @app.post("/oauth2/account/phone", include_in_schema=False)
    async def change_account_phone(request: Request) -> Response:
        title = "휴대전화 인증"
        if account_service is None or not account_service.phone_verification_enabled:
            return _account_error_page(title, "이 기능을 사용할 수 없습니다.", 404)
        token = request.cookies.get(SSO_COOKIE_NAME)
        from_phone_notice = request.query_params.get("notice") == "1"
        try:
            _require_origin(request, origin)
            values = await _form(
                request, allowed=frozenset({"csrf_token", "action", "value", "request_id"})
            )
            action = values.get("action")
            if action not in {"send", "resend", "verify", "remove"}:
                raise ParseError("invalid phone action")
            form = _required_fields(values, ("csrf_token", "request_id"))
            if from_phone_notice:
                account = await account_service.account_social_methods(token)
                if not account.phone_notice:
                    return phone_notice_expired()
            await account_service.account_phone(
                token,
                csrf=_bounded(form["csrf_token"], 128),
                action=action,
                request_id=_bounded(form["request_id"], 64),
                value=values.get("value", "")[:64],
                address=_context(request).ip_address or "unknown",
            )
        except ParseError:
            return _account_error_page(title, "요청을 확인할 수 없습니다.", 400)
        except OidcServiceError as error:
            if error.error == "login_required":
                if from_phone_notice:
                    return phone_notice_expired()
                return _account_error_page(
                    title,
                    f"{error.description} 다시 로그인한 뒤 내 정보에서 요청을 다시 진행해 주세요.",
                    error.status_code,
                    reauth_url="/oauth2/account/login",
                )
            return _account_error_page(title, error.description, error.status_code)
        except PhoneVerificationError as error:
            return await render_account(
                request, message=str(error), status=error.status,
                code_error=action == "verify" and not isinstance(error, PhoneAlreadyRegistered),
                duplicate_phone=isinstance(error, PhoneAlreadyRegistered),
            )
        destination = (
            "/oauth2/account?notice=1#phone-notice" if from_phone_notice else "/oauth2/account#phone"
        )
        return RedirectResponse(destination, status_code=303)

    @app.post("/oauth2/account/{action}", include_in_schema=False)
    async def change_account_method(action: str, request: Request) -> Response:
        if account_service is None or action not in {"link", "unlink", "continue"}:
            return _login_error_page("계정 설정을 사용할 수 없습니다.", 404)
        title = {
            "link": "로그인 방법을 연결할 수 없습니다",
            "unlink": "로그인 방법을 해제할 수 없습니다",
            "continue": "가입을 계속할 수 없습니다",
        }[action]
        try:
            _require_origin(request, origin)
            if action == "continue":
                fields_for_continue = ("csrf_token",)
                values = _required_fields(
                    await _form(request, allowed=frozenset(fields_for_continue)),
                    fields_for_continue,
                )
                result = await account_service.continue_social_signup(
                    request.cookies.get(SSO_COOKIE_NAME),
                    _bounded(values["csrf_token"], 128),
                    _context(request),
                )
                response = RedirectResponse(result.redirect_url, status_code=303)
                _set_session_cookie(response, result)
                return response
            fields = ("csrf_token", "provider")
            form = _required_fields(await _form(request, allowed=frozenset(fields)), fields)
            provider = _provider(form["provider"])
            csrf = _bounded(form["csrf_token"], 128)
            token = request.cookies.get(SSO_COOKIE_NAME)
            if action == "unlink":
                await account_service.unlink_account_social(
                    token, csrf, provider, providers, _context(request)
                )
                return RedirectResponse("/oauth2/account", status_code=303)
            if provider not in providers:
                raise ParseError("disabled provider")
            destination = await account_service.start_account_link(token, csrf, provider)
        except ParseError:
            return _account_error_page(title, "계정 변경 요청을 확인할 수 없습니다.", 400)
        except OidcServiceError as error:
            if error.error == "login_required":
                return _account_error_page(
                    title, error.description, error.status_code,
                    reauth_url="/oauth2/account/login", login_label="다시 로그인",
                )
            return _account_error_page(title, error.description, error.status_code)
        # A link navigation avoids extending the form-action CSP to third-party providers.
        return HTMLResponse(
            '<!doctype html><html lang="ko"><meta charset="utf-8">'
            "<title>소셜 계정 연결</title><h1>소셜 계정 연결</h1>"
            f'<a href="{html.escape(destination, quote=True)}">소셜 계정 인증 계속하기</a></html>'
        )

    @app.get("/oauth2/session", include_in_schema=False)
    async def session_page(request: Request) -> Response:
        csrf = await service.session_logout_token(request.cookies.get(SSO_COOKIE_NAME))
        if csrf is None:
            response = HTMLResponse(
                '<!doctype html><html lang="ko"><meta charset="utf-8">'
                "<h1>중앙 SSO 세션이 없습니다.</h1></html>"
            )
            _clear_session_cookie(response)
            return response
        return HTMLResponse(
            '<!doctype html><html lang="ko"><meta charset="utf-8"><h1>중앙 SSO 로그인 상태</h1>'
            '<p><a href="/oauth2/account">로그인 방법 관리</a></p>'
            "<p>종료하면 다음 서비스 로그인 시 다시 인증해야 합니다. "
            "각 서비스의 기존 로그인은 별도입니다.</p>"
            '<form method="post" action="/oauth2/session/logout">'
            f'<input type="hidden" name="csrf_token" value="{html.escape(csrf, quote=True)}">'
            "<button>중앙 SSO 세션 종료</button></form></html>"
        )

    @app.post("/oauth2/session/logout", include_in_schema=False)
    async def session_logout(request: Request) -> Response:
        try:
            _require_origin(request, origin)
            if request.scope.get("query_string"):
                raise ParseError("query not allowed")
            values = await _form(request, allowed=frozenset({"csrf_token"}))
            csrf = _bounded(_required_fields(values, ("csrf_token",))["csrf_token"], 128)
            await service.end_session(request.cookies.get(SSO_COOKIE_NAME), csrf, _context(request))
        except ParseError:
            return _oauth_error("invalid_request", "Invalid logout request", 400)
        response = HTMLResponse(
            '<!doctype html><html lang="ko"><meta charset="utf-8">'
            "<h1>중앙 SSO 세션을 종료했습니다.</h1>"
            "<p>서비스로 돌아가 다시 로그인할 수 있습니다.</p></html>"
        )
        _clear_session_cookie(response)
        return response

    @app.post("/oauth2/token", include_in_schema=False)
    async def token(request: Request) -> Response:
        if request.scope.get("query_string"):
            return _oauth_error("invalid_request", "Query parameters are not allowed", 400)
        try:
            values = await _form(request, allowed=_TOKEN_FIELDS)
            credentials = extract_client_credentials(request.headers, values)
            if values.get("grant_type") == "client_credentials":
                return await _service_token(service_auth, credentials, values)
            required = _required_fields(values, ("grant_type", "code", "redirect_uri"))
            code_verifier = _optional_bounded(values, "code_verifier", 128)
            result = await service.exchange_code(
                TokenExchangeInput(
                    client_id=credentials.client_id,
                    client_secret=credentials.client_secret,
                    grant_type=_bounded(required["grant_type"], 64),
                    code=_bounded(required["code"], 4_096),
                    redirect_uri=_bounded(required["redirect_uri"], 2_048),
                    code_verifier=code_verifier,
                ),
                _context(request),
            )
        except ClientAuthenticationError:
            return _oauth_error(
                "invalid_client",
                "Client authentication failed",
                401,
                authenticate='Basic realm="oauth2/token"',
            )
        except ParseError:
            return _oauth_error("invalid_request", "Invalid token request", 400)
        except OidcServiceError as error:
            return _service_error_response(error)
        return JSONResponse(
            {
                "access_token": result.access_token,
                "token_type": result.token_type,
                "expires_in": result.expires_in,
                "id_token": result.id_token,
            }
        )

    @app.get("/oauth2/userinfo", include_in_schema=False)
    async def userinfo(request: Request) -> Response:
        if request.scope.get("query_string"):
            return _oauth_error("invalid_request", "Query parameters are not allowed", 400)
        try:
            token_value = _bearer_token(request)
            result = await service.userinfo(token_value)
        except ParseError:
            return _oauth_error(
                "invalid_token",
                "A valid bearer token is required",
                401,
                authenticate="Bearer",
            )
        except OidcServiceError as error:
            return _service_error_response(error, bearer=True)
        payload: dict[str, object] = {
            "sub": result.sub,
            "email_verified": result.email_verified,
            "groups": list(result.groups),
        }
        if result.email is not None:
            payload["email"] = result.email
        if result.name is not None:
            payload["name"] = result.name
        if result.phone_verified is not None:
            payload["phone_number_verified"] = result.phone_verified
        payload.update(account_claims(result.account_type, result.account_expires_at))
        return JSONResponse(payload, headers={"cache-control": "no-store"})

    if (portal_service is None) != (admin_services is None):
        raise ValueError("Both admin portal services are required")
    if portal_service is not None and admin_services is not None:
        from .admin_portal import register_admin_portal

        register_admin_portal(
            app,
            service=portal_service,
            admin_services=admin_services,
            invitation_service=invitation_service,
            origin=origin,
            static_root=assets.parent,
            login_template=login_template,
        )
    if (
        service_auth is not None
        and service_auth.enabled
        and (service_invitations is not None or service_password_change is not None)
    ):
        from .service_api import register_service_routes

        register_service_routes(app, service_auth, service_invitations, service_password_change)

    return app


def _canonical_origin(value: str) -> str:
    parsed = urlsplit(value)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise ValueError("OIDC public origin must be a canonical HTTPS origin")
    return value.rstrip("/")


def _query(request: Request, *, allowed: frozenset[str]) -> dict[str, str]:
    raw = cast(bytes, request.scope.get("query_string", b""))
    values = parse_urlencoded(raw, max_bytes=MAX_QUERY_BYTES)
    if not set(values).issubset(allowed):
        raise ParseError("unsupported parameter")
    return values


async def _form(request: Request, *, allowed: frozenset[str]) -> dict[str, str]:
    content_types = request.headers.getlist("content-type")
    if len(content_types) != 1:
        raise ParseError("content type is required")
    pieces = [piece.strip() for piece in content_types[0].split(";")]
    if pieces[0].lower() != "application/x-www-form-urlencoded":
        raise ParseError("unsupported content type")
    if len(pieces) > 2 or (len(pieces) == 2 and pieces[1].lower() != "charset=utf-8"):
        raise ParseError("unsupported content type parameter")
    content_lengths = request.headers.getlist("content-length")
    if len(content_lengths) > 1:
        raise ParseError("invalid content length")
    length = content_lengths[0] if content_lengths else None
    if length is not None:
        try:
            if int(length) < 0 or int(length) > MAX_FORM_BYTES:
                raise ParseError("form is too large")
        except ValueError as error:
            raise ParseError("invalid content length") from error
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > MAX_FORM_BYTES:
            raise ParseError("form is too large")
    values = parse_urlencoded(bytes(body), max_bytes=MAX_FORM_BYTES)
    if not set(values).issubset(allowed):
        raise ParseError("unsupported form field")
    return values


def _required_fields(values: dict[str, str], names: tuple[str, ...]) -> dict[str, str]:
    if any(name not in values or not values[name] for name in names):
        raise ParseError("missing required field")
    return values


def _bounded(value: str, limit: int) -> str:
    if (
        not value
        or len(value) > limit
        or any(ord(character) < 32 or 127 <= ord(character) <= 159 for character in value)
    ):
        raise ParseError("invalid field value")
    return value


def _nonempty_sized(value: str, limit: int) -> str:
    if not value or len(value) > limit:
        raise ParseError("invalid field value")
    return value


def _optional_bounded(values: dict[str, str], name: str, limit: int) -> str | None:
    value = values.get(name)
    return None if value is None else _bounded(value, limit)


def _provider(value: str) -> OAuthProvider:
    if value not in OAUTH_PROVIDERS:
        raise ParseError("unsupported provider")
    return value


def _context(request: Request) -> OidcRequestContext:
    address = request.client.host if request.client is not None else None
    if address is not None and len(address) > 255:
        address = None
    user_agent = request.headers.get("user-agent")
    if user_agent is not None:
        if any(ord(character) < 32 or 127 <= ord(character) <= 159 for character in user_agent):
            user_agent = None
        else:
            user_agent = user_agent.strip()[:512] or None
    return OidcRequestContext(
        address, user_agent, request.cookies.get(SSO_COOKIE_NAME),
        request.cookies.get(PHONE_LINK_COOKIE),
    )


def _require_origin(request: Request, public_origin: str) -> None:
    origins = request.headers.getlist("origin")
    if len(origins) != 1 or origins[0] != public_origin:
        raise ParseError("invalid origin")


def _set_session_cookie(response: Response, result: AuthorizationResult) -> None:
    if result.clear_phone_link:
        response.delete_cookie(
            PHONE_LINK_COOKIE, path="/oauth2", secure=True, httponly=True, samesite="lax",
        )
    if result.session_token is not None:
        response.set_cookie(
            SSO_COOKIE_NAME,
            result.session_token,
            max_age=result.session_max_age,
            secure=True,
            httponly=True,
            samesite="lax",
            path="/",
        )


def _clear_session_cookie(response: Response) -> None:
    response.delete_cookie(SSO_COOKIE_NAME, path="/", secure=True, httponly=True, samesite="lax")


def _cookie_suffix(transaction: str) -> str:
    return hashlib.sha256(transaction.encode("utf-8")).hexdigest()[:24]


def _cookie_names(transaction: str) -> tuple[str, str]:
    suffix = _cookie_suffix(transaction)
    return f"wiseacct_oidc_binding_{suffix}", f"wiseacct_oidc_csrf_{suffix}"


def _set_transaction_cookies(response: Response, start: AuthorizationStart) -> None:
    binding_name, csrf_name = _cookie_names(start.transaction_id)
    for name, value in ((binding_name, start.browser_binding), (csrf_name, start.csrf_token)):
        response.set_cookie(
            name,
            value,
            max_age=_COOKIE_MAX_AGE_SECONDS,
            secure=True,
            httponly=True,
            samesite="lax",
            path=_COOKIE_PATH,
        )


def _transaction_cookies(request: Request, transaction: str) -> tuple[str | None, str | None]:
    binding_name, csrf_name = _cookie_names(transaction)
    return request.cookies.get(binding_name), request.cookies.get(csrf_name)


def _clear_transaction_cookies(response: Response, transaction: str) -> None:
    for name in _cookie_names(transaction):
        response.delete_cookie(name, path=_COOKIE_PATH, secure=True, httponly=True, samesite="lax")


# 소셜 로그인 버튼: (로고 SVG, 문구). 포털 화면(static/auth-portal.html)과 같은 로고를 쓴다.
_SOCIAL_BUTTONS: dict[str, tuple[str, str]] = {
    "google": (
        '<svg viewBox="0 0 48 48" focusable="false"><path fill="#EA4335" d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z"/><path fill="#4285F4" d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z"/><path fill="#FBBC05" d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z"/><path fill="#34A853" d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z"/></svg>',
        "Google 계정으로 계속",
    ),
    "naver": (
        '<svg viewBox="0 0 20 20" focusable="false"><path fill="#ffffff" d="M13.56 10.7 6.17 0H0v20h6.44V9.3L13.83 20H20V0h-6.44z"/></svg>',
        "네이버 계정으로 계속",
    ),
    "kakao": (
        '<svg viewBox="0 0 24 24" focusable="false"><path fill="#000000" d="M12 3C6.48 3 2 6.58 2 11c0 2.83 1.88 5.32 4.71 6.74l-.96 3.53c-.08.31.27.56.54.38l4.2-2.78c.5.06 1 .1 1.51.1 5.52 0 10-3.58 10-8S17.52 3 12 3z"/></svg>',
        "카카오 계정으로 계속",
    ),
}


def _render_login(
    template: str,
    transaction: str,
    csrf: str,
    *,
    providers: tuple[OAuthProvider, ...],
    error: str | None = None,
    status_code: int = 200,
    phone_link: bool = False,
    link_target: str | None = None,
) -> HTMLResponse:
    error_block = (
        "" if error is None else f'<p class="oidc-error" role="alert">{html.escape(error)}</p>'
    )
    if phone_link:
        target = (
            f"<strong>{html.escape(link_target)}</strong> 계정으로 로그인하면 "
            if link_target else "기존 계정으로 로그인하면 "
        )
        error_block += (
            f'<p class="notice" role="status">{target}'
            "방금 사용한 소셜 계정이 연결됩니다. 다른 계정으로 로그인하면 연결되지 않습니다.</p>"
        )
    provider_links = "".join(
        f'<a class="google-button social-{provider}" href="/oauth2/providers/{provider}/start'
        f'?transaction={quote(transaction, safe="")}">'
        f'<span class="social-icon" aria-hidden="true">{_SOCIAL_BUTTONS[provider][0]}</span>'
        f"{_SOCIAL_BUTTONS[provider][1]}</a>"
        for provider in providers
    )
    provider_block = (
        f'<nav class="oidc-providers" aria-label="소셜 로그인">{provider_links}</nav>'
        '<div class="oidc-divider"><span>또는 이메일로 로그인</span></div>'
        if provider_links
        else ""
    )
    rendered = (
        template.replace("{{TRANSACTION}}", html.escape(transaction, quote=True))
        .replace("{{TRANSACTION_URL}}", quote(transaction, safe=""))
        .replace("{{CSRF_TOKEN}}", html.escape(csrf, quote=True))
        .replace("{{ERROR_BLOCK}}", error_block)
        .replace("{{PROVIDER_BLOCK}}", provider_block)
    )
    return HTMLResponse(rendered, status_code=status_code)


async def _social_signup_form(
    request: Request, origin: str, field: str
) -> tuple[str, str, str, str]:
    _require_origin(request, origin)
    fields = ("transaction", "csrf_token", field)
    values = _required_fields(await _form(request, allowed=frozenset(fields)), fields)
    transaction = _bounded(values["transaction"], 512)
    csrf = _bounded(values["csrf_token"], 512)
    binding, cookie_csrf = _transaction_cookies(request, transaction)
    if not binding or cookie_csrf != csrf:
        raise ParseError("invalid signup browser binding")
    return transaction, binding, csrf, _bounded(values[field], 512)


def _social_link_redirect(start: PhoneLinkStart) -> RedirectResponse:
    response = RedirectResponse(start.redirect_url, status_code=303)
    response.set_cookie(
        PHONE_LINK_COOKIE, start.cookie, max_age=PHONE_LINK_TTL_SECONDS,
        secure=True, httponly=True, samesite="lax", path="/oauth2",
    )
    return response


def _social_signup_email_sent_page(
    transaction: str, csrf: str, email: str, challenge: str | None, *, error: str = "",
) -> HTMLResponse:
    hidden = (
        f'<input type="hidden" name="transaction" value="{html.escape(transaction, quote=True)}">'
        f'<input type="hidden" name="csrf_token" value="{html.escape(csrf, quote=True)}">'
    )
    action = 'method="post" action="/oauth2/social-signup/email"'
    email_field = f'<input type="hidden" name="email" value="{html.escape(email, quote=True)}">'
    code_form = (
        f'<form class="auth-form" method="post" action="/oauth2/social-signup/code">'
        f'{hidden}{email_field}'
        f'<input type="hidden" name="challenge" value="{html.escape(challenge or "", quote=True)}">'
        '<label>이메일 인증번호 <input name="code" inputmode="numeric" '
        'autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required></label>'
        '<button type="submit">이메일 인증하기</button></form>'
    )
    notice = (
        f'<p class="notice" data-tone="error" role="alert">{html.escape(error)}</p>'
        if error else ""
    )
    return HTMLResponse(
        '<!doctype html><html lang="ko"><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<link rel="stylesheet" href="/assets/auth.css?v=20261221a">'
        '<title>확인 메일을 보냈습니다</title><main class="auth-shell">'
        '<section class="auth-panel"><h1>확인 메일을 보냈습니다</h1>'
        f"<p><strong>{html.escape(email)}</strong>(으)로 확인 메일을 보냈습니다. "
        "메일에서 확인한 인증번호를 이 화면에 입력해 주세요.</p>"
        f"{notice}{code_form}"
        f'<form class="auth-form" {action}>{hidden}'
        f"{email_field}"
        '<button type="submit">메일이 오지 않았다면 다시 보내기</button></form>'
        f'<form class="auth-form" {action}>{hidden}'
        '<label>다른 이메일로 받기 <input type="email" name="email" required '
        'autocomplete="email"></label>'
        '<button type="submit">이 주소로 보내기</button></form>'
        "</section></main></html>",
        status_code=400 if error else 200,
        headers={"referrer-policy": "origin"},
    )


def _social_signup_page(
    transaction: str, csrf: str, *, email: str = "", token: str | None = None
) -> HTMLResponse:
    if token is None:
        action = "email"
        title = "이메일 주소 확인"
        field = (
            '<label>이메일 <input type="email" name="email" required '
            f'value="{html.escape(email, quote=True)}"></label>'
        )
        button = "확인 메일 보내기"
    else:
        action = "confirm"
        title = "이메일 인증 완료"
        field = f'<input type="hidden" name="token" value="{html.escape(token, quote=True)}">'
        button = "인증하고 계속하기"
    return HTMLResponse(
        '<!doctype html><html lang="ko"><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<link rel="stylesheet" href="/assets/auth.css?v=20261221a">'
        f'<title>{title}</title><main class="auth-shell">'
        f'<section class="auth-panel"><h1>{title}</h1>'
        f'<form method="post" action="/oauth2/social-signup/{action}">'
        f'<input type="hidden" name="transaction" value="{html.escape(transaction, quote=True)}">'
        f'<input type="hidden" name="csrf_token" value="{html.escape(csrf, quote=True)}">'
        f'{field}<button type="submit">{button}</button></form></section></main></html>',
        headers={"referrer-policy": "origin"},
    )


PHONE_ASSET_VERSION = "20261221a"
_AUTH_CSS = f'<link rel="stylesheet" href="/assets/auth.css?v={PHONE_ASSET_VERSION}">'
_PHONE_JS = f'<script defer src="/assets/phone.js?v={PHONE_ASSET_VERSION}"></script>'
_INVALID_CODE = ' aria-invalid="true" aria-describedby="phone-message"'
_LAB_PHONE_HINT = "Wise Lab 테스트 번호 010-0000-0000~010-0000-0009를 사용할 수 있습니다."


def _seconds_left(deadline: int | None, now: int) -> int | None:
    if deadline is None:
        return None
    return min(max(deadline - now, 0), 3600)


def _clock(seconds: int) -> str:
    return f"{seconds // 60}:{seconds % 60:02d}"


def _phone_steps(
    action_url: str,
    hidden: Callable[[], str],
    view: PhoneView,
    *,
    verify_label: str,
    message: str = "",
    message_tone: str = "error",
    code_error: bool = False,
    now: int | None = None,
) -> str:
    """Number step, then code step: the auth.css phone verification flow."""
    now = int(time.time()) if now is None else now
    url = html.escape(action_url, quote=True)

    def form(action: str, inner: str, css: str = "auth-form") -> str:
        return (
            f'<form class="{css}" method="post" action="{url}">{hidden()}'
            f'<input type="hidden" name="action" value="{action}">{inner}</form>'
        )

    notice = ""
    if message:
        role = "alert" if message_tone == "error" else "status"
        notice = (
            f'<p class="notice" data-tone="{message_tone}" role="{role}" id="phone-message">'
            f"{html.escape(message)}</p>"
        )
    hint = "문자로 6자리 인증번호를 보냅니다." if view.sends_sms else _LAB_PHONE_HINT
    send = form(
        "send",
        '<label><span>휴대전화 번호</span>'
        '<input name="value" type="tel" inputmode="tel" autocomplete="tel"'
        ' placeholder="010-1234-5678" maxlength="24" required>'
        f'<span class="field-hint">{hint}</span></label>'
        '<button class="primary-button" type="submit">인증번호 받기</button>',
    )
    if not view.pending:
        return notice + send
    left = _seconds_left(view.expires_at, now)
    wait = _seconds_left(view.resend_at, now) or 0
    timer = (
        f'<span class="timer" data-phone-expires="{left}" aria-live="off">'
        f"{_clock(left)} 남음</span>"
        if left is not None else ""
    )
    invalid = _INVALID_CODE if code_error and message else ""
    lab = (
        f'<p class="field-hint">랩 수신함 <code>{html.escape(view.lab_code)}</code></p>'
        if view.lab_code else ""
    )
    return (
        f"{notice}{send}"
        '<p class="field-hint">'
        f'<strong>{html.escape(view.pending)}</strong>로 보낸 인증번호를 입력해 주세요.'
        "</p>"
        f"{lab}"
        + form(
            "verify",
            f'<label><span class="label-row"><span>인증번호 6자리</span>{timer}</span>'
            '<input class="code-input" name="value" inputmode="numeric" pattern="[0-9]{6}"'
            f' maxlength="6" autocomplete="one-time-code" required{invalid}></label>'
            f'<button class="primary-button" type="submit">{html.escape(verify_label)}</button>',
        )
        + form(
            "resend",
            f'<button class="text-button" type="submit" data-phone-resend="{wait}">'
            "인증번호 다시 받기</button>",
            css="link-row center",
        )
    )


def _signup_login_url(origin: str) -> str:
    if origin == "https://auth.wiseaccounting.co.kr":
        return "https://fantra.co.kr/login"
    return "/login"


def _social_email_registered_page(
    transaction: str,
    csrf: str,
    token: str,
    error: SocialEmailDuplicate,
    *,
    login_url: str,
) -> HTMLResponse:
    """Signup reached an existing account: sign in first, then link (never auto-link)."""
    if error.offer_link:
        fields = "".join(
            f'<input type="hidden" name="{name}" value="{html.escape(value, quote=True)}">'
            for name, value in (
                ("transaction", transaction), ("csrf_token", csrf), ("token", token)
            )
        )
        action = (
            '<form class="auth-form" method="post" action="/oauth2/social-signup/phone">'
            f'{fields}<input type="hidden" name="action" value="link">'
            '<button class="primary-button" type="submit">기존 계정으로 로그인하고 연결</button>'
            "</form>"
            '<p class="fine-print">로그인하지 않으면 아무것도 연결되지 않습니다. '
            "연결은 10분 안에 로그인해야 완료됩니다.</p>"
        )
    else:
        action = (
            f'<p><a class="primary-button" href="{html.escape(login_url, quote=True)}">'
            "로그인 화면으로</a></p>"
        )
    return HTMLResponse(
        '<!doctype html><html lang="ko"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"{_AUTH_CSS}"
        "<title>이미 가입된 이메일 · 회원가입</title></head><body><main class=\"auth-shell\">"
        '<section class="auth-panel" aria-labelledby="auth-title">'
        '<div class="heading-group"><h1 id="auth-title">이미 가입된 이메일입니다</h1>'
        f'<p role="alert">{html.escape(error.description)}</p></div>'
        f"{action}</section></main></body></html>",
        status_code=error.status_code,
        headers={"referrer-policy": "origin", "cache-control": "no-store",
                 OIDC_SERVICE_FORM_HEADER: "1"},
    )


def _signup_phone_page(
    transaction: str | None,
    csrf: str | None,
    token: str,
    view: PhoneView,
    *,
    message: str = "",
    message_tone: str = "error",
    code_error: bool = False,
    status: int = 200,
    action_url: str = "/oauth2/social-signup/phone",
    existing_login_url: str | None = None,
    offer_phone_link: bool = False,
    offer_cancel_password_signup: bool = False,
) -> HTMLResponse:
    fields = "".join(
        f'<input type="hidden" name="{name}" value="{html.escape(value, quote=True)}">'
        for name, value in (("transaction", transaction), ("csrf_token", csrf), ("token", token))
        if value is not None
    )
    steps = _phone_steps(
        action_url, lambda: fields, view, verify_label="인증하고 가입 완료",
        message=message, message_tone=message_tone, code_error=code_error,
    )
    existing_login = (
        f'<p><a href="{html.escape(existing_login_url, quote=True)}">'
        "기존 계정으로 로그인</a></p>"
        if existing_login_url else ""
    )
    if offer_phone_link:
        existing_login = (
            '<p>기존 계정으로 로그인하면 방금 사용한 소셜 계정이 연결됩니다.</p>'
            f'<form class="auth-form" method="post" action="{html.escape(action_url, quote=True)}">'
            f'{fields}<input type="hidden" name="action" value="link">'
            '<button class="secondary-button" type="submit">기존 계정으로 로그인</button></form>'
        )
    headers = {"referrer-policy": "origin"}
    if offer_cancel_password_signup:
        existing_login = (
            '<p>다른 휴대전화 번호로 가입을 계속하거나, '
            '이번 가입을 취소하고 기존 계정으로 로그인할 수 있습니다.</p>'
            f'<form class="auth-form" method="post" action="{html.escape(action_url, quote=True)}">'
            f'{fields}<input type="hidden" name="action" value="cancel">'
            '<button class="secondary-button" type="submit">'
            '가입 취소하고 기존 계정으로 로그인</button></form>'
        )
        headers[OIDC_SERVICE_FORM_HEADER] = "1"
    return HTMLResponse(
        '<!doctype html><html lang="ko"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"{_AUTH_CSS}{_PHONE_JS}"
        '<title>휴대전화 인증 · 회원가입</title></head><body><main class="auth-shell">'
        '<section class="auth-panel" aria-labelledby="auth-title">'
        '<p class="step-label">회원가입 마지막 단계</p>'
        '<div class="heading-group"><h1 id="auth-title">휴대전화 인증</h1>'
        "<p>가입을 마치려면 본인 휴대전화로 인증해 주세요.</p></div>"
        f"{steps}{existing_login}"
        '<p class="fine-print">휴대전화 번호는 본인 확인과 계정 보호에만 사용합니다.</p>'
        "</section></main></body></html>",
        status_code=status,
        headers=headers,
    )


def _phone_notice_page(
    csrf: str,
    view: PhoneView | None,
    *,
    registered: bool,
    message: str = "",
    code_error: bool = False,
    status: int = 200,
) -> HTMLResponse:
    """The one-time phone prompt shown right after a customer logs in."""
    escaped_csrf = html.escape(csrf, quote=True)

    def hidden() -> str:
        return (
            f'<input type="hidden" name="csrf_token" value="{escaped_csrf}">'
            f'<input type="hidden" name="request_id" value="{secrets.token_urlsafe(18)}">'
        )

    continue_form = (
        '<form class="{css}" method="post" action="/oauth2/account/continue">'
        f'<input type="hidden" name="csrf_token" value="{escaped_csrf}">'
        '<button class="{button}" type="submit">{label}</button></form>'
    )
    if registered:
        body = (
            '<p class="notice" data-tone="success" role="status">휴대전화 번호가 인증됐습니다.</p>'
            + continue_form.format(
                css="auth-form", button="primary-button", label="서비스로 계속하기"
            )
        )
    elif view is None:
        body = (
            '<p class="notice" data-tone="error" role="alert">'
            "휴대전화 인증 정보를 불러올 수 없습니다.</p>"
            + continue_form.format(css="link-row center", button="text-button", label="나중에 하기")
        )
    else:
        body = _phone_steps(
            "/oauth2/account/phone?notice=1", hidden, view, verify_label="인증하고 계속하기",
            message=message, code_error=code_error,
        ) + continue_form.format(css="link-row center", button="text-button", label="나중에 하기")
    return HTMLResponse(
        '<!doctype html><html lang="ko"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"{_AUTH_CSS}{_PHONE_JS}"
        '<title>휴대전화 인증 · Wise Accounting</title></head><body>'
        '<main class="auth-shell" id="phone-notice">'
        '<section class="auth-panel" aria-labelledby="auth-title">'
        '<div class="heading-group"><h1 id="auth-title">휴대전화 번호 등록</h1>'
        "<p>계정을 안전하게 지키고 분실 시 본인 확인을 위해 "
        "휴대전화 번호를 등록해 주세요.</p></div>"
        f"{body}</section></main></body></html>",
        status_code=status,
    )


def _phone_section(
    csrf: str, view: PhoneView, *, message: str = "", code_error: bool = False,
    now: int | None = None, phone_removal_blocked: bool = False, duplicate_phone: bool = False,
) -> str:
    now = int(time.time()) if now is None else now
    form_url = "/oauth2/account/phone"

    def form(action: str, label: str, fields: str = "", style: str = "", extra: str = "") -> str:
        style = style or {
            "send": "primary-button", "verify": "primary-button", "remove": "danger-button"
        }.get(action, "secondary-button")
        return (
            f'<form class="account-form" method="post" action="{form_url}">'
            f'<input type="hidden" name="csrf_token" value="{html.escape(csrf, quote=True)}">'
            f'<input type="hidden" name="request_id" value="{secrets.token_urlsafe(18)}">'
            f'<input type="hidden" name="action" value="{action}">'
            f'{fields}<button class="{style}" type="submit"{extra}>{label}</button></form>'
        )

    def local_time(value: datetime) -> str:
        return value.astimezone(ZoneInfo("Asia/Seoul")).strftime("%Y-%m-%d %H:%M KST")

    content = [
        '<section id="phone" class="panel account-card" aria-labelledby="account-phone-heading">',
        '<h2 id="account-phone-heading">휴대전화</h2>',
        '<p class="panel-lead">입력한 휴대전화 번호로 인증 문자를 보냅니다.</p>'
        if view.sends_sms else f'<p class="panel-lead">{_LAB_PHONE_HINT}</p>',
    ]
    if message:
        content.append(
            f'<p class="attention" role="alert" id="phone-message">{html.escape(message)}</p>'
        )
    if duplicate_phone:
        content.append(
            '<p><a href="/oauth2/account/login">'
            "번호가 등록된 다른 계정으로 로그인</a></p>"
        )
    if view.registered and view.verified_at:
        content.append(
            '<div class="account-row account-phone-state"><div>'
            f'<strong>{html.escape(view.registered)}</strong> '
            '<span class="badge" data-status="ACTIVE">인증 완료</span>'
            f'<p class="panel-lead">마지막 인증 {local_time(view.verified_at)}</p></div></div>'
        )
    elif not view.pending:
        content.append("<p>등록된 번호가 없습니다.</p>")
    field_label = "새 휴대전화 번호" if view.registered else "휴대전화 번호"
    send = form(
        "send",
        "인증번호 받기",
        f'<label>{field_label} <input name="value" type="tel" inputmode="tel" autocomplete="tel" '
        'placeholder="010-1234-5678" maxlength="24" required></label>',
    )
    if view.pending:
        left = _seconds_left(view.expires_at, now)
        wait = _seconds_left(view.resend_at, now) or 0
        timer = (
            f'<span class="account-phone-timer" data-phone-expires="{left}">'
            f"{_clock(left)} 남음</span>"
            if left is not None else ""
        )
        invalid = _INVALID_CODE if code_error and message else ""
        prefix = "새 번호 " if view.registered else ""
        content.extend((
            '<div class="account-phone-step">',
            send,
            f'<p class="panel-lead">{prefix}<strong>{html.escape(view.pending)}</strong>'
            "로 보냈습니다.</p>",
            f'<p class="account-inbox">랩 수신함 <code>{html.escape(view.lab_code)}</code></p>'
            if view.lab_code else "",
            form(
                "verify", "인증하고 번호 변경" if view.registered else "인증하고 등록",
                f'<label><span class="account-phone-label">인증번호 6자리{timer}</span>'
                '<input name="value" inputmode="numeric" pattern="[0-9]{6}" maxlength="6"'
                f' autocomplete="one-time-code" required{invalid}></label>',
            ),
            form(
                "resend", "인증번호 다시 받기", style="account-text-button",
                extra=f' data-phone-resend="{wait}"',
            ),
            "</div>",
        ))
    elif view.registered:
        content.append(
            '<details class="account-phone-edit"><summary>번호 변경</summary>'
            '<p class="panel-lead">새 번호를 인증하면 기존 번호가 바뀝니다.</p>'
            f"{send}</details>"
        )
    else:
        content.append(send)
    if view.registered and phone_removal_blocked:
        content.append(
            '<p class="panel-lead">등록 번호는 삭제할 수 없습니다. '
            "새 번호를 인증해 변경해 주세요.</p>"
        )
    if view.registered and view.verified_at and not phone_removal_blocked:
        content.extend((
            '<details class="account-phone-delete"><summary>등록 번호 삭제</summary>',
            '<p class="panel-lead">등록한 번호와 마지막 인증 시각을 삭제할까요?</p>',
            form("remove", "번호 삭제 확인"),
            "</details>",
        ))
    content.append("</section>")
    return "".join(content)


def _account_error_page(
    title: str, message: str, status_code: int, *, reauth_url: str | None = None,
    login_label: str = "다시 로그인",
) -> HTMLResponse:
    link = (
        f'<p><a href="{html.escape(reauth_url, quote=True)}">{html.escape(login_label)}</a></p>'
        if reauth_url else '<p><a href="/oauth2/account">로그인 방법 관리로 돌아가기</a></p>'
    )
    return HTMLResponse(
        '<!doctype html><html lang="ko"><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<link rel="stylesheet" href="/assets/auth.css?v=20261221a">'
        f'<title>{html.escape(title)}</title><main class="auth-shell">'
        f'<section class="auth-panel"><h1>{html.escape(title)}</h1>'
        f"<p>{html.escape(message)}</p>"
        f"{link}"
        "</section></main></html>",
        status_code=status_code,
    )


def _login_error_page(message: str, status_code: int) -> HTMLResponse:
    return HTMLResponse(
        '<!doctype html><html lang="ko"><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<link rel="stylesheet" href="/assets/auth.css?v=20261221a">'
        '<title>로그인 오류</title><main class="auth-shell"><section class="auth-panel">'
        '<div class="heading-group"><h1>로그인할 수 없습니다</h1>'
        f"<p>{html.escape(message)}</p></div>"
        "<p>로그인을 시작한 서비스로 돌아가 다시 시도해 주세요.</p>"
        "</section></main></html>",
        status_code=status_code,
    )


def _bearer_token(request: Request) -> str:
    values = request.headers.getlist("authorization")
    if len(values) != 1:
        raise ParseError("missing bearer token")
    scheme, separator, value = values[0].partition(" ")
    if (
        not separator
        or scheme.lower() != "bearer"
        or not value
        or any(character.isspace() or ord(character) < 33 for character in value)
        or len(value) > 4_096
    ):
        raise ParseError("invalid bearer token")
    return value


def _service_error_response(error: OidcServiceError, *, bearer: bool = False) -> Response:
    if error.redirect_uri is not None:
        values = {"error": error.error, "error_description": error.description}
        if error.state is not None:
            values["state"] = error.state
        separator = "&" if "?" in error.redirect_uri else "?"
        return RedirectResponse(
            f"{error.redirect_uri}{separator}{urlencode(values)}", status_code=302
        )
    authenticate: str | None = None
    if error.www_authenticate:
        authenticate = f'Bearer error="{error.error}"' if bearer else 'Basic realm="oauth2/token"'
    return _oauth_error(
        error.error, error.description, error.status_code, authenticate=authenticate
    )


async def _service_token(
    service_auth: ServiceClientAuth | None,
    credentials: ClientCredentials,
    values: dict[str, str],
) -> Response:
    if service_auth is None or not service_auth.enabled:
        return _oauth_error("unsupported_grant_type", "Unsupported grant type", 400)
    if set(values) - {"grant_type", "scope", "client_id", "client_secret"}:
        return _oauth_error("invalid_request", "Invalid token request", 400)
    try:
        issued = await service_auth.issue(
            credentials.client_id, credentials.client_secret, values.get("scope")
        )
    except ServiceAuthError as error:
        if error.code == "invalid_client":
            return _oauth_error(
                "invalid_client",
                "Client authentication failed",
                401,
                authenticate='Basic realm="oauth2/token"',
            )
        if error.code == "RATE_LIMITED":
            return _oauth_error("slow_down", "Too many requests", 429)
        return _oauth_error(error.code, "Requested scope is not allowed", error.status_code)
    return JSONResponse(
        {
            "access_token": issued.access_token,
            "token_type": "Bearer",
            "expires_in": issued.expires_in,
            "scope": issued.scope,
        },
        headers={"cache-control": "no-store"},
    )


def _oauth_error(
    error: str,
    description: str,
    status_code: int,
    *,
    authenticate: str | None = None,
) -> JSONResponse:
    headers = {} if authenticate is None else {"www-authenticate": authenticate}
    return JSONResponse(
        {"error": error, "error_description": description},
        status_code=status_code,
        headers=headers,
    )


def _report_internal_error(error: Exception, request: Request) -> None:
    record: dict[str, str] = {
        "event": "oidc_internal_error",
        "error_type": type(error).__name__[:64],
    }
    request_id = request.scope.get("state", {}).get("request_id")
    if isinstance(request_id, str) and 0 < len(request_id) <= 128:
        record["request_id"] = request_id
    try:
        sys.stderr.write(json.dumps(record, separators=(",", ":")) + "\n")
    except Exception:
        return
