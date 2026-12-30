from __future__ import annotations

import base64
from datetime import UTC, datetime
from pathlib import Path
from typing import NoReturn, cast

import pytest
from fastapi.testclient import TestClient
from httpx import Response
from pytest import CaptureFixture

from wiseacct_sso.api.middleware import SecurityHeadersMiddleware
from wiseacct_sso.api.oidc import build_oidc_app
from wiseacct_sso.application.auth import (
    EmailVerificationResult,
    Phase5AuthService,
    RequestAuditContext,
)
from wiseacct_sso.application.oidc import (
    AccountOverview,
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
from wiseacct_sso.application.phone_verification import PhoneAlreadyRegistered, PhoneView
from wiseacct_sso.domain.oauth import OAuthProvider

PUBLIC_ORIGIN = "https://sso.example.test"
STATIC_ROOT = Path(__file__).parents[2] / "src" / "wiseacct_sso" / "static" / "oidc"
TRANSACTION = "T" * 43
PROVIDER_STATE = f"{TRANSACTION}.{'S' * 43}"


class FakeOidcService:
    def __init__(self) -> None:
        self.authorization_request: AuthorizationRequest | None = None
        self.password_attempts = 0
        self.exchange_input: TokenExchangeInput | None = None
        self.userinfo_token: str | None = None
        self.authorization_error: OidcServiceError | None = None
        self.password_error: Exception | None = None

    async def begin_authorization(
        self, request: AuthorizationRequest, context: OidcRequestContext
    ) -> AuthorizationStart:
        del context
        if self.authorization_error is not None:
            raise self.authorization_error
        self.authorization_request = request
        return AuthorizationStart(TRANSACTION, "csrf-1", "binding-1")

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
        del context
        assert (transaction_id, browser_binding, csrf_token) == (
            TRANSACTION,
            "binding-1",
            "csrf-1",
        )
        assert (email, password) == ("user@example.test", "password")
        self.password_attempts += 1
        if self.password_error is not None:
            raise self.password_error
        return AuthorizationResult("https://client.example.test/callback?code=code-1&state=s")

    async def provider_start(
        self,
        *,
        transaction_id: str,
        browser_binding: str,
        provider: OAuthProvider,
    ) -> str:
        assert (transaction_id, browser_binding, provider) == (
            TRANSACTION,
            "binding-1",
            "google",
        )
        return f"https://accounts.example.test/authorize?state={PROVIDER_STATE}"

    async def provider_callback(
        self,
        *,
        provider: OAuthProvider,
        code: str,
        state: str,
        browser_binding: str,
        context: OidcRequestContext,
    ) -> AuthorizationResult | SocialSignupRequired:
        del context
        assert (provider, code, state, browser_binding) == (
            "google",
            "provider-code",
            PROVIDER_STATE,
            "binding-1",
        )
        return AuthorizationResult("https://client.example.test/callback?code=oidc-code")

    async def provider_error(
        self,
        *,
        provider: OAuthProvider,
        state: str,
        browser_binding: str,
        context: OidcRequestContext,
    ) -> NoReturn:
        del provider, state, browser_binding, context
        raise OidcServiceError("access_denied", "Provider login was cancelled", status_code=403)

    async def exchange_code(
        self, input: TokenExchangeInput, context: OidcRequestContext
    ) -> TokenResponse:
        del context
        self.exchange_input = input
        return TokenResponse(access_token="access-1", expires_in=300, id_token="id-token-1")

    async def userinfo(self, access_token: str) -> UserInfo:
        self.userinfo_token = access_token
        return UserInfo("user-1", "user@example.test", True, None, ("agent-hub:user",))

    async def session_logout_token(self, token: str | None) -> str | None:
        return None

    async def end_session(
        self, token: str | None, csrf_token: str, context: OidcRequestContext
    ) -> None:
        raise NotImplementedError


def _client(service: FakeOidcService) -> TestClient:
    app = build_oidc_app(
        service=service,
        public_origin=PUBLIC_ORIGIN,
        providers=("google",),
        static_root=STATIC_ROOT,
    )
    return TestClient(app, base_url=PUBLIC_ORIGIN, follow_redirects=False)


def _authorize(client: TestClient) -> Response:
    return cast(
        Response,
        client.get(
            "/oauth2/authorize",
            params={
                "response_type": "code",
                "client_id": "cloudflare-access-dash",
                "redirect_uri": "https://client.example.test/callback",
                "scope": "openid email profile",
                "state": "s",
                "nonce": "n",
                "code_challenge": "A" * 43,
                "code_challenge_method": "S256",
            },
        ),
    )


def test_authorize_starts_bound_browser_transaction_without_caching() -> None:
    service = FakeOidcService()
    client = _client(service)

    response = _authorize(client)

    assert response.status_code == 303
    assert response.headers["location"] == f"/oauth2/login?transaction={TRANSACTION}"
    assert response.headers["cache-control"] == "no-store"
    cookies = response.headers.get_list("set-cookie")
    assert len(cookies) == 2
    assert all(
        "Secure" in value and "HttpOnly" in value and "SameSite=lax" in value for value in cookies
    )
    assert all("Path=/oauth2" in value and "Max-Age=600" in value for value in cookies)
    assert service.authorization_request == AuthorizationRequest(
        client_id="cloudflare-access-dash",
        redirect_uri="https://client.example.test/callback",
        response_type="code",
        scopes=("openid", "email", "profile"),
        state="s",
        nonce="n",
        code_challenge="A" * 43,
        code_challenge_method="S256",
        prompt=None,
    )


def test_authorize_rejects_duplicate_parameters_before_service() -> None:
    service = FakeOidcService()
    client = _client(service)

    response = client.get(
        "/oauth2/authorize?response_type=code&response_type=token&client_id=c&redirect_uri="
        "https%3A%2F%2Fclient.example%2Fcb&scope=openid"
    )

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_request"
    assert service.authorization_request is None


def test_validated_authorization_error_redirects_with_exact_state() -> None:
    service = FakeOidcService()
    service.authorization_error = OidcServiceError(
        "invalid_scope",
        "Unsupported scope",
        redirect_uri="https://client.example.test/callback?existing=1",
        state="state value",
    )
    client = _client(service)

    response = _authorize(client)

    assert response.status_code == 302
    assert response.headers["location"] == (
        "https://client.example.test/callback?existing=1&error=invalid_scope&"
        "error_description=Unsupported+scope&state=state+value"
    )


def test_password_login_requires_exact_origin_and_bound_cookies() -> None:
    service = FakeOidcService()
    client = _client(service)
    _authorize(client)
    page = client.get(f"/oauth2/login?transaction={TRANSACTION}")
    assert page.status_code == 200
    assert 'name="csrf_token" value="csrf-1"' in page.text
    assert ">Google 계정으로 계속</a>" in page.text
    assert "네이버 계정으로 계속" not in page.text

    rejected = client.post(
        "/oauth2/login",
        data={
            "transaction": TRANSACTION,
            "csrf_token": "csrf-1",
            "email": "user@example.test",
            "password": "password",
        },
    )
    assert rejected.status_code == 400
    assert service.password_attempts == 0

    for headers, csrf_token in (
        ({"origin": "null"}, "csrf-1"),
        ({"origin": "https://evil.example.test"}, "csrf-1"),
        ({"origin": PUBLIC_ORIGIN}, "wrong-csrf"),
    ):
        forged = client.post(
            "/oauth2/login",
            headers=headers,
            data={
                "transaction": TRANSACTION,
                "csrf_token": csrf_token,
                "email": "user@example.test",
                "password": "password",
            },
        )
        assert forged.status_code == 400
    assert service.password_attempts == 0

    accepted = client.post(
        "/oauth2/login",
        headers={"origin": PUBLIC_ORIGIN},
        data={
            "transaction": TRANSACTION,
            "csrf_token": "csrf-1",
            "email": "user@example.test",
            "password": "password",
        },
    )
    assert accepted.status_code == 303
    assert accepted.headers["location"].endswith("?code=code-1&state=s")
    assert service.password_attempts == 1
    assert all("Max-Age=0" in value for value in accepted.headers.get_list("set-cookie"))


def test_provider_flow_requires_browser_binding_and_clears_it_on_callback() -> None:
    service = FakeOidcService()
    client = _client(service)
    _authorize(client)

    started = client.get(f"/oauth2/providers/google/start?transaction={TRANSACTION}")
    assert started.status_code == 302
    assert started.headers["location"].startswith("https://accounts.example.test/")

    completed = client.get(
        f"/oauth2/providers/google/callback?code=provider-code&state={PROVIDER_STATE}"
    )
    assert completed.status_code == 303
    assert completed.headers["location"].endswith("?code=oidc-code")
    assert all("Max-Age=0" in value for value in completed.headers.get_list("set-cookie"))


def test_provider_callback_accepts_google_informational_parameters() -> None:
    service = FakeOidcService()
    client = _client(service)
    _authorize(client)
    client.get(f"/oauth2/providers/google/start?transaction={TRANSACTION}")

    completed = client.get(
        "/oauth2/providers/google/callback",
        params={
            "state": PROVIDER_STATE,
            "code": "provider-code",
            "scope": "email profile openid https://www.googleapis.com/auth/userinfo.email",
            "authuser": "0",
            "hd": "example.test",
            "prompt": "none",
            "iss": "https://accounts.google.com",
        },
    )
    assert completed.status_code == 303
    assert completed.headers["location"].endswith("?code=oidc-code")


def test_provider_callback_still_rejects_unknown_and_duplicate_parameters() -> None:
    for query in (
        f"code=provider-code&state={PROVIDER_STATE}&redirect_uri=https://evil.example.test",
        f"code=provider-code&state={PROVIDER_STATE}&scope=openid&scope=email",
    ):
        service = FakeOidcService()
        client = _client(service)
        _authorize(client)
        client.get(f"/oauth2/providers/google/start?transaction={TRANSACTION}")
        rejected = client.get(f"/oauth2/providers/google/callback?{query}")
        assert rejected.status_code == 400


def test_provider_error_is_consumed_without_reflecting_provider_description() -> None:
    service = FakeOidcService()
    client = _client(service)
    _authorize(client)

    response = client.get(
        f"/oauth2/providers/google/callback?error=access_denied&"
        f"error_description=provider-secret&state={PROVIDER_STATE}"
    )

    assert response.status_code == 403
    assert "Provider login was cancelled" in response.text
    assert "provider-secret" not in response.text
    assert all("Max-Age=0" in value for value in response.headers.get_list("set-cookie"))


def test_role_denial_has_distinct_local_message_and_clears_transaction() -> None:
    service = FakeOidcService()
    service.password_error = OidcServiceError(
        "access_denied", "Account is not eligible", status_code=403
    )
    client = _client(service)
    _authorize(client)

    response = client.post(
        "/oauth2/login",
        headers={"origin": PUBLIC_ORIGIN},
        data={
            "transaction": TRANSACTION,
            "csrf_token": "csrf-1",
            "email": "user@example.test",
            "password": "password",
        },
    )

    assert response.status_code == 403
    assert "이 서비스 사용 권한이 없습니다" in response.text
    assert "Account is not eligible" not in response.text
    assert all("Max-Age=0" in value for value in response.headers.get_list("set-cookie"))


def test_token_supports_post_and_basic_but_rejects_mixed_authentication() -> None:
    service = FakeOidcService()
    client = _client(service)
    form = {
        "grant_type": "authorization_code",
        "code": "code-1",
        "redirect_uri": "https://client.example.test/callback",
        "code_verifier": "V" * 43,
        "client_id": "client-a",
        "client_secret": "secret-a",
    }

    post = client.post("/oauth2/token", data=form)
    assert post.status_code == 200
    assert post.json() == {
        "access_token": "access-1",
        "token_type": "Bearer",
        "expires_in": 300,
        "id_token": "id-token-1",
    }
    assert service.exchange_input is not None
    assert service.exchange_input.client_id == "client-a"

    encoded = base64.b64encode(b"client-b:secret-b").decode("ascii")
    basic_form = {key: value for key, value in form.items() if not key.startswith("client_")}
    basic = client.post(
        "/oauth2/token",
        data=basic_form,
        headers={"authorization": f"Basic {encoded}"},
    )
    assert basic.status_code == 200
    assert service.exchange_input is not None
    assert service.exchange_input.client_id == "client-b"

    mixed = client.post(
        "/oauth2/token",
        data=form,
        headers={"authorization": f"Basic {encoded}"},
    )
    assert mixed.status_code == 400
    assert mixed.json()["error"] == "invalid_request"

    malformed = client.post(
        "/oauth2/token",
        data=basic_form,
        headers={"authorization": "Basic !!!"},
    )
    assert malformed.status_code == 401
    assert malformed.json()["error"] == "invalid_client"
    assert malformed.headers["www-authenticate"] == 'Basic realm="oauth2/token"'


def test_userinfo_accepts_only_bearer_and_omits_missing_name() -> None:
    service = FakeOidcService()
    client = _client(service)

    missing = client.get("/oauth2/userinfo")
    assert missing.status_code == 401
    assert missing.headers["www-authenticate"] == "Bearer"

    response = client.get("/oauth2/userinfo", headers={"authorization": "Bearer opaque-token"})
    assert response.status_code == 200
    assert response.json() == {
        "sub": "user-1",
        "email": "user@example.test",
        "email_verified": True,
        "groups": ["agent-hub:user"],
    }
    assert service.userinfo_token == "opaque-token"


def test_unexpected_failure_is_reported_without_exception_text(
    capsys: CaptureFixture[str],
) -> None:
    class FailingService(FakeOidcService):
        async def userinfo(self, access_token: str) -> UserInfo:
            del access_token
            raise RuntimeError("sensitive diagnostic")

    client = _client(FailingService())

    response = client.get("/oauth2/userinfo", headers={"authorization": "Bearer opaque-token"})

    assert response.status_code == 500
    assert response.json()["error"] == "server_error"
    captured = capsys.readouterr()
    assert '"error_type":"RuntimeError"' in captured.err
    assert "sensitive diagnostic" not in captured.err


def test_unknown_oidc_paths_and_methods_keep_isolated_error_contract() -> None:
    client = _client(FakeOidcService())

    missing = client.get("/oauth2/not-found")
    method = client.put("/oauth2/token")

    assert missing.status_code == 404
    assert method.status_code == 405
    assert missing.json()["error"] == method.json()["error"] == "invalid_request"
    assert missing.headers["cache-control"] == method.headers["cache-control"] == "no-store"


@pytest.mark.parametrize(
    ("provider", "provider_email", "auto_send"),
    [
        ("google", "customer@example.test", True),
        ("kakao", "customer@example.test", True),
        ("kakao", None, False),
        ("naver", "customer@example.test", True),
        ("naver", None, False),
    ],
)
def test_social_signup_needs_same_browser_and_explicit_confirmation(
    provider, provider_email, auto_send
) -> None:
    class SignupService(FakeOidcService):
        sent = False
        confirmed = False
        def __init__(self) -> None:
            super().__init__()
            self.emails: list[str] = []


        async def provider_callback(self, **kwargs: object) -> SocialSignupRequired:
            return SocialSignupRequired(provider_email)

        async def send_social_signup_email(self, **kwargs: object) -> str:
            assert kwargs["browser_binding"] == "binding-1"
            self.emails.append(str(kwargs["email"]))
            assert kwargs["use_code"] is True
            self.sent = True
            return "email-challenge"

        async def redeem_social_signup_email(self, **kwargs: object) -> str | None:
            assert kwargs["challenge"] == "email-challenge"
            return "email-proof" if kwargs["code"] == "012345" else None

        async def confirm_social_signup(self, **kwargs: object) -> AuthorizationResult:
            assert self.sent and kwargs["token"] == "email-proof"
            self.confirmed = True
            return AuthorizationResult("https://client.example.test/callback?code=oidc-code")

    service = SignupService()
    app = build_oidc_app(
        service=service,
        signup_service=service,
        public_origin=PUBLIC_ORIGIN,
        providers=(provider,),
    )
    client = TestClient(
        SecurityHeadersMiddleware(app, oidc_form_action_sources=("https://client.example.test",)),
        base_url=PUBLIC_ORIGIN,
        follow_redirects=False,
    )
    _authorize(client)
    signup = client.get(
        f"/oauth2/providers/{provider}/callback",
        params={"code": "provider-code", "state": PROVIDER_STATE},
    )
    assert signup.status_code == 200
    assert signup.headers["referrer-policy"] == "origin"
    assert "form-action 'self';" in signup.headers["content-security-policy"]
    assert "location" not in signup.headers
    assert not service.confirmed
    form = {"transaction": TRANSACTION, "csrf_token": "csrf-1"}
    assert service.sent is auto_send
    if auto_send:
        sent_page = signup
        assert service.emails == ["customer@example.test"]
    else:
        assert f'value="{provider_email or ""}"' in signup.text
        assert "확인 메일을 보냈습니다" not in signup.text
        sent_page = client.post(
            "/oauth2/social-signup/email",
            data={**form, "email": "customer@example.test"},
            headers={"Origin": PUBLIC_ORIGIN},
        )
        assert sent_page.status_code == 200
        assert service.emails == ["customer@example.test"]
    assert service.sent
    _assert_signup_email_sent_page(sent_page, "customer@example.test")
    params = {"transaction": TRANSACTION, "token": "email-proof"}
    other = TestClient(
        SecurityHeadersMiddleware(app, oidc_form_action_sources=("https://client.example.test",)),
        base_url=PUBLIC_ORIGIN,
    )
    assert other.get("/oauth2/social-signup/confirm", params=params).status_code == 400
    confirm = client.get("/oauth2/social-signup/confirm", params=params)
    assert confirm.status_code == 200
    assert confirm.headers["referrer-policy"] == "origin"
    assert (
        "form-action 'self' https://client.example.test;"
        in confirm.headers["content-security-policy"]
    )
    assert not service.confirmed
    assert (
        client.post(
            "/oauth2/social-signup/confirm",
            data={**form, "token": "email-proof"},
            headers={"Origin": "https://other.example.test"},
        ).status_code
        == 400
    )
    assert not service.confirmed
    code_form = {
        **form, "challenge": "email-challenge", "email": "customer@example.test", "code": "012345"
    }
    assert other.post(
        "/oauth2/social-signup/code", data=code_form, headers={"Origin": PUBLIC_ORIGIN}
    ).status_code == 400
    wrong_code = client.post(
        "/oauth2/social-signup/code", data={**code_form, "code": "123456"},
        headers={"Origin": PUBLIC_ORIGIN},
    )
    assert wrong_code.status_code == 400
    assert 'name="code"' in wrong_code.text
    assert not service.confirmed
    completed = client.post(
        "/oauth2/social-signup/code",
        data=code_form,
        headers={"Origin": PUBLIC_ORIGIN},
    )
    assert completed.status_code == 303
    assert completed.headers["location"].endswith("?code=oidc-code")
    assert service.confirmed


def _assert_signup_email_sent_page(page: Response, email: str) -> None:
    # The sent page posts back to /oauth2/social-signup/email, which checks Origin:
    # it must not be served as no-referrer or the browser would send Origin: null.
    assert page.headers["referrer-policy"] == "origin"
    assert "form-action 'self';" in page.headers["content-security-policy"]
    assert "확인 메일을 보냈습니다" in page.text
    assert f"<strong>{email}</strong>" in page.text
    assert page.text.count('action="/oauth2/social-signup/email"') == 2
    assert page.text.count(f'name="transaction" value="{TRANSACTION}"') == 3
    assert page.text.count('name="csrf_token" value="csrf-1"') == 3
    assert f'type="hidden" name="email" value="{email}"' in page.text
    assert "다시 보내기" in page.text
    assert "다른 이메일로 받기" in page.text
    assert '<input type="email" name="email" required' in page.text


def test_social_signup_sent_page_resends_or_changes_address() -> None:
    class SignupService(FakeOidcService):
        def __init__(self) -> None:
            super().__init__()
            self.emails: list[str] = []


        async def provider_callback(self, **kwargs: object) -> SocialSignupRequired:
            return SocialSignupRequired("kakao-user@example.test")

        async def send_social_signup_email(self, **kwargs: object) -> str:
            self.emails.append(str(kwargs["email"]))
            return "email-challenge"

    service = SignupService()
    app = build_oidc_app(
        service=service, signup_service=service, public_origin=PUBLIC_ORIGIN, providers=("kakao",)
    )
    client = TestClient(
        SecurityHeadersMiddleware(app, oidc_form_action_sources=("https://client.example.test",)),
        base_url=PUBLIC_ORIGIN,
        follow_redirects=False,
    )
    _authorize(client)
    first = client.get(
        "/oauth2/providers/kakao/callback",
        params={"code": "provider-code", "state": PROVIDER_STATE},
    )
    _assert_signup_email_sent_page(first, "kakao-user@example.test")
    form = {"transaction": TRANSACTION, "csrf_token": "csrf-1"}
    resent = client.post(
        "/oauth2/social-signup/email",
        data={**form, "email": "kakao-user@example.test"},
        headers={"Origin": PUBLIC_ORIGIN},
    )
    _assert_signup_email_sent_page(resent, "kakao-user@example.test")
    changed = client.post(
        "/oauth2/social-signup/email",
        data={**form, "email": "Work <x>@example.test"},
        headers={"Origin": PUBLIC_ORIGIN},
    )
    assert changed.status_code == 200
    assert "<x>" not in changed.text
    assert "&lt;x&gt;" in changed.text
    assert service.emails == [
        "kakao-user@example.test", "kakao-user@example.test", "Work <x>@example.test"
    ]


def test_account_signup_prompt_and_continue_require_same_origin() -> None:
    class AccountService(FakeOidcService):
        welcome = True
        link_enabled = True
        link_notice: str | None = None

        async def account_social_methods(
            self, token: str | None
        ) -> AccountOverview:
            assert token == "account-session"
            return AccountOverview(
                "account-csrf", ("kakao",), self.welcome, None, "user@example.test",
                link_enabled=self.link_enabled, link_notice=self.link_notice,
            )

        async def continue_social_signup(
            self, token: str | None, csrf: str, context: OidcRequestContext
        ) -> AuthorizationResult:
            assert token == "account-session" and csrf == "account-csrf"
            self.welcome = False
            return AuthorizationResult("https://client.example.test/callback?code=oidc-code")

        async def unlink_account_social(
            self,
            token: str | None,
            csrf: str,
            provider: OAuthProvider,
            providers: tuple[OAuthProvider, ...],
            context: OidcRequestContext,
        ) -> None:
            raise OidcServiceError(
                "invalid_request", "마지막 로그인 방법은 해제할 수 없습니다.", status_code=409
            )

        async def finish_account_link(
            self,
            token: str | None,
            provider: OAuthProvider,
            state: str,
            code: str | None,
            context: OidcRequestContext,
        ) -> None:
            raise OidcServiceError("access_denied", "이미 연결된 로그인입니다.", status_code=409)

    service = AccountService()
    app = build_oidc_app(
        service=service,
        account_service=cast(OidcService, service),
        public_origin=PUBLIC_ORIGIN,
        providers=("kakao", "naver"),
    )
    client = TestClient(
        SecurityHeadersMiddleware(app, oidc_form_action_sources=("https://client.example.test",)),
        base_url=PUBLIC_ORIGIN,
        follow_redirects=False,
    )
    client.cookies.set("__Host-wise_sso", "account-session")
    page = client.get("/oauth2/account")
    assert page.status_code == 200
    assert "서비스로 계속하기" in page.text
    assert "네이버 연결" in page.text
    assert "카카오 연결 해제" not in page.text
    assert (
        "form-action 'self' https://client.example.test;" in page.headers["content-security-policy"]
    )
    assert (
        client.post(
            "/oauth2/account/continue",
            headers={"Origin": "https://different.example.test"},
            data={"csrf_token": "account-csrf"},
        ).status_code
        == 400
    )
    assert service.welcome
    result = client.post(
        "/oauth2/account/continue",
        headers={"Origin": PUBLIC_ORIGIN},
        data={"csrf_token": "account-csrf"},
    )
    assert result.status_code == 303
    assert result.headers["location"] == "https://client.example.test/callback?code=oidc-code"
    page = client.get("/oauth2/account")
    assert "서비스로 계속하기" not in page.text
    assert "카카오 연결 해제" in page.text

    blocked = client.post(
        "/oauth2/account/unlink",
        headers={"Origin": PUBLIC_ORIGIN},
        data={"csrf_token": "account-csrf", "provider": "kakao"},
    )
    assert blocked.status_code == 409
    assert "로그인 방법을 해제할 수 없습니다" in blocked.text
    assert "마지막 로그인 방법은 해제할 수 없습니다" in blocked.text
    assert 'href="/oauth2/account"' in blocked.text

    duplicate = client.get(
        "/oauth2/providers/naver/callback",
        params={"state": "link." + "A" * 43, "code": "provider-code"},
    )
    assert duplicate.status_code == 409
    assert "로그인 방법을 연결할 수 없습니다" in duplicate.text
    assert "이미 연결된 로그인입니다" in duplicate.text
    assert 'href="/oauth2/account"' in duplicate.text

    # The switch hides "link" buttons but keeps unlinking; a failed login-time link is explained.
    service.link_enabled = False
    service.link_notice = "가입하려던 계정과 다른 계정으로 로그인해서 연결하지 않았습니다."
    page = client.get("/oauth2/account")
    assert "네이버 연결" not in page.text
    assert "카카오 연결 해제" in page.text
    assert "소셜 계정을 연결하지 못했습니다" in page.text
    assert "다른 계정으로 로그인해서" in page.text


def test_lab_phone_route_requires_origin_and_keeps_inbox_out_of_cache() -> None:
    lab_origin = "https://auth-lab.wiseaccounting.co.kr"

    class AccountService(FakeOidcService):
        phone_verification_enabled = True
        mutations = 0
        phone_notice = False

        async def account_social_methods(
            self, token: str | None
        ) -> AccountOverview:
            assert token == "account-session"
            return AccountOverview(
                "account-csrf", ("naver", "kakao"), False, "고객 <테스트>", "customer@example.test",
                phone_notice=self.phone_notice,
            )

        async def account_phone(
            self, token: str | None, **options: str | None
        ) -> tuple[str, PhoneView]:
            assert token == "account-session"
            if options:
                if options["csrf"] != "account-csrf":
                    raise OidcServiceError("invalid_request", "요청을 확인할 수 없습니다.")
                if options["action"] == "remove":
                    raise OidcServiceError(
                        "login_required",
                        "기존 로그인 방법으로 다시 인증해 주세요.",
                        status_code=401,
                    )
                assert options["action"] == "send"
                self.mutations += 1
            return "account-csrf", PhoneView(
                registered=None if self.phone_notice else "010-****-0004",
                verified_at=datetime.fromtimestamp(1_790_000_000, UTC),
                pending="010-****-0003", expires_at=1_800_000_000,
                resend_at=1_799_999_760, lab_code="654321",
            )

    service = AccountService()
    app = build_oidc_app(
        service=service, account_service=cast(OidcService, service), public_origin=lab_origin
    )
    client = TestClient(
        SecurityHeadersMiddleware(app), base_url=lab_origin, follow_redirects=False
    )
    client.cookies.set("__Host-wise_sso", "account-session")
    path = "/oauth2/account/phone"
    legacy = client.get(path)
    assert legacy.status_code == 303
    assert legacy.headers["location"] == "/oauth2/account#phone"
    inbox = client.get("/oauth2/account")
    assert inbox.status_code == 200
    assert inbox.headers["cache-control"] == "no-store"
    assert inbox.headers["referrer-policy"] == "same-origin"
    assert "네이버 연결 해제" in inbox.text and "카카오 연결 해제" in inbox.text
    assert 'href="https://customer-test.wiseaccounting.co.kr/"' in inbox.text
    assert "외부 고객용 더미로 돌아가기" in inbox.text
    assert "현재 로그인한 계정" in inbox.text
    assert "<h1>내 정보</h1>" in inbox.text
    assert "고객 &lt;테스트&gt;" in inbox.text
    assert "customer@example.test" in inbox.text
    assert 'href="/assets/account.css?v=3"' in inbox.text
    assert 'src="/assets/phone.js?v=' in inbox.text
    assert 'id="account-social-heading"' in inbox.text
    assert 'id="account-phone-heading"' in inbox.text
    assert "새 번호 <strong>010-****-0003</strong>로 보냈습니다" in inbox.text
    assert "인증하고 번호 변경" in inbox.text and "번호 삭제 확인" in inbox.text
    assert "010-****-0004" in inbox.text and "010-****-0003" in inbox.text
    assert "654321" in inbox.text and "010-0000-0003" not in inbox.text
    data = {"action": "send", "request_id": "request-1", "value": "010-0000-0003"}
    assert client.post(path, data={**data, "csrf_token": "account-csrf"}).status_code == 400
    headers = {"Origin": lab_origin}
    assert client.post(path, data={**data, "csrf_token": "wrong"}, headers=headers).status_code == 400
    assert service.mutations == 0
    result = client.post(path, data={**data, "csrf_token": "account-csrf"}, headers=headers)
    assert result.status_code == 303 and result.headers["location"] == "/oauth2/account#phone"
    assert service.mutations == 1
    expired = client.post(
        path,
        data={**data, "action": "remove", "csrf_token": "account-csrf"},
        headers=headers,
    )
    assert expired.status_code == 401
    assert 'href="/oauth2/account/login"' in expired.text
    assert "요청을 다시 진행해 주세요" in expired.text
    assert service.mutations == 1

    service.phone_notice = True
    notice = client.get("/oauth2/account")
    assert 'action="/oauth2/account/phone?notice=1"' in notice.text
    submitted = client.post(
        path + "?notice=1", data={**data, "csrf_token": "account-csrf"}, headers=headers
    )
    assert submitted.status_code == 303
    assert submitted.headers["location"] == "/oauth2/account?notice=1#phone-notice"
    assert "현재 로그인한 계정" not in client.get(submitted.headers["location"]).text

    service.phone_notice = False
    expired_notice = client.get(submitted.headers["location"])
    assert expired_notice.status_code == 401
    assert "로그인 요청이 만료됐습니다" in expired_notice.text
    assert "현재 로그인한 계정" not in expired_notice.text


def test_production_account_opened_directly_has_fantra_return_link() -> None:
    class AccountService(FakeOidcService):
        async def account_social_methods(self, token: str | None) -> AccountOverview:
            assert token == "account-session"
            return AccountOverview("csrf", (), False, None, "user@example.test")

    service = AccountService()
    origin = "https://auth.wiseaccounting.co.kr"
    app = build_oidc_app(
        service=service, account_service=cast(OidcService, service), public_origin=origin
    )
    client = TestClient(app, base_url=origin)
    client.cookies.set("__Host-wise_sso", "account-session")
    account = client.get("/oauth2/account")
    assert account.status_code == 200
    assert 'href="https://fantra.co.kr/">FANTRA로 돌아가기</a>' in account.text


def test_password_signup_phone_form_continues_after_sms() -> None:
    class PasswordSignup:
        async def password_signup_phone(
            self, token: str, context: RequestAuditContext, **values: str
        ) -> PhoneView | EmailVerificationResult:
            assert token == "email-proof"
            if values.get("code"):
                assert values["code"] == "654321"
                return EmailVerificationResult("user", None)
            if values.get("request_id"):
                assert values.get("number") in {"01012345678", None}
                return PhoneView(pending="010-****-5678")
            return PhoneView()

    app = build_oidc_app(
        service=FakeOidcService(), public_origin="https://auth.wiseaccounting.co.kr",
        password_signup_service=cast(Phase5AuthService, PasswordSignup()),
    )
    origin = "https://auth.wiseaccounting.co.kr"
    client = TestClient(SecurityHeadersMiddleware(app), base_url=origin)
    path = "/oauth2/password-signup/phone"
    page = client.get(path, params={"token": "email-proof"})
    assert page.status_code == 200
    assert page.headers["referrer-policy"] == "origin"
    assert f'action="{path}"' in page.text
    send = {"token": "email-proof", "action": "send", "value": "01012345678"}
    assert client.post(path, data=send).status_code == 400
    issued = client.post(path, data=send, headers={"origin": origin})
    assert "010-****-5678" in issued.text
    assert "인증하고 가입 완료" in issued.text
    assert "<details" not in issued.text
    assert issued.text.index('autocomplete="tel"') < issued.text.index('autocomplete="one-time-code"')
    assert "인증번호를 다시 보냈습니다." not in issued.text
    resent = client.post(
        path, data={"token": "email-proof", "action": "resend"}, headers={"origin": origin}
    )
    assert resent.status_code == 200
    assert "010-****-5678" in resent.text
    resent_notice = 'data-tone="success" role="status" id="phone-message">인증번호를 다시 보냈습니다.'
    assert resent_notice in resent.text
    verified = client.post(
        path, data=send | {"action": "verify", "value": "654321"}, headers={"origin": origin}
    )
    assert verified.status_code == 200
    assert "가입 완료" in verified.text
    assert "https://fantra.co.kr/" in verified.text


def test_signup_phone_form_requires_bound_browser_and_returns_oidc_code_after_verification() -> None:
    class SignupService(FakeOidcService):
        async def confirm_social_signup(
            self, **kwargs: object
        ) -> AuthorizationResult | PhoneView:
            if kwargs.get("phone_code") is None:
                return PhoneView(sends_sms=True)
            if kwargs["phone_code"] == "111111":
                raise PhoneSignupDuplicate(PhoneAlreadyRegistered("existing-customer"))
            assert kwargs["phone_code"] == "654321"
            return AuthorizationResult("https://client.example.test/callback?code=signup-complete")

        async def social_signup_phone(self, **kwargs: object) -> PhoneView:
            assert kwargs["token"] == "email-proof"
            number = kwargs.get("number")
            if number is None:
                return PhoneView(sends_sms=True)
            assert number in ("010-0000-0003", "010-0000-0004")
            return PhoneView(pending=f"010-****-{str(number)[-4:]}", sends_sms=True)

        async def start_phone_link(self, **kwargs: object) -> PhoneLinkStart:
            assert kwargs["browser_binding"] == "binding-1"
            assert kwargs["token"] == "email-proof"
            return PhoneLinkStart(f"/oauth2/login?transaction={TRANSACTION}", "L" * 43)

    service = SignupService()
    app = build_oidc_app(service=service, signup_service=service, public_origin=PUBLIC_ORIGIN)
    client = TestClient(
        SecurityHeadersMiddleware(app, oidc_form_action_sources=("https://client.example.test",)),
        base_url=PUBLIC_ORIGIN,
        follow_redirects=False,
    )
    _authorize(client)
    headers = {"Origin": PUBLIC_ORIGIN}
    form = {"transaction": TRANSACTION, "csrf_token": "csrf-1", "token": "email-proof"}
    initial = client.post("/oauth2/social-signup/confirm", data=form, headers=headers)
    assert initial.status_code == 200 and '<h1 id="auth-title">휴대전화 인증</h1>' in initial.text
    assert "회원가입 마지막 단계" in initial.text and "인증번호 받기" in initial.text
    assert initial.headers["referrer-policy"] == "origin"
    path = "/oauth2/social-signup/phone"
    send = {**form, "action": "send", "value": "010-0000-0003"}
    assert client.post(path, data=send).status_code == 400
    rejected = client.post(path, data={**send, "csrf_token": "wrong"}, headers=headers)
    assert rejected.status_code == 400
    assert 'href="/login">로그인 화면으로 돌아가기' in rejected.text
    sent = client.post(path, data=send, headers=headers)
    assert sent.status_code == 200 and sent.headers["referrer-policy"] == "same-origin"
    assert "랩 수신함" not in sent.text
    duplicate = client.post(
        path, data={**form, "action": "verify", "value": "111111"}, headers=headers
    )
    assert duplicate.status_code == 409
    assert "기존 계정으로 로그인" in duplicate.text
    assert 'autocomplete="tel"' in duplicate.text
    assert 'value="email-proof"' in duplicate.text
    assert 'autocomplete="one-time-code"' not in duplicate.text
    assert "existing-customer" not in duplicate.text
    assert "가입 이메일" not in duplicate.text
    assert "기존 로그인 방법" not in duplicate.text
    assert 'name="action" value="link"' in duplicate.text
    assert "wa_phone_link" not in duplicate.cookies
    link = {**form, "action": "link"}
    assert client.post(path, data=link).status_code == 400
    started = client.post(path, data=link, headers=headers)
    assert started.status_code == 303
    assert started.headers["location"] == f"/oauth2/login?transaction={TRANSACTION}"
    cookie = started.headers["set-cookie"]
    assert "wa_phone_link=" in cookie and "HttpOnly" in cookie and "Secure" in cookie
    assert "Path=/oauth2" in cookie
    retry = client.post(path, data={**send, "value": "010-0000-0004"}, headers=headers)
    assert retry.status_code == 200 and "010-****-0004" in retry.text
    done = client.post(
        path, data={**form, "action": "verify", "value": "654321"}, headers=headers
    )
    assert done.status_code == 303
    assert done.headers["location"].endswith("?code=signup-complete")


def test_production_signup_starts_selected_provider_and_keeps_fantra_handoff() -> None:
    class BrowserSignup(FakeOidcService):
        async def browser_signup_start(
            self, *, state: str | None = None, code_challenge: str | None = None
        ) -> AuthorizationStart:
            assert state == "fantra-state"
            assert code_challenge == "A" * 43
            return AuthorizationStart(TRANSACTION, "csrf-1", "binding-1")

    service = BrowserSignup()
    app = build_oidc_app(
        service=service,
        public_origin=PUBLIC_ORIGIN,
        providers=("naver", "kakao"),
        account_service=cast(OidcService, service),
    )
    client = TestClient(app, base_url=PUBLIC_ORIGIN, follow_redirects=False)
    query = {
        "client_id": "temis",
        "redirect_uri": "https://fantra.co.kr/auth/callback",
        "state": "fantra-state",
        "code_challenge": "A" * 43,
        "code_challenge_method": "S256",
    }
    for provider in ("naver", "kakao"):
        response = client.get(f"/oauth2/signup/{provider}", params=query)
        assert response.status_code == 303
        assert response.headers["location"].endswith(f"/{provider}/start?transaction={TRANSACTION}")
        assert "set-cookie" in response.headers
    assert client.get("/oauth2/signup/google", params=query).status_code == 400
    assert client.get(
        "/oauth2/signup/naver", params=query | {"redirect_uri": "https://elsewhere.example.test/"}
    ).status_code == 400


def test_phone_steps_show_one_step_with_countdowns_and_marked_code_errors() -> None:
    from wiseacct_sso.api.oidc.app import _phone_section, _phone_steps

    def hidden() -> str:
        return '<input type="hidden" name="token" value="t">'

    first = _phone_steps("/p", hidden, PhoneView(sends_sms=True), verify_label="확인")
    assert 'autocomplete="tel"' in first and "one-time-code" not in first
    assert "문자로 6자리 인증번호를 보냅니다." in first

    pending = PhoneView(
        pending="010-****-<b>", expires_at=1_000_300, resend_at=1_000_060, lab_code="123456"
    )
    page = _phone_steps(
        "/p", hidden, pending, verify_label="확인", message="인증번호가 올바르지 않습니다.",
        code_error=True, now=1_000_000,
    )
    assert "010-****-&lt;b&gt;" in page and "<b>" not in page
    assert 'data-phone-expires="300"' in page and ">5:00 남음<" in page
    assert 'data-phone-resend="60"' in page
    assert 'aria-invalid="true" aria-describedby="phone-message"' in page
    assert 'data-tone="error" role="alert" id="phone-message"' in page
    assert "랩 수신함 <code>123456</code>" in page
    assert page.count('name="action" value="send"') == 1

    sent = _phone_steps("/p", hidden, pending, verify_label="확인", message="오류", now=1_000_000)
    assert "aria-invalid" not in sent

    card = _phone_section("c", pending, now=1_000_000)
    assert "인증하고 등록" in card and 'data-phone-resend="60"' in card
    assert "등록된 번호가 없습니다." not in card

    registered = PhoneView(registered="010-****-0003", verified_at=datetime.now(UTC))
    required = _phone_section("c", registered, phone_removal_blocked=True)
    assert "등록 번호는 삭제할 수 없습니다" in required
    assert "번호 변경" in required
    assert 'value="remove"' not in required
    assert 'value="remove"' in _phone_section("c", registered)


def test_provider_verified_signup_enters_phone_step_without_sending_email() -> None:
    class SignupService(FakeOidcService):
        async def provider_callback(self, **kwargs: object) -> SocialSignupRequired:
            return SocialSignupRequired("person@gmail.com", "provider-proof")

        async def confirm_social_signup(self, **kwargs: object) -> PhoneView:
            assert kwargs["token"] == "provider-proof"
            return PhoneView()

    service = SignupService()
    app = build_oidc_app(
        service=service, signup_service=service, public_origin=PUBLIC_ORIGIN, providers=("google",)
    )
    client = TestClient(app, base_url=PUBLIC_ORIGIN)
    _authorize(client)
    page = client.get(
        "/oauth2/providers/google/callback",
        params={"code": "provider-code", "state": PROVIDER_STATE},
    )
    assert page.status_code == 200
    assert 'action="/oauth2/social-signup/phone"' in page.text
    assert 'action="/oauth2/social-signup/code"' not in page.text


def test_duplicate_naver_email_requires_explicit_same_browser_link_post() -> None:
    from wiseacct_sso.application.oidc import PHONE_LINK_COOKIE, PhoneLinkStart

    class SignupService(FakeOidcService):
        started = 0

        async def provider_callback(self, **kwargs: object) -> SocialSignupRequired:
            error = SocialEmailDuplicate("ow***@example.test", offer_link=True)
            error.proof_token = "email-proof"
            raise error

        async def start_phone_link(self, **kwargs: object) -> PhoneLinkStart:
            assert kwargs["browser_binding"] == "binding-1"
            self.started += 1
            return PhoneLinkStart("/oauth2/login?transaction=" + TRANSACTION, "L" * 43)

    service = SignupService()
    app = build_oidc_app(
        service=service, signup_service=service, public_origin=PUBLIC_ORIGIN, providers=("naver",)
    )
    client = TestClient(
        SecurityHeadersMiddleware(app, oidc_form_action_sources=("https://client.example.test",)),
        base_url=PUBLIC_ORIGIN, follow_redirects=False,
    )
    _authorize(client)
    page = client.get("/oauth2/providers/naver/callback", params={
        "code": "provider-code", "state": PROVIDER_STATE,
    })
    assert page.status_code == 409
    assert "form-action 'self' https://client.example.test;" in page.headers["content-security-policy"]
    assert page.headers["referrer-policy"] == "origin"
    assert 'action="/oauth2/social-signup/phone"' in page.text
    assert service.started == 0
    data = {"transaction": TRANSACTION, "csrf_token": "csrf-1", "token": "email-proof", "action": "link"}
    rejected = client.post("/oauth2/social-signup/phone", data=data, headers={
        "Origin": "https://other.example.test",
    })
    assert rejected.status_code == 400
    assert service.started == 0
    accepted = client.post("/oauth2/social-signup/phone", data=data, headers={
        "Origin": PUBLIC_ORIGIN,
    })
    assert accepted.status_code == 303
    assert accepted.cookies[PHONE_LINK_COOKIE] == "L" * 43
    assert service.started == 1


def test_password_signup_duplicate_allows_explicit_cancellation_before_login() -> None:
    from wiseacct_sso.application.phone_verification import PhoneAlreadyRegistered

    class PasswordSignup:
        cancelled = False

        async def password_signup_phone(
            self, token: str, context: RequestAuditContext, **values: str
        ) -> PhoneView:
            if values.get("code"):
                raise PhoneAlreadyRegistered("existing-customer")
            return PhoneView()

        async def cancel_password_signup(self, token: str) -> None:
            assert token == "email-proof"
            self.cancelled = True

    password_signup = PasswordSignup()
    origin = "https://auth-lab.wiseaccounting.co.kr"
    app = build_oidc_app(
        service=FakeOidcService(), public_origin=origin,
        password_signup_service=cast(Phase5AuthService, password_signup),
    )
    client = TestClient(SecurityHeadersMiddleware(app), base_url=origin, follow_redirects=False)
    path = "/oauth2/password-signup/phone"
    duplicate = client.post(
        path, data={"token": "email-proof", "action": "verify", "value": "654321"},
        headers={"origin": origin},
    )
    assert duplicate.status_code == 409
    assert "가입 취소하고 기존 계정으로 로그인" in duplicate.text
    assert 'autocomplete="tel"' in duplicate.text
    assert not password_signup.cancelled

    action = {"token": "email-proof", "action": "cancel"}
    assert client.post(path, data=action).status_code == 400
    assert not password_signup.cancelled
    response = client.post(path, data=action, headers={"origin": origin})
    assert response.status_code == 303
    assert response.headers["location"] == "/login"
    assert password_signup.cancelled


@pytest.mark.parametrize("offer_link", [True, False])
def test_social_signup_on_registered_email_offers_sign_in_then_link(offer_link: bool) -> None:
    class SignupService(FakeOidcService):
        async def confirm_social_signup(self, **kwargs: object) -> PhoneView:
            raise SocialEmailDuplicate("ow***@example.test", offer_link=offer_link)

        async def social_signup_phone(self, **kwargs: object) -> PhoneView:
            raise SocialEmailDuplicate("ow***@example.test", offer_link=offer_link)

    service = SignupService()
    app = build_oidc_app(service=service, signup_service=service, public_origin=PUBLIC_ORIGIN)
    client = TestClient(app, base_url=PUBLIC_ORIGIN, follow_redirects=False)
    _authorize(client)
    headers = {"Origin": PUBLIC_ORIGIN}
    form = {"transaction": TRANSACTION, "csrf_token": "csrf-1", "token": "email-proof"}
    for page in (
        client.post("/oauth2/social-signup/confirm", data=form, headers=headers),
        client.post(
            "/oauth2/social-signup/phone",
            data={**form, "action": "send", "value": "010-0000-0003"},
            headers=headers,
        ),
    ):
        assert page.status_code == 409
        assert "이미 가입된 이메일입니다" in page.text
        assert "ow***@example.test" in page.text
        assert 'autocomplete="tel"' not in page.text
        if offer_link:
            assert 'name="action" value="link"' in page.text
            assert "기존 계정으로 로그인하고 연결" in page.text
            assert 'value="email-proof"' in page.text
        else:
            assert 'name="action" value="link"' not in page.text
            assert 'href="/login">로그인 화면으로' in page.text


@pytest.mark.parametrize("target", ["ow***@example.test", ""])
def test_login_page_shows_only_email_link_target(target: str) -> None:
    class LinkService(FakeOidcService):
        async def phone_link_for_login(
            self, transaction_id: str, browser_binding: str, cookie: str
        ) -> str | None:
            assert (transaction_id, browser_binding, cookie) == (TRANSACTION, "binding-1", "L" * 43)
            return target

    service = LinkService()
    app = build_oidc_app(service=service, signup_service=service, public_origin=PUBLIC_ORIGIN)
    client = TestClient(app, base_url=PUBLIC_ORIGIN, follow_redirects=False)
    _authorize(client)
    client.cookies.set("wa_phone_link", "L" * 43, path="/oauth2")
    page = client.get("/oauth2/login", params={"transaction": TRANSACTION})
    assert page.status_code == 200
    if target:
        assert f"<strong>{target}</strong> 계정으로 로그인하면" in page.text
    else:
        assert "기존 계정으로 로그인하면" in page.text
        assert "@example.test" not in page.text
        assert "기존 로그인 방법" not in page.text
    assert "다른 계정으로 로그인하면 연결되지 않습니다" in page.text


def test_account_link_after_recent_login_window_offers_relogin() -> None:
    class AccountService(FakeOidcService):
        async def start_account_link(self, token: str | None, csrf: str, provider: str) -> str:
            raise OidcServiceError(
                "login_required", "기존 로그인 방법으로 다시 인증해 주세요.", status_code=401
            )

    service = AccountService()
    app = build_oidc_app(
        service=service,
        account_service=cast(OidcService, service),
        public_origin=PUBLIC_ORIGIN,
        providers=("kakao",),
    )
    client = TestClient(app, base_url=PUBLIC_ORIGIN, follow_redirects=False)
    page = client.post(
        "/oauth2/account/link",
        headers={"Origin": PUBLIC_ORIGIN},
        data={"csrf_token": "account-csrf", "provider": "kakao"},
    )
    assert page.status_code == 401
    assert 'href="/oauth2/account/login">다시 로그인' in page.text


def test_wrong_account_can_cancel_email_link_and_restart_login() -> None:
    from wiseacct_sso.application.oidc import PHONE_LINK_COOKIE, SocialEmailLinkFailed

    class SignupService(FakeOidcService):
        cancelled = False

        async def password_login(self, **kwargs: object) -> AuthorizationResult:
            raise SocialEmailLinkFailed("wrong_account", "naver")

        async def cancel_email_link(self, token: str | None) -> None:
            assert token == "L" * 43
            self.cancelled = True

    service = SignupService()
    app = build_oidc_app(service=service, signup_service=service, public_origin=PUBLIC_ORIGIN)
    client = TestClient(app, base_url=PUBLIC_ORIGIN, follow_redirects=False)
    _authorize(client)
    failed = client.post("/oauth2/login", headers={"Origin": PUBLIC_ORIGIN}, data={
        "transaction": TRANSACTION, "csrf_token": "csrf-1",
        "email": "other@example.test", "password": "fixture-password",
    })
    assert failed.status_code == 409
    assert "연결 요청 취소하고 로그인" in failed.text
    client.cookies.set(PHONE_LINK_COOKIE, "L" * 43)
    path = "/oauth2/social-signup/cancel-link"
    assert client.post(path, headers={"Origin": "https://other.example.test"}).status_code == 400
    assert not service.cancelled
    result = client.post(path, headers={"Origin": PUBLIC_ORIGIN})
    assert result.status_code == 303
    assert result.headers["location"] == "/login"
    assert "Max-Age=0" in result.headers["set-cookie"]
    assert service.cancelled


def test_userinfo_exposes_phone_status_without_phone_number() -> None:
    from dataclasses import replace

    class PhoneStatusService(FakeOidcService):
        async def userinfo(self, access_token: str) -> UserInfo:
            return replace(await super().userinfo(access_token), phone_verified=False)

    client = _client(PhoneStatusService())
    response = client.get("/oauth2/userinfo", headers={"authorization": "Bearer opaque-token"})
    assert response.status_code == 200
    assert response.json()["phone_number_verified"] is False
    assert "phone_number" not in response.json()
    assert response.headers["cache-control"] == "no-store"
