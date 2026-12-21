import pytest
from pydantic import ValidationError
from test_config import replace_signing_key

from wiseacct_sso.config import Settings
from wiseacct_sso.infrastructure.security import DUMMY_PASSWORD_HASH


def oidc_policy(**overrides: object) -> dict[str, object]:
    return {
        "clientId": "cloudflare-access-dash",
        "redirectUris": ["https://team.cloudflareaccess.com/cdn-cgi/access/callback"],
        "clientSecretHash": DUMMY_PASSWORD_HASH,
        "allowedUserTypes": ["EMPLOYEE"],
        "requiredRoles": [{"serviceKey": "agent-hub", "name": "user"}],
        "groupsServiceKeys": ["agent-hub"],
        **overrides,
    }


def settings_with(settings: Settings, **updates: object) -> Settings:
    return Settings.model_validate(settings.model_dump() | updates)


def test_oidc_defaults_do_not_enable_routes(synthetic_settings: Settings) -> None:
    assert not synthetic_settings.oidc_enabled
    assert synthetic_settings.oidc_clients == ()
    assert synthetic_settings.oidc_public_origin is None


def test_explicit_oidc_settings_preserve_legacy_clients(synthetic_settings: Settings) -> None:
    settings = settings_with(
        synthetic_settings,
        oidc_enabled=True,
        oidc_clients=[oidc_policy()],
        oidc_public_origin="https://auth.example.test",
        oidc_google_redirect_uri="https://auth.example.test/oauth2/providers/google/callback",
        oauth_enabled_providers=("google",),
        google_client_id="synthetic-oidc-google",
        google_client_secret="synthetic-oidc-google-secret",
    )
    assert settings.auth_clients == synthetic_settings.auth_clients
    assert settings.google_redirect_uri == synthetic_settings.google_redirect_uri
    assert settings.oidc_clients[0].require_pkce


@pytest.mark.parametrize(
    "updates",
    [
        {"oidc_enabled": True},
        {"oidc_enabled": True, "oidc_public_origin": "https://auth.example.test"},
        {"oidc_clients": [oidc_policy(clientId="temis")]},
        {"oidc_clients": [oidc_policy(), oidc_policy()]},
        {"oidc_public_origin": "https://auth.example.test/"},
        {"oidc_public_origin": "https://auth.example.test?"},
        {"oidc_public_origin": "https://auth.example.test#"},
        {"oidc_public_origin": "https://user:pass@auth.example.test"},
        {"oidc_public_origin": "https://auth.example.test\n"},
        {"oidc_public_origin": "http://127.0.0.1:4001"},
        {"oidc_google_redirect_uri": "https://auth.example.test/auth/google/callback"},
        {
            "node_env": "development",
            "oidc_clients": [oidc_policy(redirectUris=["http://127.0.0.1/callback"])],
        },
    ],
)
def test_invalid_oidc_configuration_fails_closed(
    synthetic_settings: Settings, updates: dict[str, object]
) -> None:
    with pytest.raises(ValidationError):
        settings_with(synthetic_settings, **updates)


def test_oidc_rejects_legacy_audience_collision(synthetic_settings: Settings) -> None:
    with pytest.raises(ValidationError, match="audiences"):
        settings_with(
            synthetic_settings,
            jwt_audience="cloudflare-access-dash",
            oidc_clients=[oidc_policy()],
        )


def test_oidc_invalid_secret_is_not_echoed_in_settings_error(synthetic_settings: Settings) -> None:
    accidental_plaintext = "synthetic-plaintext-must-not-appear"
    with pytest.raises(ValidationError) as caught:
        settings_with(
            synthetic_settings,
            oidc_clients=[oidc_policy(clientSecretHash=accidental_plaintext)],
        )
    assert accidental_plaintext not in str(caught.value)


def _service_client(**overrides: object) -> dict[str, object]:
    return {
        "clientId": "agent-hub-service",
        "clientSecretHash": DUMMY_PASSWORD_HASH,
        "scopes": ["external-invite"],
        **overrides,
    }


def _oidc_enabled(settings: Settings, **updates: object) -> Settings:
    return settings_with(
        settings,
        oidc_enabled=True,
        oidc_clients=[oidc_policy()],
        oidc_public_origin="https://auth.example.test",
        **updates,
    )


def test_service_clients_and_return_to_prefixes(synthetic_settings: Settings) -> None:
    assert synthetic_settings.service_clients == ()
    assert synthetic_settings.service_invite_return_to_prefixes == (
        "https://dash.temis.me/invite/",
    )
    settings = _oidc_enabled(
        synthetic_settings,
        service_clients=[_service_client()],
        service_invite_return_to_prefixes="https://a.example.test/x/, https://b.example.test/",
    )
    assert settings.service_clients[0].scopes == ("external-invite",)
    assert settings.service_invite_return_to_prefixes == (
        "https://a.example.test/x/",
        "https://b.example.test/",
    )


@pytest.mark.parametrize(
    "updates",
    [
        {"service_clients": [_service_client(clientId="cloudflare-access-dash")]},
        {"service_clients": [_service_client(clientId="temis")]},
        {"service_clients": [_service_client(), _service_client()]},
        {"service_invite_return_to_prefixes": "http://dash.temis.me/invite/"},
        {"service_invite_return_to_prefixes": "https://dash.temis.me/invite"},
        {"service_invite_return_to_prefixes": "https://dash.temis.me/invite/?a=1"},
    ],
)
def test_service_client_settings_are_strict(
    synthetic_settings: Settings, updates: dict[str, object]
) -> None:
    with pytest.raises(ValidationError):
        _oidc_enabled(synthetic_settings, **updates)


def test_service_clients_need_oidc(synthetic_settings: Settings) -> None:
    with pytest.raises(ValidationError):
        settings_with(synthetic_settings, service_clients=[_service_client()])


def test_production_phone_requires_sens_secret_and_production_origin(
    synthetic_settings: Settings,
) -> None:
    sens = {
        "service_id": "ncp:sms:kr:1234:fixture",
        "sender_number": "021234567",
        "access_key": "fixture-access",
        "secret_key": "fixture-secret",
    }
    production = {
        "node_env": "production",
        "mail_provider": "smtp",
        "smtp_host": "smtp.example.test",
        "jwt_refresh_secret": "production-fixture-refresh-secret",
        "oidc_enabled": True,
        "oidc_clients": [oidc_policy()],
        "oidc_public_origin": "https://auth.wiseaccounting.co.kr",
    }
    replace_signing_key(production, "production-key-1")
    assert settings_with(synthetic_settings, **production).phone_sens is None
    with pytest.raises(ValidationError, match="Configure PHONE_VERIFICATION_SECRET"):
        settings_with(synthetic_settings, **production, phone_sens=sens)
    with pytest.raises(ValidationError, match="Wise Lab"):
        settings_with(synthetic_settings, **production, lab_phone_secret="ab" * 32)
    valid = {"phone_sens": sens, "phone_verification_secret": "ab" * 32}
    assert settings_with(synthetic_settings, **production, **valid).phone_sens is not None
    with pytest.raises(ValidationError, match="requires production SENS"):
        settings_with(synthetic_settings, **production, phone_signup_required=True)
    with pytest.raises(ValidationError, match="requires FANTRA OIDC social signup"):
        settings_with(synthetic_settings, **production, **valid, phone_signup_required=True)
    fantra_policy = oidc_policy(
        clientId="fantra",
        redirectUris=["https://fantra.co.kr/auth/callback"],
        allowedUserTypes=["CUSTOMER", "EMPLOYEE"],
        requiredRoles=[{"serviceKey": "fantra", "name": "user"}],
        groupsServiceKeys=["fantra"],
        allowSocialSignup=True,
    )
    activated_settings = settings_with(
        synthetic_settings,
        **(production | {"oidc_clients": [fantra_policy]}),
        **valid,
        phone_signup_required=True,
    )
    assert activated_settings.phone_signup_required
    assert activated_settings.oidc_clients[0].required_roles[0].service_key == "fantra"
    with pytest.raises(ValidationError, match="production OIDC origin"):
        settings_with(
            synthetic_settings,
            **(production | {"oidc_public_origin": "https://auth-lab.wiseaccounting.co.kr"}),
            **valid,
        )
