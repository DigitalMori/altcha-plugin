"""ALTCHA plugin: configuration gate, proof-of-work verification, replay guard, routes and pages.

Run from a ZenShop checkout (it needs ZenShop's conftest and database fixtures):
install the plugin as app/plugins/altcha, copy this file into ZenShop/tests/ and run pytest.
"""

import time
from typing import Optional

from altcha import Payload, create_challenge, solve_challenge
from starlette.testclient import TestClient

from app.core.captcha import CAPTCHA_FAILED_MESSAGE, CAPTCHA_REQUIRED_MESSAGE, CAPTCHA_TOKEN_HEADER, CaptchaAction
from app.core.security import encrypt_field, is_sensitive_key
from app.main import app
from app.plugins.altcha.plugin import AltchaPlugin
from app.plugins.altcha.provider import AltchaConfig, AltchaProvider

client = TestClient(app)


class _MemoryReplayGuard:
    def __init__(self):
        self.seen: set = set()

    def consume(self, key: str, expires_at: Optional[float]) -> bool:
        if key in self.seen:
            return False
        self.seen.add(key)
        return True


def _altcha_payload(secret: str, expires_in: int = 600, action: str | None = "login") -> str:
    challenge = create_challenge(
        algorithm="PBKDF2/SHA-256", cost=1000, hmac_secret=secret, expires_at=int(time.time()) + expires_in,
        data={"action": action} if action else None,
    )
    return Payload(challenge, solve_challenge(challenge)).to_base64()


def _configure(db_session, **extra):
    from app.db.models import StoreSettingsORM

    settings_orm = db_session.query(StoreSettingsORM).first()
    merged = dict(settings_orm.extra_settings or {})
    merged.update(extra)
    settings_orm.extra_settings = merged
    db_session.commit()


def test_plugin_stays_inactive_until_configured():
    plugin = AltchaPlugin()
    required = {'altcha_hmac_secret': 'secret'}
    assert plugin.get_captcha_provider({}) is None
    for missing in required:
        assert plugin.get_captcha_provider({k: v for k, v in required.items() if k != missing}) is None
    provider = plugin.get_captcha_provider(required)
    assert provider is not None and provider.protects(CaptchaAction.LOGIN) and provider.protects(CaptchaAction.REGISTER)


def test_secret_settings_are_encrypted_at_rest():
    assert any(is_sensitive_key(f["key"]) for f in AltchaPlugin().get_extra_settings_schema())


def test_altcha_accepts_a_solved_challenge_once():
    provider = AltchaProvider(AltchaConfig(hmac_secret="k", cost=1000), replay_guard=_MemoryReplayGuard())
    payload = _altcha_payload("k")
    assert provider.verify(payload, "login") is True
    assert provider.verify(payload, "login") is False  # replay


def test_altcha_rejects_foreign_expired_and_garbage_payloads():
    provider = AltchaProvider(AltchaConfig(hmac_secret="k", cost=1000), replay_guard=_MemoryReplayGuard())
    assert provider.verify(_altcha_payload("other-secret"), "login") is False
    assert provider.verify(_altcha_payload("k", expires_in=-10), "login") is False
    assert provider.verify("not-a-payload", "login") is False


def test_altcha_issued_challenge_is_signed_and_expiring():
    provider = AltchaProvider(AltchaConfig(hmac_secret="k", cost=1000), replay_guard=_MemoryReplayGuard())
    data = provider.issue_challenge("register")
    assert data["signature"] and data["parameters"]["expiresAt"] > time.time()
    from altcha import Challenge

    challenge = Challenge.from_dict(data)
    payload = Payload(challenge, solve_challenge(challenge)).to_base64()
    assert provider.verify(payload, "register") is True


def test_a_solution_is_only_valid_for_the_form_it_was_issued_for():
    provider = AltchaProvider(AltchaConfig(hmac_secret="k", cost=1000), replay_guard=_MemoryReplayGuard())
    assert provider.verify(_altcha_payload("k", action="register"), "login") is False
    assert provider.verify(_altcha_payload("k", action=None), "login") is False      # unbound challenge
    assert provider.verify(_altcha_payload("k", action="register"), "register") is True


def test_challenge_endpoint_needs_a_known_form(db_session):
    _configure(db_session, altcha_hmac_secret=encrypt_field("route-secret"), altcha_cost=1000)
    assert client.get("/api/v1/plugins/altcha/challenge").status_code == 422
    assert client.get("/api/v1/plugins/altcha/challenge", params={"action": "evil"}).status_code == 422
    from altcha import Payload as _Payload  # noqa: F401

    challenge = client.get("/api/v1/plugins/altcha/challenge", params={"action": "register"}).json()
    assert challenge["parameters"]["data"] == {"action": "register"}


def test_widget_asks_for_the_challenge_of_its_own_form(db_session):
    _configure(db_session, altcha_hmac_secret=encrypt_field("page-secret"))
    html = client.get("/login").text
    assert "challenge=\"/api/v1/plugins/altcha/challenge?action=login\"" in html
    assert "challenge=\"/api/v1/plugins/altcha/challenge?action=register\"" in html


def test_altcha_replay_guard_uses_the_shared_store():
    from app.plugins.altcha.replay import RevocationReplayGuard

    guard = RevocationReplayGuard()
    key = f"test-{time.time_ns()}"
    assert guard.consume(key, time.time() + 60) is True
    assert guard.consume(key, time.time() + 60) is False



def test_altcha_guards_login_and_registration_routes(db_session):
    _configure(db_session, altcha_hmac_secret=encrypt_field("route-secret"), altcha_cost=1000)

    res = client.post("/api/v1/auth/login", json={"email": "admin@zenshop.com", "password": "adminpassword123"})
    assert res.status_code == 400 and res.json()["detail"] == CAPTCHA_REQUIRED_MESSAGE

    res = client.post(
        "/api/v1/auth/storefront/login",
        json={"email": "luigi@zenshop.com", "password": "customerpassword123"},
        headers={CAPTCHA_TOKEN_HEADER: _altcha_payload("wrong-secret")},
    )
    assert res.status_code == 400 and res.json()["detail"] == CAPTCHA_FAILED_MESSAGE

    res = client.post(
        "/api/v1/auth/login",
        json={"email": "admin@zenshop.com", "password": "adminpassword123"},
        headers={CAPTCHA_TOKEN_HEADER: _altcha_payload("route-secret")},
    )
    assert res.status_code == 200

    res = client.post(
        "/api/v1/auth/register",
        json={"tax_id": "RSSMRA80A01H501U", "email": "captcha@example.com", "password": "Sup3r$ecretPass!"},
    )
    assert res.status_code == 400 and res.json()["detail"] == CAPTCHA_REQUIRED_MESSAGE


def test_protection_toggle_disables_the_guard(db_session):
    _configure(db_session, altcha_hmac_secret=encrypt_field("route-secret"), altcha_protect_login=False)
    res = client.post("/api/v1/auth/login", json={"email": "admin@zenshop.com", "password": "adminpassword123"})
    assert res.status_code == 200


def test_altcha_challenge_endpoint(db_session):
    assert client.get("/api/v1/plugins/altcha/challenge", params={"action": "login"}).status_code == 404
    _configure(db_session, altcha_hmac_secret=encrypt_field("route-secret"), altcha_cost=1000)
    res = client.get("/api/v1/plugins/altcha/challenge", params={"action": "login"})
    assert res.status_code == 200 and res.headers["cache-control"] == "no-store"
    assert res.json()["parameters"]["algorithm"] == "PBKDF2/SHA-256"


def test_login_pages_render_widget_and_allow_its_origins(db_session):
    _configure(db_session, altcha_hmac_secret=encrypt_field("page-secret"))
    storefront = client.get("/login")
    assert storefront.text.count('data-captcha-provider="altcha"') == 2  # login + register forms
    assert "worker-src 'self' blob:" in storefront.headers["content-security-policy"]
    assert "page-secret" not in storefront.text

    backoffice = client.get("/backoffice/login")
    assert backoffice.text.count('data-captcha-provider="altcha"') == 1


def test_widget_script_is_served_from_the_plugin(db_session):
    from app.plugins.altcha.provider import ALTCHA_SCRIPT_URL

    assert ALTCHA_SCRIPT_URL == "/plugins/altcha/static/altcha.i18n.min.js"
    res = client.get(ALTCHA_SCRIPT_URL)
    assert res.status_code == 200 and res.headers["content-type"].startswith("text/javascript")
    _configure(db_session, altcha_hmac_secret=encrypt_field("page-secret"))
    assert ALTCHA_SCRIPT_URL in client.get("/login").text


def test_requirements_declare_the_altcha_package():
    from app.core.plugin_dependencies import PluginDependencyInspector

    [dependency] = PluginDependencyInspector().status_of("altcha")
    assert dependency["requirement"] == "altcha==2.3.0" and dependency["satisfied"]


def test_secret_setting_is_a_password_field_the_core_encrypts():
    from app.core.security import is_sensitive_key
    from app.plugins.altcha.plugin import AltchaPlugin

    field = next(item for item in AltchaPlugin().get_extra_settings_schema() if item["key"] == "altcha_hmac_secret")
    assert field["type"] == "password" and is_sensitive_key("altcha_hmac_secret")
