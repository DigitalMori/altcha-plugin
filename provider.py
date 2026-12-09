"""ALTCHA provider: challenge issuing and payload verification, entirely on this server."""

import time
from dataclasses import dataclass, field
from typing import Any, Dict, Mapping, Optional

from altcha import Payload, create_challenge, verify_solution

from app.core.captcha import CaptchaProtection, CaptchaWidget, setting_number, setting_text
from app.plugins.altcha.replay import IReplayGuard, RevocationReplayGuard

ALTCHA_ALGORITHM = "PBKDF2/SHA-256"
ALTCHA_CHALLENGE_URL = "/api/v1/plugins/altcha/challenge"
# Served by the core from this plugin's static/ folder (app.routes.plugin_static).
ALTCHA_SCRIPT_URL = "/plugins/altcha/static/altcha.i18n.min.js"
CHALLENGE_TTL_SECONDS = 600
MIN_COST, MAX_COST, DEFAULT_COST = 1_000, 100_000, 5_000
# The widget is served from 'self'; its proof-of-work runs in Web Workers created from blob: URLs.
ALTCHA_CSP_SOURCES = {"worker-src": ("'self'", "blob:")}


@dataclass(frozen=True)
class AltchaConfig:
    hmac_secret: str
    cost: int = DEFAULT_COST
    protection: CaptchaProtection = field(default_factory=CaptchaProtection)

    @classmethod
    def from_settings(cls, settings: Mapping[str, Any]) -> Optional["AltchaConfig"]:
        """``None`` until the HMAC secret is set (an unconfigured plugin never blocks logins)."""
        secret = setting_text(settings, "altcha_hmac_secret")
        if not secret:
            return None
        cost = int(setting_number(settings, "altcha_cost", DEFAULT_COST))
        return cls(
            hmac_secret=secret,
            cost=min(max(cost, MIN_COST), MAX_COST),
            protection=CaptchaProtection.from_settings(settings, "altcha"),
        )


class AltchaProvider:
    provider_id = "altcha"

    def __init__(
        self,
        config: AltchaConfig,
        replay_guard: Optional[IReplayGuard] = None,
        clock=time.time,
    ):
        self._config = config
        self._replay = replay_guard or RevocationReplayGuard()
        self._clock = clock

    def protects(self, action: str) -> bool:
        return self._config.protection.covers(action)

    def widget(self, action: str) -> CaptchaWidget:
        return CaptchaWidget(
            provider_id=self.provider_id,
            template="altcha/templates/widget.jinja2",
            context={"altcha_challenge_url": ALTCHA_CHALLENGE_URL, "altcha_script_url": ALTCHA_SCRIPT_URL},
            csp_sources=ALTCHA_CSP_SOURCES,
        )

    def issue_challenge(self, action: str) -> Dict[str, Any]:
        """A signed, expiring challenge for one form, in the JSON shape the widget fetches.

        The form is part of the signed challenge: a solution obtained for one form is not accepted by another.
        """
        challenge = create_challenge(
            algorithm=ALTCHA_ALGORITHM,
            cost=self._config.cost,
            expires_at=int(self._clock()) + CHALLENGE_TTL_SECONDS,
            hmac_secret=self._config.hmac_secret,
            data={"action": action},
        )
        return challenge.to_dict()

    def verify(self, token: str, action: str, remote_ip: Optional[str] = None) -> bool:
        result = verify_solution(token, self._config.hmac_secret)
        if not result.verified or result.expired:
            return False
        # Signature verified above, so the challenge is ours: burn it to forbid replays.
        challenge = Payload.from_base64(token).challenge
        bound = (challenge.parameters.data or {}).get("action")
        if bound != action:  # issued for another form (or for none): never accepted here
            return False
        expires_at = challenge.parameters.expires_at or self._clock() + CHALLENGE_TTL_SECONDS
        return self._replay.consume(challenge.signature, float(expires_at))
