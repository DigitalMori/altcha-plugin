from typing import Any, Dict, List, Mapping, Optional

from fastapi import APIRouter

from app.core.captcha import ICaptchaProvider
from app.core.i18n import N_
from app.core.plugins import BasePlugin
from app.plugins.altcha.provider import DEFAULT_COST, AltchaConfig, AltchaProvider
from app.plugins.altcha.router import router as altcha_router


class AltchaPlugin(BasePlugin):
    """Protects login and registration with ALTCHA, a self-hosted proof-of-work CAPTCHA."""

    id = "altcha"
    name = "ALTCHA"
    version = "1.1.0"
    description = "Self-hosted, cookie-free proof-of-work CAPTCHA for login and registration forms."
    author = "ZenShop Team"

    def get_api_router(self) -> Optional[APIRouter]:
        """Expose the challenge endpoint under /api/v1/plugins/altcha."""
        return altcha_router

    def get_extra_settings_schema(self) -> List[Dict[str, Any]]:
        return [
            {
                "key": "altcha_hmac_secret",
                "label": N_("ALTCHA HMAC Secret"),
                "type": "password",
                "default": "",
                "description": N_("Long random string used to sign challenges (e.g. 32+ characters). Stored encrypted. ALTCHA stays inactive until it is set."),
            },
            {
                "key": "altcha_cost",
                "label": N_("ALTCHA Difficulty (PBKDF2 iterations)"),
                "type": "number",
                "default": DEFAULT_COST,
                "description": N_("Higher values slow down bots and real visitors alike (1000 - 100000)."),
            },
            {
                "key": "altcha_protect_login",
                "label": N_("Protect Login"),
                "type": "boolean",
                "default": True,
                "description": N_("Require ALTCHA on storefront and backoffice login."),
            },
            {
                "key": "altcha_protect_register",
                "label": N_("Protect Registration"),
                "type": "boolean",
                "default": True,
                "description": N_("Require ALTCHA on customer registration."),
            },
        ]

    def get_captcha_provider(self, settings: Mapping[str, Any]) -> Optional[ICaptchaProvider]:
        config = AltchaConfig.from_settings(settings)
        return AltchaProvider(config) if config else None
