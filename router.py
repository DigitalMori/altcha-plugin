"""HTTP adapter of the ALTCHA plugin: the challenge endpoint fetched by the widget."""

from typing import Any, Dict

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy.orm import Session

from app.core.captcha import CaptchaAction
from app.core.rate_limit import InMemoryRateLimiter
from app.db.session import get_db
from app.plugins.altcha.provider import AltchaProvider
from app.services.captcha import captcha_service_for

router = APIRouter(prefix="/altcha", tags=["Plugin: ALTCHA"])

# Each login/registration page fetches one challenge per widget; this only caps scripted floods.
challenge_limiter = InMemoryRateLimiter(requests_limit=30, window_seconds=60, name="altcha_challenge")


def _active_altcha(db: Session) -> AltchaProvider:
    service = captcha_service_for(db)
    for action in CaptchaAction.ALL:
        provider = service.provider_for(action)
        if isinstance(provider, AltchaProvider):
            return provider
    raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="ALTCHA is not enabled.")


@router.get(
    "/challenge",
    summary="Issue an ALTCHA challenge",
    description="Signed, expiring proof-of-work challenge for the ALTCHA widget.",
    dependencies=[Depends(challenge_limiter)],
)
def get_challenge(
    response: Response,
    action: str = Query(..., pattern="^(" + "|".join(CaptchaAction.ALL) + ")$"),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    response.headers["Cache-Control"] = "no-store"
    return _active_altcha(db).issue_challenge(action)
