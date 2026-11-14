"""Single-use enforcement for ALTCHA payloads (a solved challenge must not be replayed)."""

from typing import Optional, Protocol


class IReplayGuard(Protocol):
    def consume(self, key: str, expires_at: Optional[float]) -> bool:
        """True the first time ``key`` is seen before ``expires_at``, False afterwards."""
        ...


class RevocationReplayGuard:
    """Reuses the shared, fail-closed single-use store of revoked JWT ids (DB + optional Redis).

    Keys are namespaced so they never collide with token ids; if the store cannot answer, the
    payload counts as already used (fail closed).
    """

    _PREFIX = "altcha:"

    def __init__(self, store: Optional[object] = None):
        if store is None:
            from app.core.security import token_revocation_service

            store = token_revocation_service
        self._store = store

    def consume(self, key: str, expires_at: Optional[float]) -> bool:
        namespaced = f"{self._PREFIX}{key}"
        if hasattr(self._store, "claim"):
            return bool(self._store.claim(namespaced, expires_at=expires_at))  # type: ignore[attr-defined]
        if self._store.is_revoked(namespaced):  # type: ignore[attr-defined]
            return False
        self._store.revoke(namespaced, expires_at=expires_at)  # type: ignore[attr-defined]
        return True
