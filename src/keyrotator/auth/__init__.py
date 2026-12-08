"""Local human authentication and short-lived session support."""

from .human import (
    HumanAuthenticationResult,
    HumanAuthUnsupportedError,
    HumanAuthenticator,
    MacLocalAuthenticationAuthenticator,
)
from .session import (
    HUMAN_SESSION_TOKEN_ENV,
    CreatedHumanSession,
    HumanSession,
    HumanSessionError,
    HumanSessionExpiredError,
    HumanSessionInvalidError,
    HumanSessionRequiredError,
    HumanSessionRevokedError,
    SessionManager,
    authorize_human_or_legacy_tty,
    require_human_session,
)

__all__ = [
    "HUMAN_SESSION_TOKEN_ENV",
    "CreatedHumanSession",
    "HumanAuthenticationResult",
    "HumanAuthUnsupportedError",
    "HumanAuthenticator",
    "HumanSession",
    "HumanSessionError",
    "HumanSessionExpiredError",
    "HumanSessionInvalidError",
    "HumanSessionRequiredError",
    "HumanSessionRevokedError",
    "MacLocalAuthenticationAuthenticator",
    "SessionManager",
    "authorize_human_or_legacy_tty",
    "require_human_session",
]
