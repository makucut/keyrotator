from __future__ import annotations

import hashlib
import os
import platform
import secrets
import sqlite3
import sys
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import IO, Callable, Mapping

from keyrotator.auth.human import HumanAuthUnsupportedError
from keyrotator.errors import KeyrotatorError
from keyrotator.state.audit import AUTH_ACTOR_ID, AUTH_ACTOR_TYPE, append_event
from keyrotator.state.db import database_connection
from keyrotator.state.migrate import default_database_path, initialize_database


HUMAN_SESSION_TOKEN_ENV = "KEYROTATOR_HUMAN_SESSION_TOKEN"
DEFAULT_SESSION_TTL_SECONDS = 15 * 60


class HumanSessionError(KeyrotatorError):
    code = "HUMAN_SESSION_ERROR"


class HumanSessionRequiredError(HumanSessionError):
    code = "HUMAN_SESSION_REQUIRED"


class HumanSessionInvalidError(HumanSessionError):
    code = "HUMAN_SESSION_INVALID"


class HumanSessionExpiredError(HumanSessionError):
    code = "HUMAN_SESSION_EXPIRED"


class HumanSessionRevokedError(HumanSessionError):
    code = "HUMAN_SESSION_REVOKED"


@dataclass(frozen=True)
class HumanSession:
    session_id: str
    issued_at: datetime
    expires_at: datetime

    def metadata(self, *, now: datetime | None = None) -> dict[str, object]:
        current = now or datetime.now(UTC)
        remaining = max(0, int((self.expires_at - current).total_seconds()))
        return {
            "session_id": self.session_id,
            "issued_at": self.issued_at.isoformat(),
            "expires_at": self.expires_at.isoformat(),
            "remaining_seconds": remaining,
        }


@dataclass(frozen=True)
class CreatedHumanSession:
    token: str
    session: HumanSession


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _session_id(token_hash: str) -> str:
    return f"human-session-{token_hash[:16]}"


def _parse_timestamp(value: str) -> datetime:
    return _as_utc(datetime.fromisoformat(value))


def _has_audit_table(connection: sqlite3.Connection) -> bool:
    row = connection.execute(
        """
        SELECT 1
        FROM sqlite_master
        WHERE type = 'table' AND name = 'audit_events'
        """
    ).fetchone()
    return row is not None


class SessionManager:
    def __init__(
        self,
        database_path: Path | None = None,
        *,
        clock: Callable[[], datetime] | None = None,
        token_factory: Callable[[], str] | None = None,
    ) -> None:
        self.database_path = database_path or default_database_path()
        self._clock = clock or (lambda: datetime.now(UTC))
        self._token_factory = token_factory or (
            lambda: secrets.token_urlsafe(32)
        )

    def now(self) -> datetime:
        return _as_utc(self._clock())

    def _initialize(self) -> None:
        initialize_database(self.database_path)

    def create(
        self,
        *,
        ttl_seconds: int = DEFAULT_SESSION_TTL_SECONDS,
    ) -> CreatedHumanSession:
        if ttl_seconds <= 0:
            raise ValueError("session TTL must be positive")
        self._initialize()
        token = self._token_factory()
        if len(token) < 32:
            raise ValueError("session token factory returned insufficient entropy")
        digest = _token_hash(token)
        issued_at = self.now()
        try:
            expires_at = issued_at + timedelta(seconds=ttl_seconds)
        except OverflowError as error:
            raise ValueError("session TTL is too large") from error
        session = HumanSession(
            session_id=_session_id(digest),
            issued_at=issued_at,
            expires_at=expires_at,
        )
        with database_connection(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                connection.execute(
                    """
                    INSERT INTO human_sessions (
                        session_hash, issued_at, expires_at, revoked_at
                    )
                    VALUES (?, ?, ?, NULL)
                    """,
                    (digest, issued_at.isoformat(), expires_at.isoformat()),
                )
                append_event(
                    connection,
                    occurred_at=issued_at.isoformat(),
                    actor_type=AUTH_ACTOR_TYPE,
                    actor_id=AUTH_ACTOR_ID,
                    action="auth.login",
                    result="success",
                    metadata={
                        "session_id": session.session_id,
                        "expires_at": expires_at.isoformat(),
                        "ttl_seconds": ttl_seconds,
                        "authentication_method": "local-authentication",
                    },
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        return CreatedHumanSession(token=token, session=session)

    def record_login_failure(
        self,
        reason_code: str,
        *,
        authentication_method: str = "local-authentication",
    ) -> None:
        self._initialize()
        occurred_at = self.now()
        with database_connection(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                append_event(
                    connection,
                    occurred_at=occurred_at.isoformat(),
                    actor_type=AUTH_ACTOR_TYPE,
                    actor_id=AUTH_ACTOR_ID,
                    action="auth.login",
                    result="failure",
                    reason_code=reason_code,
                    metadata={
                        "authentication_method": authentication_method,
                    },
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise

    def record_legacy_tty_confirmation(
        self,
        *,
        action: str,
        accepted: bool,
    ) -> None:
        self._initialize()
        occurred_at = self.now()
        with database_connection(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                append_event(
                    connection,
                    occurred_at=occurred_at.isoformat(),
                    actor_type=AUTH_ACTOR_TYPE,
                    actor_id=AUTH_ACTOR_ID,
                    action="auth.legacy-tty",
                    result="success" if accepted else "failure",
                    reason_code=(
                        None
                        if accepted
                        else "HUMAN_SESSION_LEGACY_CONFIRMATION_DECLINED"
                    ),
                    metadata={"operation": action},
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise

    def _audit_session_failure(
        self,
        connection: sqlite3.Connection,
        *,
        action: str,
        reason_code: str,
        digest: str,
        occurred_at: datetime,
    ) -> None:
        if not _has_audit_table(connection):
            return
        append_event(
            connection,
            occurred_at=occurred_at.isoformat(),
            actor_type=AUTH_ACTOR_TYPE,
            actor_id=AUTH_ACTOR_ID,
            action=action,
            result="failure",
            reason_code=reason_code,
            metadata={"session_id": _session_id(digest)},
        )

    def validate(self, token: str | None) -> HumanSession:
        if token is None or not token.strip():
            raise HumanSessionRequiredError(
                "a human session token is required"
            )
        clean_token = token.strip()
        digest = _token_hash(clean_token)
        if not self.database_path.is_file():
            raise HumanSessionRequiredError(
                "no human session store exists"
            )

        now = self.now()
        with database_connection(self.database_path) as connection:
            row = connection.execute(
                """
                SELECT issued_at, expires_at, revoked_at
                FROM human_sessions
                WHERE session_hash = ?
                """,
                (digest,),
            ).fetchone()
            if row is None:
                connection.execute("BEGIN IMMEDIATE")
                try:
                    self._audit_session_failure(
                        connection,
                        action="auth.session.invalid",
                        reason_code=HumanSessionInvalidError.code,
                        digest=digest,
                        occurred_at=now,
                    )
                    connection.commit()
                except Exception:
                    connection.rollback()
                    raise
                raise HumanSessionInvalidError(
                    "the human session is invalid"
                )

            if row["revoked_at"] is not None:
                connection.execute("BEGIN IMMEDIATE")
                try:
                    self._audit_session_failure(
                        connection,
                        action="auth.session.revoked",
                        reason_code=HumanSessionRevokedError.code,
                        digest=digest,
                        occurred_at=now,
                    )
                    connection.commit()
                except Exception:
                    connection.rollback()
                    raise
                raise HumanSessionRevokedError(
                    "the human session was revoked"
                )

            expires_at = _parse_timestamp(str(row["expires_at"]))
            if now >= expires_at:
                connection.execute("BEGIN IMMEDIATE")
                try:
                    self._audit_session_failure(
                        connection,
                        action="auth.session.expired",
                        reason_code=HumanSessionExpiredError.code,
                        digest=digest,
                        occurred_at=now,
                    )
                    connection.commit()
                except Exception:
                    connection.rollback()
                    raise
                raise HumanSessionExpiredError(
                    "the human session has expired"
                )

            return HumanSession(
                session_id=_session_id(digest),
                issued_at=_parse_timestamp(str(row["issued_at"])),
                expires_at=expires_at,
            )

    def logout(self, token: str | None) -> HumanSession:
        if token is None or not token.strip():
            raise HumanSessionRequiredError(
                "a human session token is required"
            )
        clean_token = token.strip()
        self._initialize()
        digest = _token_hash(clean_token)
        now = self.now()
        with database_connection(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                row = connection.execute(
                    """
                    SELECT issued_at, expires_at, revoked_at
                    FROM human_sessions
                    WHERE session_hash = ?
                    """,
                    (digest,),
                ).fetchone()
                if row is None:
                    self._audit_session_failure(
                        connection,
                        action="auth.session.invalid",
                        reason_code=HumanSessionInvalidError.code,
                        digest=digest,
                        occurred_at=now,
                    )
                    connection.commit()
                    raise HumanSessionInvalidError(
                        "the human session is invalid"
                    )
                if row["revoked_at"] is not None:
                    connection.rollback()
                    raise HumanSessionRevokedError(
                        "the human session was revoked"
                    )
                expires_at = _parse_timestamp(str(row["expires_at"]))
                if now >= expires_at:
                    self._audit_session_failure(
                        connection,
                        action="auth.session.expired",
                        reason_code=HumanSessionExpiredError.code,
                        digest=digest,
                        occurred_at=now,
                    )
                    connection.commit()
                    raise HumanSessionExpiredError(
                        "the human session has expired"
                    )
                connection.execute(
                    """
                    UPDATE human_sessions
                    SET revoked_at = ?
                    WHERE session_hash = ? AND revoked_at IS NULL
                    """,
                    (now.isoformat(), digest),
                )
                session = HumanSession(
                    session_id=_session_id(digest),
                    issued_at=_parse_timestamp(str(row["issued_at"])),
                    expires_at=expires_at,
                )
                append_event(
                    connection,
                    occurred_at=now.isoformat(),
                    actor_type=AUTH_ACTOR_TYPE,
                    actor_id=AUTH_ACTOR_ID,
                    action="auth.logout",
                    result="success",
                    metadata={
                        "session_id": session.session_id,
                        "revoked_at": now.isoformat(),
                    },
                )
                connection.commit()
                return session
            except (HumanSessionInvalidError, HumanSessionExpiredError):
                raise
            except Exception:
                connection.rollback()
                raise


def read_session_token(
    *,
    environ: Mapping[str, str] | None = None,
    stdin: IO[str] | None = None,
    use_stdin: bool = False,
) -> str:
    if use_stdin:
        stream = stdin or sys.stdin
        token = stream.read().strip()
    else:
        values = environ if environ is not None else None
        token = (
            values.get(HUMAN_SESSION_TOKEN_ENV, "")
            if values is not None
            else os.environ.get(HUMAN_SESSION_TOKEN_ENV, "")
        ).strip()
    if not token:
        raise HumanSessionRequiredError(
            "a human session token is required"
        )
    return token


def require_human_session(
    *,
    token: str | None = None,
    database_path: Path | None = None,
    manager: SessionManager | None = None,
    environ: Mapping[str, str] | None = None,
    stdin: IO[str] | None = None,
    use_stdin: bool = False,
) -> HumanSession:
    active_manager = manager or SessionManager(database_path)
    if token is None:
        token = read_session_token(
            environ=environ,
            stdin=stdin,
            use_stdin=use_stdin,
        )
    return active_manager.validate(token)


def authorize_human_or_legacy_tty(
    *,
    action: str,
    database_path: Path | None = None,
    environ: Mapping[str, str] | None = None,
    stdin: IO[str] | None = None,
    use_stdin: bool = False,
) -> tuple[HumanSession | None, str]:
    if platform.system() != "Darwin":
        raise HumanAuthUnsupportedError(
            "human authentication is supported only on macOS"
        )
    try:
        session = require_human_session(
            database_path=database_path,
            environ=environ,
            stdin=stdin,
            use_stdin=use_stdin,
        )
        return session, "session"
    except HumanSessionRequiredError as error:
        if not str(error).startswith("a human session token is required"):
            raise

    stream = stdin or sys.stdin
    if not (hasattr(stream, "isatty") and stream.isatty()):
        raise HumanSessionRequiredError(
            "a human session token is required"
        )
    print(
        f"LEGACY: {action} requires an interactive confirmation.",
        file=sys.stderr,
    )
    print(
        f"LEGACY confirm {action}? [y/N] ",
        end="",
        file=sys.stderr,
        flush=True,
    )
    answer = stream.readline().strip().lower()
    manager = SessionManager(database_path)
    if answer not in {"y", "yes"}:
        manager.record_legacy_tty_confirmation(
            action=action,
            accepted=False,
        )
        raise HumanSessionRequiredError(
            "legacy interactive confirmation was declined"
        )
    manager.record_legacy_tty_confirmation(
        action=action,
        accepted=True,
    )
    return None, "legacy-tty"
