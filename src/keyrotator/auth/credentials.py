from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import stat
from dataclasses import dataclass
from typing import IO, Any, Mapping

from keyrotator.errors import KeyrotatorError


AGENT_CREDENTIAL_ENV = "KEYROTATOR_AGENT_CREDENTIAL"
CREDENTIAL_PREFIX = "kra1"
SCRYPT_N = 2**14
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32
SCRYPT_MAXMEM = 64 * 1024 * 1024

_AGENT_ID_PATTERN = re.compile(r"^agent-[A-Za-z0-9_-]{8,80}$")
_CREDENTIAL_PATTERN = re.compile(
    r"^kra1\.(agent-[A-Za-z0-9_-]{8,80})\.([A-Za-z0-9_-]{32,})$"
)
_SCOPE_REQUEST_FIELDS = frozenset(
    {
        "scope",
        "scopes",
        "scope_type",
        "scope_value",
        "allowed_actions",
    }
)


class AgentCredentialError(KeyrotatorError):
    code = "AGENT_CREDENTIAL_ERROR"


class AgentCredentialRequiredError(AgentCredentialError):
    code = "AGENT_CREDENTIAL_REQUIRED"


class AgentCredentialInvalidError(AgentCredentialError):
    code = "AGENT_CREDENTIAL_INVALID"


class AgentCredentialRevokedError(AgentCredentialError):
    code = "AGENT_CREDENTIAL_REVOKED"


class CredentialSinkError(AgentCredentialError):
    code = "CREDENTIAL_SINK_INVALID"


class CredentialSinkRequiredError(CredentialSinkError):
    code = "CREDENTIAL_SINK_REQUIRED"


class ScopeFieldForbiddenError(KeyrotatorError):
    code = "SCOPE_FIELD_FORBIDDEN"


@dataclass(frozen=True)
class GeneratedAgentCredential:
    agent_id: str
    credential: str
    salt: str
    credential_hash: str

    def __repr__(self) -> str:
        return (
            "GeneratedAgentCredential("
            f"agent_id={self.agent_id!r}, "
            "credential=<redacted>)"
        )


@dataclass(frozen=True)
class ParsedAgentCredential:
    agent_id: str
    secret: str

    def __repr__(self) -> str:
        return (
            "ParsedAgentCredential("
            f"agent_id={self.agent_id!r}, secret=<redacted>)"
        )


def reject_scope_request_fields(fields: Mapping[str, Any] | None) -> None:
    if not fields:
        return
    normalized = {str(field).strip().lower() for field in fields}
    prohibited = sorted(normalized & _SCOPE_REQUEST_FIELDS)
    if prohibited:
        raise ScopeFieldForbiddenError(
            "scope fields are not accepted on agent requests",
            details={"fields": prohibited},
        )


def parse_agent_credential(credential: str) -> ParsedAgentCredential:
    if not isinstance(credential, str):
        raise AgentCredentialInvalidError("the agent credential is invalid")
    value = credential.strip()
    match = _CREDENTIAL_PATTERN.fullmatch(value)
    if match is None:
        raise AgentCredentialInvalidError("the agent credential is invalid")
    return ParsedAgentCredential(
        agent_id=match.group(1),
        secret=match.group(2),
    )


def _derive_hash(secret: str, salt: bytes) -> bytes:
    try:
        return hashlib.scrypt(
            secret.encode("ascii"),
            salt=salt,
            n=SCRYPT_N,
            r=SCRYPT_R,
            p=SCRYPT_P,
            dklen=SCRYPT_DKLEN,
            maxmem=SCRYPT_MAXMEM,
        )
    except (UnicodeEncodeError, ValueError, MemoryError) as error:
        raise AgentCredentialInvalidError(
            "the agent credential is invalid"
        ) from error


def generate_agent_credential(
    agent_id: str,
) -> GeneratedAgentCredential:
    if _AGENT_ID_PATTERN.fullmatch(agent_id) is None:
        raise ValueError("invalid agent identifier")
    secret = secrets.token_urlsafe(32)
    credential = f"{CREDENTIAL_PREFIX}.{agent_id}.{secret}"
    salt = secrets.token_hex(32)
    digest = _derive_hash(secret, bytes.fromhex(salt))
    return GeneratedAgentCredential(
        agent_id=agent_id,
        credential=credential,
        salt=salt,
        credential_hash=digest.hex(),
    )


def verify_agent_credential(
    credential: str,
    *,
    salt: str,
    credential_hash: str,
) -> bool:
    try:
        parsed = parse_agent_credential(credential)
        salt_bytes = bytes.fromhex(salt)
        expected = bytes.fromhex(credential_hash)
    except (AgentCredentialInvalidError, TypeError, ValueError):
        return False
    if not salt_bytes or len(expected) != SCRYPT_DKLEN:
        return False
    actual = _derive_hash(parsed.secret, salt_bytes)
    return hmac.compare_digest(actual, expected)


def _read_fd(fd: int, *, maximum_bytes: int = 4096) -> str:
    if fd < 3:
        raise AgentCredentialRequiredError(
            "the credential file descriptor is invalid"
        )
    chunks: list[bytes] = []
    total = 0
    try:
        while total < maximum_bytes:
            chunk = os.read(fd, min(4096, maximum_bytes - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if b"\n" in chunk:
                break
    except OSError as error:
        raise AgentCredentialRequiredError(
            "the credential file descriptor is not readable"
        ) from error
    data = b"".join(chunks)
    if len(data) >= maximum_bytes:
        raise AgentCredentialInvalidError("the agent credential is invalid")
    try:
        value = data.decode("ascii").splitlines()[0].strip()
    except (UnicodeDecodeError, IndexError) as error:
        raise AgentCredentialInvalidError(
            "the agent credential is invalid"
        ) from error
    if not value:
        raise AgentCredentialRequiredError(
            "an agent credential is required"
        )
    return value


def read_agent_credential(
    *,
    environ: Mapping[str, str] | None = None,
    stdin: IO[str] | None = None,
    use_stdin: bool = False,
    credential_fd: int | None = None,
    request_fields: Mapping[str, Any] | None = None,
) -> str:
    reject_scope_request_fields(request_fields)
    if credential_fd is not None:
        credential = _read_fd(credential_fd)
    elif use_stdin:
        stream = stdin
        if stream is None:
            import sys

            stream = sys.stdin
        credential = stream.read(4096).strip()
    else:
        values = environ if environ is not None else os.environ
        credential = str(values.get(AGENT_CREDENTIAL_ENV, "")).strip()
    if not credential:
        raise AgentCredentialRequiredError(
            "an agent credential is required"
        )
    parse_agent_credential(credential)
    return credential


def validate_credential_output_fd(fd: int) -> None:
    if fd < 3:
        raise CredentialSinkError(
            "the credential output descriptor must be a dedicated FD"
        )
    try:
        mode = os.fstat(fd).st_mode
    except OSError as error:
        raise CredentialSinkError(
            "the credential output descriptor is invalid"
        ) from error
    if stat.S_ISCHR(mode) and os.isatty(fd):
        raise CredentialSinkError(
            "the credential output descriptor must not be a terminal"
        )


def write_agent_credential_fd(fd: int, credential: str) -> None:
    validate_credential_output_fd(fd)
    data = credential.encode("ascii") + b"\n"
    offset = 0
    try:
        while offset < len(data):
            written = os.write(fd, data[offset:])
            if written <= 0:
                raise CredentialSinkError(
                    "the credential output descriptor rejected data"
                )
            offset += written
    except OSError as error:
        raise CredentialSinkError(
            "the credential output descriptor rejected data"
        ) from error
