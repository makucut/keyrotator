"""Stable metadata-only access resolution."""

from .authorizer import Authorizer, AuthorizationIdentity
from .handoff import (
    DEFAULT_HANDOFF_TTL_SECONDS,
    HandoffAccessContext,
    HandoffRedemption,
    HandoffService,
    generate_handoff_code,
    handoff_code_hash,
    parse_handoff_ttl,
    validate_handoff_code_output_fd,
    write_handoff_code_fd,
)
from .resolver import (
    KeyBindingMetadata,
    KeyResolver,
    ManagedKey,
)
from .secret_store import (
    MacOSKeychainSecretStore,
    SecretRead,
    keychain_secret_service,
)


__all__ = [
    "AuthorizationIdentity",
    "Authorizer",
    "DEFAULT_HANDOFF_TTL_SECONDS",
    "HandoffAccessContext",
    "HandoffRedemption",
    "HandoffService",
    "generate_handoff_code",
    "handoff_code_hash",
    "KeyBindingMetadata",
    "KeyResolver",
    "MacOSKeychainSecretStore",
    "ManagedKey",
    "parse_handoff_ttl",
    "SecretRead",
    "keychain_secret_service",
    "validate_handoff_code_output_fd",
    "write_handoff_code_fd",
]
