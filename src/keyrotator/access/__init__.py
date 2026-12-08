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
from .inventory import (
    AVAILABILITY_NOT_STORED,
    AVAILABILITY_STORED,
    AVAILABILITY_UNKNOWN,
    inventory,
    keychain_service,
    matches_provider,
    normalize,
    provider_aliases,
    resolve_access,
    resolve_which,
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
    "AVAILABILITY_NOT_STORED",
    "AVAILABILITY_STORED",
    "AVAILABILITY_UNKNOWN",
    "AuthorizationIdentity",
    "Authorizer",
    "DEFAULT_HANDOFF_TTL_SECONDS",
    "HandoffAccessContext",
    "HandoffRedemption",
    "HandoffService",
    "generate_handoff_code",
    "handoff_code_hash",
    "inventory",
    "KeyBindingMetadata",
    "keychain_service",
    "KeyResolver",
    "MacOSKeychainSecretStore",
    "ManagedKey",
    "matches_provider",
    "normalize",
    "parse_handoff_ttl",
    "provider_aliases",
    "resolve_access",
    "resolve_which",
    "SecretRead",
    "keychain_secret_service",
    "validate_handoff_code_output_fd",
    "write_handoff_code_fd",
]
