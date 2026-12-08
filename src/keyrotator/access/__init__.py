"""Stable metadata-only access resolution."""

from .authorizer import Authorizer, AuthorizationIdentity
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


__all__ = [
    "AVAILABILITY_NOT_STORED",
    "AVAILABILITY_STORED",
    "AVAILABILITY_UNKNOWN",
    "AuthorizationIdentity",
    "Authorizer",
    "inventory",
    "KeyBindingMetadata",
    "keychain_service",
    "KeyResolver",
    "ManagedKey",
    "matches_provider",
    "normalize",
    "provider_aliases",
    "resolve_access",
    "resolve_which",
]
