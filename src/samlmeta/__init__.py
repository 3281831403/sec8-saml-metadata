"""Public interface for the sec8-saml-metadata exercise."""

from .metadata import (
    DEFAULT_PROFILE,
    ERROR,
    PROFILES,
    STAGES,
    canonical_metadata,
    entity_digest,
    limits,
    load_metadata,
    merge_metadata,
    parse_metadata,
    resolve_entity,
    signing_keys,
)

__all__ = [
    "STAGES",
    "PROFILES",
    "DEFAULT_PROFILE",
    "ERROR",
    "limits",
    "parse_metadata",
    "canonical_metadata",
    "entity_digest",
    "signing_keys",
    "merge_metadata",
    "resolve_entity",
    "load_metadata",
]