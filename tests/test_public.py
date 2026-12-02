"""Public smoke tests for SAML metadata aggregate loading."""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone

import pytest

from samlmeta import (
    canonical_metadata,
    limits,
    load_metadata,
    merge_metadata,
    parse_metadata,
    resolve_entity,
    signing_keys,
)

MD = "urn:oasis:names:tc:SAML:2.0:metadata"
DS = "http://www.w3.org/2000/09/xmldsig#"
POST = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
REDIRECT = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
NOW = datetime(2026, 12, 3, 0, 0, tzinfo=timezone.utc)


def certificate(size):
    return base64.b64encode(bytes([0x30]) * size).decode("ascii")


def wrapped(text, width=64):
    return "\n".join(text[start : start + width] for start in range(0, len(text), width))


def entity(entity_id, certs, acs, use="signing"):
    if isinstance(certs, str):
        certs = [certs]
    if isinstance(acs, tuple):
        acs = [acs]
    key_xml = "".join(
        '<md:KeyDescriptor use="%s"><ds:KeyInfo><ds:X509Data>'
        "<ds:X509Certificate>%s</ds:X509Certificate>"
        "</ds:X509Data></ds:KeyInfo></md:KeyDescriptor>" % (use, cert)
        for cert in certs
    )
    endpoint_xml = "".join(
        '<md:AssertionConsumerService Binding="%s" Location="%s" index="%d"/>'
        % (binding, location, index)
        for index, binding, location in acs
    )
    return (
        '<md:EntityDescriptor entityID="%s">%s<md:SPSSODescriptor>%s'
        "</md:SPSSODescriptor></md:EntityDescriptor>" % (entity_id, key_xml, endpoint_xml)
    )


def document(entities, valid_until="2026-12-03T12:00:00Z", namespace=MD):
    return (
        '<md:EntitiesDescriptor xmlns:md="%s" xmlns:ds="%s" validUntil="%s">%s'
        "</md:EntitiesDescriptor>"
        % (namespace, DS, valid_until, "".join(entities))
    )


def plain(entity_id="https://sp-a.example.com/md", size=300):
    return entity(entity_id, certificate(size), [(0, POST, "https://sp-a.example.com/acs")])


def test_limits_are_reported_for_each_profile() -> None:
    aggregate = limits()
    assert aggregate["profile"] == "aggregate"
    assert (aggregate["max_entities"], aggregate["max_age"]) == (64, 86400)
    staging = limits("staging")
    assert staging["profile"] == "staging"
    assert (staging["max_entities"], staging["max_age"]) == (8, 3600)
    assert limits("single")["max_entities"] == 1
    assert limits("staging")["entity_chars"] == (8, 1024)
    assert limits("staging")["cert_bytes"] == (128, 2048)
    for bad in ("bulk", "Aggregate", ""):
        with pytest.raises(ValueError):
            limits(bad)


def test_loaded_aggregate_is_ordered_and_repeatable() -> None:
    cert = wrapped(certificate(300))
    body = document(
        [
            entity("https://sp-b.example.com/md", cert, (1, POST, "https://sp-b.example.com/acs")),
            entity("https://sp-a.example.com/md", cert, (0, POST, "https://sp-a.example.com/acs")),
        ]
    )
    first = load_metadata(body, NOW)
    assert first["state"] == "loaded"
    assert first["stage"] == "settle"
    assert first["stages"] == ["parse", "shape", "canonical", "keys", "policy", "settle"]
    assert [item["entity_id"] for item in first["entities"]] == [
        "https://sp-a.example.com/md",
        "https://sp-b.example.com/md",
    ]
    assert len(first["digest"]) == 64
    second = load_metadata(body, NOW)
    assert second["digest"] == first["digest"]
    keys = signing_keys(first, "https://sp-a.example.com/md")
    assert keys["lengths"] == [300]
    assert len(keys["fingerprints"]) == 1


def test_conflicting_duplicate_entities_are_refused() -> None:
    cert = certificate(300)
    first = entity("https://sp-a.example.com/md", cert, (0, POST, "https://sp-a.example.com/acs"))
    second = entity("https://sp-a.example.com/md", cert, (0, POST, "https://sp-b.example.com/acs"))
    body = document([first, second])
    result = load_metadata(body, NOW)
    assert result["state"] == "rejected"
    assert result["stage"] == "canonical"
    assert result["reason"] == "noncanonical_metadata"
    assert result["stages"] == ["parse", "shape", "canonical"]
    assert result["entities"] is None
    assert result["digest"] is None
    with pytest.raises(ValueError):
        canonical_metadata(parse_metadata(body))


def test_freshness_horizon_follows_the_profile() -> None:
    body = document([plain()], valid_until="2026-12-03T02:00:00Z")
    staging = load_metadata(body, NOW, profile="staging")
    assert staging["state"] == "rejected"
    assert staging["stage"] == "policy"
    assert staging["reason"] == "over_horizon"
    assert staging["stages"] == ["parse", "shape", "canonical", "keys", "policy"]
    assert load_metadata(body, NOW)["state"] == "loaded"
    late = document([plain()], valid_until="2026-12-03T00:20:00Z")
    assert load_metadata(late, NOW, profile="single")["reason"] == "over_horizon"
    stale = document([plain()], valid_until="2026-12-03T00:00:00Z")
    assert load_metadata(stale, NOW)["reason"] == "expired_metadata"


def test_entity_lookup_is_exact() -> None:
    body = document([plain(), plain("https://sp-a.example.com/md/extra")])
    loaded = load_metadata(body, NOW)
    assert resolve_entity(loaded, "https://sp-a.example.com/md")["entity_id"] == (
        "https://sp-a.example.com/md"
    )
    assert resolve_entity(loaded, "https://sp-a.example.com/md/extra")["entity_id"] == (
        "https://sp-a.example.com/md/extra"
    )
    for missing in ("https://sp-a.example.com/m", "https://sp-a.example.com/md/"):
        with pytest.raises(KeyError):
            resolve_entity(loaded, missing)