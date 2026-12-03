"""SAML 2.0 metadata aggregate loading.

A metadata document is an EntitiesDescriptor that carries a validUntil stamp and
one or more EntityDescriptor children.  Every entity names itself with an https
entityID, publishes at least one signing KeyDescriptor carrying a base64 X509
certificate, and lists at least one assertion consumer endpoint with a binding,
a location and an index.  Loading walks the stages parse, shape, canonical, keys,
policy and settle; the first stage that refuses wins, and a refused load reports
no entities and no digest at all.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from datetime import datetime, timedelta, timezone
from xml.etree import ElementTree

MD = "urn:oasis:names:tc:SAML:2.0:metadata"
DS = "http://www.w3.org/2000/09/xmldsig#"
ERROR = "invalid metadata document"

STAGES = ["parse", "shape", "canonical", "keys", "policy", "settle"]

PROFILES = {
    "aggregate": {"max_entities": 64, "max_age": 86400},
    "staging": {"max_entities": 8, "max_age": 3600},
    "single": {"max_entities": 1, "max_age": 600},
}
DEFAULT_PROFILE = "aggregate"

ENTITY_MIN = 8
ENTITY_MAX = 1024
CERT_MIN = 128
CERT_MAX = 2048
BINDINGS = frozenset(
    {
        "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
        "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect",
    }
)


def limits(profile=DEFAULT_PROFILE):
    """Return the caps that a document loaded under this profile must obey."""
    if profile not in PROFILES:
        raise ValueError(ERROR)
    entry = PROFILES[profile]
    return {
        "profile": profile,
        "max_entities": entry["max_entities"],
        "max_age": entry["max_age"],
        "entity_chars": (ENTITY_MIN, ENTITY_MAX),
        "cert_bytes": (CERT_MIN, CERT_MAX),
    }


def _tag(element, namespace, local):
    return element.tag == "{%s}%s" % (namespace, local)


_STAMP_SHAPE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


def _stamp(text):
    if not isinstance(text, str) or not _STAMP_SHAPE.match(text):
        raise ValueError(ERROR)
    try:
        moment = datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError) as exc:
        raise ValueError(ERROR) from exc
    return moment.replace(tzinfo=timezone.utc)


def _text_of(element):
    return "".join(element.itertext())


def _cert_text(value):
    return "".join(str(value).splitlines())


def _certificate(holder):
    for child in holder.iter():
        if _tag(child, DS, "X509Certificate"):
            return _text_of(child)
    raise ValueError(ERROR)


def _read_entity(node):
    entity_id = node.get("entityID")
    if entity_id is None:
        raise ValueError(ERROR)
    keys = []
    acs = []
    for child in node:
        if _tag(child, MD, "KeyDescriptor"):
            keys.append({"use": child.get("use") or "signing", "cert": _certificate(child)})
        elif _tag(child, MD, "SPSSODescriptor"):
            for item in child:
                if not _tag(item, MD, "AssertionConsumerService"):
                    raise ValueError(ERROR)
                acs.append(
                    {
                        "binding": item.get("Binding") or "",
                        "location": item.get("Location") or "",
                        "index": item.get("index") or "",
                    }
                )
        else:
            raise ValueError(ERROR)
    return {"entity_id": entity_id, "keys": keys, "acs": acs}


def parse_metadata(document):
    """Read the descriptor tree without judging the values inside it."""
    if isinstance(document, (bytes, bytearray)):
        try:
            text = bytes(document).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(ERROR) from exc
    else:
        text = str(document)
    try:
        root = ElementTree.fromstring(text)
    except ElementTree.ParseError as exc:
        raise ValueError(ERROR) from exc
    if not _tag(root, MD, "EntitiesDescriptor"):
        raise ValueError(ERROR)
    raw = root.get("validUntil")
    if raw is None:
        raise ValueError(ERROR)
    entities = []
    for node in root:
        if not _tag(node, MD, "EntityDescriptor"):
            raise ValueError(ERROR)
        entities.append(_read_entity(node))
    return {"valid_until": _stamp(raw), "stamp": raw, "entities": entities}


def _check_entity_id(value):
    text = str(value)
    if not ENTITY_MIN <= len(text) <= ENTITY_MAX:
        raise ValueError(ERROR)
    if not text.isascii() or any(ch.isspace() for ch in text):
        raise ValueError(ERROR)
    if not text.startswith("https://"):
        raise ValueError(ERROR)
    if "#" in text:
        raise ValueError(ERROR)
    host = text[8:].split("/", 1)[0]
    if not host:
        raise ValueError(ERROR)
    if host != host.lower():
        raise ValueError(ERROR)
    return text


def _check_location(value):
    text = str(value)
    if not 8 <= len(text) <= 512:
        raise ValueError(ERROR)
    if not text.isascii() or any(ch.isspace() for ch in text):
        raise ValueError(ERROR)
    if not text.startswith("https://") or "#" in text:
        raise ValueError(ERROR)
    host = text[8:].split("/", 1)[0]
    if not host or host != host.lower():
        raise ValueError(ERROR)
    return text


def _canonical_entity(entity):
    entity_id = _check_entity_id(entity["entity_id"])
    keys = {}
    for entry in entity["keys"]:
        use = str(entry["use"])
        if use != "signing":
            raise ValueError(ERROR)
        cert = _cert_text(entry["cert"])
        keys[cert] = {"use": use, "cert": cert}
    if not keys:
        raise ValueError(ERROR)
    acs = {}
    for entry in entity["acs"]:
        binding = str(entry["binding"])
        if binding not in BINDINGS:
            raise ValueError(ERROR)
        location = _check_location(entry["location"])
        try:
            index = int(str(entry["index"]))
        except ValueError as exc:
            raise ValueError(ERROR) from exc
        if index < 0 or index in acs:
            raise ValueError(ERROR)
        acs[index] = {"binding": binding, "location": location, "index": index}
    if not acs:
        raise ValueError(ERROR)
    return {
        "entity_id": entity_id,
        "keys": [keys[cert] for cert in sorted(keys)],
        "acs": [acs[index] for index in sorted(acs)],
    }


def _entity_key(entity):
    return json.dumps(
        {
            "entity_id": entity["entity_id"],
            "keys": [item["cert"] for item in entity["keys"]],
            "acs": len(entity["acs"]),
        },
        sort_keys=True,
        separators=(",", ":"),
    )


def canonical_metadata(record):
    """Order entities and endpoints, and fold harmless repetition."""
    cleaned = [_canonical_entity(entity) for entity in record["entities"]]
    table = {}
    for entity in cleaned:
        existing = table.get(entity["entity_id"])
        if existing is None:
            table[entity["entity_id"]] = entity
        elif existing != entity:
            raise ValueError(ERROR)
    merged = [table[entity_id] for entity_id in sorted(table)]
    return {"valid_until": record["valid_until"], "stamp": record["stamp"], "entities": merged}


def entity_digest(entity):
    """A stable fingerprint of one canonical entity."""
    payload = json.dumps(
        {
            "entity_id": entity["entity_id"],
            "keys": [hashlib.sha256(item["cert"].encode("ascii")).hexdigest() for item in entity["keys"]],
            "acs": [[item["index"], item["binding"], item["location"]] for item in entity["acs"]],
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def signing_keys(record, entity_id):
    """Decode the signing certificates of one entity, oldest order first."""
    entity = resolve_entity(record, entity_id)
    found = {}
    for entry in entity["keys"]:
        raw = _cert_text(entry["cert"])
        try:
            der = base64.b64decode(raw, validate=True)
        except Exception as exc:
            raise ValueError(ERROR) from exc
        if not CERT_MIN <= len(der) <= CERT_MAX:
            raise ValueError(ERROR)
        found[hashlib.sha256(der).hexdigest()] = len(der)
    fingerprints = sorted(found)
    return {
        "entity_id": entity_id,
        "fingerprints": fingerprints,
        "lengths": sorted({found[item] for item in fingerprints}),
    }


def merge_metadata(current, incoming):
    """Fold a newer aggregate into an older one; the newer entity wins."""
    table = {entity["entity_id"]: entity for entity in current["entities"]}
    for entity in incoming["entities"]:
        table[entity["entity_id"]] = entity
    ordered = [table[entity_id] for entity_id in sorted(table)]
    if current["valid_until"] >= incoming["valid_until"]:
        stamp, until = current["stamp"], current["valid_until"]
    else:
        stamp, until = incoming["stamp"], incoming["valid_until"]
    return {"valid_until": until, "stamp": stamp, "entities": ordered}


def resolve_entity(record, entity_id):
    """Look up an entity by its exact identifier."""
    wanted = str(entity_id)
    for entity in record["entities"]:
        if entity["entity_id"] == wanted:
            return entity
    raise KeyError(wanted)


def load_metadata(document, now, profile=DEFAULT_PROFILE):
    """Run the six stage load and report the first stage that refuses."""
    caps = limits(profile)
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "entities": None,
        "digest": None,
        "valid_until": None,
    }
    attempted = ["parse"]
    try:
        record = parse_metadata(document)
    except ValueError:
        result["reason"] = "malformed_metadata"
        result["stages"] = list(attempted)
        return result
    result["stage"] = "shape"
    attempted.append("shape")
    try:
        for entity in record["entities"]:
            _check_entity_id(entity["entity_id"])
    except ValueError:
        result["reason"] = "malformed_entity"
        result["stages"] = list(attempted)
        return result
    result["stage"] = "canonical"
    attempted.append("canonical")
    try:
        record = canonical_metadata(record)
    except ValueError:
        result["reason"] = "noncanonical_metadata"
        result["stages"] = list(attempted)
        return result
    result["stage"] = "keys"
    attempted.append("keys")
    for entity in record["entities"]:
        try:
            signing_keys(record, entity["entity_id"])
        except ValueError:
            result["reason"] = "bad_key"
            result["stages"] = list(attempted)
            return result
    result["stage"] = "policy"
    attempted.append("policy")
    if not record["entities"]:
        result["reason"] = "empty_metadata"
        result["stages"] = list(attempted)
        return result
    if len(record["entities"]) > caps["max_entities"]:
        result["reason"] = "too_many_entities"
        result["stages"] = list(attempted)
        return result
    if record["valid_until"] <= now:
        result["reason"] = "expired_metadata"
        result["stages"] = list(attempted)
        return result
    if record["valid_until"] > now + timedelta(seconds=caps["max_age"]):
        result["reason"] = "over_horizon"
        result["stages"] = list(attempted)
        return result
    result["stage"] = "settle"
    attempted.append("settle")
    digest = hashlib.sha256(
        "\n".join(entity_digest(entity) for entity in record["entities"]).encode("utf-8")
    ).hexdigest()
    result.update(
        state="loaded",
        stage="settle",
        reason="",
        stages=list(attempted),
        entities=record["entities"],
        digest=digest,
        stamp=record["stamp"],
        valid_until=record["valid_until"],
        profile=profile,
    )
    return result
