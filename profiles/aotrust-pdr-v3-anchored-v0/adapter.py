#!/usr/bin/env python3
"""Independent gate for the RVR x AOTrust PDR v3 anchored profile.

The pinned contracts are authority. This standard-library-only adapter imports
neither the AOTrust producer nor either RVR RC2 implementation.

The canonical-JSON, schema-validation, and gate scaffolding is adapted from
`profiles/invinoveritas-signed-verdict-v0/adapter.py` and
`conformance/rvr-v0/adapter.py` (Apache-2.0, upstream
`pipavlo82/recomputable-verification-receipts`). Ed25519 verification is an
RFC 8032 implementation on stdlib primitives; RFC 9162 inclusion is an
independent fn/sn implementation.
"""
from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
PACKAGE = ROOT / "profiles/aotrust-pdr-v3-anchored-v0"
PROFILE_PATH = PACKAGE / "verification-profile.json"
MANIFEST_PATH = PACKAGE / "manifest.json"
GENERIC_PROFILE_SCHEMA = ROOT / "conformance/rvr-v0/verification-profile-manifest.schema.json"
PROFILE_SCHEMA_PATH = PACKAGE / "profile.schema.json"
RVR_SCHEMA_PATH = PACKAGE / "rvr.schema.json"
VECTORS_PATH = PACKAGE / "vectors.json"
EXPECTED_PATH = PACKAGE / "expected.json"
RECEIPT_PATH = PACKAGE / "upstream/receipt_239b.bin"
SNAPSHOT_PATH = PACKAGE / "upstream/verify_snapshot.json"
JWKS_PATH = PACKAGE / "upstream/jwks.json"

PROFILE_ID = "aotrust-pdr-v3-anchored-v0"
PROPOSITION = "aotrust.pdr.v3.receipt_in_anchor_log"
CLAIM_SCHEMA = "rvr.claim.aotrust-pdr-anchored.v0"
RESULT_SCHEMA = "rvr.canonical-result.aotrust-pdr-anchored.v0"
PROCEDURE = "AOTRUST_PDR_ANCHOR_V3"

ANCHOR_ROOT = "6cf32e7d4dbe43b530d6564a07df095c39848037b4561a398101865698bfde25"
NEAR_TX = "5WyHWEe7s1pL7qhG9vxGD7fykRN5jeb93HVN2Y6ihLTZ"
ANCHOR_SEQ = "117"
ANCHOR_SIZE = "292"
ANCHOR_INDEX = "290"

RECEIPT_SHA256 = "d0ea3c459691f6a1f2dad54d53c93a2437dd0bcd470f0d68787d85b3c0db4bde"
SNAPSHOT_SHA256 = "0af9f9e5b049a85f4d0dbce9e3a8b3c9662b7da41a8314ce41683111819ea437"
JWKS_SHA256 = "6ea8a23cfdfaa3d561e322635c960bc0a9b529577402da489dbdcd27afdb8471"

RECEIPT_BYTE_LENGTH = 239
PAYLOAD_BYTE_LENGTH = 175
SIGNATURE_BYTE_LENGTH = 64
NEP413_TAG = 2147484061
ENVELOPE_BYTE_LENGTH = 183
LEAF_BYTE_LENGTH = 145
LEAF_KIND = 0x10
LEAF_GLOBAL_SEQ = 285

KID = "1IO8CqvLqS030_sA040Gn0okbAOX4OTK4QHC3mfl6fM"
SUBJECT = "notary-node.near"
JWKS_X_B64 = "SQ9R8juZPqyv9U_Jd9mnaJq31K6RUE3Gy96tstvx9GI"

VERIFIED_CODE = "aotrust.pdr.v0.receipt_verified"
SIGNATURE_INVALID = "aotrust.pdr.v0.signature_invalid"
LEAF_MISMATCH = "aotrust.pdr.v0.leaf_mismatch"
INCLUSION_MISMATCH = "aotrust.pdr.v0.inclusion_mismatch"
ANCHOR_MISMATCH = "aotrust.pdr.v0.anchor_root_mismatch"
REQUIRED_UNAVAILABLE = "aotrust.pdr.v0.required_evidence_unavailable"

MEMBER_IDS = ("anchor-record", "merkle-path", "pdr-receipt")

PACKAGE_MEMBERS = (
    "profiles/aotrust-pdr-v3-anchored-v0/README.md",
    "profiles/aotrust-pdr-v3-anchored-v0/SPEC.md",
    "profiles/aotrust-pdr-v3-anchored-v0/adapter.py",
    "profiles/aotrust-pdr-v3-anchored-v0/expected.json",
    "profiles/aotrust-pdr-v3-anchored-v0/profile.schema.json",
    "profiles/aotrust-pdr-v3-anchored-v0/rvr.schema.json",
    "profiles/aotrust-pdr-v3-anchored-v0/test_profile.py",
    "profiles/aotrust-pdr-v3-anchored-v0/upstream/jwks.json",
    "profiles/aotrust-pdr-v3-anchored-v0/upstream/receipt_239b.bin",
    "profiles/aotrust-pdr-v3-anchored-v0/upstream/verify_snapshot.json",
    "profiles/aotrust-pdr-v3-anchored-v0/vectors.json",
    "profiles/aotrust-pdr-v3-anchored-v0/verification-profile.json",
)


class ProfileError(Exception):
    pass


class SchemaError(ProfileError):
    pass


class GateRejected(ProfileError):
    def __init__(self, reason_code: str, message: str) -> None:
        super().__init__(message)
        self.reason_code = reason_code


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_bytes(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def reject_constant(value: str) -> Any:
    raise ProfileError(f"non-standard JSON constant: {value}")


def reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ProfileError(f"duplicate JSON member: {key}")
        result[key] = value
    return result


def reject_surrogates(value: Any) -> None:
    if isinstance(value, str):
        if any(0xD800 <= ord(character) <= 0xDFFF for character in value):
            raise ProfileError("JSON contains a surrogate code point")
    elif isinstance(value, list):
        for item in value:
            reject_surrogates(item)
    elif isinstance(value, dict):
        for key, item in value.items():
            reject_surrogates(key)
            reject_surrogates(item)


def parse_json(data: bytes, label: str) -> Any:
    try:
        value = json.loads(
            data.decode("utf-8"),
            object_pairs_hook=reject_duplicates,
            parse_constant=reject_constant,
        )
    except (UnicodeError, json.JSONDecodeError) as error:
        raise ProfileError(f"invalid JSON in {label}: {error}") from error
    reject_surrogates(value)
    return value


def load_json(path: Path) -> Any:
    try:
        return parse_json(path.read_bytes(), str(path))
    except OSError as error:
        raise ProfileError(f"cannot read {path}: {error}") from error


def canonical_string(value: str) -> str:
    short = {
        0x08: "\\b",
        0x09: "\\t",
        0x0A: "\\n",
        0x0C: "\\f",
        0x0D: "\\r",
        0x22: '\\"',
        0x5C: "\\\\",
    }
    output = ['"']
    for character in value:
        code = ord(character)
        if 0xD800 <= code <= 0xDFFF:
            raise ProfileError("canonical JSON forbids surrogates")
        if code in short:
            output.append(short[code])
        elif code <= 0x1F:
            output.append(f"\\u{code:04x}")
        else:
            output.append(character)
    output.append('"')
    return "".join(output)


def canonical_json(value: Any) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        return canonical_string(value)
    if isinstance(value, (int, float)):
        raise ProfileError("rvr-canonical-json-v0 forbids numbers")
    if isinstance(value, list):
        return "[" + ",".join(canonical_json(item) for item in value) + "]"
    if isinstance(value, dict):
        if not all(isinstance(key, str) for key in value):
            raise ProfileError("canonical JSON object key is not a string")
        keys = sorted(value, key=lambda key: tuple(ord(character) for character in key))
        return "{" + ",".join(
            canonical_string(key) + ":" + canonical_json(value[key]) for key in keys
        ) + "}"
    raise ProfileError(f"unsupported canonical value: {type(value).__name__}")


def canonical_bytes(value: Any) -> bytes:
    return canonical_json(value).encode("utf-8")


def canonical_digest(value: Any) -> str:
    return sha256(canonical_bytes(value))


def resolve_pointer(root: dict[str, Any], reference: str) -> dict[str, Any]:
    if reference == "#":
        return root
    if not reference.startswith("#/"):
        raise SchemaError(f"unsupported schema reference: {reference}")
    value: Any = root
    for token in reference[2:].split("/"):
        token = token.replace("~1", "/").replace("~0", "~")
        if not isinstance(value, dict) or token not in value:
            raise SchemaError(f"unresolved schema reference: {reference}")
        value = value[token]
    if not isinstance(value, dict):
        raise SchemaError(f"schema reference is not an object: {reference}")
    return value


def schema_type_matches(value: Any, expected: str) -> bool:
    return {
        "object": isinstance(value, dict),
        "array": isinstance(value, list),
        "string": isinstance(value, str),
        "boolean": isinstance(value, bool),
        "null": value is None,
        "integer": isinstance(value, int) and not isinstance(value, bool),
    }.get(expected, False)


def validate_schema(value: Any, schema: dict[str, Any], root: dict[str, Any], at: str = "$") -> None:
    if "$ref" in schema:
        validate_schema(value, resolve_pointer(root, schema["$ref"]), root, at)
        return
    if "oneOf" in schema:
        matches = 0
        for candidate in schema["oneOf"]:
            try:
                validate_schema(value, candidate, root, at)
                matches += 1
            except SchemaError:
                pass
        if matches != 1:
            raise SchemaError(f"{at}: oneOf matched {matches} branches")
    if "const" in schema and value != schema["const"]:
        raise SchemaError(f"{at}: const mismatch")
    if "enum" in schema and value not in schema["enum"]:
        raise SchemaError(f"{at}: value not in enum")
    expected_type = schema.get("type")
    if expected_type is not None and not schema_type_matches(value, expected_type):
        raise SchemaError(f"{at}: expected {expected_type}")
    if isinstance(value, str) and "pattern" in schema:
        if re.fullmatch(schema["pattern"], value) is None:
            raise SchemaError(f"{at}: pattern mismatch")
    if isinstance(value, list):
        if len(value) < schema.get("minItems", 0):
            raise SchemaError(f"{at}: too few items")
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            raise SchemaError(f"{at}: too many items")
        if "items" in schema:
            for index, item in enumerate(value):
                validate_schema(item, schema["items"], root, f"{at}[{index}]")
    if isinstance(value, dict):
        properties = schema.get("properties", {})
        for required in schema.get("required", []):
            if required not in value:
                raise SchemaError(f"{at}: missing {required}")
        if schema.get("additionalProperties") is False:
            extra = set(value) - set(properties)
            if extra:
                raise SchemaError(f"{at}: additional properties {sorted(extra)}")
        for key, child in value.items():
            if key in properties:
                validate_schema(child, properties[key], root, f"{at}.{key}")


def dependency_rows(members: list[dict[str, Any]]) -> bytes:
    rows = [f"{member['path']}\t{member['sha256']}\n" for member in members]
    return "".join(sorted(rows)).encode("utf-8")


def profile_dependencies(profile: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        profile["profileSchemaContract"]["manifest"],
        profile["profileSchemaContract"]["constraints"],
        profile["verificationSpecification"],
        *profile["conformanceVectorSet"]["members"],
        *profile["schemaContracts"],
    ]


def safe_dependency_path(raw: str) -> Path:
    if "\\" in raw or ":" in raw or raw.startswith("/"):
        raise ProfileError(f"invalid dependency path: {raw}")
    segments = raw.split("/")
    if any(segment in ("", ".", "..") for segment in segments):
        raise ProfileError(f"invalid dependency path: {raw}")
    path = (ROOT / Path(*segments)).resolve()
    try:
        path.relative_to(ROOT.resolve())
    except ValueError as error:
        raise ProfileError(f"dependency escapes package root: {raw}") from error
    return path


def audit_profile(overrides: dict[str, bytes] | None = None) -> tuple[dict[str, Any], str, dict[str, Any], dict[str, bytes]]:
    generic_schema = load_json(GENERIC_PROFILE_SCHEMA)
    profile = load_json(PROFILE_PATH)
    validate_schema(profile, generic_schema, generic_schema)

    pinned: dict[str, bytes] = {}
    override_map = overrides or {}
    for dependency in profile_dependencies(profile):
        data = override_map.get(dependency["id"])
        if data is None:
            data = safe_dependency_path(dependency["path"]).read_bytes()
        if sha256(data) != dependency["sha256"]:
            raise GateRejected(
                "rvr.gate.identity_mismatch",
                f"dependency digest mismatch before use: {dependency['id']}",
            )
        pinned[dependency["id"]] = data

    constraints = parse_json(
        pinned["aotrust-pdr-v3-anchored-profile-schema"],
        "pinned profile constraints",
    )
    validate_schema(profile, constraints, constraints)
    rvr_schema = parse_json(pinned["aotrust-pdr-rvr-schema"], "pinned RVR schema")
    return profile, canonical_digest(profile), rvr_schema, pinned


def validate_claim(claim: dict[str, Any], rvr_schema: dict[str, Any]) -> None:
    try:
        validate_schema(claim, resolve_pointer(rvr_schema, "#/$defs/claim"), rvr_schema)
    except SchemaError as error:
        raise GateRejected("rvr.gate.schema_invalid", str(error)) from error


def evidence_digest(evidence_set: dict[str, Any]) -> str:
    normalized = copy.deepcopy(evidence_set)
    normalized["members"] = sorted(normalized["members"], key=lambda member: member["id"])
    return canonical_digest(normalized)


def present_member(identifier: str, media_type: str, payload: bytes) -> dict[str, str]:
    return {
        "id": identifier,
        "status": "PRESENT",
        "mediaType": media_type,
        "byteLength": str(len(payload)),
        "digest": sha256(payload),
    }


def unavailable_member(identifier: str) -> dict[str, str]:
    return {
        "id": identifier,
        "status": "UNAVAILABLE",
        "reasonCode": REQUIRED_UNAVAILABLE,
    }


def evidence_for(
    receipt: bytes | None,
    snapshot: bytes | None,
    anchor_record: dict[str, Any] | None,
) -> tuple[dict[str, Any], dict[str, bytes]]:
    payloads: dict[str, bytes] = {}
    members: list[dict[str, str]] = []
    if anchor_record is None:
        members.append(unavailable_member("anchor-record"))
    else:
        payload = canonical_bytes(anchor_record)
        payloads["anchor-record"] = payload
        members.append(
            present_member(
                "anchor-record",
                "application/json; profile=rvr-canonical-json-v0",
                payload,
            )
        )
    if snapshot is None:
        members.append(unavailable_member("merkle-path"))
    else:
        payloads["merkle-path"] = snapshot
        members.append(present_member("merkle-path", "application/json", snapshot))
    if receipt is None:
        members.append(unavailable_member("pdr-receipt"))
    else:
        payloads["pdr-receipt"] = receipt
        members.append(
            present_member("pdr-receipt", "application/octet-stream", receipt)
        )
    return {"schema": "rvr.evidence-set.v0", "members": sorted(members, key=lambda member: member["id"])}, payloads


def validate_evidence(
    evidence_set: dict[str, Any],
    payloads: dict[str, bytes],
    rvr_schema: dict[str, Any],
    *,
    require_payloads: bool,
) -> None:
    try:
        validate_schema(evidence_set, resolve_pointer(rvr_schema, "#/$defs/evidenceSet"), rvr_schema)
    except SchemaError as error:
        raise GateRejected("rvr.gate.schema_invalid", str(error)) from error
    identifiers = [member["id"] for member in evidence_set["members"]]
    if identifiers != list(MEMBER_IDS):
        raise GateRejected("rvr.gate.evidence_closure_incomplete", "evidence member set or order mismatch")
    for member in evidence_set["members"]:
        payload = payloads.get(member["id"])
        if member["status"] == "UNAVAILABLE":
            if payload is not None:
                raise GateRejected("rvr.gate.identity_mismatch", "unavailable member has hidden payload")
            continue
        if payload is None:
            if require_payloads:
                raise GateRejected("rvr.gate.identity_mismatch", "present member payload unavailable")
            continue
        if member["byteLength"] != str(len(payload)) or member["digest"] != sha256(payload):
            raise GateRejected("rvr.gate.identity_mismatch", "evidence payload identity mismatch")


def validate_snapshot_form(snapshot: Any) -> dict[str, Any]:
    if not isinstance(snapshot, dict):
        raise GateRejected("rvr.gate.schema_invalid", "merkle-path payload is not an object")
    required = {
        "leaf_data": str,
        "merkle_path": list,
        "anchor_seq": int,
        "anchor_root": str,
        "anchor_size": int,
        "anchor_index": int,
        "near_anchor_tx": str,
        "payload_hash": str,
        "timestamp_utc": int,
        "issuer_id": str,
        "log_index": int,
    }
    for field, expected in required.items():
        if field not in snapshot:
            raise GateRejected("rvr.gate.schema_invalid", f"snapshot missing {field}")
        value = snapshot[field]
        if expected is int:
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                raise GateRejected("rvr.gate.schema_invalid", f"snapshot {field} is not a non-negative integer")
        elif not isinstance(value, expected):
            raise GateRejected("rvr.gate.schema_invalid", f"snapshot {field} has the wrong type")
    leaf_hex = snapshot["leaf_data"]
    if re.fullmatch(r"[0-9a-f]{290}", leaf_hex) is None:
        raise GateRejected("rvr.gate.schema_invalid", "snapshot leaf_data is not 145 lowercase-hex bytes")
    if re.fullmatch(r"[0-9a-f]{64}", snapshot["anchor_root"]) is None:
        raise GateRejected("rvr.gate.schema_invalid", "snapshot anchor_root is not 32 lowercase-hex bytes")
    if re.fullmatch(r"[0-9a-f]{64}", snapshot["payload_hash"]) is None:
        raise GateRejected("rvr.gate.schema_invalid", "snapshot payload_hash is not 32 lowercase-hex bytes")
    if not isinstance(snapshot["near_anchor_tx"], str) or not snapshot["near_anchor_tx"]:
        raise GateRejected("rvr.gate.schema_invalid", "snapshot near_anchor_tx is empty")
    if snapshot["issuer_id"] != SUBJECT:
        raise GateRejected("rvr.gate.schema_invalid", "snapshot issuer_id is not the pinned subject")
    path = snapshot["merkle_path"]
    if not path or len(path) > 64:
        raise GateRejected("rvr.gate.schema_invalid", "snapshot merkle_path length is out of range")
    for node in path:
        if not isinstance(node, str) or re.fullmatch(r"[0-9a-f]{64}", node) is None:
            raise GateRejected("rvr.gate.schema_invalid", "snapshot merkle_path node is not 32 lowercase-hex bytes")
    if len(bytes.fromhex(leaf_hex)) != LEAF_BYTE_LENGTH:
        raise GateRejected("rvr.gate.schema_invalid", "snapshot leaf_data is not 145 bytes")
    return snapshot


def validate_anchor_record(payload: bytes) -> dict[str, Any]:
    value = parse_json(payload, "anchor-record")
    if not isinstance(value, dict):
        raise GateRejected("rvr.gate.schema_invalid", "anchor-record is not an object")
    if set(value) != {"seq", "size", "root", "near_tx"}:
        raise GateRejected("rvr.gate.schema_invalid", "anchor-record has wrong members")
    if not all(isinstance(value[key], str) for key in value):
        raise GateRejected("rvr.gate.schema_invalid", "anchor-record numbers must be decimal strings")
    if re.fullmatch(r"(0|[1-9][0-9]*)", value["seq"]) is None:
        raise GateRejected("rvr.gate.schema_invalid", "anchor-record seq is not canonical decimal")
    if re.fullmatch(r"(0|[1-9][0-9]*)", value["size"]) is None:
        raise GateRejected("rvr.gate.schema_invalid", "anchor-record size is not canonical decimal")
    if re.fullmatch(r"[0-9a-f]{64}", value["root"]) is None:
        raise GateRejected("rvr.gate.schema_invalid", "anchor-record root is not 32 lowercase-hex bytes")
    if not value["near_tx"]:
        raise GateRejected("rvr.gate.schema_invalid", "anchor-record near_tx is empty")
    if canonical_bytes(value) != payload:
        raise GateRejected("rvr.gate.schema_invalid", "anchor-record bytes are not canonical JSON v0")
    return value


def _ed_inv(x: int) -> int:
    return pow(x, ED_P - 2, ED_P)


ED_P = 2**255 - 19
ED_L = 2**252 + 27742317777372353535851937790883648493
ED_D = (-121665 * pow(121666, ED_P - 2, ED_P)) % ED_P
ED_SQRT_M1 = pow(2, (ED_P - 1) // 4, ED_P)


def _ed_xrecover(y_coordinate: int) -> int:
    xx = (y_coordinate * y_coordinate - 1) * _ed_inv(ED_D * y_coordinate * y_coordinate + 1) % ED_P
    x_coordinate = pow(xx, (ED_P + 3) // 8, ED_P)
    if (x_coordinate * x_coordinate - xx) % ED_P != 0:
        x_coordinate = (x_coordinate * ED_SQRT_M1) % ED_P
    if x_coordinate % 2 != 0:
        x_coordinate = ED_P - x_coordinate
    return x_coordinate


ED_BY = 4 * _ed_inv(5) % ED_P
ED_BX = _ed_xrecover(ED_BY)
ED_BASE = (ED_BX % ED_P, ED_BY % ED_P, 1, (ED_BX * ED_BY) % ED_P)


def _ed_add(first: tuple[int, int, int, int], second: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = first
    x2, y2, z2, t2 = second
    a = (y1 - x1) * (y2 - x2) % ED_P
    b = (y1 + x1) * (y2 + x2) % ED_P
    c = t1 * 2 * ED_D * t2 % ED_P
    dd = z1 * 2 * z2 % ED_P
    e = b - a
    f = dd - c
    g = dd + c
    h = b + a
    return (e * f % ED_P, g * h % ED_P, f * g % ED_P, e * h % ED_P)


def _ed_mul(point: tuple[int, int, int, int], scalar: int) -> tuple[int, int, int, int]:
    if scalar == 0:
        return (0, 1, 1, 0)
    half = _ed_mul(point, scalar // 2)
    doubled = _ed_add(half, half)
    return _ed_add(doubled, point) if scalar & 1 else doubled


def _ed_decode(encoded: bytes) -> tuple[int, int, int, int] | None:
    if len(encoded) != 32:
        return None
    y_coordinate = int.from_bytes(encoded, "little") & ((1 << 255) - 1)
    if y_coordinate >= ED_P:
        return None
    x_coordinate = _ed_xrecover(y_coordinate)
    sign = encoded[31] >> 7
    if x_coordinate == 0 and sign:
        return None
    if x_coordinate & 1 != sign:
        x_coordinate = ED_P - x_coordinate
    if (
        -x_coordinate * x_coordinate
        + y_coordinate * y_coordinate
        - 1
        - ED_D * x_coordinate * x_coordinate * y_coordinate * y_coordinate
    ) % ED_P != 0:
        return None
    return (x_coordinate, y_coordinate, 1, x_coordinate * y_coordinate % ED_P)


def _ed_encode(point: tuple[int, int, int, int]) -> bytes:
    inverse = _ed_inv(point[2])
    x_coordinate = point[0] * inverse % ED_P
    y_coordinate = point[1] * inverse % ED_P
    return (y_coordinate | ((x_coordinate & 1) << 255)).to_bytes(32, "little")


def verify_ed25519(public_key: bytes, message: bytes, signature: bytes) -> bool:
    if len(public_key) != 32 or len(signature) != 64:
        return False
    public_point = _ed_decode(public_key)
    r_point = _ed_decode(signature[:32])
    if public_point is None or r_point is None:
        return False
    s_value = int.from_bytes(signature[32:], "little")
    if s_value >= ED_L:
        return False
    challenge = int.from_bytes(
        hashlib.sha512(signature[:32] + public_key + message).digest(), "little"
    ) % ED_L
    return _ed_encode(_ed_mul(ED_BASE, s_value)) == _ed_encode(
        _ed_add(r_point, _ed_mul(public_point, challenge))
    )


def pinned_ed25519_key(jwks_bytes: bytes) -> bytes:
    data = parse_json(jwks_bytes, "pinned jwks")
    if not isinstance(data, dict) or not isinstance(data.get("keys"), list):
        raise GateRejected("rvr.gate.identity_mismatch", "pinned JWKS has no keys array")
    for key in data["keys"]:
        if not isinstance(key, dict):
            continue
        if (
            key.get("kty") == "OKP"
            and key.get("crv") == "Ed25519"
            and key.get("kid") == KID
            and key.get("x-aotrust-subject") == SUBJECT
        ):
            encoded = key.get("x")
            if not isinstance(encoded, str):
                break
            try:
                raw = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
            except ValueError as error:
                raise GateRejected("rvr.gate.identity_mismatch", "pinned JWKS x is not base64url") from error
            if (
                len(raw) != 32
                or raw.hex()
                != base64.urlsafe_b64decode(JWKS_X_B64 + "=" * (-len(JWKS_X_B64) % 4)).hex()
            ):
                raise GateRejected("rvr.gate.identity_mismatch", "pinned JWKS key is not the committed key")
            return raw
    raise GateRejected("rvr.gate.identity_mismatch", "pinned JWKS lacks the committed Ed25519 key")


def inclusion_root(index: int, size: int, path: list[str], leaf: bytes) -> bytes:
    if index >= size or size <= 0:
        raise ProfileError("inclusion index/size out of range")
    fn, sn = index, size - 1
    root = leaf
    for node_hex in path:
        if sn == 0:
            raise ProfileError("inclusion path is longer than the tree")
        node = bytes.fromhex(node_hex)
        if (fn & 1) == 1 or fn == sn:
            root = sha256_bytes(b"\x01" + node + root)
            if (fn & 1) == 0:
                while fn != 0 and (fn & 1) == 0:
                    fn >>= 1
                    sn >>= 1
        else:
            root = sha256_bytes(b"\x01" + root + node)
        fn >>= 1
        sn >>= 1
    if sn != 0:
        raise ProfileError("inclusion path is shorter than the tree")
    return root


def blank_evaluation(claim: dict[str, Any]) -> dict[str, Any]:
    return {
        "procedure": PROCEDURE,
        "receiptDigest": None,
        "leafDigest": None,
        "computedRoot": None,
        "declaredAnchorRoot": claim["anchorRoot"],
        "anchorSeq": None,
        "anchorSize": None,
        "anchorIndex": None,
        "signatureCheck": "NOT_PERFORMED",
        "leafCheck": "NOT_PERFORMED",
        "inclusionCheck": "NOT_PERFORMED",
        "anchorCheck": "NOT_PERFORMED",
    }


def result(outcome: str, reason_code: str, evaluation: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema": RESULT_SCHEMA,
        "proposition": PROPOSITION,
        "outcome": outcome,
        "reasonCode": reason_code,
        "evaluation": evaluation,
    }


def evaluate(
    claim: dict[str, Any],
    evidence_set: dict[str, Any],
    payloads: dict[str, bytes],
    rvr_schema: dict[str, Any],
    jwks_bytes: bytes,
) -> dict[str, Any]:
    validate_claim(claim, rvr_schema)
    validate_evidence(evidence_set, payloads, rvr_schema, require_payloads=True)
    members = {member["id"]: member for member in evidence_set["members"]}
    evaluation = blank_evaluation(claim)

    if any(members[identifier]["status"] == "UNAVAILABLE" for identifier in MEMBER_IDS):
        return result("UNVERIFIABLE", REQUIRED_UNAVAILABLE, evaluation)

    snapshot = validate_snapshot_form(parse_json(payloads["merkle-path"], "merkle-path"))
    anchor = validate_anchor_record(payloads["anchor-record"])
    evaluation["anchorSeq"] = str(snapshot["anchor_seq"])
    evaluation["anchorSize"] = str(snapshot["anchor_size"])
    evaluation["anchorIndex"] = str(snapshot["anchor_index"])

    receipt = payloads["pdr-receipt"]
    evaluation["receiptDigest"] = sha256(receipt)
    if len(receipt) != RECEIPT_BYTE_LENGTH:
        return result("REFUTED", SIGNATURE_INVALID, evaluation)

    key = pinned_ed25519_key(jwks_bytes)
    envelope = (
        NEP413_TAG.to_bytes(4, "little")
        + PAYLOAD_BYTE_LENGTH.to_bytes(4, "little")
        + receipt[:PAYLOAD_BYTE_LENGTH]
    )
    if len(envelope) != ENVELOPE_BYTE_LENGTH:
        raise ProfileError("NEP-413 envelope length mismatch")
    signature_valid = verify_ed25519(key, envelope, receipt[PAYLOAD_BYTE_LENGTH:])
    evaluation["signatureCheck"] = "VALID" if signature_valid else "INVALID"
    if not signature_valid:
        return result("REFUTED", SIGNATURE_INVALID, evaluation)

    leaf_data = bytes.fromhex(snapshot["leaf_data"])
    leaf_hash = sha256_bytes(b"\x00" + leaf_data)
    evaluation["leafDigest"] = leaf_hash.hex()
    timestamp_seconds = int.from_bytes(leaf_data[65:73], "big") // 1_000_000_000
    if (
        leaf_data[0] != LEAF_KIND
        or leaf_data[33:65].hex() != sha256(receipt)
        or snapshot["payload_hash"] != leaf_data[73:105].hex()
        or timestamp_seconds != snapshot["timestamp_utc"]
    ):
        evaluation["leafCheck"] = "MISMATCH"
        return result("REFUTED", LEAF_MISMATCH, evaluation)
    evaluation["leafCheck"] = "MATCH"

    index = snapshot["anchor_index"]
    size = snapshot["anchor_size"]
    if 0 <= index < size:
        try:
            computed_root = inclusion_root(index, size, snapshot["merkle_path"], leaf_hash)
        except ProfileError:
            evaluation["inclusionCheck"] = "MISMATCH"
            return result("REFUTED", INCLUSION_MISMATCH, evaluation)
        evaluation["computedRoot"] = computed_root.hex()
        if computed_root.hex() != snapshot["anchor_root"]:
            evaluation["inclusionCheck"] = "MISMATCH"
            return result("REFUTED", INCLUSION_MISMATCH, evaluation)
        evaluation["inclusionCheck"] = "MATCH"
    else:
        evaluation["inclusionCheck"] = "NOT_PERFORMED"

    anchor_ok = (
        anchor["root"] == snapshot["anchor_root"]
        and anchor["root"] == claim["anchorRoot"]
        and anchor["seq"] == str(snapshot["anchor_seq"])
        and anchor["size"] == str(snapshot["anchor_size"])
        and anchor["near_tx"] == snapshot["near_anchor_tx"]
        and 0 <= index < size
    )
    evaluation["anchorCheck"] = "MATCH" if anchor_ok else "MISMATCH"
    if not anchor_ok:
        return result("REFUTED", ANCHOR_MISMATCH, evaluation)
    return result("VERIFIED", VERIFIED_CODE, evaluation)


def make_bundle(
    claim: dict[str, Any],
    receipt: bytes | None,
    snapshot: bytes | None,
    anchor_record: dict[str, Any] | None,
    profile_digest: str,
    rvr_schema: dict[str, Any],
    jwks_bytes: bytes,
) -> dict[str, Any]:
    evidence_set, payloads = evidence_for(receipt, snapshot, anchor_record)
    canonical_result = evaluate(claim, evidence_set, payloads, rvr_schema, jwks_bytes)
    receipt_object = {
        "claimDigest": canonical_digest(claim),
        "evidenceSetDigest": evidence_digest(evidence_set),
        "verificationProfileDigest": profile_digest,
        "outcome": canonical_result["outcome"],
        "reasonCode": canonical_result["reasonCode"],
        "resultDigest": canonical_digest(canonical_result),
    }
    return {
        "receipt": receipt_object,
        "claim": claim,
        "evidenceSet": evidence_set,
        "payloads": payloads,
        "canonicalResult": canonical_result,
    }


def validate_bundle(bundle: dict[str, Any], profile_digest: str, rvr_schema: dict[str, Any]) -> None:
    receipt = bundle["receipt"]
    canonical_result = bundle["canonicalResult"]
    try:
        validate_schema(receipt, rvr_schema, rvr_schema)
        validate_schema(canonical_result, resolve_pointer(rvr_schema, "#/$defs/canonicalResult"), rvr_schema)
    except SchemaError as error:
        raise GateRejected("rvr.gate.schema_invalid", str(error)) from error
    validate_claim(bundle["claim"], rvr_schema)
    validate_evidence(bundle["evidenceSet"], bundle["payloads"], rvr_schema, require_payloads=True)
    identities = {
        "claimDigest": canonical_digest(bundle["claim"]),
        "evidenceSetDigest": evidence_digest(bundle["evidenceSet"]),
        "verificationProfileDigest": profile_digest,
        "resultDigest": canonical_digest(canonical_result),
    }
    if any(receipt[key] != value for key, value in identities.items()):
        raise GateRejected("rvr.gate.identity_mismatch", "stored identity mismatch")
    if receipt["outcome"] != canonical_result["outcome"] or receipt["reasonCode"] != canonical_result["reasonCode"]:
        raise GateRejected("rvr.gate.result_projection_mismatch", "receipt/result projection mismatch")


def recompute(
    stored: dict[str, Any],
    candidate_claim: dict[str, Any],
    candidate_evidence: dict[str, Any],
    candidate_payloads: dict[str, bytes],
    profile_digest: str,
    rvr_schema: dict[str, Any],
    jwks_bytes: bytes | None,
    *,
    dependencies_available: bool = True,
    jwks_override: bytes | None = None,
    hidden_inputs: dict[str, Any] | None = None,
) -> dict[str, Any]:
    validate_bundle(stored, profile_digest, rvr_schema)
    if hidden_inputs:
        raise GateRejected("rvr.gate.evidence_closure_incomplete", "ambient outcome-relevant input supplied")
    if not dependencies_available or jwks_bytes is None:
        return {
            "recomputationStatus": "CANNOT_RECOMPUTE",
            "reasonCode": "rvr.recompute.normative_dependency_unavailable",
            "dependencyId": "aotrust-pinned-jwks",
            "dependencyFailureKind": "UNRESOLVED",
            "evaluationPerformed": False,
        }
    if jwks_override is not None and sha256(jwks_override) != JWKS_SHA256:
        return {
            "recomputationStatus": "CANNOT_RECOMPUTE",
            "reasonCode": "rvr.recompute.normative_dependency_identity_mismatch",
            "dependencyId": "aotrust-pinned-jwks",
            "dependencyFailureKind": "IDENTITY_MISMATCH",
            "evaluationPerformed": False,
        }
    validate_evidence(candidate_evidence, candidate_payloads, rvr_schema, require_payloads=False)
    for member in candidate_evidence["members"]:
        if member["status"] == "PRESENT" and member["id"] not in candidate_payloads:
            return {
                "recomputationStatus": "CANNOT_RECOMPUTE",
                "reasonCode": "rvr.recompute.committed_evidence_unavailable",
                "unavailableEvidenceMemberId": member["id"],
                "evidenceFailureKind": "UNRESOLVED_COMMITTED_PRESENT",
                "evaluationPerformed": False,
            }
    effective_jwks = jwks_override if jwks_override is not None else jwks_bytes
    candidate_result = evaluate(candidate_claim, candidate_evidence, candidate_payloads, rvr_schema, effective_jwks)
    same = (
        canonical_digest(candidate_claim) == stored["receipt"]["claimDigest"]
        and evidence_digest(candidate_evidence) == stored["receipt"]["evidenceSetDigest"]
        and canonical_digest(candidate_result) == stored["receipt"]["resultDigest"]
    )
    return {
        "recomputationStatus": "REPRODUCED" if same else "DIVERGED",
        "reasonCode": "rvr.recompute.identical" if same else "rvr.recompute.canonical_result_diverged",
        "evaluationPerformed": True,
        "verificationOutcome": candidate_result["outcome"],
        "verificationReasonCode": candidate_result["reasonCode"],
        "canonicalResult": candidate_result,
    }


def semantic_mutation(
    identifier: str,
    receipt: bytes,
    snapshot_bytes: bytes,
    anchor_record: dict[str, Any],
    vectors: dict[str, Any],
) -> tuple[bytes, bytes, dict[str, Any]]:
    controls = vectors["negativeControls"]
    snapshot = parse_json(snapshot_bytes, "snapshot")
    leaf_data = bytearray(bytes.fromhex(snapshot["leaf_data"]))
    anchor = copy.deepcopy(anchor_record)
    changed_receipt = receipt
    changed_snapshot = snapshot_bytes
    if identifier == "signature-invalid":
        offset = int(controls["receiptSignatureByteOffset"])
        mutated = bytearray(receipt)
        mutated[offset] ^= 0x01
        changed_receipt = bytes(mutated)
    elif identifier == "leaf-digest-mismatch":
        leaf_data[int(controls["leafDataPdrDigestByteOffset"])] ^= 0x01
        snapshot["leaf_data"] = bytes(leaf_data).hex()
        changed_snapshot = json.dumps(snapshot, ensure_ascii=False, indent=1).encode("utf-8")
    elif identifier == "inclusion-mismatch":
        leaf_data[int(controls["leafDataPrevHashByteOffset"])] ^= 0x01
        snapshot["leaf_data"] = bytes(leaf_data).hex()
        changed_snapshot = json.dumps(snapshot, ensure_ascii=False, indent=1).encode("utf-8")
    elif identifier == "anchor-root-mismatch":
        anchor["root"] = controls["anchorRootReplacement"]
    elif identifier == "anchor-seq-mismatch":
        anchor["seq"] = controls["anchorSeqReplacement"]
    elif identifier == "receipt-length-invalid":
        changed_receipt = receipt[: int(controls["receiptTruncatedByteLength"])]
    else:
        raise ProfileError(f"unknown semantic mutation: {identifier}")
    return changed_receipt, changed_snapshot, anchor


def source_inputs(
    receipt: bytes,
    snapshot: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    claim = {
        "schema": CLAIM_SCHEMA,
        "proposition": PROPOSITION,
        "receiptMember": "pdr-receipt",
        "pathMember": "merkle-path",
        "anchorMember": "anchor-record",
        "anchorRoot": ANCHOR_ROOT,
    }
    anchor_record = {
        "seq": str(snapshot["anchor_seq"]),
        "size": str(snapshot["anchor_size"]),
        "root": snapshot["anchor_root"],
        "near_tx": snapshot["near_anchor_tx"],
    }
    return claim, anchor_record


def expect_rejection(action: Any, reason_code: str) -> dict[str, Any]:
    try:
        action()
    except GateRejected as error:
        if error.reason_code != reason_code:
            raise ProfileError(f"expected {reason_code}, received {error.reason_code}") from error
        return {"gateStatus": "REJECTED", "reasonCode": error.reason_code}
    raise ProfileError(f"negative control did not reject with {reason_code}")


def case_view(outcome: dict[str, Any]) -> dict[str, Any]:
    if "canonicalResult" in outcome:
        view = dict(outcome)
        evaluation = outcome["canonicalResult"]["evaluation"]
        for key in ("signatureCheck", "leafCheck", "inclusionCheck", "anchorCheck"):
            view[key] = evaluation[key]
        return view
    return outcome


def audit_manifest() -> tuple[str, int]:
    manifest = load_json(MANIFEST_PATH)
    expected_members = [
        {"path": path, "sha256": sha256(safe_dependency_path(path).read_bytes())}
        for path in PACKAGE_MEMBERS
    ]
    if manifest.get("members") != expected_members or manifest.get("memberCount") != len(expected_members):
        raise GateRejected("rvr.gate.identity_mismatch", "profile package manifest member drift")
    digest = sha256(dependency_rows(expected_members))
    if manifest.get("packageDigest") != digest:
        raise GateRejected("rvr.gate.identity_mismatch", "profile package digest drift")
    return digest, len(expected_members)


def verify_source_metadata(vectors: dict[str, Any], pinned: dict[str, bytes]) -> None:
    expected = {
        "receipt": (
            RECEIPT_PATH,
            RECEIPT_SHA256,
            RECEIPT_BYTE_LENGTH,
            "aotrust-pdr-upstream-receipt",
        ),
        "snapshot": (
            SNAPSHOT_PATH,
            SNAPSHOT_SHA256,
            1084,
            "aotrust-pdr-upstream-snapshot",
        ),
        "jwks": (
            JWKS_PATH,
            JWKS_SHA256,
            257,
            "aotrust-pinned-jwks",
        ),
    }
    for name, (path, digest, length, identifier) in expected.items():
        metadata = vectors["upstream"][name]
        if (
            metadata.get("path") != path.relative_to(ROOT).as_posix()
            or metadata.get("sha256") != digest
            or metadata.get("byteLength") != str(length)
        ):
            raise ProfileError(f"upstream {name} identity metadata mismatch")
        if sha256(pinned[identifier]) != digest or len(pinned[identifier]) != length:
            raise ProfileError(f"pinned {name} bytes do not match metadata")


def run_gate() -> dict[str, Any]:
    _, profile_digest, rvr_schema, pinned = audit_profile()
    package_digest, member_count = audit_manifest()
    vectors = parse_json(pinned["aotrust-pdr-verification-vectors"], str(VECTORS_PATH))
    expected = parse_json(pinned["aotrust-pdr-expected-results"], str(EXPECTED_PATH))
    receipt = pinned["aotrust-pdr-upstream-receipt"]
    snapshot_bytes = pinned["aotrust-pdr-upstream-snapshot"]
    jwks_bytes = pinned["aotrust-pinned-jwks"]
    verify_source_metadata(vectors, pinned)

    if sha256(receipt) != RECEIPT_SHA256 or len(receipt) != RECEIPT_BYTE_LENGTH:
        raise ProfileError("pinned receipt identity mismatch")
    if sha256(snapshot_bytes) != SNAPSHOT_SHA256:
        raise ProfileError("pinned snapshot identity mismatch")
    if sha256(jwks_bytes) != JWKS_SHA256:
        raise ProfileError("pinned JWKS identity mismatch")

    snapshot = validate_snapshot_form(parse_json(snapshot_bytes, "snapshot"))
    leaf_data = bytes.fromhex(snapshot["leaf_data"])
    observed_anchor = {
        "seq": str(snapshot["anchor_seq"]),
        "size": str(snapshot["anchor_size"]),
        "root": snapshot["anchor_root"],
        "near_tx": snapshot["near_anchor_tx"],
    }
    if observed_anchor != vectors["anchorRecord"]:
        raise ProfileError("snapshot anchor metadata does not match vectors")
    if (
        str(snapshot["anchor_seq"]) != ANCHOR_SEQ
        or str(snapshot["anchor_size"]) != ANCHOR_SIZE
        or str(snapshot["anchor_index"]) != ANCHOR_INDEX
        or snapshot["anchor_root"] != ANCHOR_ROOT
        or snapshot["near_anchor_tx"] != NEAR_TX
    ):
        raise ProfileError("snapshot anchor bytes do not match profile constants")
    if str(int.from_bytes(leaf_data[137:145], "big")) != vectors["leafRecord"]["globalSeq"]:
        raise ProfileError("leaf global_seq does not match vectors")
    if str(int.from_bytes(leaf_data[137:145], "big")) != str(LEAF_GLOBAL_SEQ):
        raise ProfileError("leaf global_seq does not match the profile constant")
    if str(int.from_bytes(leaf_data[65:73], "big") // 1_000_000_000) != str(snapshot["timestamp_utc"]):
        raise ProfileError("leaf timestamp does not match snapshot timestamp_utc")

    claim, anchor_record = source_inputs(receipt, snapshot)
    original = make_bundle(claim, receipt, snapshot_bytes, anchor_record, profile_digest, rvr_schema, jwks_bytes)
    reproduced = case_view(
        recompute(original, claim, original["evidenceSet"], original["payloads"], profile_digest, rvr_schema, jwks_bytes)
    )

    changed_receipt, _, _ = semantic_mutation("signature-invalid", receipt, snapshot_bytes, anchor_record, vectors)
    diverged_evidence, diverged_payloads = evidence_for(changed_receipt, snapshot_bytes, anchor_record)
    diverged = case_view(
        recompute(original, claim, diverged_evidence, diverged_payloads, profile_digest, rvr_schema, jwks_bytes)
    )

    unavailable = make_bundle(claim, receipt, snapshot_bytes, None, profile_digest, rvr_schema, jwks_bytes)
    unavailable_reproduced = case_view(
        recompute(
            unavailable,
            claim,
            unavailable["evidenceSet"],
            unavailable["payloads"],
            profile_digest,
            rvr_schema,
            jwks_bytes,
        )
    )

    unavailable_receipt = make_bundle(claim, None, snapshot_bytes, anchor_record, profile_digest, rvr_schema, jwks_bytes)
    pdr_unavailable_reproduced = case_view(
        recompute(
            unavailable_receipt,
            claim,
            unavailable_receipt["evidenceSet"],
            unavailable_receipt["payloads"],
            profile_digest,
            rvr_schema,
            jwks_bytes,
        )
    )

    missing_payloads = dict(original["payloads"])
    del missing_payloads["merkle-path"]
    cannot = recompute(
        original, claim, original["evidenceSet"], missing_payloads, profile_digest, rvr_schema, jwks_bytes
    )
    normative_cannot = recompute(
        original,
        claim,
        original["evidenceSet"],
        original["payloads"],
        profile_digest,
        rvr_schema,
        None,
        dependencies_available=False,
    )
    dependency_identity = recompute(
        original,
        claim,
        original["evidenceSet"],
        original["payloads"],
        profile_digest,
        rvr_schema,
        jwks_bytes,
        jwks_override=b"{}\n",
    )

    tampered_constraints = expect_rejection(
        lambda: audit_profile({"aotrust-pdr-v3-anchored-profile-schema": b"{not-valid-json"}),
        "rvr.gate.identity_mismatch",
    )
    tampered_constraints["constraintsApplied"] = False

    contradictory = copy.deepcopy(original)
    contradictory["receipt"]["outcome"] = vectors["negativeControls"]["projectionReplacement"]
    projection = expect_rejection(
        lambda: validate_bundle(contradictory, profile_digest, rvr_schema),
        "rvr.gate.result_projection_mismatch",
    )
    hidden = expect_rejection(
        lambda: recompute(
            original,
            claim,
            original["evidenceSet"],
            original["payloads"],
            profile_digest,
            rvr_schema,
            jwks_bytes,
            hidden_inputs=vectors["negativeControls"]["hiddenAmbientInput"],
        ),
        "rvr.gate.evidence_closure_incomplete",
    )
    hidden["evaluationPerformed"] = False

    semantic_results: dict[str, str] = {}
    mutation_cases: dict[str, dict[str, Any]] = {}
    mutation_ids = {
        "signature-invalid": "RECEIPT_SIGNATURE_DIVERGED",
        "leaf-digest-mismatch": "LEAF_MUTATION_DIVERGED",
        "inclusion-mismatch": "INCLUSION_MUTATION_DIVERGED",
        "anchor-root-mismatch": "ANCHOR_ROOT_MUTATION_DIVERGED",
        "anchor-seq-mismatch": "ANCHOR_SEQ_MUTATION_DIVERGED",
        "receipt-length-invalid": "RECEIPT_LENGTH_DIVERGED",
    }
    for case in vectors["semanticFailures"]:
        identifier = case["id"]
        mutated_receipt, mutated_snapshot, mutated_anchor = semantic_mutation(
            identifier, receipt, snapshot_bytes, anchor_record, vectors
        )
        mutated_evidence, mutated_payloads = evidence_for(mutated_receipt, mutated_snapshot, mutated_anchor)
        bundle = make_bundle(
            claim,
            mutated_receipt,
            mutated_snapshot,
            mutated_anchor,
            profile_digest,
            rvr_schema,
            jwks_bytes,
        )
        actual = bundle["canonicalResult"]
        if actual["outcome"] != "REFUTED" or actual["reasonCode"] != case["expectedReasonCode"]:
            raise ProfileError(
                f"semantic failure did not go red: {identifier} -> {actual['outcome']}/{actual['reasonCode']}"
            )
        semantic_results[identifier] = actual["reasonCode"]
        mutation_cases[mutation_ids[identifier]] = case_view(
            recompute(original, claim, mutated_evidence, mutated_payloads, profile_digest, rvr_schema, jwks_bytes)
        )

    cases = {
        "REPRODUCED": reproduced,
        "DIVERGED": diverged,
        "UNVERIFIABLE_REPRODUCED": unavailable_reproduced,
        "PDR_RECEIPT_UNAVAILABLE_REPRODUCED": pdr_unavailable_reproduced,
        "CANNOT_RECOMPUTE": cannot,
        "NORMATIVE_DEPENDENCY_CANNOT_RECOMPUTE": normative_cannot,
        "DEPENDENCY_IDENTITY_MISMATCH": dependency_identity,
        "TAMPERED_PROFILE_CONSTRAINTS_PIN": tampered_constraints,
        "PROJECTION_NEGATIVE_CONTROL": projection,
        "HIDDEN_AMBIENT_INPUT_REJECTED": hidden,
        **mutation_cases,
    }
    for identifier, expected_case in expected["cases"].items():
        if identifier not in cases:
            raise ProfileError(f"expected case is missing from the gate report: {identifier}")
        for key, value in expected_case.items():
            if cases[identifier].get(key) != value:
                raise ProfileError(f"expected mismatch at {identifier}.{key}")

    return {
        "gate": "RVR_AOTRUST_PDR_ANCHORED_PASS",
        "schema": "rvr.aotrust-pdr-anchored.gate-report.v0",
        "profileId": PROFILE_ID,
        "proposition": PROPOSITION,
        "verificationProfileDigest": profile_digest,
        "packageDigest": package_digest,
        "packageMembers": member_count,
        "upstream": vectors["upstream"],
        "pinnedJwk": {"kid": KID, "subject": SUBJECT},
        "observed": {
            "receiptByteLength": str(len(receipt)),
            "receiptSha256": sha256(receipt),
            "leafDataByteLength": str(len(leaf_data)),
            "leafDataGlobalSeq": str(int.from_bytes(leaf_data[137:145], "big")),
            "anchorSeq": str(snapshot["anchor_seq"]),
            "anchorIndex": str(snapshot["anchor_index"]),
            "anchorSize": str(snapshot["anchor_size"]),
            "anchorRoot": snapshot["anchor_root"],
            "nearAnchorTx": snapshot["near_anchor_tx"],
        },
        "cryptography": {
            "signature": "Ed25519 (RFC 8032)",
            "envelope": "NEP-413 u32_le(tag)||u32_le(length)||payload",
            "leaf": "SHA-256(0x00||leaf_data)",
            "node": "SHA-256(0x01||left||right)",
            "inclusion": "RFC 9162 §2.1.3 fn/sn",
        },
        "semanticFailures": {
            "passed": len(semantic_results),
            "total": len(vectors["semanticFailures"]),
            "results": semantic_results,
        },
        "cases": cases,
    }


def write_derived() -> None:
    profile = load_json(PROFILE_PATH)
    for dependency in profile_dependencies(profile):
        dependency["sha256"] = sha256(safe_dependency_path(dependency["path"]).read_bytes())
    vector_members = profile["conformanceVectorSet"]["members"]
    profile["conformanceVectorSet"]["digest"] = sha256(dependency_rows(vector_members))
    rvr_digest = sha256(RVR_SCHEMA_PATH.read_bytes())
    profile["evidenceSetContract"]["schemaSha256"] = rvr_digest
    profile["canonicalResultContract"]["schemaSha256"] = rvr_digest
    PROFILE_PATH.write_text(
        json.dumps(profile, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    members = [
        {"path": path, "sha256": sha256(safe_dependency_path(path).read_bytes())}
        for path in PACKAGE_MEMBERS
    ]
    manifest = {
        "schema": "rvr.profile-package-manifest.v0",
        "hashAlgorithm": "sha256-lowercase-hex",
        "memberCount": len(members),
        "members": members,
        "packageDigestRule": "sha256-utf8-sorted-path-tab-file-sha256-lf-rows-manifest-excluded",
        "packageDigest": sha256(dependency_rows(members)),
    }
    MANIFEST_PATH.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true", help="run the exact external-profile gate")
    parser.add_argument("--write-derived", action="store_true", help="rewrite committed hashes and package manifest")
    arguments = parser.parse_args()
    try:
        if arguments.write_derived:
            write_derived()
        report = run_gate()
        print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
        return 0
    except (ProfileError, OSError, KeyError, ValueError) as error:
        print(f"RVR_AOTRUST_PDR_ANCHORED_FAIL: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
