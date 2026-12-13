#!/usr/bin/env python3
"""Independent gate for the ERC-8404 (RVR) profile brainchain-erc8510-day-record-v0.

The pinned contracts are authority. This standard-library-only adapter does not
import or call BrainChain, its gateway or any RPC endpoint: it checks one
ERC-8510 receipt, its day list and a committed capture of chain 274663 under
SPEC.md.

Changed from the reference profile adapters in
pipavlo82/recomputable-verification-receipts (commit 9dd36e8, Apache License
2.0): the canonical JSON, schema subset, pinned dependency loading and
recomputation scaffolding follow those adapters, with changes. The ERC-8510
checks are a separate implementation of the rules in the reference reader at
kurokawasato/ERCs@877bacb4 (assets/erc-8510/receipts.mjs, CC0-1.0), whose
messages they reuse so the two can be compared on the ERC's own vectors.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import re
import sys
from decimal import Decimal
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
PROFILE_ID = "brainchain-erc8510-day-record-v0"
PACKAGE_DIR = f"profiles/{PROFILE_ID}"
PACKAGE = ROOT / PACKAGE_DIR
PROFILE_PATH = PACKAGE / "verification-profile.json"
MANIFEST_PATH = PACKAGE / "manifest.json"
GENERIC_PROFILE_SCHEMA = ROOT / "conformance/rvr-v0/verification-profile-manifest.schema.json"
RVR_SCHEMA_PATH = PACKAGE / "rvr.schema.json"

PROPOSITION = "brainchain.erc8510.v0.receipt_in_recorded_day_list"
CLAIM_SCHEMA = "rvr.claim.brainchain-erc8510-day-record.v0"
RESULT_SCHEMA = "rvr.canonical-result.brainchain-erc8510-day-record.v0"
PROCEDURE = "BRAINCHAIN_ERC8510_DAY_RECORD_V0"
CHAIN_SEMANTICS = "CAPTURE_BOUND_FINALITY_AND_COMPLETENESS_NOT_ESTABLISHED"
RECORD_NETWORK = "eip155:274663"
CAPTURE_MEMBER = "chain-capture"
LIST_MEMBER = "day-list"
RECEIPT_MEMBER = "receipt"
MEMBER_IDS = [CAPTURE_MEMBER, LIST_MEMBER, RECEIPT_MEMBER]
MEDIA_TYPES = {
    CAPTURE_MEMBER: "application/json; profile=rvr-canonical-json-v0",
    LIST_MEMBER: "application/json",
    RECEIPT_MEMBER: "application/json",
}

REASON = {
    "recorded": "brainchain.erc8510.v0.receipt_recorded",
    "receipt_invalid": "brainchain.erc8510.v0.receipt_invalid",
    "signer": "brainchain.erc8510.v0.signer_not_pinned",
    "list_invalid": "brainchain.erc8510.v0.list_invalid",
    "not_in_list": "brainchain.erc8510.v0.receipt_not_in_list",
    "missing": "brainchain.erc8510.v0.record_missing",
    "not_publisher": "brainchain.erc8510.v0.record_not_from_publisher",
    "before_close": "brainchain.erc8510.v0.record_before_close",
    "root": "brainchain.erc8510.v0.record_root_mismatch",
    "position": "brainchain.erc8510.v0.record_position_mismatch",
}
OUTCOME_OF = {code: "VERIFIED" if key == "recorded" else "REFUTED" for key, code in REASON.items()}
GATE = {
    "schema": "rvr.gate.schema_invalid",
    "identity": "rvr.gate.identity_mismatch",
    "projection": "rvr.gate.result_projection_mismatch",
    "closure": "rvr.gate.evidence_closure_incomplete",
    "capture": "brainchain.erc8510.v0.gate.capture_inconsistent",
}
RECOMPUTE = {
    "identical": "rvr.recompute.identical",
    "diverged": "rvr.recompute.canonical_result_diverged",
    "dependency_unavailable": "rvr.recompute.normative_dependency_unavailable",
    "dependency_identity": "rvr.recompute.normative_dependency_identity_mismatch",
    "evidence_unavailable": "rvr.recompute.committed_evidence_unavailable",
}

MANIFEST_SCHEMA_ID = "verification-profile-manifest-schema"
CONSTRAINTS_ID = f"{PROFILE_ID}-profile-schema"
SPEC_ID = f"{PROFILE_ID}-verification-specification"
RVR_SCHEMA_ID = "rvr-schema"
REGISTRATION_ID = "brainchain-erc8004-registration"

# Measured, never asserted: how many times evaluate() started and how many times the pinned
# constraints schema was applied. The gate reads them to report evaluationPerformed and
# constraintsApplied.
EVALUATIONS = [0]
CONSTRAINTS_APPLIED = [0]

PACKAGE_MEMBERS = (
    "conformance/rvr-v0/verification-profile-manifest.schema.json",
    f"{PACKAGE_DIR}/README.md",
    f"{PACKAGE_DIR}/SPEC.md",
    f"{PACKAGE_DIR}/adapter.py",
    f"{PACKAGE_DIR}/expected.json",
    f"{PACKAGE_DIR}/profile.schema.json",
    f"{PACKAGE_DIR}/rvr.schema.json",
    f"{PACKAGE_DIR}/test_profile.py",
    f"{PACKAGE_DIR}/upstream/brainchain.json",
    f"{PACKAGE_DIR}/upstream/chain-274663-capture.json",
    f"{PACKAGE_DIR}/upstream/day-list-2026-11-19.json",
    f"{PACKAGE_DIR}/upstream/day-list-2026-11-24.json",
    f"{PACKAGE_DIR}/upstream/erc-8510/erc-8510.md",
    f"{PACKAGE_DIR}/upstream/erc-8510/receipts.mjs",
    f"{PACKAGE_DIR}/upstream/erc-8510/vectors.json",
    f"{PACKAGE_DIR}/vectors.json",
    f"{PACKAGE_DIR}/verification-profile.json",
)


class ProfileError(Exception):
    pass


class SchemaError(ProfileError):
    pass


class GateRejected(ProfileError):
    def __init__(self, reason_code: str, message: str) -> None:
        super().__init__(f"{reason_code}: {message}")
        self.reason_code = reason_code


class CannotRecompute(ProfileError):
    def __init__(self, reason_code: str, message: str) -> None:
        super().__init__(f"{reason_code}: {message}")
        self.reason_code = reason_code


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def git_blob_oid(data: bytes) -> str:
    return hashlib.sha1(b"blob " + str(len(data)).encode("ascii") + b"\x00" + data).hexdigest()


_KECCAK_RC = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)
_KECCAK_ROT = ((0, 36, 3, 41, 18), (1, 44, 10, 45, 2), (62, 6, 43, 15, 61), (28, 55, 25, 21, 56), (27, 20, 39, 8, 14))
_MASK64 = (1 << 64) - 1


def _rol(value: int, shift: int) -> int:
    return ((value << shift) | (value >> (64 - shift))) & _MASK64 if shift else value


def _keccak_f(s: list[int]) -> None:
    for round_constant in _KECCAK_RC:
        c = [s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20] for x in range(5)]
        d = [c[(x + 4) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        for i in range(25):
            s[i] ^= d[i % 5]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rol(s[x + 5 * y], _KECCAK_ROT[x][y])
        for x in range(5):
            for y in range(5):
                s[x + 5 * y] = b[x + 5 * y] ^ (~b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y])
        s[0] ^= round_constant


def keccak256(data: bytes) -> bytes:
    """Ethereum's Keccak-256: Keccak-f[1600], rate 136 bytes, padding 0x01 ... 0x80 (SHA-3 pads 0x06)."""
    rate = 136
    padded = bytearray(data)
    padded.append(0x01)
    padded.extend(bytes(-len(padded) % rate))
    padded[-1] |= 0x80
    state = [0] * 25
    for offset in range(0, len(padded), rate):
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(padded[offset + 8 * i:offset + 8 * i + 8], "little")
        _keccak_f(state)
    return b"".join(state[i].to_bytes(8, "little") for i in range(4))


def to_hex(data: bytes) -> str:
    return "0x" + data.hex()


def reject_constant(value: str) -> Any:
    raise ProfileError(f"non-standard JSON constant: {value}")


def reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ProfileError(f"repeated member name: {key}")
        result[key] = value
    return result


def has_surrogate(value: Any) -> bool:
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            if any(0xD800 <= ord(character) <= 0xDFFF for character in item):
                return True
        elif isinstance(item, list):
            stack.extend(item)
        elif isinstance(item, dict):
            stack.extend(item.keys())
            stack.extend(item.values())
    return False


def parse_json(data: bytes, label: str) -> Any:
    """Strict JSON for RVR objects and pinned files: no repeated names, no surrogates, no NaN or Infinity."""
    try:
        value = json.loads(data.decode("utf-8"), object_pairs_hook=reject_duplicates, parse_constant=reject_constant)
    except (UnicodeError, ValueError, RecursionError) as error:
        raise ProfileError(f"invalid JSON in {label}: {error}") from error
    if has_surrogate(value):
        raise ProfileError(f"{label} contains a surrogate code point")
    return value


def erc_json(text: str) -> Any:
    """JSON as the ERC-8510 reader parses it: JSON.parse, refusing a repeated member name in any object."""
    try:
        return json.loads(text, object_pairs_hook=reject_duplicates, parse_constant=reject_constant)
    except (ValueError, RecursionError) as error:
        raise ProfileError(str(error)) from error


def erc_object(payload: bytes) -> Any:
    """An ERC-8510 receipt or day list from its exact bytes, or None when they are not one JSON text."""
    try:
        return erc_json(payload.decode("utf-8"))
    except (UnicodeError, ProfileError):
        return None


def load_json(path: Path) -> Any:
    try:
        return parse_json(path.read_bytes(), str(path))
    except OSError as error:
        raise ProfileError(f"cannot read {path}: {error}") from error


_SHORT_ESCAPES = {0x08: "\\b", 0x09: "\\t", 0x0A: "\\n", 0x0C: "\\f", 0x0D: "\\r", 0x22: '\\"', 0x5C: "\\\\"}


def json_string(value: str) -> str:
    """rvr-json-string-escaping-v0, which is also what JSON.stringify writes for scalar-value strings."""
    output = ['"']
    for character in value:
        code = ord(character)
        if 0xD800 <= code <= 0xDFFF:
            raise ProfileError("strings must be Unicode scalar values")
        if code in _SHORT_ESCAPES:
            output.append(_SHORT_ESCAPES[code])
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
        return json_string(value)
    if isinstance(value, (int, float)):
        raise ProfileError("rvr-canonical-json-v0 forbids numbers")
    if isinstance(value, list):
        return "[" + ",".join(canonical_json(item) for item in value) + "]"
    if isinstance(value, dict):
        keys = sorted(value, key=lambda key: tuple(ord(character) for character in key))
        return "{" + ",".join(json_string(key) + ":" + canonical_json(value[key]) for key in keys) + "}"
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
    if "const" in schema and (type(value) is not type(schema["const"]) or value != schema["const"]):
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


def validate_at(value: Any, rvr_schema: dict[str, Any], pointer: str, reason_code: str) -> None:
    try:
        validate_schema(value, resolve_pointer(rvr_schema, pointer), rvr_schema)
    except SchemaError as error:
        raise GateRejected(reason_code, str(error)) from error


# ERC-8510 at kurokawasato/ERCs@877bacb4. Regexes use [0-9], not \d, and fullmatch, not $: in Python
# \d matches every Unicode digit and $ also matches before a trailing newline, JavaScript's do neither.

_P = 2**256 - 2**32 - 977
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)
MEMBERS = ("v", "request", "response", "model", "upstream", "tokensIn", "tokensOut", "price", "fee", "absorbed",
           "judged", "asset", "network", "payer", "nonce", "at", "signer")
VERDICT = ("accepted", "passProbability", "bar", "decision")
LIST_MEMBERS = ("day", "signer", "count", "root", "unreadable", "records", "receipts")
RECORDS_MEMBERS = ("network", "contract", "publishers")
HASH = r"0x[0-9a-f]{64}"
DECIMAL = r"0|[1-9][0-9]*"
TEXT = r"[\x20-\x7e]{1,256}"
AT = r"[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]\.[0-9]{3}Z"
DAY = r"[0-9]{4}-[0-9]{2}-[0-9]{2}"
NETWORK = r"eip155:[1-9][0-9]*"
SIGNATURE = r"0x[0-9a-f]{128}(1b|1c)"
MAX_SAFE_INTEGER = 2**53 - 1
INSCRIBED = "0x244e207a9cd78b7adcaf80d0307da9d10d8963bb494b11c3161daa490f86b14d"


def matches(pattern: str, value: Any) -> bool:
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def is_whole(value: Any) -> bool:
    if not is_number(value) or (isinstance(value, float) and not value.is_integer()):
        return False
    return 0 <= value <= MAX_SAFE_INTEGER


def is_uint256(value: Any) -> bool:
    # 2^256 has 78 digits; the length test also keeps int() away from attacker-sized strings.
    return matches(DECIMAL, value) and len(value) <= 78 and int(value) < 2**256


def js_fraction(value: Any) -> str | None:
    """What String(x) gives for a number from 0 to 1, or None when it needs an exponent (below 0.000001)."""
    if isinstance(value, int) or value == 0:
        return str(int(value))
    if value < 1e-6:
        return None
    text = format(Decimal(repr(value)), "f")
    return text.rstrip("0").rstrip(".") if "." in text else text


def has_six_decimals(value: Any) -> bool:
    if not is_number(value) or not 0 <= value <= 1:
        return False
    text = js_fraction(value)
    return text is not None and len(text.partition(".")[2]) <= 6


def is_calendar_date(text: str) -> bool:
    year, month, day = int(text[0:4]), int(text[5:7]), int(text[8:10])
    if not 1 <= month <= 12:
        return False
    leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
    days = (31, 29 if leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)[month - 1]
    return 1 <= day <= days


def is_day(value: Any) -> bool:
    return matches(DAY, value) and is_calendar_date(value)


def day_close(day: str) -> int:
    """Unix seconds at 00:00:00Z of the date after `day` (proleptic Gregorian, any four-digit year)."""
    year, month, date = int(day[0:4]), int(day[5:7]), int(day[8:10])
    year -= month <= 2
    era = year // 400
    year_of_era = year - era * 400
    day_of_year = (153 * (month + (-3 if month > 2 else 9)) + 2) // 5 + date - 1
    day_of_era = year_of_era * 365 + year_of_era // 4 - year_of_era // 100 + day_of_year
    return (era * 146097 + day_of_era - 719468 + 1) * 86400


def checksum(address: Any) -> str | None:
    if not isinstance(address, str):
        return None
    lower = address.lower()
    lower = lower[2:] if lower.startswith("0x") else lower
    if re.fullmatch(r"[0-9a-f]{40}", lower) is None:
        return None
    digest = keccak256(lower.encode("ascii")).hex()
    return "0x" + "".join(c.upper() if int(digest[i], 16) >= 8 else c for i, c in enumerate(lower))


def is_checksummed(address: Any) -> bool:
    return isinstance(address, str) and checksum(address) == address


def _ec_add(a: tuple[int, int] | None, b: tuple[int, int] | None) -> tuple[int, int] | None:
    if a is None:
        return b
    if b is None:
        return a
    (x1, y1), (x2, y2) = a, b
    if x1 == x2 and (y1 + y2) % _P == 0:
        return None
    if x1 == x2:
        slope = 3 * x1 * x1 * pow(2 * y1, -1, _P) % _P
    else:
        slope = (y2 - y1) * pow(x2 - x1, -1, _P) % _P
    x3 = (slope * slope - x1 - x2) % _P
    return x3, (slope * (x1 - x3) - y1) % _P


def _ec_mul(point: tuple[int, int] | None, scalar: int) -> tuple[int, int] | None:
    result = None
    while scalar:
        if scalar & 1:
            result = _ec_add(result, point)
        point = _ec_add(point, point)
        scalar >>= 1
    return result


def recover(digest: bytes, signature: str) -> str | None:
    """The ERC-55 address that signed a 32-byte digest, or None. Accepts either s, as the reader does."""
    if not matches(r"0x([0-9a-fA-F]{2})*", signature):
        return None
    raw = bytes.fromhex(signature[2:])
    if len(raw) != 65 or raw[64] not in (27, 28):
        return None
    r, s, parity = int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:64], "big"), raw[64] - 27
    if not (0 < r < _N and 0 < s < _N):
        return None
    y_squared = (pow(r, 3, _P) + 7) % _P
    y = pow(y_squared, (_P + 1) // 4, _P)
    if y * y % _P != y_squared:
        return None
    if y & 1 != parity:
        y = _P - y
    z = int.from_bytes(digest, "big")
    r_inverse = pow(r, -1, _N)
    q = _ec_add(_ec_mul((r, y), s * r_inverse % _N), _ec_mul(_G, -z * r_inverse % _N))
    if q is None:
        return None
    return checksum(to_hex(keccak256(q[0].to_bytes(32, "big") + q[1].to_bytes(32, "big"))[12:]))


def _js_value(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return json_string(value)
    if isinstance(value, float) and not value.is_integer():
        return js_fraction(value)  # receipt_problem admits only probabilities here
    return str(int(value))


def canonical(receipt: dict[str, Any]) -> str:
    """Members in table order, the verdict's too, each value written as RFC 8785 writes it."""
    parts = []
    for key in MEMBERS:
        value = receipt[key]
        if key == "judged" and value is not None:
            text = "{" + ",".join(json_string(name) + ":" + _js_value(value[name]) for name in VERDICT) + "}"
        else:
            text = _js_value(value)
        parts.append(json_string(key) + ":" + text)
    return "{" + ",".join(parts) + "}"


def receipt_hash(receipt: dict[str, Any]) -> str:
    return to_hex(keccak256(canonical(receipt).encode("utf-8")))


def signed_digest(receipt_hash_hex: str) -> bytes:
    return keccak256(b"\x19Ethereum Signed Message:\n32" + bytes.fromhex(receipt_hash_hex[2:]))


def receipt_problem(receipt: Any) -> str | None:
    """Why a receipt is invalid, or None, in the reader's words and order."""
    if not isinstance(receipt, dict):
        return "not an object"
    extra = [key for key in receipt if key != "signature" and key not in MEMBERS]
    if extra:
        return f"unknown members: {', '.join(extra)}"
    missing = [key for key in (*MEMBERS, "signature") if key not in receipt]
    if missing:
        return f"missing members: {', '.join(missing)}"
    if not is_number(receipt["v"]) or receipt["v"] != 1:
        return "v is not 1"
    for key in ("request", "response"):
        if not matches(HASH, receipt[key]):
            return f"{key} is not a lowercase 32-byte hash"
    for key in ("model", "upstream"):
        if not matches(TEXT, receipt[key]):
            return f"{key} is not 1 to 256 printable ASCII characters"
    for key in ("tokensIn", "tokensOut"):
        if not is_whole(receipt[key]):
            return f"{key} is not a whole number up to 2^53 - 1"
    for key in ("price", "fee", "absorbed"):
        if not is_uint256(receipt[key]):
            return f"{key} is not a decimal string below 2^256"
    if int(receipt["fee"]) > int(receipt["price"]):
        return "fee is more than price"
    verdict = receipt["judged"]
    if verdict is not None:
        if not isinstance(verdict, dict) or len(verdict) != len(VERDICT) or not all(key in verdict for key in VERDICT):
            return "judged is neither null nor a verdict"
        if not isinstance(verdict["accepted"], bool):
            return "judged.accepted is not a boolean"
        for key in ("passProbability", "bar"):
            if not has_six_decimals(verdict[key]):
                return f"judged.{key} is not a number from 0 to 1 with at most 6 decimals"
        if not matches(TEXT, verdict["decision"]):
            return "judged.decision is not 1 to 256 printable ASCII characters"
    for key in ("asset", "payer", "signer"):
        if not is_checksummed(receipt[key]):
            return f"{key} is not an ERC-55 address"
    if not matches(NETWORK, receipt["network"]):
        return "network is not eip155: and a chain id"
    if not (is_uint256(receipt["nonce"]) or matches(HASH, receipt["nonce"])):
        return "nonce is not a decimal string below 2^256 or a lowercase 32-byte hex"
    if not matches(AT, receipt["at"]) or not is_calendar_date(receipt["at"]):
        return "at is not a UTC time YYYY-MM-DDTHH:MM:SS.sssZ"
    if not matches(SIGNATURE, receipt["signature"]):
        return "signature is not 65 bytes of lowercase hex with v 27 or 28"
    if int(receipt["signature"][66:130], 16) > _N // 2:
        return "signature s is above half the curve order"
    if recover(signed_digest(receipt_hash(receipt)), receipt["signature"]) != receipt["signer"]:
        return "the signature is not the signer's"
    return None


def day_of(receipt: dict[str, Any]) -> str:
    return receipt["at"][:10]


def payment_of(receipt: dict[str, Any]) -> tuple[str, str, str, str]:
    return receipt["network"], receipt["asset"], receipt["payer"], receipt["nonce"]


def _pair(a: str, b: str) -> str:
    low, high = (a, b) if a < b else (b, a)
    return to_hex(keccak256(bytes.fromhex(low[2:]) + bytes.fromhex(high[2:])))


def tree(hashes: list[str]) -> list[list[str]]:
    layers = [list(hashes)]
    while len(layers[-1]) > 1:
        below = layers[-1]
        layers.append([_pair(below[i], below[i + 1]) if i + 1 < len(below) else below[i] for i in range(0, len(below), 2)])
    return layers


def day_root(hashes: list[str]) -> str | None:
    return tree(hashes)[-1][0] if hashes else None


def merkle_proof(hashes: list[str], index: int) -> list[str]:
    siblings = []
    for layer in tree(hashes)[:-1]:
        if index ^ 1 < len(layer):
            siblings.append(layer[index ^ 1])
        index >>= 1
    return siblings


def receipts_problem(day: str, signer: str, receipts: list[Any]) -> str | None:
    payments = set()
    previous = None
    for i, receipt in enumerate(receipts):
        why = receipt_problem(receipt)
        if why:
            return f"receipt {i}: {why}"
        if day_of(receipt) != day:
            return f"receipt {i} is of {day_of(receipt)}, not {day}"
        if receipt["signer"] != signer:
            return f"receipt {i} is signed by {receipt['signer']}, not {signer}"
        key = (receipt["at"], receipt_hash(receipt))
        if previous is not None and previous >= key:
            return f"receipt {i} is out of day-list order or repeats receipt {i - 1}"
        if payment_of(receipt) in payments:
            return f"receipt {i} repeats a payment already listed"
        payments.add(payment_of(receipt))
        previous = key
    return None


def records_problem(records: Any) -> str | None:
    if not isinstance(records, dict) or len(records) != len(RECORDS_MEMBERS) or not all(key in records for key in RECORDS_MEMBERS):
        return "records must have exactly network, contract and publishers"
    if not matches(NETWORK, records["network"]):
        return "records.network must be eip155: and a chain id"
    if not is_checksummed(records["contract"]):
        return "records.contract must be an ERC-55 address"
    publishers = records["publishers"]
    if not isinstance(publishers, list) or not publishers or not all(is_checksummed(p) for p in publishers):
        return "records.publishers must be a non-empty list of ERC-55 addresses"
    if len(set(publishers)) != len(publishers):
        return "records.publishers repeats an address"
    return None


def list_problem(listing: Any) -> str | None:
    """Why a day list is invalid, or None, in the reader's words and order."""
    if not isinstance(listing, dict):
        return "not an object"
    extra = [key for key in listing if key not in LIST_MEMBERS]
    if extra:
        return f"unknown members: {', '.join(extra)}"
    missing = [key for key in LIST_MEMBERS if key not in listing]
    if missing:
        return f"missing members: {', '.join(missing)}"
    if not is_day(listing["day"]):
        return "day must be a YYYY-MM-DD date"
    if not is_checksummed(listing["signer"]):
        return "signer must be an ERC-55 address"
    if not is_whole(listing["count"]) or not is_whole(listing["unreadable"]):
        return "count and unreadable must be whole numbers"
    if listing["root"] is not None and not matches(HASH, listing["root"]):
        return "root must be lowercase hex or null"
    why = records_problem(listing["records"])
    if why:
        return why
    if not isinstance(listing["receipts"], list):
        return "receipts must be an array"
    why = receipts_problem(listing["day"], listing["signer"], listing["receipts"])
    if why:
        return why
    if listing["count"] != len(listing["receipts"]):
        return f"count {listing['count']} for {len(listing['receipts'])} receipts"
    root = day_root([receipt_hash(receipt) for receipt in listing["receipts"]])
    if listing["root"] != root:
        return f"root {listing['root']}, computed {root}"
    return None


def record_problem(record: Any) -> str | None:
    """Why a day record is not well-formed, or None. Other members are allowed."""
    if not isinstance(record, dict):
        return "not well-formed: not an object"
    if record.get("kind") != "receipts":
        return "not well-formed: kind must be receipts"
    if not is_day(record.get("date")):
        return "not well-formed: date must be a YYYY-MM-DD date"
    if not is_checksummed(record.get("signer")):
        return "not well-formed: signer must be an ERC-55 address"
    if not is_whole(record.get("count")):
        return "not well-formed: count must be a whole number"
    if not matches(HASH, record.get("root")):
        return "not well-formed: root must be lowercase hex"
    return None


def decode_inscribed(data: str) -> tuple[str, str]:
    """The `kind` string and `data` bytes of an Inscribed log, ABI-decoded as the reader does; raises on anything malformed."""
    if not matches(r"0x([0-9a-fA-F]{2})*", data):
        raise ValueError("not hex")
    raw = bytes.fromhex(data[2:])

    def word(at: int) -> int:
        if at + 32 > len(raw):
            raise ValueError("data ends early")
        return int.from_bytes(raw[at:at + 32], "big")

    def dynamic(head: int) -> str:
        offset = word(head)
        length = word(offset)
        if offset + 32 + length > len(raw):
            raise ValueError("data ends early")
        text = raw[offset + 32:offset + 32 + length].decode("utf-8")
        # The reader's TextDecoder drops one leading byte-order mark; matching it keeps both on the same records.
        return text[1:] if text.startswith("\ufeff") else text

    return dynamic(0), dynamic(32)


def encode_inscribed(kind: str, data: str) -> str:
    def dynamic(value: bytes) -> bytes:
        return len(value).to_bytes(32, "big") + value + bytes(-len(value) % 32)

    first, second = dynamic(kind.encode("utf-8")), dynamic(data.encode("utf-8"))
    return to_hex((64).to_bytes(32, "big") + (64 + len(first)).to_bytes(32, "big") + first + second)


def topic_of(address: str) -> str:
    return "0x" + address[2:].lower().rjust(64, "0")


def quantity(value: str) -> int:
    return int(value, 16)


def select_record(logs: list[dict[str, Any]], timestamps: dict[int, int], listing: dict[str, Any], close: int) -> dict[str, Any]:
    """ERC-8510 Day records over Inscribed logs of the list's contract: the earliest, by block then log index,
    sent by one of its publishers at or after the close, whose kind is "receipts" and whose data is a
    well-formed record for the list's signer and day. The caller supplies only such logs (SPEC 5.2, 5.3).

    With no such log, `excluded` names why the earliest well-formed record for the day did not count:
    "not_publisher", "before_close", or "missing" when the logs hold none at all.
    """
    senders = {topic_of(publisher) for publisher in listing["records"]["publishers"]}
    excluded = None
    for log in sorted(logs, key=lambda item: (quantity(item["blockNumber"]), quantity(item["logIndex"]))):
        try:
            kind, text = decode_inscribed(log["data"])
            record = erc_json(text)
        except (ValueError, ProfileError):
            continue
        if kind != "receipts" or record_problem(record) or record["date"] != listing["day"] or record["signer"] != listing["signer"]:
            continue
        if log["topics"][1].lower() not in senders:
            excluded = excluded or "not_publisher"
            continue
        if timestamps[quantity(log["blockNumber"])] < close:
            excluded = excluded or "before_close"
            continue
        return {"log": log, "record": record, "excluded": None}
    return {"log": None, "record": None, "excluded": excluded or "missing"}


HEADER_FIELDS = ("parentHash", "sha3Uncles", "miner", "stateRoot", "transactionsRoot", "receiptsRoot", "logsBloom",
                 "difficulty", "number", "gasLimit", "gasUsed", "timestamp", "extraData", "mixHash", "nonce", "baseFeePerGas")
LATER_HEADER_FIELDS = ("withdrawalsRoot", "blobGasUsed", "excessBlobGas", "parentBeaconBlockRoot", "requestsHash")
QUANTITY_FIELDS = {"difficulty", "number", "gasLimit", "gasUsed", "timestamp", "baseFeePerGas", "blobGasUsed", "excessBlobGas"}


def _rlp_prefix(length: int, offset: int) -> bytes:
    if length < 56:
        return bytes([offset + length])
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([offset + 55 + len(encoded)]) + encoded


def rlp(item: bytes | list[Any]) -> bytes:
    if isinstance(item, list):
        body = b"".join(rlp(part) for part in item)
        return _rlp_prefix(len(body), 0xC0) + body
    if len(item) == 1 and item[0] < 0x80:
        return item
    return _rlp_prefix(len(item), 0x80) + item


def header_hash(header: dict[str, Any]) -> str:
    items = []
    for field in (*HEADER_FIELDS, *(name for name in LATER_HEADER_FIELDS if name in header)):
        if field in QUANTITY_FIELDS:
            value = quantity(header[field])
            items.append(value.to_bytes((value.bit_length() + 7) // 8, "big"))
        else:
            items.append(bytes.fromhex(header[field][2:]))
    return to_hex(keccak256(rlp(items)))


def read_capture(payload: bytes, claim: dict[str, Any], rvr_schema: dict[str, Any]) -> dict[str, Any]:
    """SPEC section 5: the committed JSON-RPC transcript, checked for shape, internal consistency and the
    coverage the claim alone fixes. Coverage against the day list is checked at the record step."""
    try:
        capture = parse_json(payload, "chain capture")
    except ProfileError as error:
        raise GateRejected(GATE["schema"], str(error)) from error
    validate_at(capture, rvr_schema, "#/$defs/chainCapture", GATE["schema"])
    if canonical_bytes(capture) != payload:
        raise GateRejected(GATE["schema"], "chain capture bytes are not rvr-canonical-json-v0")
    calls: dict[str, list[dict[str, Any]]] = {}
    for call in capture["calls"]:
        calls.setdefault(call["method"], []).append(call)
    if [len(calls.get(method, [])) for method in ("eth_chainId", "eth_blockNumber", "eth_getLogs")] != [1, 1, 1]:
        raise GateRejected(GATE["schema"], "a capture holds exactly one eth_chainId, eth_blockNumber and eth_getLogs call")

    head = quantity(calls["eth_blockNumber"][0]["result"])
    headers: dict[int, dict[str, Any]] = {}
    for call in calls["eth_getBlockByNumber"]:
        number, full = call["params"]
        if full is not False:
            raise GateRejected(GATE["schema"], "eth_getBlockByNumber is captured without transactions")
        header = call["result"]
        if header["number"] != number or quantity(number) in headers:
            raise GateRejected(GATE["capture"], f"block {number!r} is not one captured header of that number")
        if header_hash(header) != header["hash"]:
            raise GateRejected(GATE["capture"], f"block {number} does not hash to its stated hash")
        headers[quantity(number)] = header
    stamps = [quantity(headers[number]["timestamp"]) for number in sorted(headers)]
    if stamps != sorted(stamps):
        raise GateRejected(GATE["capture"], "header timestamps decrease with block number")

    query = calls["eth_getLogs"][0]["params"][0]
    start, end = quantity(query["fromBlock"]), quantity(query["toBlock"])
    if start > end or end > head:
        raise GateRejected(GATE["capture"], "the log query range is empty or above the head")
    logs = calls["eth_getLogs"][0]["result"]
    seen = set()
    for log in logs:
        block = quantity(log["blockNumber"])
        header = headers.get(block)
        position = (block, quantity(log["logIndex"]))
        consistent = (
            log["address"] == query["address"].lower()
            and log["topics"][0] == INSCRIBED
            and log["topics"][1][:26] == "0x" + "0" * 24
            and start <= block <= end
            and header is not None
            and log["blockHash"] == header["hash"]
            and log.get("blockTimestamp", header["timestamp"]) == header["timestamp"]
            and position not in seen
        )
        if not consistent:
            raise GateRejected(GATE["capture"], f"log {position} does not belong to the captured query and headers")
        seen.add(position)

    if quantity(calls["eth_chainId"][0]["result"]) != int(claim["recordNetwork"].split(":")[1]):
        raise GateRejected(GATE["closure"], "the capture is not of the claimed chain")
    if query["topics"] != [INSCRIBED]:
        raise GateRejected(GATE["closure"], "the log query must select every Inscribed log of the contract")
    if end < int(claim["recordBlock"]):
        raise GateRejected(GATE["closure"], "the capture ends before the claimed record")
    return {"headers": headers, "start": start, "address": query["address"], "logs": logs}


def check_coverage(capture: dict[str, Any], listing: dict[str, Any], claim: dict[str, Any], close: int) -> None:
    """SPEC 5.3: the capture is of the chain and contract the list names and starts before the day closed."""
    records = listing["records"]
    if records["network"] != claim["recordNetwork"]:
        raise GateRejected(GATE["closure"], "the day list names another chain for its records")
    if capture["address"].lower() != records["contract"].lower():
        raise GateRejected(GATE["closure"], "the capture is not of the contract the day list names")
    first = capture["headers"].get(capture["start"])
    if first is None or quantity(first["timestamp"]) >= close:
        raise GateRejected(GATE["closure"], "the capture does not start at a captured block before the day closed")


def present_member(identifier: str, payload: bytes) -> dict[str, str]:
    return {"id": identifier, "status": "PRESENT", "mediaType": MEDIA_TYPES[identifier],
            "byteLength": str(len(payload)), "digest": sha256(payload)}


def evidence_for(capture: bytes, listing: bytes, receipt: bytes) -> tuple[dict[str, Any], dict[str, bytes]]:
    payloads = {CAPTURE_MEMBER: capture, LIST_MEMBER: listing, RECEIPT_MEMBER: receipt}
    members = [present_member(identifier, payloads[identifier]) for identifier in MEMBER_IDS]
    return {"schema": "rvr.evidence-set.v0", "members": members}, payloads


def evidence_digest(evidence_set: dict[str, Any]) -> str:
    normalized = copy.deepcopy(evidence_set)
    normalized["members"] = sorted(normalized["members"], key=lambda member: tuple(ord(c) for c in member["id"]))
    return canonical_digest(normalized)


def evidence_members(evidence_set: Any) -> list[dict[str, Any]]:
    """Just enough structure to know which members are committed as PRESENT (ERC step 3)."""
    members = evidence_set.get("members") if isinstance(evidence_set, dict) else None
    if not isinstance(members, list) or not all(isinstance(member, dict) and isinstance(member.get("id"), str) for member in members):
        raise GateRejected(GATE["schema"], "malformed evidence descriptor")
    return members


def validate_evidence(evidence_set: dict[str, Any], payloads: dict[str, bytes], rvr_schema: dict[str, Any]) -> None:
    """The descriptor's shape, and the identity of every payload supplied with it. Recomputation has already
    returned CANNOT_RECOMPUTE for a PRESENT member without a payload (ERC step 5)."""
    validate_at(evidence_set, rvr_schema, "#/$defs/evidenceSet", GATE["schema"])
    if [member["id"] for member in evidence_set["members"]] != MEMBER_IDS:
        raise GateRejected(GATE["closure"], "evidence member set or order mismatch")
    for member in evidence_set["members"]:
        if member["mediaType"] != MEDIA_TYPES[member["id"]]:
            raise GateRejected(GATE["schema"], f"{member['id']} must have media type {MEDIA_TYPES[member['id']]}")
        payload = payloads.get(member["id"])
        if payload is not None and (member["byteLength"] != str(len(payload)) or member["digest"] != sha256(payload)):
            raise GateRejected(GATE["identity"], "evidence payload identity mismatch")


def blank_evaluation(signer: str) -> dict[str, Any]:
    return {
        "procedure": PROCEDURE,
        "chainSemantics": CHAIN_SEMANTICS,
        "pinnedSigner": signer,
        "receiptHash": None,
        "receiptSigner": None,
        "day": None,
        "dayClose": None,
        "listCount": None,
        "listRoot": None,
        "receiptIndex": None,
        "proof": [],
        "record": None,
        "receiptCheck": "NOT_PERFORMED",
        "signerCheck": "NOT_PERFORMED",
        "listCheck": "NOT_PERFORMED",
        "membershipCheck": "NOT_PERFORMED",
        "recordCheck": "NOT_PERFORMED",
    }


def result(outcome: str, reason_code: str, evaluation: dict[str, Any]) -> dict[str, Any]:
    return {"schema": RESULT_SCHEMA, "proposition": PROPOSITION, "outcome": outcome, "reasonCode": reason_code, "evaluation": evaluation}


def refuted(reason: str, evaluation: dict[str, Any], **checks: str) -> dict[str, Any]:
    evaluation.update(checks)
    return result("REFUTED", REASON[reason], evaluation)


def evaluate(claim: dict[str, Any], evidence_set: dict[str, Any], payloads: dict[str, bytes], ctx: dict[str, Any]) -> dict[str, Any]:
    """SPEC section 6, in order; the first failed step selects the reason."""
    rvr_schema = ctx["rvrSchema"]
    validate_at(claim, rvr_schema, "#/$defs/claim", GATE["schema"])
    validate_evidence(evidence_set, payloads, rvr_schema)
    EVALUATIONS[0] += 1
    capture = read_capture(payloads[CAPTURE_MEMBER], claim, rvr_schema)
    signer = ctx["signer"]
    evaluation = blank_evaluation(signer)

    receipt = erc_object(payloads[RECEIPT_MEMBER])
    if receipt_problem(receipt) is not None:
        return refuted("receipt_invalid", evaluation, receiptCheck="INVALID")
    evaluation.update(receiptCheck="VALID", receiptHash=receipt_hash(receipt), receiptSigner=receipt["signer"])
    if receipt["signer"] != signer:
        return refuted("signer", evaluation, signerCheck="MISMATCH")
    evaluation["signerCheck"] = "MATCH"

    listing = erc_object(payloads[LIST_MEMBER])
    if list_problem(listing) is not None:
        return refuted("list_invalid", evaluation, listCheck="INVALID")
    if listing["signer"] != signer:
        return refuted("signer", evaluation, listCheck="VALID", signerCheck="MISMATCH")
    close = day_close(listing["day"])
    evaluation.update(listCheck="VALID", day=listing["day"], dayClose=str(close),
                      listCount=str(int(listing["count"])), listRoot=listing["root"])

    hashes = [receipt_hash(item) for item in listing["receipts"]]
    if evaluation["receiptHash"] not in hashes:
        return refuted("not_in_list", evaluation, membershipCheck="MISMATCH")
    index = hashes.index(evaluation["receiptHash"])
    evaluation.update(membershipCheck="MATCH", receiptIndex=str(index), proof=merkle_proof(hashes, index))

    check_coverage(capture, listing, claim, close)
    timestamps = {number: quantity(header["timestamp"]) for number, header in capture["headers"].items()}
    found = select_record(capture["logs"], timestamps, listing, close)
    if found["log"] is None:
        return refuted(found["excluded"], evaluation, recordCheck="NOT_FOUND")
    log, record = found["log"], found["record"]
    evaluation["record"] = {
        "block": str(quantity(log["blockNumber"])),
        "logIndex": str(quantity(log["logIndex"])),
        "transaction": log["transactionHash"],
        "publisher": checksum("0x" + log["topics"][1][-40:]),
        "blockTimestamp": str(timestamps[quantity(log["blockNumber"])]),
        "count": str(int(record["count"])),
        "root": record["root"],
    }
    if record["count"] != listing["count"] or record["root"] != listing["root"]:
        return refuted("root", evaluation, recordCheck="MISMATCH")
    if (evaluation["record"]["block"], evaluation["record"]["logIndex"]) != (claim["recordBlock"], claim["recordLogIndex"]):
        return refuted("position", evaluation, recordCheck="MISMATCH")
    evaluation["recordCheck"] = "MATCH"
    return result("VERIFIED", REASON["recorded"], evaluation)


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
    path = ROOT.joinpath(*segments).resolve()
    try:
        path.relative_to(ROOT.resolve())
    except ValueError as error:
        raise ProfileError(f"dependency escapes package root: {raw}") from error
    return path


def pinned_signer(registration_bytes: bytes) -> str:
    """The signer of the one "inference-receipts" service in the pinned ERC-8004 registration file."""
    registration = parse_json(registration_bytes, "pinned registration file")
    services = registration.get("services") if isinstance(registration, dict) else None
    entries = [s for s in services if isinstance(s, dict) and s.get("name") == "inference-receipts"] if isinstance(services, list) else []
    if len(entries) != 1 or not is_checksummed(entries[0].get("signer")):
        raise ProfileError("the pinned registration file does not name exactly one inference-receipts signer")
    return entries[0]["signer"]


def load_envelope(supplied: dict[str, Any] | None = None) -> dict[str, Any]:
    """ERC step 1 for the profile: strictly parse the Verification Profile envelope against the bootstrap schema."""
    bootstrap = GENERIC_PROFILE_SCHEMA.read_bytes()
    generic_schema = parse_json(bootstrap, "bootstrap generic schema")
    try:
        profile = supplied if supplied is not None else parse_json(PROFILE_PATH.read_bytes(), "verification profile")
        validate_schema(profile, generic_schema, generic_schema)
        digest = canonical_digest(profile)
    except (ProfileError, OSError) as error:
        raise GateRejected(GATE["schema"], f"invalid Verification Profile envelope: {error}") from error
    identifiers = [dependency["id"] for dependency in profile_dependencies(profile)]
    if len(identifiers) != len(set(identifiers)):
        raise GateRejected(GATE["identity"], "duplicate profile dependency id")
    return {"profile": profile, "bootstrap": bootstrap, "digest": digest}


def resolve_dependencies(envelope: dict[str, Any], overrides: dict[str, bytes] | None = None,
                         missing: tuple[str, ...] = ()) -> dict[str, Any]:
    """ERC step 3 for the profile: resolve, read once, hash, and only then parse or use.

    Only dependencies marked requiredForRecomputation are resolved; material marked false is never
    read here, so it cannot influence recomputation.
    """
    profile = envelope["profile"]
    override_map = overrides or {}
    pinned: dict[str, bytes] = {}
    for dependency in profile_dependencies(profile):
        if not dependency["requiredForRecomputation"]:
            continue
        if dependency["id"] in missing:
            raise CannotRecompute(RECOMPUTE["dependency_unavailable"], f"required dependency unavailable: {dependency['id']}")
        data = override_map.get(dependency["id"])
        if data is None:
            try:
                data = safe_dependency_path(dependency["path"]).read_bytes()
            except (OSError, ProfileError) as error:
                raise CannotRecompute(RECOMPUTE["dependency_unavailable"], f"cannot resolve {dependency['path']}") from error
        if sha256(data) != dependency["sha256"]:
            raise CannotRecompute(RECOMPUTE["dependency_identity"], f"dependency failed its pin and was never parsed: {dependency['id']}")
        pinned[dependency["id"]] = data
    if any(identifier not in pinned for identifier in (MANIFEST_SCHEMA_ID, CONSTRAINTS_ID, SPEC_ID, RVR_SCHEMA_ID, REGISTRATION_ID)):
        raise GateRejected(GATE["schema"], "a normative dependency is not marked requiredForRecomputation")
    if pinned[MANIFEST_SCHEMA_ID] != envelope["bootstrap"]:
        raise GateRejected(GATE["identity"], "the generic-schema pin is not byte for byte the bootstrap schema")
    try:
        constraints = parse_json(pinned[CONSTRAINTS_ID], "pinned profile constraints")
        CONSTRAINTS_APPLIED[0] += 1
        validate_schema(profile, constraints, constraints)
        rvr_schema = parse_json(pinned[RVR_SCHEMA_ID], "pinned RVR schema")
        signer = pinned_signer(pinned[REGISTRATION_ID])
    except ProfileError as error:
        raise GateRejected(GATE["schema"], f"the pinned profile package is not valid: {error}") from error
    rvr_sha = sha256(pinned[RVR_SCHEMA_ID])
    if rvr_sha != profile["evidenceSetContract"]["schemaSha256"] or rvr_sha != profile["canonicalResultContract"]["schemaSha256"]:
        raise GateRejected(GATE["identity"], "a contract's schemaSha256 is not the pinned RVR schema")
    return {"profile": profile, "digest": envelope["digest"], "rvrSchema": rvr_schema, "signer": signer}


def load_profile(overrides: dict[str, bytes] | None = None, missing: tuple[str, ...] = ()) -> dict[str, Any]:
    return resolve_dependencies(load_envelope(), overrides, missing)


def make_bundle(claim: dict[str, Any], evidence: tuple[dict[str, Any], dict[str, bytes]], ctx: dict[str, Any]) -> dict[str, Any]:
    evidence_set, payloads = evidence
    canonical_result = evaluate(claim, evidence_set, payloads, ctx)
    receipt = {
        "claimDigest": canonical_digest(claim),
        "evidenceSetDigest": evidence_digest(evidence_set),
        "verificationProfileDigest": ctx["digest"],
        "outcome": canonical_result["outcome"],
        "reasonCode": canonical_result["reasonCode"],
        "resultDigest": canonical_digest(canonical_result),
    }
    return {"receipt": receipt, "claim": claim, "evidenceSet": evidence_set, "payloads": payloads, "canonicalResult": canonical_result}


def stored_without_payloads(bundle: dict[str, Any]) -> dict[str, Any]:
    """What a recomputer holds: the receipt, the original result, claim and descriptor, not the payloads."""
    return {key: value for key, value in bundle.items() if key != "payloads"}


def receipt_shape_problem(receipt: Any) -> str | None:
    """ERC step 1 for the receipt: exactly the six members, in the shapes the ERC fixes."""
    fields = {"claimDigest", "evidenceSetDigest", "verificationProfileDigest", "outcome", "reasonCode", "resultDigest"}
    if not isinstance(receipt, dict) or set(receipt) != fields:
        return "a receipt has exactly the six ERC-8404 members"
    for field in ("claimDigest", "evidenceSetDigest", "verificationProfileDigest", "resultDigest"):
        if not matches(r"[0-9a-f]{64}", receipt[field]):
            return f"{field} is not a lowercase SHA-256 digest"
    if receipt["outcome"] not in ("VERIFIED", "REFUTED", "UNVERIFIABLE") or not isinstance(receipt["reasonCode"], str):
        return "malformed outcome or reasonCode"
    return None


def validate_bundle(bundle: dict[str, Any], ctx: dict[str, Any]) -> None:
    """ERC step 4: the original receipt, the canonical result identity and the projections."""
    receipt, canonical_result, rvr_schema = bundle["receipt"], bundle["canonicalResult"], ctx["rvrSchema"]
    try:
        validate_schema(receipt, rvr_schema, rvr_schema)
        validate_schema(canonical_result, resolve_pointer(rvr_schema, "#/$defs/canonicalResult"), rvr_schema)
    except SchemaError as error:
        raise GateRejected(GATE["schema"], str(error)) from error
    if OUTCOME_OF[canonical_result["reasonCode"]] != canonical_result["outcome"]:
        raise GateRejected(GATE["schema"], "the canonical result's outcome and reasonCode contradict each other")
    validate_at(bundle["claim"], rvr_schema, "#/$defs/claim", GATE["schema"])
    validate_evidence(bundle["evidenceSet"], {}, rvr_schema)
    # The profile identity was compared before dependencies were resolved (recompute, ERC step 2).
    identities = {
        "claimDigest": canonical_digest(bundle["claim"]),
        "evidenceSetDigest": evidence_digest(bundle["evidenceSet"]),
        "resultDigest": canonical_digest(canonical_result),
    }
    if any(receipt[key] != value for key, value in identities.items()):
        raise GateRejected(GATE["identity"], "stored identity mismatch")
    if receipt["outcome"] != canonical_result["outcome"] or receipt["reasonCode"] != canonical_result["reasonCode"]:
        raise GateRejected(GATE["projection"], "receipt/result projection mismatch")


def recompute(stored: dict[str, Any], candidate_claim: dict[str, Any], candidate_evidence: dict[str, Any], candidate_payloads: dict[str, bytes],
              *, overrides: dict[str, bytes] | None = None, missing: tuple[str, ...] = (), hidden_inputs: dict[str, Any] | None = None) -> dict[str, Any]:
    """ERC-8404 recomputation, steps 1 to 10 in the ERC's order."""
    evaluations, constraints = EVALUATIONS[0], CONSTRAINTS_APPLIED[0]

    def cannot(reason_code: str) -> dict[str, Any]:
        return {"recomputationStatus": "CANNOT_RECOMPUTE", "reasonCode": reason_code,
                "evaluationPerformed": EVALUATIONS[0] != evaluations, "constraintsApplied": CONSTRAINTS_APPLIED[0] != constraints}

    problem = receipt_shape_problem(stored["receipt"])
    if problem:
        raise GateRejected(GATE["schema"], problem)
    envelope = load_envelope()
    if stored["receipt"]["verificationProfileDigest"] != envelope["digest"]:
        raise GateRejected(GATE["identity"], "the supplied Verification Profile is not the receipt's")
    try:
        ctx = resolve_dependencies(envelope, overrides, missing)
    except CannotRecompute as error:
        return cannot(error.reason_code)
    for member in evidence_members(candidate_evidence):
        if member.get("status") == "PRESENT" and member["id"] not in candidate_payloads:
            return cannot(RECOMPUTE["evidence_unavailable"])
    validate_bundle(stored, ctx)
    if hidden_inputs:
        raise GateRejected(GATE["closure"], "outcome-relevant input outside the evidence closure")
    candidate_result = evaluate(candidate_claim, candidate_evidence, candidate_payloads, ctx)
    same = (
        canonical_digest(candidate_claim) == stored["receipt"]["claimDigest"]
        and evidence_digest(candidate_evidence) == stored["receipt"]["evidenceSetDigest"]
        and canonical_digest(candidate_result) == stored["receipt"]["resultDigest"]
    )
    return {
        "recomputationStatus": "REPRODUCED" if same else "DIVERGED",
        "reasonCode": RECOMPUTE["identical"] if same else RECOMPUTE["diverged"],
        "evaluationPerformed": EVALUATIONS[0] != evaluations,
        "verificationOutcome": candidate_result["outcome"],
        "verificationReasonCode": candidate_result["reasonCode"],
        "canonicalResult": candidate_result,
    }


def read_vector_set(profile: dict[str, Any]) -> dict[str, bytes]:
    """Read every conformance file once, check its pin and the set digest, and keep exactly those bytes."""
    members = profile["conformanceVectorSet"]["members"]
    files: dict[str, bytes] = {}
    for member in members:
        data = safe_dependency_path(member["path"]).read_bytes()
        if sha256(data) != member["sha256"]:
            raise ProfileError(f"conformance vector drift: {member['id']}")
        files[member["path"]] = data
    if sha256(dependency_rows(members)) != profile["conformanceVectorSet"]["digest"]:
        raise ProfileError("conformance vector set digest drift")
    return files


def source_bytes(files: dict[str, bytes], source: dict[str, str]) -> bytes:
    """A byte range of a vendored file, held to its committed length and digest."""
    start = int(source["offset"])
    data = files[source["path"]][start:start + int(source["byteLength"])]
    if str(len(data)) != source["byteLength"] or sha256(data) != source["sha256"]:
        raise ProfileError(f"source range drift: {source['path']}")
    return data


def audit_sources(files: dict[str, bytes], vectors: dict[str, Any]) -> dict[str, str]:
    """Every vendored upstream file is the exact bytes vectors.json names, Git blobs included."""
    checked = {}
    for name, source in vectors["sources"].items():
        data = files[source["path"]]
        if str(len(data)) != source["byteLength"] or sha256(data) != source["sha256"]:
            raise ProfileError(f"upstream {name} identity drift")
        if "gitBlob" in source and git_blob_oid(data) != source["gitBlob"]:
            raise ProfileError(f"upstream {name} is not Git blob {source['gitBlob']}")
        checked[name] = source["sha256"]
    return checked


def audit_erc_vectors(erc: dict[str, Any]) -> dict[str, int]:
    """The ERC-8510 vectors at the pinned commit, through this adapter's checks: same verdicts, same reasons."""
    if to_hex(keccak256(b"")) != "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470":
        raise ProfileError("keccak256 of the empty string")
    for size, expected in ((135, "0x34367dc248bbd832f4e3e69dfaac2f92638bd0bbd18f2912ba4ef454919cf446"),
                           (136, "0xa6c4d403279fe3e0af03729caada8374b5ca54d8065329a3ebcaeb4b60aa386e"),
                           (137, "0xd869f639c7046b4929fc92a4d988a8b22c55fbadb802c0c66ebcd484f1915f39")):
        if to_hex(keccak256(b"a" * size)) != expected:
            raise ProfileError(f"keccak256 across the block edge at {size} bytes")
    receipts = erc["receipts"]
    for i, receipt in enumerate(receipts):
        if receipt_problem(receipt) is not None or canonical(receipt) != erc["canonical"][i] or receipt_hash(receipt) != erc["hashes"][i]:
            raise ProfileError(f"ERC receipt {i}")
    for case in erc["edges"]:
        if receipt_problem(case["receipt"]) is not None or canonical(case["receipt"]) != case["canonical"] or receipt_hash(case["receipt"]) != case["hash"]:
            raise ProfileError(f"ERC edge {case['name']}")
    for case in erc["textForms"]:
        receipt = erc_json(case["line"])
        if receipt_problem(receipt) is not None or receipt_hash(receipt) != case["hash"]:
            raise ProfileError(f"ERC text form {case['name']}")
    for case in erc["invalid"]:
        if receipt_problem(case["receipt"]) != case["reason"]:
            raise ProfileError(f"ERC invalid receipt {case['name']}: {receipt_problem(case['receipt'])}")
    for case in erc["invalidLines"]:
        try:
            erc_json(case["line"])
        except ProfileError:
            continue
        raise ProfileError(f"ERC invalid line {case['name']} was read")
    hashes = [receipt_hash(receipt) for receipt in receipts]
    if list_problem(erc["dayList"]) is not None or day_root(hashes) != erc["dayList"]["root"]:
        raise ProfileError("ERC day list")
    for i, expected in enumerate(erc["proofs"]):
        if merkle_proof(hashes, i) != expected:
            raise ProfileError(f"ERC proof {i}")
    for case in erc["trees"]:
        if day_root(hashes[:case["count"]]) != case["root"]:
            raise ProfileError(f"ERC tree of {case['count']}")
    listing = erc["dayList"]
    record = {"kind": "receipts", "date": listing["day"], "signer": listing["signer"], "count": listing["count"], "root": listing["root"]}
    if record != erc["record"] or record_problem(record) is not None:
        raise ProfileError("ERC record")
    pair = erc["equalAt"]
    if [receipt_hash(r) for r in pair["receipts"]] != pair["hashes"] or day_root(pair["hashes"]) != pair["root"]:
        raise ProfileError("ERC equal-time pair")
    if receipts_problem(listing["day"], listing["signer"], pair["receipts"]) is not None:
        raise ProfileError("ERC equal-time pair order")
    if receipts_problem(listing["day"], listing["signer"], [receipts[0], erc["repeatedPayment"]["receipt"]]) != "receipt 1 repeats a payment already listed":
        raise ProfileError("ERC repeated payment")
    public = erc["public"]
    if list_problem(public["dayList"]) is not None or erc_json(public["inscription"]["data"]) != public["record"]:
        raise ProfileError("ERC public day")
    chain = erc["findRecord"]
    stamps = {quantity(log["blockNumber"]): chain["closedAt"] + (quantity(log["blockNumber"]) - chain["firstClosedBlock"]) * chain["secondsPerBlock"]
              for log in chain["logs"]}
    found = select_record(chain["logs"], stamps, public["dayList"], day_close(public["dayList"]["day"]))
    position = None if found["log"] is None else {
        "blockNumber": quantity(found["log"]["blockNumber"]), "logIndex": quantity(found["log"]["logIndex"]),
        "transactionHash": found["log"]["transactionHash"]}
    if day_close(public["dayList"]["day"]) != chain["closedAt"] or position != chain["expected"] or found["record"] != public["record"]:
        raise ProfileError("ERC findRecord chain")
    return {"receipts": len(receipts), "edges": len(erc["edges"]), "textForms": len(erc["textForms"]),
            "invalidReceipts": len(erc["invalid"]), "invalidLines": len(erc["invalidLines"]), "proofs": len(erc["proofs"]),
            "trees": len(erc["trees"]), "findRecordLogs": len(chain["logs"])}


def audit_reader_rules(erc: dict[str, Any]) -> int:
    """The negative cases of the reader's own test file (test.mjs at the pinned commit), on this port."""
    receipts, listing, signer = erc["receipts"], erc["dayList"], erc["signer"]
    first, public = receipts[0], erc["public"]
    upper = listing["root"].upper().replace("0X", "0x")
    checks: list[tuple[str, Any, str]] = [
        ("list", {**listing, "count": 4}, "^count 4"),
        ("list", {**listing, "root": erc["hashes"][0]}, "^root "),
        ("list", {**listing, "day": "2026-11-20"}, "is of 2026-11-21"),
        ("list", {**listing, "day": "garbage"}, "^day must be"),
        ("list", {**listing, "signer": signer.lower()}, "^signer must be"),
        ("list", {**listing, "unreadable": "0"}, "whole numbers"),
        ("list", {**listing, "root": upper}, "^root must be lowercase hex"),
        ("list", {**listing, "extra": 1}, "unknown members: extra"),
        ("list", {"day": "2026-11-21", "signer": signer, "count": 0, "root": None}, "missing members: unreadable, records, receipts"),
        ("list", {**listing, "records": {**listing["records"], "network": "eip155:01"}}, "records.network"),
        ("list", {**listing, "records": {**listing["records"], "publishers": []}}, "records.publishers"),
        ("list", {**listing, "receipts": [receipts[1], receipts[0], *receipts[2:]]}, "out of day-list order"),
        ("list", {key: value for key, value in public["dayList"].items() if key != "records"}, "missing members: records"),
        ("list", {"day": "2026-11-22", "signer": signer, "count": 0, "root": None, "unreadable": 0, "records": listing["records"], "receipts": []}, None),
        ("receipts", [receipts[0], receipts[1], receipts[1]], "repeats receipt 1"),
        ("record", {**public["record"], "root": public["record"]["root"].upper().replace("0X", "0x")}, "^not well-formed: root must be lowercase hex"),
        ("record", {**public["record"], "root": public["record"]["root"].replace("0x", "0X")}, "root must be lowercase hex"),
        ("record", {**public["record"], "kind": "receipt"}, "kind must be receipts"),
        ("record", {**public["record"], "date": "2026-11-31"}, "date must be"),
        ("record", {**public["record"], "count": 1.5}, "count must be"),
        ("record", {**public["record"], "signer": public["record"]["signer"].lower()}, "signer must be"),
        ("record", {**public["record"], "extra": "allowed"}, None),
    ]
    for weird in (None, 7, "x", [], [first], {**first, "signature": None}, {**first, "signature": 5}, {**first, "signature": "0x1"},
                  {**first, "at": "2026-13-21T01:00:00.000Z"}, {**first, "at": "2026-11-21T25:00:00.000Z"}, {**first, "judged": []},
                  {**first, "judged": "x"}, {**first, "asset": 1}, {**first, "nonce": None}):
        checks.append(("receipt", weird, "."))
    for kind, value, pattern in checks:
        if kind == "list":
            problem = list_problem(value)
        elif kind == "receipts":
            problem = receipts_problem(listing["day"], signer, value)
        elif kind == "record":
            problem = record_problem(value)
        else:
            problem = receipt_problem(value)
        if (problem is None) != (pattern is None) or (pattern is not None and re.search(pattern, problem) is None):
            raise ProfileError(f"reader rule {kind}: {problem!r} does not match {pattern!r}")
    digest = signed_digest(erc["hashes"][0])
    signature = first["signature"]
    high = next(case["receipt"]["signature"] for case in erc["invalid"] if case["name"] == "high s")
    if recover(digest, high) != signer:
        raise ProfileError("the higher s does not recover the signer")
    for bad in (signature[:-2] + "00", signature[:-2] + "01", "0x" + "0" * 64 + signature[66:], "0x" + format(_N, "x") + signature[66:],
                signature[:66] + "0" * 64 + signature[-2:], signature[:-2], "not hex"):
        if recover(digest, bad) is not None:
            raise ProfileError(f"a malformed signature recovered a key: {bad[:20]}")
    return len(checks) + 8


def audit_live_against_erc(listing_bytes: bytes, capture_bytes: bytes, registration_signer: str, erc: dict[str, Any]) -> None:
    """What was read live today equals the ERC's public vector of the same day."""
    public = erc["public"]
    if erc_object(listing_bytes) != public["dayList"]:
        raise ProfileError("the live 19 November list differs from the ERC's public vector")
    logs = [call for call in json.loads(capture_bytes)["calls"] if call["method"] == "eth_getLogs"][0]["result"]
    inscription = public["inscription"]
    log = next((item for item in logs if quantity(item["blockNumber"]) == inscription["block"] and quantity(item["logIndex"]) == inscription["logIndex"]), None)
    if log is None or log["transactionHash"] != inscription["transaction"] or log["topics"][1] != topic_of(inscription["by"]):
        raise ProfileError("the captured record log is not the ERC's public inscription")
    if decode_inscribed(log["data"]) != (inscription["kind"], inscription["data"]) or log["address"] != inscription["contract"].lower():
        raise ProfileError("the captured record data is not the ERC's public inscription")
    if registration_signer != public["dayList"]["signer"]:
        raise ProfileError("the pinned registration signer is not the signer of the ERC's public day")


def capture_edit(capture_bytes: bytes, edit: Any) -> bytes:
    capture = json.loads(capture_bytes)
    edit(capture, {call["method"]: call for call in capture["calls"]})
    return canonical_bytes(capture)


def logs_of(calls: dict[str, Any]) -> list[dict[str, Any]]:
    return calls["eth_getLogs"]["result"]


def header_of(capture: dict[str, Any], number: int) -> dict[str, Any]:
    return next(call["result"] for call in capture["calls"] if call["method"] == "eth_getBlockByNumber" and quantity(call["params"][0]) == number)


def with_member(text: str, key: str, value: Any) -> str:
    record = json.loads(text)
    record[key] = value
    return json.dumps(record, separators=(",", ":"))


def synthetic_log(capture: dict[str, Any], base: dict[str, Any], block: int, log_index: int, transaction: str, data: str) -> dict[str, Any]:
    header = header_of(capture, block)
    log = dict(base, blockNumber=header["number"], blockHash=header["hash"], logIndex=hex(log_index),
               transactionHash=transaction, data=data)
    log["blockTimestamp"] = header["timestamp"]
    return log


def move_before_close(document: dict[str, Any], calls: dict[str, Any], log: dict[str, Any]) -> None:
    header = header_of(document, quantity(calls["eth_getLogs"]["params"][0]["fromBlock"]))
    log.update(blockNumber=header["number"], blockHash=header["hash"], blockTimestamp=header["timestamp"])


def semantic_evidence(case_id: str, base: dict[str, bytes], files: dict[str, bytes], vectors: dict[str, Any]) -> tuple[bytes, bytes, bytes]:
    """The capture, list and receipt bytes of one semantic case: the base evidence with one thing changed."""
    controls = vectors["controls"]
    capture, listing, receipt = base["capture"], base["list"], base["receipt"]
    record_block, record_index = int(vectors["base"]["recordBlock"]), int(vectors["base"]["recordLogIndex"])

    def record_log(calls: dict[str, Any]) -> dict[str, Any]:
        return next(log for log in logs_of(calls) if (quantity(log["blockNumber"]), quantity(log["logIndex"])) == (record_block, record_index))

    def record_text(calls: dict[str, Any]) -> str:
        return decode_inscribed(record_log(calls)["data"])[1]

    def add_record(block: int, log_index: int, root: str | None) -> Any:
        def edit(document: dict[str, Any], calls: dict[str, Any]) -> None:
            text = record_text(calls) if root is None else with_member(record_text(calls), "root", root)
            logs_of(calls).append(synthetic_log(document, record_log(calls), block, log_index, controls["syntheticTransaction"],
                                                encode_inscribed("receipts", text)))
        return edit

    if case_id == "receipt-tampered":
        receipt = receipt.replace(controls["tamperedReceipt"]["find"].encode(), controls["tamperedReceipt"]["replace"].encode(), 1)
    elif case_id == "receipt-wrong-signer":
        receipt = controls["wrongSignerReceipt"].encode("utf-8")
    elif case_id == "receipt-not-in-list":
        receipt = source_bytes(files, controls["nonMemberReceipt"])
    elif case_id == "list-root-tampered":
        listing = listing.replace(controls["tamperedListRoot"]["find"].encode(), controls["tamperedListRoot"]["replace"].encode(), 1)
    elif case_id == "list-other-signer":
        other = erc_json(controls["wrongSignerReceipt"])
        document = json.loads(listing)
        document.update(signer=other["signer"], root=receipt_hash(other), receipts=[other])
        listing = json.dumps(document, separators=(",", ":")).encode("utf-8")
    elif case_id == "record-removed":
        capture = capture_edit(capture, lambda d, calls: logs_of(calls).remove(record_log(calls)))
    elif case_id == "record-from-non-publisher":
        capture = capture_edit(capture, lambda d, calls: record_log(calls).update(topics=[INSCRIBED, topic_of(controls["nonPublisher"])]))
    elif case_id == "record-before-close":
        capture = capture_edit(capture, lambda d, calls: move_before_close(d, calls, record_log(calls)))
    elif case_id == "records-excluded-earliest-reason":
        def both(document: dict[str, Any], calls: dict[str, Any]) -> None:
            log = record_log(calls)
            logs_of(calls).append(dict(log, topics=[INSCRIBED, topic_of(controls["nonPublisher"])]))
            move_before_close(document, calls, log)
        capture = capture_edit(capture, both)
    elif case_id == "records-excluded-earliest-sender":
        def sender_first(document: dict[str, Any], calls: dict[str, Any]) -> None:
            log = record_log(calls)
            move_before_close(document, calls, log)
            logs_of(calls).append(dict(log, logIndex="0x1"))
            log.update(topics=[INSCRIBED, topic_of(controls["nonPublisher"])])
        capture = capture_edit(capture, sender_first)
    elif case_id == "record-other-log-index":
        capture = capture_edit(capture, lambda d, calls: record_log(calls).update(logIndex="0x1"))
    elif case_id == "record-with-byte-order-mark":
        capture = capture_edit(capture, lambda d, calls: record_log(calls).update(
            data=encode_inscribed("receipts", "\ufeff" + record_text(calls))))
    elif case_id == "record-root-changed":
        capture = capture_edit(capture, lambda d, calls: record_log(calls).update(
            data=encode_inscribed("receipts", with_member(record_text(calls), "root", controls["otherRoot"]))))
    elif case_id == "record-count-changed":
        capture = capture_edit(capture, lambda d, calls: record_log(calls).update(
            data=encode_inscribed("receipts", with_member(record_text(calls), "count", 2))))
    elif case_id == "earlier-record-other-root":
        capture = capture_edit(capture, add_record(int(controls["earlierBlock"]), 1, controls["otherRoot"]))
    elif case_id == "earlier-record-same-root":
        capture = capture_edit(capture, add_record(int(controls["earlierBlock"]), 1, None))
    elif case_id == "earlier-records-not-counted":
        def earlier(document: dict[str, Any], calls: dict[str, Any]) -> None:
            text, block = record_text(calls), int(controls["earlierBlock"])
            variants = [
                ("receipt", text),
                ("receipts", with_member(text, "date", "2026-11-20")),
                ("receipts", with_member(text, "signer", controls["wrongSignerAddress"])),
                ("receipts", with_member(text, "root", controls["otherRoot"].upper().replace("0X", "0x"))),
            ]
            for index, (kind, data) in enumerate(variants, start=1):
                logs_of(calls).append(synthetic_log(document, record_log(calls), block, index, controls["syntheticTransaction"],
                                                    encode_inscribed(kind, with_member(data, "root", controls["otherRoot"]) if index < 4 else data)))
        capture = capture_edit(capture, earlier)
    elif case_id == "later-record-other-root":
        capture = capture_edit(capture, add_record(record_block, record_index + 1, controls["otherRoot"]))
    elif case_id == "receipt-text-form":
        parsed = erc_json(receipt.decode("utf-8"))
        receipt = json.dumps(dict(reversed(list(parsed.items()))), indent=2).encode("utf-8")
    elif case_id == "list-erc-vector-form":
        erc = parse_json(files[vectors["sources"]["ercVectors"]["path"]], "ERC vectors")
        listing = json.dumps(erc["public"]["dayList"], separators=(",", ":")).encode("utf-8")
    else:
        raise ProfileError(f"unknown semantic case {case_id}")
    return capture, listing, receipt


def gate_evidence(case_id: str, base: dict[str, bytes], vectors: dict[str, Any]) -> tuple[dict[str, Any], tuple[dict[str, Any], dict[str, bytes]]]:
    """The claim and evidence of one gate case."""
    controls = vectors["controls"]
    capture, listing, receipt = base["capture"], base["list"], base["receipt"]
    claim = claim_for(vectors)

    def query(calls: dict[str, Any]) -> dict[str, Any]:
        return calls["eth_getLogs"]["params"][0]

    def header_call(document: dict[str, Any], number: int) -> dict[str, Any]:
        return next(call for call in document["calls"] if call["method"] == "eth_getBlockByNumber" and quantity(call["params"][0]) == number)

    record_block = int(vectors["base"]["recordBlock"])
    if case_id == "capture-not-canonical":
        capture = capture + b"\n"
    elif case_id == "capture-not-json":
        capture = b"{not json"
    elif case_id == "capture-unknown-method":
        capture = capture_edit(capture, lambda d, calls: d["calls"].append({"method": "eth_call", "params": [], "result": "0x"}))
    elif case_id == "capture-other-chain":
        capture = capture_edit(capture, lambda d, calls: calls["eth_chainId"].update(result=controls["otherChainId"]))
    elif case_id == "capture-filtered-by-publisher":
        capture = capture_edit(capture, lambda d, calls: query(calls).update(topics=[INSCRIBED, topic_of(controls["publisher"])]))
    elif case_id == "capture-ends-before-record":
        def short(document: dict[str, Any], calls: dict[str, Any]) -> None:
            query(calls)["toBlock"] = hex(record_block - 1)
            calls["eth_getLogs"]["result"] = [log for log in logs_of(calls) if quantity(log["blockNumber"]) < record_block]
        capture = capture_edit(capture, short)
    elif case_id == "capture-starts-after-close":
        capture = capture_edit(capture, lambda d, calls: query(calls).update(fromBlock=hex(int(controls["firstClosedBlock"]))))
    elif case_id == "capture-header-retimed":
        def retimed(document: dict[str, Any], calls: dict[str, Any]) -> None:
            header_call(document, record_block)["result"]["timestamp"] = controls["retimedTimestamp"]
            for log in logs_of(calls):
                if quantity(log["blockNumber"]) == record_block:
                    log["blockTimestamp"] = controls["retimedTimestamp"]
        capture = capture_edit(capture, retimed)
    elif case_id == "capture-timestamps-decrease":
        def decrease(document: dict[str, Any], calls: dict[str, Any]) -> None:
            start = quantity(query(calls)["fromBlock"])
            header = header_call(document, start + 1)["result"]
            header["timestamp"] = hex(quantity(header_call(document, start)["result"]["timestamp"]) - 1)
            header["hash"] = header_hash(header)
        capture = capture_edit(capture, decrease)
    elif case_id == "capture-header-repeated":
        capture = capture_edit(capture, lambda d, calls: d["calls"].append(copy.deepcopy(header_call(d, record_block))))
    elif case_id == "capture-block-full-transactions":
        def full(document: dict[str, Any], calls: dict[str, Any]) -> None:
            header_call(document, record_block)["params"][1] = True
        capture = capture_edit(capture, full)
    elif case_id == "capture-second-log-query":
        capture = capture_edit(capture, lambda d, calls: d["calls"].append({"method": "eth_getLogs", "params": [dict(query(calls))], "result": []}))
    elif case_id == "capture-quantity-not-canonical":
        capture = capture_edit(capture, lambda d, calls: calls["eth_blockNumber"].update(result="0x0" + calls["eth_blockNumber"]["result"][2:]))
    elif case_id == "capture-head-below-range":
        capture = capture_edit(capture, lambda d, calls: calls["eth_blockNumber"].update(result=hex(record_block - 1)))
    elif case_id == "capture-log-other-event":
        capture = capture_edit(capture, lambda d, calls: logs_of(calls)[-1].update(topics=[controls["otherEventTopic"], logs_of(calls)[-1]["topics"][1]]))
    elif case_id == "capture-log-sender-not-address":
        capture = capture_edit(capture, lambda d, calls: logs_of(calls)[-1].update(topics=[INSCRIBED, controls["notAnAddressTopic"]]))
    elif case_id == "capture-log-other-timestamp":
        capture = capture_edit(capture, lambda d, calls: logs_of(calls)[-1].update(blockTimestamp=controls["otherTimestamp"]))
    elif case_id == "capture-log-before-range":
        def before_range(document: dict[str, Any], calls: dict[str, Any]) -> None:
            start = quantity(query(calls)["fromBlock"])
            header = header_call(document, start)["result"]
            logs_of(calls)[0].update(blockNumber=header["number"], blockHash=header["hash"], blockTimestamp=header["timestamp"])
            query(calls)["fromBlock"] = hex(start + 1)
        capture = capture_edit(capture, before_range)
    elif case_id == "capture-log-without-header":
        def without_header(document: dict[str, Any], calls: dict[str, Any]) -> None:
            document["calls"].remove(header_call(document, quantity(logs_of(calls)[0]["blockNumber"])))
        capture = capture_edit(capture, without_header)
    elif case_id == "capture-start-header-missing":
        capture = capture_edit(capture, lambda d, calls: query(calls).update(fromBlock=hex(quantity(query(calls)["fromBlock"]) - 1)))
    elif case_id == "capture-log-other-block-hash":
        capture = capture_edit(capture, lambda d, calls: logs_of(calls)[-1].update(blockHash=controls["otherBlockHash"]))
    elif case_id == "capture-log-other-contract":
        capture = capture_edit(capture, lambda d, calls: logs_of(calls)[-1].update(address=controls["otherContract"]))
    elif case_id == "capture-log-repeated":
        capture = capture_edit(capture, lambda d, calls: logs_of(calls).append(dict(logs_of(calls)[-1])))
    elif case_id == "capture-log-removed":
        capture = capture_edit(capture, lambda d, calls: logs_of(calls)[-1].update(removed=True))
    elif case_id == "list-names-other-chain":
        listing = listing.replace(b'"network":"eip155:274663"', controls["otherRecordsNetwork"].encode(), 1)
    elif case_id == "list-names-other-contract":
        listing = listing.replace(controls["contract"].encode(), controls["otherContractChecksummed"].encode(), 1)
    elif case_id == "claim-other-network":
        claim["recordNetwork"] = "eip155:4663"
    elif case_id == "capture-range-empty":
        def empty(document: dict[str, Any], calls: dict[str, Any]) -> None:
            query(calls)["toBlock"] = hex(quantity(query(calls)["fromBlock"]) - 1)
            calls["eth_getLogs"]["result"] = []
        capture = capture_edit(capture, empty)
        claim["recordBlock"] = str(int(controls["firstClosedBlock"]) - 2)
    elif case_id not in ("capture-unavailable", "member-order", "media-type"):
        raise ProfileError(f"unknown gate case {case_id}")
    evidence_set, payloads = evidence_for(capture, listing, receipt)
    if case_id == "capture-unavailable":
        evidence_set["members"][0] = {"id": CAPTURE_MEMBER, "status": "UNAVAILABLE", "reasonCode": "no RPC answered for eip155:274663"}
        del payloads[CAPTURE_MEMBER]
    elif case_id == "member-order":
        evidence_set["members"].reverse()
    elif case_id == "media-type":
        evidence_set["members"][1]["mediaType"] = "text/plain"
    return claim, (evidence_set, payloads)


def claim_for(vectors: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema": CLAIM_SCHEMA,
        "proposition": PROPOSITION,
        "receiptMember": RECEIPT_MEMBER,
        "listMember": LIST_MEMBER,
        "captureMember": CAPTURE_MEMBER,
        "recordNetwork": RECORD_NETWORK,
        "recordBlock": vectors["base"]["recordBlock"],
        "recordLogIndex": vectors["base"]["recordLogIndex"],
    }


def expect_rejection(action: Any, reason_code: str) -> dict[str, Any]:
    evaluations, constraints = EVALUATIONS[0], CONSTRAINTS_APPLIED[0]
    try:
        action()
    except GateRejected as error:
        if error.reason_code != reason_code:
            raise ProfileError(f"expected {reason_code}, received {error.reason_code}: {error}") from error
        return {"gateStatus": "REJECTED", "reasonCode": error.reason_code,
                "evaluationPerformed": EVALUATIONS[0] != evaluations, "constraintsApplied": CONSTRAINTS_APPLIED[0] != constraints}
    raise ProfileError(f"negative control did not reject with {reason_code}")


def expect_cannot(action: Any, reason_code: str) -> dict[str, Any]:
    evaluations, constraints = EVALUATIONS[0], CONSTRAINTS_APPLIED[0]
    try:
        action()
    except CannotRecompute as error:
        if error.reason_code != reason_code:
            raise ProfileError(f"expected {reason_code}, received {error.reason_code}: {error}") from error
        return {"recomputationStatus": "CANNOT_RECOMPUTE", "reasonCode": error.reason_code,
                "evaluationPerformed": EVALUATIONS[0] != evaluations, "constraintsApplied": CONSTRAINTS_APPLIED[0] != constraints}
    raise ProfileError(f"control did not return CANNOT_RECOMPUTE with {reason_code}")


def audit_manifest() -> tuple[str, int]:
    manifest = load_json(MANIFEST_PATH)
    expected_members = [{"path": path, "sha256": sha256(safe_dependency_path(path).read_bytes())} for path in PACKAGE_MEMBERS]
    if manifest.get("members") != expected_members or manifest.get("memberCount") != len(expected_members):
        raise ProfileError("profile package manifest member drift")
    digest = sha256(dependency_rows(expected_members))
    if manifest.get("packageDigest") != digest:
        raise ProfileError("profile package digest drift")
    return digest, len(expected_members)


def named(case_id: str, action: Any) -> Any:
    """Run one conformance case; any failure names the case, so a mutation is traced to the case that caught it."""
    try:
        return action()
    except Exception as error:  # a crash is a failure of this case too
        raise ProfileError(f"case {case_id}: {type(error).__name__}: {error}") from error


def case_view(outcome: dict[str, Any]) -> dict[str, Any]:
    view = {key: value for key, value in outcome.items() if key != "canonicalResult"}
    if "canonicalResult" in outcome:
        view["evaluation"] = outcome["canonicalResult"]["evaluation"]
    return view


def run_gate() -> dict[str, Any]:
    ctx = load_profile()
    package_digest, member_count = audit_manifest()
    files = read_vector_set(ctx["profile"])
    vectors = parse_json(files[f"{PACKAGE_DIR}/vectors.json"], "vectors.json")
    expected = parse_json(files[f"{PACKAGE_DIR}/expected.json"], "expected.json")
    controls = vectors["controls"]
    sources = audit_sources(files, vectors)
    erc = parse_json(files[vectors["sources"]["ercVectors"]["path"]], "ERC-8510 vectors")
    erc_counts = audit_erc_vectors(erc)
    erc_counts["readerRules"] = audit_reader_rules(erc)
    base = {
        "capture": files[vectors["base"]["capture"]],
        "list": files[vectors["base"]["list"]],
        "receipt": source_bytes(files, vectors["base"]["receipt"]),
    }
    audit_live_against_erc(base["list"], base["capture"], ctx["signer"], erc)

    claim = claim_for(vectors)
    evidence = evidence_for(base["capture"], base["list"], base["receipt"])
    original = make_bundle(claim, evidence, ctx)
    stored = stored_without_payloads(original)
    evidence_set, payloads = evidence
    cases: dict[str, Any] = {}

    def run(action: Any) -> dict[str, Any]:
        evaluations, constraints = EVALUATIONS[0], CONSTRAINTS_APPLIED[0]
        outcome = action()
        outcome.setdefault("evaluationPerformed", EVALUATIONS[0] != evaluations)
        outcome.setdefault("constraintsApplied", CONSTRAINTS_APPLIED[0] != constraints)
        return outcome

    reproduced = named("REPRODUCED", lambda: recompute(stored, claim, evidence_set, payloads))
    cases["REPRODUCED"] = case_view(reproduced)

    semantic: dict[str, Any] = {}
    for case in vectors["semanticCases"]:
        case_id = case["id"]

        def semantic_case(case_id: str = case_id) -> dict[str, Any]:
            mutated = evidence_for(*semantic_evidence(case_id, base, files, vectors))
            bundle = make_bundle(claim, mutated, ctx)
            outcome = case_view(recompute(stored, claim, *mutated))
            outcome["resultDigestUnchanged"] = bundle["receipt"]["resultDigest"] == original["receipt"]["resultDigest"]
            own = recompute(stored_without_payloads(bundle), claim, *mutated)
            outcome["ownReceiptStatus"] = own["recomputationStatus"]
            return outcome

        outcome = named(case_id, semantic_case)
        if (outcome["verificationOutcome"], outcome["verificationReasonCode"]) != (case["expectedOutcome"], case["expectedReasonCode"]):
            raise ProfileError(f"case {case_id}: {outcome['verificationOutcome']}/{outcome['verificationReasonCode']}")
        semantic[case_id] = outcome

    gates: dict[str, str] = {}
    for case in vectors["gateCases"]:
        case_id = case["id"]
        gate_claim, gate_set = named(case_id, lambda case_id=case_id: gate_evidence(case_id, base, vectors))
        gates[case_id] = named(case_id, lambda: expect_rejection(lambda: evaluate(gate_claim, *gate_set, ctx), case["expectedGate"]))["reasonCode"]

    without = {key: value for key, value in payloads.items() if key != CAPTURE_MEMBER}
    cases["NO_RPC_ANSWER_CANNOT_RECOMPUTE"] = named("NO_RPC_ANSWER_CANNOT_RECOMPUTE", lambda: run(lambda: recompute(stored, claim, evidence_set, without)))
    no_list = {key: value for key, value in payloads.items() if key != LIST_MEMBER}
    cases["DAY_LIST_UNAVAILABLE_CANNOT_RECOMPUTE"] = named("DAY_LIST_UNAVAILABLE_CANNOT_RECOMPUTE", lambda: run(lambda: recompute(stored, claim, evidence_set, no_list)))
    contradicted = copy.deepcopy(stored)
    contradicted["receipt"]["outcome"] = controls["projectionReplacement"]
    cases["CANNOT_RECOMPUTE_PRECEDES_GATES"] = named("CANNOT_RECOMPUTE_PRECEDES_GATES", lambda: run(lambda: recompute(contradicted, claim, evidence_set, without)))
    _, unavailable = gate_evidence("capture-unavailable", base, vectors)
    cases["UNAVAILABLE_CAPTURE_REJECTED"] = named("UNAVAILABLE_CAPTURE_REJECTED", lambda: expect_rejection(
        lambda: recompute(stored, claim, *unavailable), GATE["schema"]))
    cases["PINNED_SIGNER_UNAVAILABLE"] = named("PINNED_SIGNER_UNAVAILABLE", lambda: run(lambda: recompute(
        stored, claim, evidence_set, payloads, missing=(REGISTRATION_ID,))))
    cases["PINNED_SIGNER_SUBSTITUTED"] = named("PINNED_SIGNER_SUBSTITUTED", lambda: run(lambda: recompute(
        stored, claim, evidence_set, payloads, overrides={REGISTRATION_ID: controls["substitutedRegistration"].encode("utf-8")})))
    cases["NORMATIVE_DEPENDENCY_CANNOT_RECOMPUTE"] = named("NORMATIVE_DEPENDENCY_CANNOT_RECOMPUTE", lambda: run(lambda: recompute(
        stored, claim, evidence_set, payloads, missing=(SPEC_ID,))))
    cases["REQUIRED_DEPENDENCY_IDENTITY_MISMATCH"] = named("REQUIRED_DEPENDENCY_IDENTITY_MISMATCH", lambda: run(lambda: recompute(
        stored, claim, evidence_set, payloads, overrides={SPEC_ID: controls["tamperedSpecificationBytes"].encode("utf-8")})))
    cases["TAMPERED_PROFILE_CONSTRAINTS_PIN"] = named("TAMPERED_PROFILE_CONSTRAINTS_PIN", lambda: run(lambda: recompute(
        stored, claim, evidence_set, payloads, overrides={CONSTRAINTS_ID: controls["permissiveConstraints"].encode("utf-8")})))
    foreign = copy.deepcopy(stored)
    foreign["receipt"]["verificationProfileDigest"] = "ab" * 32
    cases["FOREIGN_PROFILE_REJECTED"] = named("FOREIGN_PROFILE_REJECTED", lambda: expect_rejection(
        lambda: recompute(foreign, claim, evidence_set, payloads), GATE["identity"]))

    longer = copy.deepcopy(evidence_set)
    longer["members"][2]["byteLength"] = str(len(base["receipt"]) + 1)
    cases["PAYLOAD_LENGTH_MISMATCH"] = named("PAYLOAD_LENGTH_MISMATCH", lambda: expect_rejection(
        lambda: recompute(stored, claim, longer, payloads), GATE["identity"]))
    same_length = dict(payloads)
    same_length[RECEIPT_MEMBER] = base["receipt"][:-1] + bytes([base["receipt"][-1] ^ 1])
    cases["PAYLOAD_DIGEST_MISMATCH"] = named("PAYLOAD_DIGEST_MISMATCH", lambda: expect_rejection(
        lambda: recompute(stored, claim, evidence_set, same_length), GATE["identity"]))

    non_required = [m for m in ctx["profile"]["conformanceVectorSet"]["members"] if not m["requiredForRecomputation"]]

    def non_required_control() -> dict[str, Any]:
        withheld = recompute(stored, claim, evidence_set, payloads, missing=tuple(m["id"] for m in non_required))
        swapped = recompute(stored, claim, evidence_set, payloads, overrides={m["id"]: b"substituted conformance material" for m in non_required})
        return {"withheldStatus": withheld["recomputationStatus"], "substitutedStatus": swapped["recomputationStatus"],
                "resultUnchanged": canonical_digest(withheld["canonicalResult"]) == canonical_digest(swapped["canonicalResult"]) == original["receipt"]["resultDigest"]}
    cases["NON_REQUIRED_DEPENDENCY_CONTROL"] = named("NON_REQUIRED_DEPENDENCY_CONTROL", non_required_control)

    contradictory = copy.deepcopy(stored)
    contradictory["receipt"]["outcome"] = controls["projectionReplacement"]
    projection = named("PROJECTION_NEGATIVE_CONTROL", lambda: expect_rejection(
        lambda: recompute(contradictory, claim, evidence_set, payloads), GATE["projection"]))
    projection["resultDigestPreserved"] = contradictory["receipt"]["resultDigest"] == canonical_digest(contradictory["canonicalResult"])
    cases["PROJECTION_NEGATIVE_CONTROL"] = projection

    inconsistent = copy.deepcopy(stored)
    inconsistent["canonicalResult"]["outcome"] = "REFUTED"
    inconsistent["receipt"]["outcome"] = "REFUTED"
    inconsistent["receipt"]["resultDigest"] = canonical_digest(inconsistent["canonicalResult"])
    cases["CONTRADICTORY_RESULT_REJECTED"] = named("CONTRADICTORY_RESULT_REJECTED", lambda: expect_rejection(
        lambda: recompute(inconsistent, claim, evidence_set, payloads), GATE["schema"]))
    cases["HIDDEN_STATE_NEGATIVE_CONTROL"] = named("HIDDEN_STATE_NEGATIVE_CONTROL", lambda: expect_rejection(
        lambda: recompute(stored, claim, evidence_set, payloads, hidden_inputs=controls["hiddenAmbientInput"]), GATE["closure"]))

    def stored_with(change: Any, *, rebind: str | None = None) -> dict[str, Any]:
        """The stored bundle with one change; `rebind` recomputes that receipt digest so only the change is wrong."""
        changed = copy.deepcopy(stored)
        change(changed)
        if rebind == "claimDigest":
            changed["receipt"]["claimDigest"] = canonical_digest(changed["claim"])
        elif rebind == "evidenceSetDigest":
            changed["receipt"]["evidenceSetDigest"] = evidence_digest(changed["evidenceSet"])
        return changed

    stored_cases = {
        "STORED_CLAIM_MISMATCH": (stored_with(lambda b: b["claim"].update(recordBlock="1")), GATE["identity"]),
        "STORED_EVIDENCE_MISMATCH": (stored_with(lambda b: b["evidenceSet"]["members"][0].update(byteLength="1")), GATE["identity"]),
        "STORED_RESULT_MISMATCH": (stored_with(lambda b: b["canonicalResult"]["evaluation"].update(receiptIndex="1")), GATE["identity"]),
        "STORED_CLAIM_INVALID": (stored_with(lambda b: b["claim"].update(note="x"), rebind="claimDigest"), GATE["schema"]),
        "STORED_EVIDENCE_INVALID": (stored_with(lambda b: b["evidenceSet"]["members"][1].update(mediaType="text/plain"), rebind="evidenceSetDigest"), GATE["schema"]),
        "RECEIPT_OUTCOME_OUTSIDE_PROFILE": (stored_with(lambda b: b["receipt"].update(outcome="UNVERIFIABLE")), GATE["schema"]),
    }
    for identifier, (changed, reason_code) in stored_cases.items():
        cases[identifier] = named(identifier, lambda changed=changed, reason_code=reason_code: expect_rejection(
            lambda: recompute(changed, claim, evidence_set, payloads), reason_code))
    seventh = stored_with(lambda b: b["receipt"].update(issuedBy="someone"))
    cases["RECEIPT_SHAPE_PRECEDES_DEPENDENCIES"] = named("RECEIPT_SHAPE_PRECEDES_DEPENDENCIES", lambda: expect_rejection(
        lambda: recompute(seventh, claim, evidence_set, payloads, missing=(SPEC_ID,)), GATE["schema"]))
    malformed = {"schema": "rvr.evidence-set.v0", "members": "none"}
    cases["CANDIDATE_EVIDENCE_MALFORMED"] = named("CANDIDATE_EVIDENCE_MALFORMED", lambda: expect_rejection(
        lambda: recompute(stored, claim, malformed, payloads), GATE["schema"]))

    def claim_only_change() -> dict[str, Any]:
        tampered = evidence_for(*semantic_evidence("receipt-tampered", base, files, vectors))
        refuted_bundle = stored_without_payloads(make_bundle(claim, tampered, ctx))
        other = dict(claim, recordBlock=controls["firstClosedBlock"])
        outcome = recompute(refuted_bundle, other, *tampered)
        view = case_view(outcome)
        view["resultDigestUnchanged"] = canonical_digest(outcome["canonicalResult"]) == refuted_bundle["receipt"]["resultDigest"]
        return view
    cases["CLAIM_ONLY_CHANGE_DIVERGES"] = named("CLAIM_ONLY_CHANGE_DIVERGES", claim_only_change)

    def forged_result(bundle: dict[str, Any]) -> None:
        forged = bundle["canonicalResult"]
        forged.update(outcome="REFUTED", reasonCode=REASON["root"])
        forged["evaluation"]["recordCheck"] = "MISMATCH"
        bundle["receipt"].update(outcome="REFUTED", reasonCode=REASON["root"], resultDigest=canonical_digest(forged))
    forged = stored_with(forged_result)
    cases["FORGED_STORED_RESULT_DIVERGES"] = named("FORGED_STORED_RESULT_DIVERGES", lambda: case_view(
        recompute(forged, claim, evidence_set, payloads)))

    def envelope_with(change: Any) -> Any:
        envelope = load_envelope()
        change(envelope)
        return lambda: resolve_dependencies(envelope)

    def profile_with(change: Any) -> Any:
        profile = copy.deepcopy(ctx["profile"])
        change(profile)
        return lambda: resolve_dependencies(load_envelope(profile))

    def registration(profile: dict[str, Any]) -> dict[str, Any]:
        return next(m for m in profile["conformanceVectorSet"]["members"] if m["id"] == REGISTRATION_ID)

    duplicate = copy.deepcopy(ctx["profile"])
    duplicate["schemaContracts"][0]["id"] = duplicate["verificationSpecification"]["id"]
    cases["DUPLICATE_DEPENDENCY_ID_REJECTED"] = named("DUPLICATE_DEPENDENCY_ID_REJECTED", lambda: expect_rejection(
        lambda: load_envelope(duplicate), GATE["identity"]))
    cases["PINNED_SIGNER_FILE_ABSENT"] = named("PINNED_SIGNER_FILE_ABSENT", lambda: expect_cannot(
        profile_with(lambda d: registration(d).update(path=f"{PACKAGE_DIR}/upstream/NOT-THERE.json")), RECOMPUTE["dependency_unavailable"]))
    cases["DEPENDENCY_PATH_OUTSIDE_ROOT"] = named("DEPENDENCY_PATH_OUTSIDE_ROOT", lambda: expect_cannot(
        profile_with(lambda d: registration(d).update(path="../outside/brainchain.json")), RECOMPUTE["dependency_unavailable"]))

    def normative(profile: dict[str, Any], identifier: str) -> dict[str, Any]:
        return next(d for d in profile_dependencies(profile) if d["id"] == identifier)

    cases["NORMATIVE_DEPENDENCIES_REQUIRED"] = named("NORMATIVE_DEPENDENCIES_REQUIRED", lambda: {
        identifier: expect_rejection(profile_with(lambda d, identifier=identifier: normative(d, identifier).update(requiredForRecomputation=False)),
                                     GATE["schema"])["reasonCode"]
        for identifier in (MANIFEST_SCHEMA_ID, CONSTRAINTS_ID, SPEC_ID, RVR_SCHEMA_ID, REGISTRATION_ID)})

    def registration_variant(change: Any) -> Any:
        document = parse_json(files[f"{PACKAGE_DIR}/upstream/brainchain.json"], "pinned registration file")
        change(document)
        data = (json.dumps(document, indent=2) + "\n").encode("utf-8")
        profile = copy.deepcopy(ctx["profile"])
        registration(profile)["sha256"] = sha256(data)
        return lambda: resolve_dependencies(load_envelope(profile), {REGISTRATION_ID: data})

    def receipts_service(document: dict[str, Any]) -> dict[str, Any]:
        return next(service for service in document["services"] if service["name"] == "inference-receipts")

    cases["REGISTRATION_TWO_SIGNERS_REJECTED"] = named("REGISTRATION_TWO_SIGNERS_REJECTED", lambda: expect_rejection(
        registration_variant(lambda d: d["services"].append(dict(receipts_service(d), signer=controls["publisher"]))), GATE["schema"]))
    cases["REGISTRATION_SIGNER_NOT_CHECKSUMMED"] = named("REGISTRATION_SIGNER_NOT_CHECKSUMMED", lambda: expect_rejection(
        registration_variant(lambda d: receipts_service(d).update(signer=receipts_service(d)["signer"].lower())), GATE["schema"]))
    cases["PROFILE_ENVELOPE_INVALID"] = named("PROFILE_ENVELOPE_INVALID", lambda: expect_rejection(
        profile_with(lambda d: d.update(note="x")), GATE["schema"]))
    cases["EVIDENCE_SET_SCHEMA_PIN_REJECTED"] = named("EVIDENCE_SET_SCHEMA_PIN_REJECTED", lambda: expect_rejection(
        profile_with(lambda d: d["evidenceSetContract"].update(schemaSha256="00" * 32)), GATE["identity"]))
    cases["PROFILE_CONSTRAINTS_APPLIED"] = named("PROFILE_CONSTRAINTS_APPLIED", lambda: expect_rejection(
        profile_with(lambda d: d.update(profileId="another-profile")), GATE["schema"]))
    cases["CANONICAL_RESULT_SCHEMA_PIN_REJECTED"] = named("CANONICAL_RESULT_SCHEMA_PIN_REJECTED", lambda: expect_rejection(
        profile_with(lambda d: d["canonicalResultContract"].update(schemaSha256="00" * 32)), GATE["identity"]))
    cases["BOOTSTRAP_SCHEMA_BYTES_REJECTED"] = named("BOOTSTRAP_SCHEMA_BYTES_REJECTED", lambda: expect_rejection(
        envelope_with(lambda e: e.update(bootstrap=e["bootstrap"] + b"\n")), GATE["identity"]))

    for identifier, expected_case in expected["cases"].items():
        if identifier not in cases:
            raise ProfileError(f"expected case {identifier} was not run")
        for key, value in expected_case.items():
            if cases[identifier].get(key) != value:
                raise ProfileError(f"case {identifier}: {key} is {cases[identifier].get(key)!r}, expected {value!r}")
    if set(cases) != set(expected["cases"]):
        raise ProfileError(f"cases without expected results: {sorted(set(cases) - set(expected['cases']))}")
    for identifier, expected_case in expected["semanticCases"].items():
        for key, value in expected_case.items():
            if semantic.get(identifier, {}).get(key) != value:
                raise ProfileError(f"semantic case {identifier}: {key} is {semantic.get(identifier, {}).get(key)!r}, expected {value!r}")
    if set(semantic) != set(expected["semanticCases"]):
        raise ProfileError("semantic cases and expected results differ")
    counts = {"semanticCases": len(semantic), "gateCases": len(gates), "ercVectors": erc_counts}
    if counts != expected["counts"]:
        raise ProfileError(f"case count drift: {counts} != {expected['counts']}")

    return {
        "gate": "RVR_BRAINCHAIN_ERC8510_DAY_RECORD_V0_PASS",
        "profileId": PROFILE_ID,
        "proposition": PROPOSITION,
        "verificationProfileDigest": ctx["digest"],
        "packageDigest": package_digest,
        "packageMembers": member_count,
        "pinnedSigner": ctx["signer"],
        "sources": sources,
        "receipt": original["receipt"],
        "canonicalResult": original["canonicalResult"],
        "ercVectors": erc_counts,
        "semanticCases": {"passed": len(semantic), "results": semantic},
        "gateCases": {"passed": len(gates), "results": gates},
        "cases": cases,
    }


def write_derived() -> None:
    profile = load_json(PROFILE_PATH)
    for dependency in profile_dependencies(profile):
        dependency["sha256"] = sha256(safe_dependency_path(dependency["path"]).read_bytes())
    profile["conformanceVectorSet"]["digest"] = sha256(dependency_rows(profile["conformanceVectorSet"]["members"]))
    rvr_digest = sha256(RVR_SCHEMA_PATH.read_bytes())
    profile["evidenceSetContract"]["schemaSha256"] = rvr_digest
    profile["canonicalResultContract"]["schemaSha256"] = rvr_digest
    PROFILE_PATH.write_bytes((json.dumps(profile, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    members = [{"path": path, "sha256": sha256(safe_dependency_path(path).read_bytes())} for path in PACKAGE_MEMBERS]
    manifest = {
        "schema": "rvr.profile-package-manifest.v0",
        "hashAlgorithm": "sha256-lowercase-hex",
        "memberCount": len(members),
        "members": members,
        "packageDigestRule": "sha256-utf8-sorted-path-tab-file-sha256-lf-rows-manifest-excluded",
        "packageDigest": sha256(dependency_rows(members)),
    }
    MANIFEST_PATH.write_bytes((json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true", help="run the exact profile gate")
    parser.add_argument("--write-derived", action="store_true", help="rewrite committed hashes and the package manifest")
    arguments = parser.parse_args()
    try:
        if arguments.write_derived:
            write_derived()
        print(json.dumps(run_gate(), ensure_ascii=False, indent=2, sort_keys=True))
        return 0
    except (ProfileError, OSError, KeyError, ValueError) as error:
        print(f"RVR_BRAINCHAIN_ERC8510_DAY_RECORD_V0_FAIL: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
