#!/usr/bin/env python3
"""Independent gate for the ERC-8404 (RVR) profile lean-proof-replay-v0.

The pinned contracts are authority. This standard-library-only adapter does not
run Lean: it re-derives a Lean proof replay's outcome from the committed
evidence closure (verdict table, controls, dependency check, build result)
under SPEC.md.

Changed from the reference profile adapters in Pavlo Tvardovskyi's
pipavlo82/recomputable-verification-receipts (Apache License 2.0), by way of
the judge-protocol-rvr-v0 adapter in the same repository: the canonical JSON,
schema subset, pinned dependency loading and recomputation scaffolding follow
those adapters, with changes. The Lean replay derivation was written for this
profile.

    python3 profiles/lean-proof-replay-v0/adapter.py --check          run the gate
    python3 profiles/lean-proof-replay-v0/adapter.py --write-profile  re-pin the package (maintainers)
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
PACKAGE_REL = "profiles/lean-proof-replay-v0"
PACKAGE = ROOT / PACKAGE_REL
PROFILE_PATH = PACKAGE / "verification-profile.json"
MANIFEST_PATH = PACKAGE / "manifest.json"
GENERIC_PROFILE_SCHEMA = ROOT / "conformance/rvr-v0/verification-profile-manifest.schema.json"

PROFILE_ID = "lean-proof-replay-v0"
PROPOSITION = "rvr.lean-proof-replay.v0.kernel_reaccepts_all_targets"
PROCEDURE = "lean-proof-replay-v0-procedure"
MEDIA_TYPE = "application/json; profile=rvr-canonical-json-v0"
REQUIRED_MEMBERS = ("build-result", "controls", "dependency-check", "verdict-table")
OPTIONAL_MEMBERS = ("axioms-report",)
MEMBER_SCHEMA = {
    "axioms-report": "#/$defs/axiomsReport",
    "build-result": "#/$defs/buildResult",
    "controls": "#/$defs/controls",
    "dependency-check": "#/$defs/dependencyCheck",
    "verdict-table": "#/$defs/verdictTable",
}
UNAVAILABLE_REASON = "rvr.lean-proof-replay.v0.evidence_unavailable"
# Allowed replay tools and their pinned identities (SPEC 6). leanchecker is the one shipped with the claim's toolchain
# release, so its identity is that release; the single-module replay is leanVM's formal/tools/KernelReplay.lean at
# leanVM 1dc25498 (Apache-2.0), pinned by the SHA-256 of that source file.
TOOL_IDENTITY = {
    "leanchecker": "toolchain-release",
    "leanvm-kernel-replay": "sha256:718c59abfd093f765ee28bba2d8b7352ce83a00744238f00d03d4fd40dd5debc",
}
ALLOWED_TOOLS = tuple(TOOL_IDENTITY)

P = "rvr.lean-proof-replay.v0."
REASON = {
    "all_accepted": P + "all_accepted",
    "module_rejected": P + "module_rejected",
    "not_checked": P + "not_checked",
    "build_failed": P + "build_failed",
    "replay_unavailable": P + "replay_evidence_unavailable",
}
GATE = {
    "schema": "rvr.gate.schema_invalid",
    "identity": "rvr.gate.identity_mismatch",
    "projection": "rvr.gate.result_projection_mismatch",
    "closure": "rvr.gate.evidence_closure_incomplete",
    "not_canonical": P + "gate.member_not_canonical",
    "dependency": P + "gate.dependency_off_pin",
    "unsound": P + "gate.checker_unsound",
    "fallback_control": P + "gate.fallback_control_failed",
    "build_mode": P + "gate.build_mode_mismatch",
    "coverage": P + "gate.table_coverage_mismatch",
    "tool": P + "gate.tool_not_allowed",
    "fallback": P + "gate.fallback_malformed",
    "tool_identity": P + "gate.tool_identity_mismatch",
    "claim": P + "gate.claim_malformed",
    "axioms": P + "gate.axioms_report_malformed",
}
RECOMPUTE = {
    "identical": "rvr.recompute.identical",
    "diverged": "rvr.recompute.canonical_result_diverged",
    "dependency_unavailable": "rvr.recompute.normative_dependency_unavailable",
    "dependency_identity": "rvr.recompute.normative_dependency_identity_mismatch",
    "evidence_unavailable": "rvr.recompute.committed_evidence_unavailable",
}
MANIFEST_SCHEMA_ID = "verification-profile-manifest-schema"
CONSTRAINTS_ID = "lean-proof-replay-v0-profile-schema"
SPEC_ID = "lean-proof-replay-v0-verification-specification"
RVR_SCHEMA_ID = "rvr-schema"
# (outcome, reason) pairs a canonical result may hold, and what its counts must then say.
RESULT_SHAPES = {
    ("VERIFIED", REASON["all_accepted"]),
    ("REFUTED", REASON["module_rejected"]),
    ("UNVERIFIABLE", REASON["not_checked"]),
    ("UNVERIFIABLE", REASON["build_failed"]),
    ("UNVERIFIABLE", REASON["replay_unavailable"]),
}
# Measured, never asserted: how many times evaluate() started, and how many times the pinned
# constraints schema was applied. The gate reads them to report evaluationPerformed.
EVALUATIONS = [0]
CONSTRAINTS_APPLIED = [0]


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


# ------------------------------------------------------------------------ bytes and JSON

def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def reject_constant(value: str) -> Any:
    raise ProfileError(f"non-standard JSON constant: {value}")


def reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ProfileError(f"duplicate JSON member: {key}")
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
    try:
        value = json.loads(data.decode("utf-8"), object_pairs_hook=reject_duplicates, parse_constant=reject_constant)
    except (UnicodeError, ValueError, RecursionError) as error:
        raise ProfileError(f"invalid JSON in {label}: {error}") from error
    if has_surrogate(value):
        raise ProfileError(f"{label} contains a surrogate code point")
    return value


_SHORT_ESCAPES = {0x08: "\\b", 0x09: "\\t", 0x0A: "\\n", 0x0C: "\\f", 0x0D: "\\r", 0x22: '\\"', 0x5C: "\\\\"}


def json_string(value: str) -> str:
    """rvr-json-string-escaping-v0."""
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


def scalar_key(text: str) -> tuple[int, ...]:
    return tuple(ord(character) for character in text)


# -------------------------------------------------------------- JSON Schema subset validator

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


def validate_at(value: Any, rvr_schema: dict[str, Any], pointer: str, reason_code: str) -> None:
    try:
        validate_schema(value, resolve_pointer(rvr_schema, pointer), rvr_schema)
    except SchemaError as error:
        raise GateRejected(reason_code, str(error)) from error


# ------------------------------------------------------- profile package and dependencies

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


def load_envelope(supplied: dict[str, Any] | None = None) -> dict[str, Any]:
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
    """Resolve, read once, hash, and only then parse or use; only requiredForRecomputation members."""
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
    if any(identifier not in pinned for identifier in (MANIFEST_SCHEMA_ID, CONSTRAINTS_ID, SPEC_ID, RVR_SCHEMA_ID)):
        raise GateRejected(GATE["schema"], "a normative dependency is not marked requiredForRecomputation")
    if pinned[MANIFEST_SCHEMA_ID] != envelope["bootstrap"]:
        raise GateRejected(GATE["identity"], "the generic-schema pin is not byte for byte the bootstrap schema")
    try:
        constraints = parse_json(pinned[CONSTRAINTS_ID], "pinned profile constraints")
        CONSTRAINTS_APPLIED[0] += 1
        validate_schema(profile, constraints, constraints)
        rvr_schema = parse_json(pinned[RVR_SCHEMA_ID], "pinned RVR schema")
    except ProfileError as error:
        raise GateRejected(GATE["schema"], f"the pinned profile package is not valid: {error}") from error
    rvr_sha = sha256(pinned[RVR_SCHEMA_ID])
    if rvr_sha != profile["evidenceSetContract"]["schemaSha256"] or rvr_sha != profile["canonicalResultContract"]["schemaSha256"]:
        raise GateRejected(GATE["identity"], "a contract's schemaSha256 is not the pinned RVR schema")
    return {"profile": profile, "digest": envelope["digest"], "rvrSchema": rvr_schema, "pinned": pinned}


def load_profile(overrides: dict[str, bytes] | None = None, missing: tuple[str, ...] = ()) -> dict[str, Any]:
    return resolve_dependencies(load_envelope(), overrides, missing)


# ------------------------------------------------------------------------- evidence set

def present_member(identifier: str, payload: bytes) -> dict[str, str]:
    return {"id": identifier, "status": "PRESENT", "mediaType": MEDIA_TYPE, "byteLength": str(len(payload)), "digest": sha256(payload)}


def unavailable_member(identifier: str) -> dict[str, str]:
    return {"id": identifier, "status": "UNAVAILABLE", "reasonCode": UNAVAILABLE_REASON}


def evidence_for(payloads_or_none: dict[str, bytes | None]) -> tuple[dict[str, Any], dict[str, bytes]]:
    """payloads_or_none: member id -> bytes (PRESENT) or None (UNAVAILABLE); absent ids are not in the set."""
    members, payloads = [], {}
    for identifier, payload in payloads_or_none.items():
        if payload is None:
            members.append(unavailable_member(identifier))
        else:
            members.append(present_member(identifier, payload))
            payloads[identifier] = payload
    members.sort(key=lambda member: scalar_key(member["id"]))
    return {"schema": "rvr.evidence-set.v0", "members": members}, payloads


def evidence_digest(evidence_set: dict[str, Any]) -> str:
    normalized = copy.deepcopy(evidence_set)
    normalized["members"] = sorted(normalized["members"], key=lambda member: scalar_key(member["id"]))
    return canonical_digest(normalized)


def evidence_members(evidence_set: Any) -> list[dict[str, Any]]:
    members = evidence_set.get("members") if isinstance(evidence_set, dict) else None
    if not isinstance(members, list) or not all(
            isinstance(member, dict) and isinstance(member.get("id"), str) and member.get("status") in ("PRESENT", "UNAVAILABLE")
            for member in members):
        raise GateRejected(GATE["schema"], "malformed evidence descriptor")
    return members


def validate_evidence(evidence_set: dict[str, Any], payloads: dict[str, bytes], rvr_schema: dict[str, Any], *, require_payloads: bool) -> None:
    validate_at(evidence_set, rvr_schema, "#/$defs/evidenceSet", GATE["schema"])
    identifiers = [member["id"] for member in evidence_set["members"]]
    if identifiers != sorted(identifiers, key=scalar_key) or len(set(identifiers)) != len(identifiers):
        raise GateRejected(GATE["closure"], "evidence members are not unique and sorted by id")
    if not set(REQUIRED_MEMBERS) <= set(identifiers) or not set(identifiers) <= set(REQUIRED_MEMBERS + OPTIONAL_MEMBERS):
        raise GateRejected(GATE["closure"], "evidence member set mismatch")
    for member in evidence_set["members"]:
        payload = payloads.get(member["id"])
        if member["status"] == "UNAVAILABLE":
            if payload is not None:
                raise GateRejected(GATE["identity"], "unavailable member has a payload")
            if member["id"] not in ("verdict-table",):
                raise GateRejected(GATE["closure"], f"{member['id']} must be PRESENT")
            continue
        if payload is None:
            if require_payloads:
                raise GateRejected(GATE["identity"], "present member payload unavailable")
            continue
        if member["byteLength"] != str(len(payload)) or member["digest"] != sha256(payload):
            raise GateRejected(GATE["identity"], "evidence payload identity mismatch")


def read_member(identifier: str, payload: bytes, rvr_schema: dict[str, Any]) -> Any:
    try:
        value = parse_json(payload, identifier)
    except ProfileError as error:
        raise GateRejected(GATE["schema"], str(error)) from error
    validate_at(value, rvr_schema, MEMBER_SCHEMA[identifier], GATE["schema"])
    if canonical_bytes(value) != payload:
        raise GateRejected(GATE["not_canonical"], f"{identifier} bytes are not rvr-canonical-json-v0")
    return value


# ------------------------------------------------------------------- the derivation (SPEC 7)

def is_sorted_unique(names: list[str]) -> bool:
    keys = [scalar_key(name) for name in names]
    return all(a < b for a, b in zip(keys, keys[1:]))


def check_claim(claim: dict[str, Any], rvr_schema: dict[str, Any]) -> None:
    validate_at(claim, rvr_schema, "#/$defs/claim", GATE["schema"])
    if not is_sorted_unique([d["name"] for d in claim["dependencies"]]):
        raise GateRejected(GATE["claim"], "claim dependencies are not unique and sorted by name")
    if not is_sorted_unique(claim["targets"]["modules"]):
        raise GateRejected(GATE["claim"], "claim targets are not unique and sorted")


def blank_evaluation() -> dict[str, Any]:
    return {"procedure": PROCEDURE, "targets": None, "accepted": None, "rejected": None, "overBudget": None,
            "crashed": None, "firstRejected": None, "axiomsReportSha256": None}


def result(outcome: str, reason_code: str, evaluation: dict[str, Any]) -> dict[str, Any]:
    return {"schema": "rvr.result.lean-proof-replay.v0", "proposition": PROPOSITION,
            "outcome": outcome, "reasonCode": reason_code, "evaluation": evaluation}


def evaluate(claim: dict[str, Any], evidence_set: dict[str, Any], payloads: dict[str, bytes], ctx: dict[str, Any]) -> dict[str, Any]:
    EVALUATIONS[0] += 1
    rvr_schema = ctx["rvrSchema"]
    # 0. schema and closure
    check_claim(claim, rvr_schema)
    validate_evidence(evidence_set, payloads, rvr_schema, require_payloads=True)
    status = {member["id"]: member["status"] for member in evidence_set["members"]}
    members = {identifier: read_member(identifier, payloads[identifier], rvr_schema)
               for identifier in status if status[identifier] == "PRESENT"}
    evaluation = blank_evaluation()
    if "axioms-report" in members:
        names = [t["name"] for t in members["axioms-report"]["theorems"]]
        if not is_sorted_unique(names) or any(not is_sorted_unique(t["axioms"]) for t in members["axioms-report"]["theorems"]):
            raise GateRejected(GATE["axioms"], "axioms report is not unique and sorted")
        evaluation["axiomsReportSha256"] = sha256(payloads["axioms-report"])
    # 1. dependency check
    packages = members["dependency-check"]["packages"]
    claimed = [(d["name"], d["rev"]) for d in claim["dependencies"]]
    if [(p["name"], p["pinned"]) for p in packages] != claimed or any(p["checkedOut"] != p["pinned"] for p in packages):
        raise GateRejected(GATE["dependency"], "a dependency is not the claim's, or not checked out at its pin")
    # 2. controls
    tools = members["controls"]["tools"]
    tool_ids = [t["tool"] for t in tools]
    if not is_sorted_unique(tool_ids):
        raise GateRejected(GATE["schema"], "controls are not unique and sorted by tool")
    for entry in tools:
        if entry["tool"] not in ALLOWED_TOOLS:
            raise GateRejected(GATE["tool"], f"tool not allowed: {entry['tool']}")
        if entry["identity"] != TOOL_IDENTITY[entry["tool"]]:
            raise GateRejected(GATE["tool_identity"], f"{entry['tool']}: identity {entry['identity']} is not the profile's pin")
        if not (entry["negativeControl"]["rejected"] and entry["negativeControl"]["expectedReason"]):
            raise GateRejected(GATE["unsound"], f"{entry['tool']}: the negative control was not rejected for the expected reason")
        if not is_sorted_unique([c["module"] for c in entry["positiveControls"]]):
            raise GateRejected(GATE["schema"], "positive controls are not unique and sorted")
    controls = {t["tool"]: t for t in tools}
    # 3. build result
    build = members["build-result"]
    if build["mode"] != claim["builtFrom"]["mode"] or build["archiveSha256"] != claim["builtFrom"]["archiveSha256"]:
        raise GateRejected(GATE["build_mode"], "the build result is not the claim's build mode or archive")
    # 4. failed build
    if not build["succeeded"]:
        if status["verdict-table"] != "UNAVAILABLE":
            raise GateRejected(GATE["closure"], "a failed build cannot have a verdict table")
        return result("UNVERIFIABLE", REASON["build_failed"], evaluation)
    # 5. no table
    if status["verdict-table"] == "UNAVAILABLE":
        return result("UNVERIFIABLE", REASON["replay_unavailable"], evaluation)
    # 6. the table
    rows = members["verdict-table"]["rows"]
    modules = [row["module"] for row in rows]
    if modules != claim["targets"]["modules"]:
        raise GateRejected(GATE["coverage"], "the table's modules are not exactly the claim's targets, one row each, in order")
    used = set()
    for row in rows:
        for tool in [row["tool"]] + ([row["fallbackFrom"]["tool"]] if row["fallbackFrom"] else []):
            if tool not in controls:
                raise GateRejected(GATE["tool"], f"{row['module']}: tool {tool} has no controls entry")
            used.add(tool)
        earlier = row["fallbackFrom"]
        if earlier is not None:
            if row["verdict"] not in ("ACCEPTED", "REJECTED"):
                raise GateRejected(GATE["fallback"], f"{row['module']}: a row after an earlier attempt must be ACCEPTED or REJECTED")
            if earlier["verdict"] == "CRASHED" and row["tool"] == earlier["tool"]:
                raise GateRejected(GATE["fallback"], f"{row['module']}: after CRASHED the final row must come from another tool")
            if row["tool"] != earlier["tool"]:   # a different tool, after CRASHED or OVER_BUDGET, needs its positive controls
                positive = controls[row["tool"]]["positiveControls"]
                if not positive or any(c["verdict"] != "ACCEPTED" for c in positive):
                    raise GateRejected(GATE["fallback_control"], f"{row['tool']}: missing or failed positive controls")
    if set(controls) != used:
        raise GateRejected(GATE["tool"], "controls list a tool the table does not use")
    count = {v: sum(1 for row in rows if row["verdict"] == v) for v in ("ACCEPTED", "REJECTED", "OVER_BUDGET", "CRASHED")}
    first_rejected = next((row["module"] for row in rows if row["verdict"] == "REJECTED"), None)
    evaluation.update({"targets": str(len(rows)), "accepted": str(count["ACCEPTED"]), "rejected": str(count["REJECTED"]),
                       "overBudget": str(count["OVER_BUDGET"]), "crashed": str(count["CRASHED"]), "firstRejected": first_rejected})
    # 7 to 9
    if count["REJECTED"]:
        return result("REFUTED", REASON["module_rejected"], evaluation)
    if count["OVER_BUDGET"] or count["CRASHED"]:
        return result("UNVERIFIABLE", REASON["not_checked"], evaluation)
    return result("VERIFIED", REASON["all_accepted"], evaluation)


# ---------------------------------------------------------------- receipts and recompute

def make_bundle(claim: dict[str, Any], member_payloads: dict[str, bytes | None], ctx: dict[str, Any]) -> dict[str, Any]:
    evidence_set, payloads = evidence_for(member_payloads)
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
    return {key: value for key, value in bundle.items() if key != "payloads"}


def receipt_shape_problem(receipt: Any) -> str | None:
    fields = {"claimDigest", "evidenceSetDigest", "verificationProfileDigest", "outcome", "reasonCode", "resultDigest"}
    if not isinstance(receipt, dict) or set(receipt) != fields:
        return "a receipt has exactly the six ERC-8404 members"
    for field in ("claimDigest", "evidenceSetDigest", "verificationProfileDigest", "resultDigest"):
        if not isinstance(receipt[field], str) or re.fullmatch(r"[0-9a-f]{64}", receipt[field]) is None:
            return f"{field} is not a lowercase SHA-256 digest"
    if receipt["outcome"] not in ("VERIFIED", "REFUTED", "UNVERIFIABLE") or not isinstance(receipt["reasonCode"], str):
        return "malformed outcome or reasonCode"
    return None


def result_shape_problem(canonical_result: dict[str, Any]) -> str | None:
    """A result whose counts contradict its outcome is malformed (SPEC 8)."""
    pair = (canonical_result["outcome"], canonical_result["reasonCode"])
    if pair not in RESULT_SHAPES:
        return "outcome and reasonCode contradict each other"
    e = canonical_result["evaluation"]
    counted = e["targets"] is not None
    if canonical_result["reasonCode"] in (REASON["build_failed"], REASON["replay_unavailable"]):
        return "counts present without a verdict table" if counted else None
    if not counted or any(e[k] is None for k in ("accepted", "rejected", "overBudget", "crashed")):
        return "counts missing"
    total = sum(int(e[k]) for k in ("accepted", "rejected", "overBudget", "crashed"))
    if total != int(e["targets"]):
        return "counts do not add up to the targets"
    rejected, unchecked = int(e["rejected"]), int(e["overBudget"]) + int(e["crashed"])
    expected = REASON["module_rejected"] if rejected else REASON["not_checked"] if unchecked else REASON["all_accepted"]
    if canonical_result["reasonCode"] != expected or (rejected > 0) != (e["firstRejected"] is not None):
        return "counts contradict the outcome"
    return None


def validate_bundle(bundle: dict[str, Any], ctx: dict[str, Any]) -> None:
    receipt, canonical_result, rvr_schema = bundle["receipt"], bundle["canonicalResult"], ctx["rvrSchema"]
    try:
        validate_schema(receipt, rvr_schema, rvr_schema)
        validate_schema(canonical_result, resolve_pointer(rvr_schema, "#/$defs/canonicalResult"), rvr_schema)
    except SchemaError as error:
        raise GateRejected(GATE["schema"], str(error)) from error
    problem = result_shape_problem(canonical_result)
    if problem:
        raise GateRejected(GATE["schema"], "malformed canonical result: " + problem)
    check_claim(bundle["claim"], rvr_schema)
    validate_evidence(bundle["evidenceSet"], bundle.get("payloads", {}), rvr_schema, require_payloads=False)
    identities = {
        "claimDigest": canonical_digest(bundle["claim"]),
        "evidenceSetDigest": evidence_digest(bundle["evidenceSet"]),
        "verificationProfileDigest": ctx["digest"],
        "resultDigest": canonical_digest(canonical_result),
    }
    if any(receipt[key] != value for key, value in identities.items()):
        raise GateRejected(GATE["identity"], "stored identity mismatch")
    if receipt["outcome"] != canonical_result["outcome"] or receipt["reasonCode"] != canonical_result["reasonCode"]:
        raise GateRejected(GATE["projection"], "receipt/result projection mismatch")


def recompute(stored: dict[str, Any], candidate_claim: dict[str, Any], candidate_evidence: dict[str, Any], candidate_payloads: dict[str, bytes],
              *, overrides: dict[str, bytes] | None = None, missing: tuple[str, ...] = (), hidden_inputs: dict[str, Any] | None = None) -> dict[str, Any]:
    """ERC-8404 recomputation, in the ERC's order."""
    evaluations = EVALUATIONS[0]

    def cannot(reason_code: str) -> dict[str, Any]:
        return {"recomputationStatus": "CANNOT_RECOMPUTE", "reasonCode": reason_code, "evaluationPerformed": EVALUATIONS[0] != evaluations}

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
    # RVR v0 section 9: the original receipt, its result digest and projections are validated before candidate payload
    # availability, so a contradicted receipt is a gate rejection even when a committed payload is also missing.
    validate_bundle(stored, ctx)
    for member in evidence_members(candidate_evidence):
        if member["status"] == "PRESENT" and member["id"] not in candidate_payloads:
            return cannot(RECOMPUTE["evidence_unavailable"])
    if hidden_inputs:
        raise GateRejected(GATE["closure"], "outcome-relevant input outside the evidence closure")
    validate_evidence(candidate_evidence, candidate_payloads, ctx["rvrSchema"], require_payloads=True)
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


def agreement(left: dict[str, Any], right: dict[str, Any]) -> str:
    """SPEC 9: REPRODUCED-level, outcome-level, or no agreement between two receipts."""
    a, b = left["receipt"], right["receipt"]
    base = all(a[k] == b[k] for k in ("claimDigest", "verificationProfileDigest", "resultDigest"))
    if not base:
        return "NONE"
    return "REPRODUCED" if a["evidenceSetDigest"] == b["evidenceSetDigest"] else "OUTCOME"


# ------------------------------------------------------------------------------- the gate

RUNS_DIR = PACKAGE_REL + "/real-runs"
MEMBER_FILES = ("build-result", "controls", "dependency-check", "verdict-table")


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


def run_files(files: dict[str, bytes], run: str) -> tuple[dict[str, Any], dict[str, bytes]]:
    claim = parse_json(files[f"{RUNS_DIR}/{run}/claim.json"], f"{run} claim")
    return claim, {m: files[f"{RUNS_DIR}/{run}/{m}.json"] for m in MEMBER_FILES}


def with_member(payloads: dict[str, bytes], member: str, change) -> dict[str, bytes]:
    """A copy of the payloads with one member's object changed by `change` and re-encoded canonically."""
    value = parse_json(payloads[member], member)
    change(value)
    out = dict(payloads)
    out[member] = canonical_bytes(value)
    return out


def expect_rejection(action, reason_code: str) -> dict[str, Any]:
    try:
        action()
    except GateRejected as error:
        if error.reason_code != reason_code:
            raise ProfileError(f"expected {reason_code}, received {error.reason_code}: {error}") from error
        return {"gateRejected": True, "reasonCode": error.reason_code}
    raise ProfileError(f"expected gate rejection {reason_code}, but nothing was rejected")


def summary(outcome: dict[str, Any]) -> dict[str, Any]:
    keep = ("recomputationStatus", "reasonCode", "evaluationPerformed", "verificationOutcome", "verificationReasonCode")
    out = {k: outcome[k] for k in keep if k in outcome}
    if "canonicalResult" in outcome:
        out["firstRejected"] = outcome["canonicalResult"]["evaluation"]["firstRejected"]
    return out


def run_gate(compare: bool = True) -> dict[str, Any]:
    ctx = load_profile()
    files = read_vector_set(ctx["profile"])
    vectors = parse_json(files[f"{PACKAGE_REL}/vectors.json"], "vectors.json")
    expected = parse_json(files[f"{PACKAGE_REL}/expected.json"], "expected.json")
    cases: dict[str, Any] = {}
    bundles: dict[str, Any] = {}

    def reproduce(name: str, claim: dict[str, Any], payloads: dict[str, bytes | None], **kw: Any) -> dict[str, Any]:
        bundle = make_bundle(claim, payloads, ctx)
        bundles[name] = bundle
        out = recompute(stored_without_payloads(bundle), claim, bundle["evidenceSet"], bundle["payloads"], **kw)
        record = summary(out)
        record.update({k: bundle["receipt"][k] for k in ("claimDigest", "evidenceSetDigest", "resultDigest")})
        return record

    # Real runs: each reproduces and is VERIFIED.
    real = {}
    for name, run in vectors["realRuns"].items():
        claim, payloads = run_files(files, run)
        real[name] = (claim, payloads)
        cases[name] = reproduce(name, claim, payloads)

    # The two architectures: same claim, same outcome, different evidence (one row).
    x86, arm = bundles["LEAN_SPHINCS_X86_64_REPRODUCED"], bundles["LEAN_SPHINCS_AARCH64_REPRODUCED"]
    rows_x86 = parse_json(x86["payloads"]["verdict-table"], "x86 table")["rows"]
    rows_arm = parse_json(arm["payloads"]["verdict-table"], "arm table")["rows"]
    cases["ARCHITECTURE_PAIR"] = {
        "agreement": agreement(x86, arm),
        "sameClaim": x86["receipt"]["claimDigest"] == arm["receipt"]["claimDigest"],
        "rowsDiffering": str(sum(1 for a, b in zip(rows_x86, rows_arm) if a != b)),
    }

    # EthLib on the two architectures needed no fallback on either: the evidence is identical, so REPRODUCED.
    e86, earm = bundles["ETHLIB_X86_64_REPRODUCED"], bundles["ETHLIB_AARCH64_REPRODUCED"]
    cases["ETHLIB_ARCHITECTURE_PAIR"] = {
        "agreement": agreement(e86, earm),
        "sameClaim": e86["receipt"]["claimDigest"] == earm["receipt"]["claimDigest"],
        "sameEvidence": e86["receipt"]["evidenceSetDigest"] == earm["receipt"]["evidenceSetDigest"],
    }

    # Pavlo's required pair: the x86 lean-sphincs run, and the same run as if leanchecker had not crashed.
    claim, payloads = real["LEAN_SPHINCS_X86_64_REPRODUCED"]

    def no_fallback(table: dict[str, Any]) -> None:
        for row in table["rows"]:
            if row["fallbackFrom"]:
                row["tool"], row["fallbackFrom"] = "leanchecker", None

    plain = with_member(with_member(payloads, "verdict-table", no_fallback), "controls",
                        lambda c: c.__setitem__("tools", [t for t in c["tools"] if t["tool"] == "leanchecker"]))
    reproduce("NO_FALLBACK", claim, plain)
    cases["FALLBACK_PAIR"] = {"agreement": agreement(x86, bundles["NO_FALLBACK"])}

    # DIVERGED + REFUTED: one row of the stored x86 run changed to REJECTED.
    target = vectors["mutations"]["rejectedModule"]

    def reject(table: dict[str, Any]) -> None:
        next(row for row in table["rows"] if row["module"] == target)["verdict"] = "REJECTED"

    changed = with_member(payloads, "verdict-table", reject)
    evidence_set, candidate = evidence_for(changed)
    cases["DIVERGED_REFUTED"] = summary(recompute(stored_without_payloads(x86), claim, evidence_set, candidate))

    # UNVERIFIABLE + REPRODUCED: a crash with no fallback; an over-budget module; a failed build; no table.
    def crash(table: dict[str, Any]) -> None:
        row = next(row for row in table["rows"] if row["module"] == vectors["mutations"]["crashedModule"])
        row.update({"verdict": "CRASHED", "tool": "leanchecker", "fallbackFrom": None})

    def over(table: dict[str, Any]) -> None:
        next(row for row in table["rows"] if row["module"] == target)["verdict"] = "OVER_BUDGET"

    cases["UNVERIFIABLE_CRASH_REPRODUCED"] = reproduce("CRASH", claim, with_member(payloads, "verdict-table", crash))
    cases["UNVERIFIABLE_OVER_BUDGET_REPRODUCED"] = reproduce("OVER", claim, with_member(payloads, "verdict-table", over))
    failed = with_member(payloads, "build-result", lambda b: b.__setitem__("succeeded", False))
    failed["verdict-table"] = None
    cases["UNVERIFIABLE_BUILD_FAILED_REPRODUCED"] = reproduce("BUILD_FAILED", claim, failed)
    no_table = dict(payloads)
    no_table["verdict-table"] = None
    cases["UNVERIFIABLE_REPLAY_UNAVAILABLE_REPRODUCED"] = reproduce("NO_TABLE", claim, no_table)

    # Axioms: absent (not collected) and present-but-empty (collected, none) give different results.
    collected = dict(payloads)
    collected["axioms-report"] = canonical_bytes({"schema": "rvr.lean-proof-replay.axioms-report.v0", "theorems": []})
    with_axioms = make_bundle(claim, collected, ctx)
    cases["AXIOMS_ABSENT_VS_EMPTY"] = {
        "absent": x86["canonicalResult"]["evaluation"]["axiomsReportSha256"],
        "emptyDiffers": with_axioms["receipt"]["resultDigest"] != x86["receipt"]["resultDigest"],
        "sameOutcome": with_axioms["receipt"]["outcome"] == x86["receipt"]["outcome"],
    }

    # CANNOT_RECOMPUTE, without evaluation.
    stored = stored_without_payloads(x86)
    cases["CANNOT_RECOMPUTE_MISSING_DEPENDENCY"] = summary(recompute(stored, claim, x86["evidenceSet"], x86["payloads"], missing=(SPEC_ID,)))
    cases["CANNOT_RECOMPUTE_WRONG_DEPENDENCY_BYTES"] = summary(recompute(
        stored, claim, x86["evidenceSet"], x86["payloads"], overrides={SPEC_ID: b"not the pinned specification"}))
    partial = {k: v for k, v in x86["payloads"].items() if k != "verdict-table"}
    cases["CANNOT_RECOMPUTE_COMMITTED_EVIDENCE_UNAVAILABLE"] = summary(recompute(stored, claim, x86["evidenceSet"], partial))
    # Conformance material marked requiredForRecomputation=false cannot influence recomputation.
    cases["NON_NORMATIVE_MATERIAL_UNAVAILABLE"] = summary(recompute(
        stored, claim, x86["evidenceSet"], x86["payloads"], missing=tuple(m["id"] for m in ctx["profile"]["conformanceVectorSet"]["members"])))

    # Gate rejections.
    gates: dict[str, str] = {}
    wrong = dict(x86["payloads"])
    wrong["controls"] = wrong["controls"] + b" "
    gates["WRONG_PAYLOAD_BYTES"] = expect_rejection(lambda: recompute(stored, claim, x86["evidenceSet"], wrong), GATE["identity"])["reasonCode"]
    contradicted = copy.deepcopy(stored)
    contradicted["receipt"]["outcome"] = "REFUTED"
    gates["PROJECTION_MISMATCH"] = expect_rejection(
        lambda: recompute(contradicted, claim, x86["evidenceSet"], x86["payloads"]), GATE["projection"])["reasonCode"]
    contradicted_missing = {k: v for k, v in x86["payloads"].items() if k != "verdict-table"}
    gates["PROJECTION_BEFORE_PAYLOAD"] = expect_rejection(
        lambda: recompute(contradicted, claim, x86["evidenceSet"], contradicted_missing), GATE["projection"])["reasonCode"]
    gates["HIDDEN_INPUT"] = expect_rejection(lambda: recompute(
        stored, claim, x86["evidenceSet"], x86["payloads"], hidden_inputs={"treatOverBudgetAsAccepted": True}), GATE["closure"])["reasonCode"]
    # Counterfactual for the hidden input: the same flag, if it were honoured, would turn UNVERIFIABLE into VERIFIED.
    over_bundle = bundles["OVER"]
    flagged = with_member(over_bundle["payloads"], "verdict-table",
                          lambda t: [r.__setitem__("verdict", "ACCEPTED") for r in t["rows"] if r["verdict"] == "OVER_BUDGET"])
    cases["HIDDEN_INPUT_COUNTERFACTUAL"] = {
        "withoutInput": over_bundle["receipt"]["outcome"],
        "ifHonoured": make_bundle(claim, flagged, ctx)["receipt"]["outcome"],
    }

    def gate_on(member: str, change, reason: str, base: dict[str, bytes] = payloads, the_claim: dict[str, Any] = claim) -> str:
        mutated = with_member(base, member, change)
        evidence_set, mutated_payloads = evidence_for(mutated)
        return expect_rejection(lambda: evaluate(the_claim, evidence_set, mutated_payloads, ctx), reason)["reasonCode"]

    def control(tool: str, key: str, value: Any):
        def change(c: dict[str, Any]) -> None:
            next(t for t in c["tools"] if t["tool"] == tool)["negativeControl"][key] = value
        return change

    gates["NEGATIVE_CONTROL_ACCEPTED"] = gate_on("controls", control("leanchecker", "rejected", False), GATE["unsound"])
    gates["NEGATIVE_CONTROL_WRONG_REASON"] = gate_on("controls", control("leanvm-kernel-replay", "expectedReason", False), GATE["unsound"])
    gates["FALLBACK_WITHOUT_POSITIVE_CONTROLS"] = gate_on("controls", lambda c: next(
        t for t in c["tools"] if t["tool"] == "leanvm-kernel-replay").__setitem__("positiveControls", []), GATE["fallback_control"])
    gates["FALLBACK_POSITIVE_CONTROL_FAILED"] = gate_on("controls", lambda c: next(
        t for t in c["tools"] if t["tool"] == "leanvm-kernel-replay")["positiveControls"][0].__setitem__("verdict", "REJECTED"), GATE["fallback_control"])
    gates["DEPENDENCY_OFF_PIN"] = gate_on("dependency-check", lambda d: d["packages"][0].__setitem__("checkedOut", "0" * 40), GATE["dependency"])
    gates["DEPENDENCY_MISSING"] = gate_on("dependency-check", lambda d: d["packages"].pop(), GATE["dependency"])
    gates["BUILD_MODE_MISMATCH"] = gate_on("build-result", lambda b: b.update({"mode": "CACHE", "command": None, "archiveSha256": "a" * 64}), GATE["build_mode"])
    gates["TABLE_ROW_MISSING"] = gate_on("verdict-table", lambda t: t["rows"].pop(), GATE["coverage"])
    gates["TABLE_ROW_DUPLICATED"] = gate_on("verdict-table", lambda t: t["rows"].insert(1, t["rows"][0]), GATE["coverage"])
    gates["TOOL_WITHOUT_CONTROLS"] = gate_on("controls", lambda c: c.__setitem__(
        "tools", [t for t in c["tools"] if t["tool"] == "leanchecker"]), GATE["tool"])

    def same_tool_after_crash(table: dict[str, Any]) -> None:
        row = next(r for r in table["rows"] if r["fallbackFrom"])
        row["tool"] = row["fallbackFrom"]["tool"]

    def fallback_row_unchecked(table: dict[str, Any]) -> None:
        next(r for r in table["rows"] if r["fallbackFrom"])["verdict"] = "CRASHED"

    gates["SAME_TOOL_AFTER_CRASH"] = gate_on("verdict-table", same_tool_after_crash, GATE["fallback"])
    gates["TOOL_IDENTITY_MISMATCH"] = gate_on("controls", lambda c: next(
        t for t in c["tools"] if t["tool"] == "leanvm-kernel-replay").__setitem__("identity", "sha256:" + "0" * 64), GATE["tool_identity"])

    # Paired: missing fallback controls AND a build-mode mismatch: the build gate (step 3) answers first.
    no_pos = with_member(payloads, "controls", lambda c: next(t for t in c["tools"] if t["tool"] == "leanvm-kernel-replay").__setitem__("positiveControls", []))
    both = with_member(no_pos, "build-result", lambda b: b.update({"mode": "CACHE", "command": None, "archiveSha256": "a" * 64}))
    es, pl = evidence_for(both)
    gates["BUILD_MODE_BEFORE_FALLBACK_CONTROLS"] = expect_rejection(lambda: evaluate(claim, es, pl, ctx), GATE["build_mode"])["reasonCode"]

    # A different tool after OVER_BUDGET needs its positive controls too.
    def other_tool_after_over(table: dict[str, Any]) -> None:
        row = next(r for r in table["rows"] if r["module"] == target)
        row.update({"tool": "leanvm-kernel-replay", "fallbackFrom": {"tool": "leanchecker", "verdict": "OVER_BUDGET"}})
    over_other = with_member(with_member(payloads, "verdict-table", other_tool_after_over), "controls",
                             lambda c: next(t for t in c["tools"] if t["tool"] == "leanvm-kernel-replay").__setitem__("positiveControls", []))
    es, pl = evidence_for(over_other)
    gates["OTHER_TOOL_AFTER_OVER_BUDGET_WITHOUT_CONTROLS"] = expect_rejection(lambda: evaluate(claim, es, pl, ctx), GATE["fallback_control"])["reasonCode"]
    gates["FALLBACK_ROW_NOT_CONCLUDED"] = gate_on("verdict-table", fallback_row_unchecked, GATE["fallback"])
    not_canonical = dict(payloads)
    not_canonical["controls"] = json.dumps(parse_json(payloads["controls"], "controls"), indent=1).encode()
    es, pl = evidence_for(not_canonical)
    gates["MEMBER_NOT_CANONICAL"] = expect_rejection(lambda: evaluate(claim, es, pl, ctx), GATE["not_canonical"])["reasonCode"]
    table_after_failure = with_member(payloads, "build-result", lambda b: b.__setitem__("succeeded", False))
    es, pl = evidence_for(table_after_failure)
    gates["TABLE_AFTER_FAILED_BUILD"] = expect_rejection(lambda: evaluate(claim, es, pl, ctx), GATE["closure"])["reasonCode"]
    unsorted = copy.deepcopy(claim)
    unsorted["targets"]["modules"].reverse()
    es, pl = evidence_for(payloads)
    gates["CLAIM_TARGETS_UNSORTED"] = expect_rejection(lambda: evaluate(unsorted, es, pl, ctx), GATE["claim"])["reasonCode"]
    missing_member = {k: v for k, v in payloads.items() if k != "controls"}
    es, pl = evidence_for(missing_member)
    gates["MEMBER_SET_INCOMPLETE"] = expect_rejection(lambda: evaluate(claim, es, pl, ctx), GATE["schema"])["reasonCode"]

    if not compare:
        return {"draft": True, "cases": cases, "gates": gates}
    # Compare with the frozen expectations.
    for identifier, expected_case in expected["cases"].items():
        if identifier not in cases:
            raise ProfileError(f"expected case {identifier} was not run")
        for key, value in expected_case.items():
            if cases[identifier].get(key) != value:
                raise ProfileError(f"case {identifier}: {key} is {cases[identifier].get(key)!r}, expected {value!r}")
    if set(cases) != set(expected["cases"]):
        raise ProfileError(f"cases run but not expected: {sorted(set(cases) - set(expected['cases']))}")
    if gates != expected["gates"]:
        raise ProfileError(f"gate cases differ from expected: {sorted(set(gates.items()) ^ set(expected['gates'].items()))}")
    manifest_digest, manifest_count = audit_manifest()
    return {"gate": "RVR_LEAN_PROOF_REPLAY_V0_PASS", "profileDigest": ctx["digest"], "packageDigest": manifest_digest,
            "packageMembers": str(manifest_count), "cases": cases, "gates": gates,
            "semanticCases": {"passed": len(cases)}, "gateCases": {"passed": len(gates)}}


# ------------------------------------------------------------------ package pinning (maintainers)

def package_members() -> list[str]:
    paths = ["conformance/rvr-v0/verification-profile-manifest.schema.json"]
    for path in sorted(PACKAGE.rglob("*")):
        if path.is_file() and path.name != "manifest.json" and "__pycache__" not in path.parts:
            paths.append(path.relative_to(ROOT).as_posix())
    return sorted(paths)


def audit_manifest() -> tuple[str, int]:
    manifest = parse_json(MANIFEST_PATH.read_bytes(), "manifest.json")
    expected_members = [{"path": path, "sha256": sha256(safe_dependency_path(path).read_bytes())} for path in package_members()]
    if manifest.get("members") != expected_members or manifest.get("memberCount") != len(expected_members):
        raise ProfileError("package manifest drift")
    digest = sha256(dependency_rows(expected_members))
    if manifest.get("packageDigest") != digest:
        raise ProfileError("package digest drift")
    return digest, len(expected_members)


def pin(path: str, identifier: str, required: bool) -> dict[str, Any]:
    return {"id": identifier, "path": path, "sha256": sha256(safe_dependency_path(path).read_bytes()), "requiredForRecomputation": required}


def write_profile() -> None:
    """Re-pin the Verification Profile and the package manifest from the files on disk."""
    vector_paths = [PACKAGE_REL + "/vectors.json", PACKAGE_REL + "/expected.json"] + sorted(
        p.relative_to(ROOT).as_posix() for p in (PACKAGE / "real-runs").rglob("*.json"))
    vector_members = [pin(p, "vector-" + re.sub(r"[^a-z0-9]+", "-", p[len(PACKAGE_REL) + 1:].lower()).strip("-"), False) for p in vector_paths]
    rvr = pin(PACKAGE_REL + "/rvr.schema.json", RVR_SCHEMA_ID, True)
    profile = {
        "schema": "rvr.verification-profile.v0",
        "profileId": PROFILE_ID,
        "profileSchemaContract": {
            "manifest": pin("conformance/rvr-v0/verification-profile-manifest.schema.json", MANIFEST_SCHEMA_ID, True),
            "constraints": pin(PACKAGE_REL + "/profile.schema.json", CONSTRAINTS_ID, True),
        },
        "dependencyResolution": {
            "base": "SUPPLIED_PROFILE_PACKAGE_ROOT",
            "pathFormat": "relative-posix-no-empty-dot-dotdot-or-colon-segments",
            "locatorRole": "NORMATIVE_PACKAGE_RELATIVE_PATH",
            "verificationOrder": "resolve-read-sha256-match-use",
        },
        "verificationSpecification": pin(PACKAGE_REL + "/SPEC.md", SPEC_ID, True),
        "conformanceVectorSet": {
            "id": "lean-proof-replay-v0-vectors",
            "members": vector_members,
            "digest": sha256(dependency_rows(vector_members)),
            "digestRule": "sha256-utf8-sorted-path-tab-file-sha256-lf-rows",
        },
        "canonicalByteContract": {
            "id": "rvr-canonical-json-v0", "encoding": "UTF-8", "domain": "null-boolean-unicode-scalar-string-array-object",
            "objectKeyOrder": "unicode-scalar-value-ascending", "arrayOrder": "preserved-with-duplicates",
            "unicode": "scalar-values-only-no-normalization", "numbers": "forbidden", "stringEscaping": "rvr-json-string-escaping-v0",
            "solidus": "literal", "lineSeparators": "U+2028-and-U+2029-literal", "whitespace": "none",
        },
        "schemaContracts": [rvr],
        "evidenceSetContract": {"schemaPath": rvr["path"], "schemaSha256": rvr["sha256"], "schemaPointer": "#/$defs/evidenceSet",
                                "digestRule": "sha256-utf8-rvr-canonical-json-v0-normalized-member-order"},
        "canonicalResultContract": {"schemaPath": rvr["path"], "schemaSha256": rvr["sha256"], "schemaPointer": "#/$defs/canonicalResult",
                                    "outcomeProjection": "/outcome", "reasonCodeProjection": "/reasonCode"},
        "resultHashRules": {"algorithm": "SHA-256", "input": "rvr-canonical-json-v0(canonicalResult)",
                            "encoding": "UTF-8-exactly-once", "output": "lowercase-hex-no-prefix"},
        "reasonCodeNamespace": {
            "verification": sorted(REASON.values()),
            "recomputation": sorted(RECOMPUTE.values()),
            "gateRejections": sorted(GATE.values()),
        },
        "externalContextPolicy": {"mode": "FORBIDDEN_UNLESS_COMMITTED", "ambientInputs": "FORBIDDEN", "immutableCommitments": []},
    }
    PROFILE_PATH.write_text(json.dumps(profile, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    members = [{"path": path, "sha256": sha256(safe_dependency_path(path).read_bytes())} for path in package_members()]
    manifest = {"schema": "rvr.profile-package-manifest.v0", "hashAlgorithm": "sha256-lowercase-hex", "memberCount": len(members),
                "members": members, "packageDigestRule": "sha256-utf8-sorted-path-tab-file-sha256-lf-rows-manifest-excluded",
                "packageDigest": sha256(dependency_rows(members))}
    MANIFEST_PATH.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="run the gate")
    parser.add_argument("--write-profile", action="store_true", help="re-pin the profile and manifest (maintainers)")
    parser.add_argument("--draft", action="store_true", help="run every case and print the results without comparing (maintainers)")
    args = parser.parse_args()
    if args.write_profile:
        write_profile()
        return 0
    if args.draft:
        print(json.dumps(run_gate(compare=False), indent=2, sort_keys=True))
        return 0
    if args.check:
        print(json.dumps(run_gate(), indent=2, sort_keys=True))
        return 0
    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
