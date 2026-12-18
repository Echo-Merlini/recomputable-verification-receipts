# RVR Lean proof replay profile v0

Status: experimental external profile, for review.

## 1. Authority and scope

This file will be the complete verification specification for profile
`lean-proof-replay-v0`. Its exact bytes will be committed by the Verification
Profile. Lean, `leanchecker`, any single-module replay tool, the scripts that
ran a replay, and this package's adapter are implementations; none of them is
authoritative.

The profile covers one kind of claim: that the Lean kernel re-accepts every
target module of a Lean library built from one pinned commit. It does not cover
what the theorems state, whether the kernel itself is correct, or whether a
build cache matches its source.

A receipt under this profile is recomputed from the committed evidence: the
normalized module verdict table, the controls, the dependency check and the
build result. Recomputing it does not rerun Lean. Rerunning Lean produces new
evidence, which is a new receipt for the same claim (section 9).

## 2. Proposition and boundaries

The proposition identifier is:

```text
rvr.lean-proof-replay.v0.kernel_reaccepts_all_targets
```

For `VERIFIED` it means:

> Every module in the claim's target set, built from the claim's commit with the
> claim's toolchain and dependency revisions, was re-accepted by the Lean kernel
> through a replay tool the profile allows, and the replay's negative control was
> rejected.

Boundaries:

- **Not a review of the statements.** A theorem that states the wrong thing is
  still re-accepted.
- **Same kernel.** `leanchecker` replays declarations through the same kernel
  as Lean. The profile does not claim an independent kernel.
- **Source versus cache.** The claim names how the checked files were obtained:
  `source` (built from the commit in the run) or `cache` with the archive's
  SHA-256. A cached run shows the kernel accepts those files, not that they match
  the source.
- **Architecture is not part of the claim.** A run on another architecture is the
  same claim with different evidence; the architecture belongs in a separate
  attestation (section 11).

## 3. Byte contracts

- Every identity-bearing object: `rvr-canonical-json-v0` (RVR v0 section 4).
  Counts are canonical unsigned decimal strings.
- Evidence members: SHA-256 of exact raw bytes (RVR v0 section 5).
- Module names: Lean's dotted names as UTF-8 strings, compared as exact
  strings, sorted by Unicode scalar value where an order is needed.

## 4. Claim

The claim is exactly:

```text
schema        rvr.claim.lean-proof-replay.v0
proposition   rvr.lean-proof-replay.v0.kernel_reaccepts_all_targets
subject       { repository, commit, libraryRoot }
toolchain     { release, commit }
dependencies  [ { name, rev } ... ]       sorted by name, unique names
targets       { rule, modules: [ ... ] }  modules sorted, unique, non-empty
builtFrom     { mode, archiveSha256 }
```

- `subject.repository` is the repository's canonical URL; `subject.commit` the
  full 40-hex commit; `subject.libraryRoot` the directory, relative to the
  repository root, that holds `lakefile` and `lake-manifest.json` (`.` for the
  root).
- `toolchain.release` is the release the library's `lean-toolchain` file names
  (for example `leanprover/lean4:v4.36.0`); `toolchain.commit` the Lean commit
  that release reports.
- `dependencies` lists every package in the library's `lake-manifest.json` at
  `subject.commit`, with the revision it pins.
- `targets.rule` names the rule that produced the module list from the source
  tree (section 12); `targets.modules` is the list itself. The claim is about
  exactly these modules.
- `builtFrom.mode` is `SOURCE` (built from `subject.commit` in the run; then
  `archiveSha256` is `null`) or `CACHE` (the checked files came from an archive
  whose SHA-256 is `archiveSha256`).

The architecture, the operating system, the C compiler, the machine and the
person who ran the replay are not in the claim (section 11).

## 5. Evidence closure

The evidence set has exactly these members, sorted by `id`. Every `PRESENT`
member has media type `application/json; profile=rvr-canonical-json-v0`, and its
payload MUST be the exact canonical bytes of its object.

| id | Required | Content |
|---|---|---|
| `axioms-report` | optional | 5.5 |
| `build-result` | yes, `PRESENT` | 5.4 |
| `controls` | yes, `PRESENT` | 5.2 |
| `dependency-check` | yes, `PRESENT` | 5.3 |
| `verdict-table` | yes; `PRESENT` or `UNAVAILABLE` | 5.1 |

### 5.1 Module verdict table (decisive)

```text
schema  rvr.lean-proof-replay.verdict-table.v0
rows    [ { module, verdict, tool, fallbackFrom } ... ]   sorted by module
```

One final row per target, exactly. No times. `tool` is a tool id the profile
allows (section 6). Verdicts:

| Verdict | Meaning |
|---|---|
| `ACCEPTED` | the kernel re-accepted every declaration of the module |
| `REJECTED` | the kernel rejected a declaration of the module |
| `OVER_BUDGET` | the replay did not finish within its time budget; nothing is concluded |
| `CRASHED` | the replay tool stopped on a signal; nothing was checked |

`fallbackFrom` is `null`, or `{ tool, verdict }` naming an earlier attempt and
its verdict when a later attempt produced the final row:

- after `CRASHED`, the final row MUST come from a different tool (the same tool
  would crash again; lean-sphincs' six parent modules under `leanchecker`, then
  `leanvm-kernel-replay`);
- after `OVER_BUDGET`, the final row MAY come from the same tool with a longer
  budget (lean-sphincs' `Proof.Qrpm.Assembly.CoreMain` on aarch64: over 1,500 s,
  then accepted in 1,764 s) or from a different tool.

A row with a `fallbackFrom` MUST be `ACCEPTED` or `REJECTED`. Earlier attempts
therefore stay visible in the decisive evidence, and coverage stays exact.
Whenever the final row comes from a different tool than the earlier attempt, after
`CRASHED` or after `OVER_BUDGET`, that tool needs positive controls (5.2). A
retry with the same tool after `OVER_BUDGET` does not, since its controls are the
tool's own.

### 5.2 Controls (decisive)

```text
schema  rvr.lean-proof-replay.controls.v0
tools   [ { tool, identity, negativeControl, positiveControls } ... ]  sorted by tool
```

- `identity` is the tool's identity as pinned in section 6; a different value is
  a gate rejection.

- `negativeControl` is `{ fixtureSha256, rejected, expectedReason }`: the
  fixture is a theorem added without the kernel's check; `rejected` says the
  tool rejected it; `expectedReason` says it was rejected for that reason (the
  replay of the unchecked declaration), not for another.
- `positiveControls` is a list of `{ module, verdict }`, sorted by module: for
  a tool that produced a final row after another tool's attempt (`CRASHED` or
  `OVER_BUDGET`), modules the first tool accepted, replayed again by this tool.
  Empty otherwise.

Every tool that appears in the verdict table, as `tool` or in `fallbackFrom`,
MUST have exactly one entry here.

### 5.3 Dependency check (decisive)

```text
schema    rvr.lean-proof-replay.dependency-check.v0
source    how checkedOut was observed
packages  [ { name, pinned, checkedOut } ... ]   sorted by name
```

One entry per claim dependency, with the revision the manifest pins and the
revision that was checked out when the build ran. `checkedOut` is observed, never
copied from `pinned`: `source` says how (for the vectors, `git rev-parse HEAD` of
each package checkout in the run's published build archive). Which archive a run
was read from is provenance, kept outside the evidence (`vectors.json`
`observedFrom`), so two runs that observed the same revisions keep the same
evidence.

### 5.4 Build result (decisive)

```text
schema         rvr.lean-proof-replay.build-result.v0
mode           SOURCE or CACHE
command        the build command, as run (SOURCE), or null
succeeded      true or false
archiveSha256  the SHA-256 of the archive as read (CACHE), or null
```

### 5.5 Axioms report (optional)

```text
schema    rvr.lean-proof-replay.axioms-report.v0
theorems  [ { name, axioms: [ ... ] } ... ]   sorted by name; axioms sorted
```

Keyed by fully qualified theorem name, for the theorems selected, with the
axioms each one uses. An absent member means "not collected", never "no axioms";
an empty `axioms` list means "collected, none". This profile records the report
in the evidence and does not judge it: the acceptable-axiom policy is separate
from the replay verdict.

### 5.6 Provenance (not part of the evidence set)

Build and replay logs, times, scheduler jobs, platform details and build trees
are kept outside the receipt, in a dataset referenced by digest from the
attestation (section 11). They do not affect the outcome.

## 6. Admission (gate rejections, not outcomes)

The Verification Profile lists the allowed replay tools by id and identity:

| Tool id | Identity |
|---|---|
| `leanchecker` | `toolchain-release`: the `leanchecker` shipped with the claim's toolchain release |
| `leanvm-kernel-replay` | `sha256:718c59abfd093f765ee28bba2d8b7352ce83a00744238f00d03d4fd40dd5debc`: leanVM `formal/tools/KernelReplay.lean` at leanVM `1dc25498` (Apache-2.0), by the SHA-256 of that source file |

Each controls entry carries its tool's identity, and the gate compares it with
this table.

A run is rejected at the gate, with no outcome, when:

| Gate reason | Condition |
|---|---|
| `rvr.lean-proof-replay.v0.gate.dependency_off_pin` | `dependency-check` does not list exactly the claim's dependencies, or any `checkedOut` differs from its `pinned` or from the claim's `rev` |
| `rvr.lean-proof-replay.v0.gate.checker_unsound` | any tool's negative control was not `rejected`, or was rejected for another reason |
| `rvr.lean-proof-replay.v0.gate.fallback_control_failed` | a tool that produced a final row after another tool's attempt (`CRASHED` or `OVER_BUDGET`) has no positive controls, or one that is not `ACCEPTED` |
| `rvr.lean-proof-replay.v0.gate.tool_identity_mismatch` | a controls entry's `identity` is not the identity pinned for its tool |
| `rvr.lean-proof-replay.v0.gate.build_mode_mismatch` | `build-result.mode` differs from the claim's `builtFrom.mode`, or (`CACHE`) its `archiveSha256` differs from the claim's |
| `rvr.lean-proof-replay.v0.gate.table_coverage_mismatch` | the table's modules are not exactly the claim's targets, one row each |
| `rvr.lean-proof-replay.v0.gate.tool_not_allowed` | a row or a control names a tool the profile does not allow, or a tool in the table has no controls entry |
| `rvr.lean-proof-replay.v0.gate.fallback_malformed` | a `fallbackFrom` breaks 5.1 |
| `rvr.lean-proof-replay.v0.gate.member_not_canonical` | a member's bytes are not the exact `rvr-canonical-json-v0` encoding of its object |
| `rvr.lean-proof-replay.v0.gate.claim_malformed` | the claim's dependencies or targets are not unique and sorted |
| `rvr.lean-proof-replay.v0.gate.axioms_report_malformed` | the axioms report's theorems or axioms are not unique and sorted |

plus RVR v0's generic gates for malformed objects, identity failures,
contradictory projections and closure failures.

## 7. Deterministic procedure

Given the claim, the evidence set and its payloads, in order:

0. Schema and closure gates (RVR v0 section 9): members, media types,
   canonical bytes, lengths and digests.
1. `dependency-check`: gate `dependency_off_pin` (section 6).
2. `controls`: gates `tool_not_allowed`, `tool_identity_mismatch`, then
   `checker_unsound`.
3. `build-result`: gate `build_mode_mismatch`.
4. If `build-result.succeeded` is `false`: the table MUST be `UNAVAILABLE`
   (otherwise gate `rvr.gate.evidence_closure_incomplete`); the outcome is
   `UNVERIFIABLE / rvr.lean-proof-replay.v0.build_failed`.
5. If `verdict-table` is `UNAVAILABLE` (the build succeeded):
   `UNVERIFIABLE / rvr.lean-proof-replay.v0.replay_evidence_unavailable`.
6. `verdict-table`: gates `table_coverage_mismatch`, `tool_not_allowed`,
   `fallback_malformed`, then `fallback_control_failed` (it needs the table to
   know which tool produced a row after another's attempt).
7. Any `REJECTED` row: `REFUTED / rvr.lean-proof-replay.v0.module_rejected`.
8. Otherwise any `OVER_BUDGET` or `CRASHED` row:
   `UNVERIFIABLE / rvr.lean-proof-replay.v0.not_checked`.
9. Otherwise every row is `ACCEPTED`: `VERIFIED / rvr.lean-proof-replay.v0.all_accepted`.

The `axioms-report`, when present, is validated (shape, sorted, unique names)
and its digest recorded in the result; it never changes the outcome.

## 8. Outcomes, reason codes and canonical result

| Situation | Outcome | Reason code |
|---|---|---|
| every target `ACCEPTED`, controls as required, dependencies on pin, build succeeded | `VERIFIED` | `rvr.lean-proof-replay.v0.all_accepted` |
| any target `REJECTED` | `REFUTED` | `rvr.lean-proof-replay.v0.module_rejected` |
| a target `OVER_BUDGET` or `CRASHED`, none `REJECTED` | `UNVERIFIABLE` | `rvr.lean-proof-replay.v0.not_checked` |
| build failed, replay evidence committed `UNAVAILABLE` | `UNVERIFIABLE` | `rvr.lean-proof-replay.v0.build_failed` |
| build succeeded, replay evidence committed `UNAVAILABLE` | `UNVERIFIABLE` | `rvr.lean-proof-replay.v0.replay_evidence_unavailable` |

The canonical result is:

```text
schema      rvr.result.lean-proof-replay.v0
proposition rvr.lean-proof-replay.v0.kernel_reaccepts_all_targets
outcome     projected into the receipt
reasonCode  projected into the receipt
evaluation  {
  procedure          lean-proof-replay-v0-procedure
  targets            number of target modules
  accepted, rejected, overBudget, crashed   counts of final rows by verdict
  firstRejected      the first REJECTED module in table order, or null
  axiomsReportSha256 the member's digest, or null when absent
}
```

The result holds what the run concluded, not how it got there: which tool
produced each final row, and which rows needed an earlier attempt, stay in the
verdict table. So two runs that reach the same verdicts for the same targets have
the same canonical result even when one needed a fallback and the other did not;
they then differ only in the evidence set (section 9).

All counts are canonical unsigned decimal strings. Fields the procedure did not
reach are `null`. A result whose counts contradict its outcome (for example
`VERIFIED` with a non-zero `rejected`) is malformed (gate
`rvr.gate.schema_invalid`).

## 9. Recomputation and agreement between runs

Recomputing a receipt follows RVR v0 section 9, in its order: the original
receipt, its result digest and its projections are validated before candidate
payload availability, so a receipt whose outcome contradicts its result is a gate
rejection (`rvr.gate.result_projection_mismatch`) even when a committed payload
is also missing. Two independent runs of the same claim agree at two levels:

- **Outcome agreement:** equal claim, profile and result digests.
- **REPRODUCED:** the above, and an equal evidence-set digest.

Two runs can reach the same outcome with different evidence, for example one
that needed a fallback tool for some modules and one that did not, or one on
another architecture.

## 10. Vectors

`vectors.json` names four real runs, whose claim and evidence objects are in
`real-runs/`, built from the runs' logs by `convert_run.py`:

- EthLib `c4474ed4`, x86_64, built from source: 2,329 targets, `VERIFIED`;
- EthLib `c4474ed4`, aarch64, built from source with a different C compiler:
  2,329 targets, `VERIFIED`, no fallback on either architecture;
- lean-sphincs `d06a1ad1` `formal/`, x86_64, built from source: 1,753
  targets, `VERIFIED`; 6 parent modules accepted by `leanvm-kernel-replay` after
  `leanchecker` crashed on them;
- lean-sphincs `d06a1ad1`, aarch64, built from source with a different C
  compiler: `VERIFIED`; the same 6 fallbacks, and
  `Proof.Qrpm.Assembly.CoreMain` accepted by `leanchecker` after an
  `OVER_BUDGET` attempt.

The two EthLib runs have the same claim, the same evidence set and the same
canonical result: the aarch64 run REPRODUCES the x86_64 one. The two lean-sphincs
runs have the same claim and the same canonical result; their evidence differs in
one verdict-table row. They agree at the outcome level, not at the REPRODUCED
level (section 9). The gate also builds, from the
x86_64 run, the required pair with and without the fallback, and every RVR v0
section 10 falsification case for this profile; `expected.json` freezes the
results.

The full sets behind the real runs (logs, build trees, per-run records) are kept
outside this package and referenced by digest from the runs' attestations.

## 11. Attestation (outside the receipt)

Who ran a replay, where, when and on what architecture goes in a separate
attestation that references the receipt's digests. It is self-reported until
signed. Signing and chaining are outside v0.

## 12. Open questions

- The exact target rule for libraries whose modules declare nothing.
- Whether the time budget is part of the profile or of the claim.
