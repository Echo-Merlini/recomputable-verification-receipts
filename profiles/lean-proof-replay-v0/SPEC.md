# RVR Lean proof replay profile v0

Status: DRAFT skeleton, for review. Not yet a pinned profile: no adapter, schemas,
vectors or manifest yet, and no digests. Sections marked TO WRITE are planned,
not specified.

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

TO WRITE. Planned fields:

- `subject`: repository, full commit, library path within the repository;
- `targets`: the target module set, as a sorted list or its digest, and the
  rule that produced it (for example "every source module except those that
  declare nothing");
- `toolchain`: Lean release and its commit;
- `dependencies`: every Lake package with its pinned revision;
- `builtFrom`: `source`, or `cache` with the archive SHA-256;
- `proposition`: the identifier in section 2.

## 5. Evidence closure

TO WRITE. Planned members:

### 5.1 Module verdict table (decisive)

One final row per target, exactly. A row: module name, verdict, the replay tool
that produced it. No times. Verdicts:

| Verdict | Meaning |
|---|---|
| `ACCEPTED` | the kernel re-accepted the module |
| `REJECTED` | the kernel rejected a declaration of the module |
| `OVER_BUDGET` | the replay did not finish within the profile's budget |
| `CRASHED` | the replay tool stopped on a signal; nothing was checked |

A module that one tool could not check and another tool then accepted has one
final `ACCEPTED` row naming the second tool, linked to the first tool's crash and
to the second tool's control results (5.2), so coverage stays exact and the
fallback stays visible.

### 5.2 Controls (decisive)

For every replay tool used: a negative control (a theorem the kernel never
checked) that must be rejected for the expected reason. Where a fallback tool is
used, positive controls: modules the first tool accepted, which the fallback must
also accept.

### 5.3 Dependency check and build result (decisive)

Every dependency checkout against its pinned revision; the build command and
whether it succeeded. A build that failed before replay is `UNVERIFIABLE` only
when the missing replay evidence is committed as `UNAVAILABLE`.

### 5.4 Axioms report (optional)

Keyed by fully qualified theorem name, for a selected theorem list, with the
axioms each one uses. An absent member means "not collected", never "no axioms".
The acceptable-axiom policy is separate from the replay verdict.

### 5.5 Provenance (not required for recomputation)

Build and replay logs, times, scheduler job, platform. Full sets are kept outside
the package and referenced by digest.

## 6. Admission (gate rejections, not outcomes)

- The negative control was accepted: the checker could not fail.
- A dependency was not at its pinned revision.
- The verdict table does not have exactly one final row per target, or names a
  tool the profile does not allow.
- Any other closure failure from RVR v0 section 9.

## 7. Deterministic procedure

TO WRITE: derive the outcome from the committed table, controls, dependency check
and build result, in a fixed order.

## 8. Outcomes, reason codes and canonical result

| Situation | Outcome | Reason code |
|---|---|---|
| every target `ACCEPTED`, controls as required, dependencies on pin, build succeeded | `VERIFIED` | `lean.v0.all_accepted` |
| any target `REJECTED` | `REFUTED` | `lean.v0.module_rejected` |
| a target `OVER_BUDGET` or `CRASHED`, none `REJECTED` | `UNVERIFIABLE` | `lean.v0.not_checked` |
| build failed before replay, replay evidence committed `UNAVAILABLE` | `UNVERIFIABLE` | `lean.v0.build_failed` |

Canonical result: TO WRITE (RVR v0 section 7, plus the counts derived from the
table).

## 9. Recomputation and agreement between runs

Recomputing a receipt follows RVR v0 section 9. Two independent runs of the same
claim agree at two levels:

- **Outcome agreement:** equal claim, profile and result digests.
- **REPRODUCED:** the above, and an equal evidence-set digest.

Two runs can reach the same outcome with different evidence, for example one
that needed a fallback tool for some modules and one that did not, or one on
another architecture.

## 10. Vectors

TO WRITE. Planned:

- real runs, small: the verdict tables and controls of
  - EthLib `c4474ed4`, x86_64, built from source (`VERIFIED`);
  - lean-sphincs `d06a1ad1` `formal/`, x86_64, built from source, 1,747 modules
    by `leanchecker` and 6 by a single-module replay after `leanchecker` crashed
    on them (`VERIFIED`);
  - lean-sphincs `d06a1ad1`, aarch64, built from source with a different C
    compiler (`VERIFIED`): the same claim with different evidence;
- the required test pair: two runs that both accept every target, one with the
  fallback for some modules and one without: outcome agreement, not REPRODUCED;
- the RVR v0 section 10 falsification cases, applied to this profile: one row
  changed to `REJECTED` (`DIVERGED`, `REFUTED`); a `CRASHED` row (`UNVERIFIABLE`
  plus `REPRODUCED`); a missing table (`CANNOT_RECOMPUTE`); an accepted negative
  control and an off-pin dependency (gate rejections).

The full sets behind the real runs (logs, build trees, per-run records) are kept
in a separate dataset and referenced by digest from the provenance members.

## 11. Attestation (outside the receipt)

Who ran a replay, where, when and on what architecture goes in a separate
attestation that references the receipt's digests. It is self-reported until
signed. Signing and chaining are outside v0.

## 12. Open questions

- The exact target rule for libraries whose modules declare nothing.
- Whether the time budget is part of the profile or of the claim.
