# RVR BrainChain ERC-8510 day record profile v0

Status: experimental external profile, for review.

## 1. Authority and scope

This file is the complete verification specification for profile
`brainchain-erc8510-day-record-v0`. Its exact bytes are committed by the
Verification Profile. BrainChain's gateway, the ERC-8510 reference reader and
this package's adapter are implementations; none of them is authoritative.

The profile checks one ERC-8510 inference receipt issued by BrainChain against
the issuer's day list and the day record logged on BrainChain:

```text
receipt signer:     0x70D882879E1954Ac9A06b693379334Fd131B786D (pinned, section 3)
record chain:       eip155:274663 (BrainChain)
ERC-8510 text:      kurokawasato/ERCs@877bacb487014894755306701ca5b5a94b2cfba8
                    ERCS/erc-8510.md, Git blob bdc5ca20e269990128ad8b59c80da7dfc479d6e4
reference reader:   assets/erc-8510/receipts.mjs, Git blob 7b836d3570548406b4feabc294e44d8e4bdb7721
ERC vectors:        assets/erc-8510/vectors.json, Git blob 14e4d8cacea8116698498a2c6d8b624731de40e5
```

The ERC text is a draft (ethereum/ERCs#2194). Where this file restates an
ERC-8510 rule, the restatement is normative for this profile, and the three
files above, vendored under `upstream/erc-8510/`, are the source it was taken
from. A later ERC revision does not change this profile; a new profile id
would.

## 2. Proposition and boundaries

The proposition identifier is:

```text
brainchain.erc8510.v0.receipt_in_recorded_day_list
```

For `VERIFIED` it means:

> The receipt is a valid ERC-8510 receipt signed by the pinned signer; it is a
> member of a valid day list of that signer, whose root is its receipts' day
> root; and in the committed capture of chain 274663, the day's record under
> ERC-8510's Day records rule is the log the claim names, and it states the
> list's `count` and `root`.

`REFUTED` means one of those fails, and the reason code says which (section
7). There is no `UNVERIFIABLE` outcome (section 9.1).

Boundary, recorded in the canonical result as
`CAPTURE_BOUND_FINALITY_AND_COMPLETENESS_NOT_ESTABLISHED`: every chain fact
comes from the committed capture of JSON-RPC answers. The profile never reads a
chain or an RPC endpoint. It checks that the capture is internally consistent
(each header hashes to its stated hash, each log belongs to a captured header
and to the captured query) and that it covers the right chain, contract and
block range. It does not establish that the RPC that answered was honest or
independent of the issuer, that the blocks are final on BrainChain or on the
chains it settles to, or that the log answer was complete. A verifier who needs
those properties checks the capture against the chain separately.

The profile does not establish who controls the signer key, that the payer
paid, or that the inference was performed. It also does not decide whether a
day without a record is an omission: a capture that ends before the claimed
record is a closure failure, never a refutation.

## 3. Pinned signer

The signer is not a constant of this file. It is read from the pinned
dependency `brainchain-erc8004-registration`, the file
`upstream/brainchain.json` (1416 bytes, SHA-256
`ba5e8b91434854969526c8a50cc79bfe37e0a2f6de6ebfc304067abdd5e341bf`), marked
`requiredForRecomputation`. After its digest matches, it MUST parse as strict
JSON and its `services` MUST hold exactly one object whose `name` is
`inference-receipts`, whose `signer` is an ERC-55 address. That address is the
pinned signer. Anything else is gate `rvr.gate.schema_invalid`.

Source of the file: it is the ERC-8004 registration file served at
`https://usebrainchain.com/agents/brainchain.json`, the `tokenURI` of identities
20423 and 20726 in the ERC-8004 identity registry
`0x8004A169FB4a3325136EB29fA0ceB6D2e539a432` on Robinhood Chain
(eip155:4663), read at block 136979050 on 13 December 2026. The chain commits
the URL, not the file. The file's bytes are pinned here by SHA-256, and the
provenance is in `vectors.json`. The file names the signer; it does not name
the day-record publishers, which ERC-8510 takes from each day list's
`records`.

## 4. Byte contracts

- Profile objects (claim, evidence descriptor, canonical result, receipt) use
  `rvr-canonical-json-v0`.
- `receipt` and `day-list` payloads are the exact bytes served, media type
  `application/json`. They are parsed as ERC-8510 parses them: UTF-8, then
  JSON, refusing a member name repeated in any object. Their ERC-8510 meaning
  comes from values, so two texts of the same receipt have the same receipt
  hash (and different evidence digests).
- `chain-capture` is one JSON object in `rvr-canonical-json-v0`, media type
  `application/json; profile=rvr-canonical-json-v0`. All JSON-RPC quantities
  and data stay hex strings as the RPC returned them; the capture holds no JSON
  numbers.

## 5. Evidence closure

The evidence set has exactly three members, in this order, all `PRESENT`:
`chain-capture`, `day-list`, `receipt`. A member committed as `UNAVAILABLE` is
gate `rvr.gate.schema_invalid` (section 9.1).

### 5.1 Capture shape

The capture matches `#/$defs/chainCapture`: `schema`
`brainchain.erc8510.chain-capture.v0`, the `rpc` URL and `capturedAt` time as
provenance only, and `calls`, each one `{method, params, result}`:

- exactly one `eth_chainId` and one `eth_blockNumber`, both with no params;
- exactly one `eth_getLogs` with one filter `{address, fromBlock, toBlock,
  topics}`;
- one or more `eth_getBlockByNumber` with params `[number, false]`, whose
  result is a block header without transactions.

No other method is allowed. Its bytes MUST equal their
`rvr-canonical-json-v0` form. Each log has exactly two topics and
`removed: false`. A failure here is gate `rvr.gate.schema_invalid`.

### 5.2 Capture consistency

Gate `brainchain.erc8510.v0.gate.capture_inconsistent` unless:

1. each header's `number` equals its request's `number`, no number is captured
   twice, and keccak256 of the RLP list of its fields equals its `hash`. The
   fields are the 16 London header fields in order (`parentHash`, `sha3Uncles`,
   `miner`, `stateRoot`, `transactionsRoot`, `receiptsRoot`, `logsBloom`,
   `difficulty`, `number`, `gasLimit`, `gasUsed`, `timestamp`, `extraData`,
   `mixHash`, `nonce`, `baseFeePerGas`), followed by any of `withdrawalsRoot`,
   `blobGasUsed`, `excessBlobGas`, `parentBeaconBlockRoot`, `requestsHash` that
   are present; quantities encode as minimal big-endian bytes, the rest as
   their bytes;
2. header timestamps do not decrease with block number;
3. `fromBlock` is at most `toBlock`, which is at most the `eth_blockNumber` answer;
4. every log's `address` is the filter's address in lowercase, its first topic
   is `Inscribed(address,string,bytes)`
   (`0x244e207a9cd78b7adcaf80d0307da9d10d8963bb494b11c3161daa490f86b14d`), its
   second topic is an address padded with 12 zero bytes, its block is within
   `fromBlock` to `toBlock` and has a captured header whose `hash` is the log's
   `blockHash` and whose `timestamp` equals the log's `blockTimestamp` when
   present, and no two logs share a block number and log index.

### 5.3 Coverage

Gate `rvr.gate.evidence_closure_incomplete` unless the capture covers what
the claim and list need:

1. `eth_chainId` is the claim's chain (274663);
2. the filter's `topics` is exactly `[Inscribed]`, so records from every
   sender are visible, publishers or not;
3. `toBlock` is at or above the claim's `recordBlock`;
4. after the day list is read (section 6, step 6): the list's
   `records.network` is the claim's `recordNetwork`, the filter's address is
   the list's `records.contract` (case-insensitive), and the header of
   `fromBlock` is captured with a timestamp before the day's close.

With 5.2.2, point 4 means no block before `fromBlock` can hold a record that
counts, and point 3 means every block up to the claimed record is in the
answer. Whether the answer was complete is the boundary of section 2.

## 6. Deterministic procedure

Given the claim, the evidence set and its payloads, in order:

1. The claim MUST match `#/$defs/claim` and the evidence set
   `#/$defs/evidenceSet` (gate `rvr.gate.schema_invalid`), its members in
   order (gate `rvr.gate.evidence_closure_incomplete`) with the media types of
   section 4 (gate `rvr.gate.schema_invalid`), and each payload MUST match its
   descriptor's length and digest (gate `rvr.gate.identity_mismatch`).
   Semantic evaluation starts after this step.
2. Read the capture: 5.1, 5.2, then 5.3 points 1 to 3.
3. Parse the receipt. Unless it is a valid ERC-8510 receipt (section 8):
   `REFUTED / receipt_invalid`.
4. Unless its `signer` is the pinned signer: `REFUTED / signer_not_pinned`.
5. Parse the day list. Unless it is a valid ERC-8510 day list (section 8):
   `REFUTED / list_invalid`. Unless its `signer` is the pinned signer:
   `REFUTED / signer_not_pinned`. A valid list's `root` is the day root of its
   receipts, so validity covers the fold to the root.
6. Unless the receipt's hash is the hash of one of the list's receipts:
   `REFUTED / receipt_not_in_list`. Record its index and inclusion proof.
7. Check 5.3 point 4. The day's close is `00:00:00Z` of the date after the
   list's `day`, in Unix seconds.
8. Find the day's record among the captured logs, by ERC-8510's Day records
   rule: in order of block number, then log index, ignore a log whose `data` is
   not an ABI-encoded `(string kind, bytes data)` with UTF-8 strings (one
   leading byte-order mark is dropped from each, as the reference reader's
   decoder does), whose `kind` is not `receipts`, or whose `data` is not
   strict JSON of a well-formed record (section 8) with the list's `day` as
   `date` and the list's `signer` as `signer`. Of the rest, the first whose
   sender (second topic) is in `records.publishers` and whose block timestamp
   is at or after the close is the day's record. If there is none:
   `REFUTED / record_not_from_publisher` if the earliest log ignored at that
   last stage was ignored for its sender, `REFUTED / record_before_close` if
   for its block time, and `REFUTED / record_missing` if no log reached that
   stage.
9. Unless the record's `count` equals the list's `count` and its `root` equals
   the list's `root`: `REFUTED / record_root_mismatch`. A later record with
   another root does not change this, and a record with another root ahead of
   the true one refutes the day: the earliest counts.
10. Unless the record's block number and log index equal the claim's
    `recordBlock` and `recordLogIndex`: `REFUTED / record_position_mismatch`.
11. `VERIFIED / receipt_recorded`.

Each verification reason code is `brainchain.erc8510.v0.<name>` with the names
above. Gate reason codes are `brainchain.erc8510.v0.gate.capture_inconsistent`
and the ERC's generic `rvr.gate.schema_invalid`, `rvr.gate.identity_mismatch`,
`rvr.gate.result_projection_mismatch` and `rvr.gate.evidence_closure_incomplete`.
All are listed in the profile's `reasonCodeNamespace`. A gate rejection is
never an outcome and never a recomputation status.

## 7. Reason codes

| Reason | Outcome | Meaning |
| --- | --- | --- |
| `receipt_recorded` | `VERIFIED` | Section 2. |
| `receipt_invalid` | `REFUTED` | The receipt bytes are not a valid ERC-8510 receipt (a changed member breaks the signature). |
| `signer_not_pinned` | `REFUTED` | The receipt or the day list is valid but signed by another key. |
| `list_invalid` | `REFUTED` | The day list is not valid, including a `root` that is not its receipts' day root. |
| `receipt_not_in_list` | `REFUTED` | The receipt is valid and pinned but not in the list. |
| `record_missing` | `REFUTED` | The capture holds no record for the day at all. |
| `record_not_from_publisher` | `REFUTED` | The earliest record for the day was sent by an account outside `records.publishers`. |
| `record_before_close` | `REFUTED` | The earliest record for the day is in a block timestamped before the close. |
| `record_root_mismatch` | `REFUTED` | The day's record states another `count` or `root` than the list. |
| `record_position_mismatch` | `REFUTED` | The day's record states the list, but it is not the log the claim names. |

## 8. ERC-8510 rules used

These follow ERC-8510 at the pinned commit and its reference reader's checks,
in the reader's order. The adapter runs the ERC's `vectors.json` and the
negative cases of the reader's tests against its port at every gate run
(section 10).

Receipt validity: an object with exactly the members `v`, `request`,
`response`, `model`, `upstream`, `tokensIn`, `tokensOut`, `price`, `fee`,
`absorbed`, `judged`, `asset`, `network`, `payer`, `nonce`, `at`, `signer` and
`signature`, each in the type and form the ERC's Receipt table gives, `fee` not
above `price`, `at` a real UTC time; `signature` 65 bytes of lowercase hex with
`v` 27 or 28 and `s` at most half the curve order; and the address recovered
from the signature over keccak256 of `"\x19Ethereum Signed Message:\n32"` and
the receipt hash equal to `signer`. The receipt hash is keccak256 of the UTF-8
canonical form: the members other than `signature` in table order (the
verdict's in its order), each value written as RFC 8785 writes it.

Day list validity: an object with exactly `day`, `signer`, `count`, `root`,
`unreadable`, `records` and `receipts`; `day` a real date; `signer` ERC-55;
`count` and `unreadable` whole numbers; `root` lowercase hex or null;
`records` exactly `network`, `contract` and a non-empty list of distinct
ERC-55 `publishers`; each receipt valid, of the list's day and signer, in
ascending `at` then hash, no receipt or payment repeated; `count` the number of
receipts; `root` their day root. The day root folds receipt hashes in pairs,
each pair hashed as keccak256 of the lower then the higher, an unpaired node
carried up unchanged; an inclusion proof lists the siblings from the leaf up.

Record well-formedness: an object with `kind` `receipts`, `date` a real date,
`signer` ERC-55, `count` a whole number and `root` lowercase hex; other members
are allowed.

## 9. Recomputation and failure ownership

The recomputer holds the receipt, the original canonical result, the claim and
the evidence descriptor; the payloads are supplied as candidate evidence.
Recomputation performs the ERC-8404 steps in the ERC's order:

1. The receipt MUST have exactly the six ERC-8404 members in their shapes and
   the Verification Profile envelope MUST validate against the bootstrap schema
   (gate `rvr.gate.schema_invalid`), with unique dependency ids (gate
   `rvr.gate.identity_mismatch`).
2. The supplied profile's digest MUST equal the receipt's
   `verificationProfileDigest` (gate `rvr.gate.identity_mismatch`), before any
   dependency is read.
3. Only dependencies marked `requiredForRecomputation` are resolved, each read
   once and hashed before it is parsed or used. An unavailable or unresolvable
   one (its path outside the package root, say) returns `CANNOT_RECOMPUTE /
   rvr.recompute.normative_dependency_unavailable`; one whose bytes fail its pin
   returns `CANNOT_RECOMPUTE /
   rvr.recompute.normative_dependency_identity_mismatch`, and those bytes are
   never parsed. This covers the registration file: a missing or substituted
   signer source is `CANNOT_RECOMPUTE`, never `REFUTED`. Then, in order: the
   manifest schema, constraints schema, SPEC.md, RVR schema and registration
   file MUST all be marked required (gate `rvr.gate.schema_invalid`); the
   generic-schema pin MUST be byte for byte the bootstrap schema (gate
   `rvr.gate.identity_mismatch`); the constraints schema is parsed and applied
   to the profile, the RVR schema is parsed and the signer is read (section 3)
   (gate `rvr.gate.schema_invalid`); both contracts' `schemaSha256` MUST be the
   pinned RVR schema's digest (gate `rvr.gate.identity_mismatch`). Last, the
   candidate descriptor is read only to find the members committed as
   `PRESENT` (a descriptor too malformed for that is `rvr.gate.schema_invalid`
   here); any such member without a supplied payload returns
   `CANNOT_RECOMPUTE / rvr.recompute.committed_evidence_unavailable`. None of
   these evaluates.
4. The original receipt, canonical result, claim and evidence descriptor are
   validated: shapes (gate `rvr.gate.schema_invalid`, including a receipt
   outcome outside `VERIFIED` and `REFUTED` and a result whose outcome and
   reason code contradict each other), the claim, evidence-set and result
   identities against the receipt (gate `rvr.gate.identity_mismatch`), and the
   outcome and reason-code projections (gate
   `rvr.gate.result_projection_mismatch`, `resultDigest` preserved).
5. Any outcome-relevant input outside the closure is gate
   `rvr.gate.evidence_closure_incomplete`.
6. to 8. Section 6 is run on the candidate claim and evidence, deriving exactly
   one canonical result.
9. `REPRODUCED` only when the claim, evidence-set, Verification Profile and
   canonical-result identities all equal the receipt's.
10. Otherwise `DIVERGED`: evaluation completed under the fixed profile, and a
    candidate identity or the canonical result differs from the receipt's. A
    changed capture and a changed text of the same receipt are both `DIVERGED`
    even when the derived result is the same, because the evidence-set
    identity differs.

### 9.1 Unavailable evidence

If no RPC answers for chain 274663, there is no capture to commit. A
recomputer without the committed capture's bytes gets `CANNOT_RECOMPUTE /
rvr.recompute.committed_evidence_unavailable` with no evaluation (step 3), and
so does one without the day list or the receipt. Unavailable evidence never
yields `REFUTED`.

For the same reason the profile does not evaluate a descriptor that commits a
member as `UNAVAILABLE`: ERC-8404 would have it derive `UNVERIFIABLE`, which
this profile never does. Such a descriptor is gate `rvr.gate.schema_invalid`.
The ERC-8404 falsification case "`UNVERIFIABLE` plus `REPRODUCED`" therefore
does not apply to this profile.

## 10. Conformance

`vectors.json` and `expected.json` (CC0-1.0) are the conformance set, marked
`requiredForRecomputation: false`. The base case is BrainChain's receipt of 19
November 2026, its day list as served and the capture of block 3719's record.
Each semantic case changes one thing in that evidence; each gate case breaks
one rule of sections 5 and 6. The package audit also checks every vendored
file against its pin and Git blob, runs the ERC-8510 `vectors.json` and the
reader's negative test cases through the adapter's port, and requires the
live day list, record log and signer to equal the ERC's own public vector.
None of the audit is semantic recomputation.
