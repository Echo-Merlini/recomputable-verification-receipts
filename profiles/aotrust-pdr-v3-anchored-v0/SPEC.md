# RVR AOTrust PDR v3 anchored profile v0

Status: experimental external profile.

## 1. Authority and source identity

This file is the complete verification specification for profile
`aotrust-pdr-v3-anchored-v0`. Its exact bytes are committed by the Verification
Profile (see `conformanceVectorSet` and `profileSchemaContract`).

The executable base case uses exactly three vendored live artifacts:

```text
upstream/receipt_239b.bin
  byte length: 239
  SHA-256: d0ea3c459691f6a1f2dad54d53c93a2437dd0bcd470f0d68787d85b3c0db4bde

upstream/verify_snapshot.json
  byte length: 1084
  SHA-256: 0af9f9e5b049a85f4d0dbce9e3a8b3c9662b7da41a8314ce41683111819ea437

upstream/jwks.json
  byte length: 257
  SHA-256: 6ea8a23cfdfaa3d561e322635c960bc0a9b529577402da489dbdcd27afdb8471
  kid: 1IO8CqvLqS030_sA040Gn0okbAOX4OTK4QHC3mfl6fM
  subject: notary-node.near
```

Evaluation does not call the producer, `/v1/pdr/verify`, a NEAR RPC, a key
directory, a package registry, or any live service. The JWKS is a pinned
normative dependency (`requiredForRecomputation: true`). It is read, hashed,
and used only after its digest matches the profile pin.

## 2. Exact proposition and boundary

The proposition identifier is:

```text
aotrust.pdr.v3.receipt_in_anchor_log
```

For `VERIFIED`, it means:

> The exact 239-byte receipt carries a valid Ed25519 signature over the exact
> NEP-413 envelope, its SHA-256 equals the `pdr_digest` of the 145-byte leaf
> record, the leaf record hashes to the RFC 9162 leaf, the committed inclusion
> proof at the committed index and tree size reproduces the committed anchor
> root, and the committed anchor record agrees with the proof snapshot and the
> claim.

The profile does not establish that the anchor is final on NEAR, that
`near_anchor_tx` is confirmed by a node, that the log operator is honest, or
that the anchor log is globally unique. `tx_verified_on_chain` and `valid`
flags in the snapshot are producer claims and are not trusted. The profile
verifies only the bytes and cryptographic relations above.

## 3. Identity and byte contracts

RVR claim, evidence-set, receipt, and canonical-result identities use frozen
`rvr-canonical-json-v0`. JSON numbers therefore do not occur in those identity
objects. Counts, byte lengths, sequence numbers, tree sizes, and indexes are
decimal strings matching `^(0|[1-9][0-9]*)$`.

The three external payloads are byte contracts:

- `pdr-receipt`: exact 239 binary bytes.
- `merkle-path`: exact UTF-8 JSON snapshot bytes. Parsed with duplicate-member
  rejection; JSON numbers are allowed because this is an external artifact,
  not an identity-bearing RVR object.
- `anchor-record`: exact `rvr-canonical-json-v0` bytes of the four-field
  committed anchor record. Non-canonical bytes or non-string numbers are a
  form rejection.

The canonical anchor record is:

```text
{"near_tx":"5WyHWEe7s1pL7qhG9vxGD7fykRN5jeb93HVN2Y6ihLTZ","root":"6cf32e7d4dbe43b530d6564a07df095c39848037b4561a398101865698bfde25","seq":"117","size":"292"}
```

## 4. Evidence closure

The claim names exactly three evidence members:

```text
pdr-receipt
merkle-path
anchor-record
```

The evidence set is sorted by member `id` before RVR canonical hashing. Each
present descriptor commits the payload byte length and SHA-256. An `UNAVAILABLE`
descriptor produces the profile's semantic `UNVERIFIABLE` result. A
`PRESENT` descriptor whose payload cannot be resolved in recomputation produces
`CANNOT_RECOMPUTE / rvr.recompute.committed_evidence_unavailable` before
evaluation. These cases MUST NOT collapse.

No outcome-relevant ambient input is permitted. A hidden live JWKS URL, RPC
endpoint, key, snapshot, or clock is a closure gate rejection.

## 5. Deterministic verification procedure

For complete, well-formed inputs, the adapter performs the following in order.
The first failed semantic step selects the `REFUTED` reason.

1. **Receipt form.** The receipt is exactly 239 bytes. Otherwise
   `REFUTED / aotrust.pdr.v0.signature_invalid` with `signatureCheck =
   NOT_PERFORMED`.
2. **Signature.** Split `payload175 || signature64`. Build
   `envelope = u32_le(2147484061) || u32_le(175) || payload175` (183 bytes).
   Verify Ed25519 (RFC 8032) over `envelope` under the pinned JWKS
   `OKP/Ed25519` key. Failure is `REFUTED /
   aotrust.pdr.v0.signature_invalid`.
3. **Leaf binding.** Require `leaf_data` of 145 bytes, `kind == 0x10`, and
   `sha256(receipt) == leaf_data[33:65]`. Also require
   `snapshot.payload_hash == leaf_data[73:105]` and
   `leaf_data[65:73] // 10^9 == snapshot.timestamp_utc`. Failure is
   `REFUTED / aotrust.pdr.v0.leaf_mismatch`.
4. **Inclusion.** Compute `leaf = SHA-256(0x00 || leaf_data)` and evaluate the
   RFC 9162 §2.1.3 fn/sn algorithm with `index = snapshot.anchor_index`,
   `size = snapshot.anchor_size`, and `path = snapshot.merkle_path`. Require
   the computed root to equal `snapshot.anchor_root`. Failure is
   `REFUTED / aotrust.pdr.v0.inclusion_mismatch`.
5. **Anchor binding.** Require all of:
   - `anchor-record.root == snapshot.anchor_root == claim.anchorRoot`;
   - `anchor-record.seq == str(snapshot.anchor_seq)`;
   - `anchor-record.size == str(snapshot.anchor_size)`;
   - `anchor-record.near_tx == snapshot.near_anchor_tx`;
   - `0 <= snapshot.anchor_index < snapshot.anchor_size`.

   Failure is `REFUTED / aotrust.pdr.v0.anchor_root_mismatch`.
6. Passing every step yields `VERIFIED /
   aotrust.pdr.v0.receipt_verified`.

`signatureCheck`, `leafCheck`, `inclusionCheck`, and `anchorCheck` carry
`VALID|INVALID|MATCH|MISMATCH|NOT_PERFORMED` as applicable.

## 6. Recomputation and failure ownership

Stored receipt identity and outcome/reason projections are checked before
candidate evaluation. A contradictory projection is a gate rejection.

A missing or digest-mismatched pinned JWKS returns `CANNOT_RECOMPUTE` with
`rvr.recompute.normative_dependency_unavailable` or
`rvr.recompute.normative_dependency_identity_mismatch` and
`evaluationPerformed = false`.

A complete, well-formed mutation is evaluated. A changed receipt, leaf record,
inclusion path, or anchor record is a real semantic negative control: it
produces `REFUTED` and returns `DIVERGED` against the fixed receipt.

The profile-specific constraints file is hash-checked before parsing or use.
Outcome-relevant hidden state is rejected and never reported as reproduced.

## 7. Known discrepancies with the drafting brief

### 7.1 `global_seq` versus anchor sequence

The drafting brief (§3.2) records `leaf_data.global_seq == 285` while the
committed anchor record has `seq == 117`. Section 5.6 of the brief asks the
profile to refute when `leaf_data.global_seq != anchor seq`. On the exact live
bytes these values differ (`285 != 117`), so that literal rule would refute a
genuinely valid receipt and contradict the mandatory exact `VERIFIED` case.

This profile therefore does not equate `global_seq` with the anchor sequence.
`global_seq` remains cryptographically bound because it is part of the hashed
145-byte leaf record: mutating it breaks the inclusion root. The anchor record
sequence is bound instead to the committed snapshot's `anchor_seq`, and a
mismatch there is `REFUTED / aotrust.pdr.v0.anchor_root_mismatch`.

### 7.2 Inclusion root versus anchor-record root

Section 5.5 of the brief says a leaf/path that does not reduce to the
`anchor-record.root` is `inclusion_mismatch`, while §7.4 requires that swapping
`anchor-record.root` yields `anchor_root_mismatch`. Those two rules collide on
the latter mutation. This profile resolves the collision by:

- `inclusionCheck`: computed root must equal the committed proof snapshot's
  `anchor_root`; otherwise `inclusion_mismatch`;
- `anchorCheck`: the anchor record's root must equal both the snapshot root and
  the claim root; otherwise `anchor_root_mismatch`.

A mutated inclusion path is therefore still `inclusion_mismatch`, and a mutated
anchor record root is `anchor_root_mismatch`, as the mandatory cases require.
