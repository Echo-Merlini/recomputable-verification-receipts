# Recomputable Verification Receipts

This repository defines a generic, implementation-neutral core for
Recomputable Verification Receipts (RVR).

RVR separates two axes:

- verification outcome: `VERIFIED`, `REFUTED`, or `UNVERIFIABLE`;
- recomputation status: `REPRODUCED`, `DIVERGED`, or `CANNOT_RECOMPUTE`.

The v0 thin slice is intentionally small. It establishes content-addressed
Verification Profiles, exact canonical bytes, evidence closure, canonical
result identity, projection checks, and mechanically distinct failure paths.
It has no dependency on ReceiptOS, TSEI, Protected Relation Fixtures, an
on-chain registry, or a particular producer implementation.

The v0 Verification Profile format has a generic manifest boundary plus a
separately pinned profile-specific constraints schema. Normative dependency
paths resolve from an explicit supplied profile package root; they are never
interpreted relative to ambient process state.

Run the gate:

```bash
python conformance/rvr-v0/adapter.py --check
bun conformance/rvr-v0/adapter.ts --check
```

Run the test entrypoint used by CI:

```bash
python -m unittest discover -s tests -p "test_*.py"
```

The Verification Profile and its committed contracts are authority. The
independent Python and TypeScript adapters are cross-implementation evidence
of conformance; neither implementation is authoritative.

## RC2 review and discussion lane

The frozen [`v0.0.1-rc.2` baseline](docs/review/RVR_V0_0_1_RC2_BASELINE.md)
is followed by non-normative review material that does not change its profile
or package identities:

- an [independent Rust implementation/reviewer](review/rc2-independent-rust/README.md);
- an [ERC-overlap audit](docs/review/ERC_OVERLAP_AUDIT_RC2.md);
- the [first ERC-8281/OCP external-profile design](docs/profiles/RVR_ERC_8281_OCP_PROFILE_DESIGN.md);
- the [executable ERC-8281 committed-receipt-snapshot profile](profiles/erc8281-committed-receipt-snapshot-v0/README.md);
- the frozen [Invinoveritas v12 signed-verdict profile](profiles/invinoveritas-signed-verdict-v0/README.md)
  and its additive [v17 profile revision](profiles/invinoveritas-signed-verdict-v1/README.md),
  which verify deterministic artifact, policy, event, signature, decision, and
  freshness-commitment bindings without claiming to reproduce the producer's
  LLM judgment or Bitcoin canonicality;
- the [executable Judge Protocol ERC-8183 ruling profile](profiles/judge-protocol-rvr-v0/README.md),
  which re-derives an evaluator's ruling under its four deterministic checks
  from a chain snapshot frozen at a named block and the deliverable bytes,
  without claiming chain canonicality;
- the [executable BrainChain ERC-8510 day record profile](profiles/brainchain-erc8510-day-record-v0/README.md),
  which checks an inference receipt against its pinned signer, its day list and
  the day record in a committed capture of BrainChain's logs, without claiming
  RPC independence, finality or log completeness;
- the preserved [pre-ERC Magicians proposal source](docs/proposals/RVR_MAGICIANS_PROPOSAL.md),
  retained as discussion history rather than current status.

RVR is now assigned **ERC-8404** (Standards Track: ERC, status Draft). The
[formal proposal PR is open](https://github.com/ethereum/ERCS/pull/1980), and
the continuing public discussion is
[ERC-8404: Recomputable Verification Receipts](https://ethereum-magicians.org/t/erc-8404-recomputable-verification-receipts/29521).

The ERC-8281 author has confirmed the commitment/inclusion versus semantic
recomputation boundary described by the overlap audit. That review also records
the immutable-chain-snapshot requirement implemented by the executable
ERC-8281 external profile above. The formal ERC-8404 review remains open to
editor and community feedback.

## License

Licensed under the [Apache License 2.0](LICENSE).
