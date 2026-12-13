# brainchain-erc8510-day-record-v0

An ERC-8404 (Recomputable Verification Receipts) profile for BrainChain's
ERC-8510 inference receipts. Status: experimental, for review.

A receipt says whether one ERC-8510 receipt is signed by BrainChain's pinned
signer, is a member of that day's list, folds to the day root, and whether that
root is the day record logged on BrainChain (eip155:274663) under ERC-8510's
earliest-record rule. Anyone holding the evidence closure (the receipt, the day
list and a committed capture of the chain's JSON-RPC answers) can recompute it
without network access.

The signer comes from the `inference-receipts` service in BrainChain's ERC-8004
registration file, the `tokenURI` of identities 20423 and 20726 on Robinhood
Chain, pinned here by SHA-256 (`upstream/brainchain.json`). If the capture,
the day list or the pinned signer source is unavailable, recomputation returns
`CANNOT_RECOMPUTE` without evaluating, never `REFUTED`. The profile states no
claim about the RPC's independence, about finality, or about the log answer's
completeness; see `SPEC.md` section 2.

`SPEC.md` is the authority. `adapter.py` is an independent, standard-library
Python implementation; it does not import BrainChain code or call any network.
Its generic scaffolding is changed from the reference profiles in
pipavlo82/recomputable-verification-receipts (Apache License 2.0). Its
ERC-8510 checks are a port of the reference reader at
kurokawasato/ERCs@877bacb4 (CC0-1.0), vendored with the ERC text and vectors
under `upstream/erc-8510/`.

Run the gate from the package root (the directory holding `profiles/` and
`conformance/`):

```bash
python profiles/brainchain-erc8510-day-record-v0/adapter.py --check
python profiles/brainchain-erc8510-day-record-v0/test_profile.py
```

The base vector is BrainChain's receipt of 19 November 2026, recorded in block
3719. Twenty semantic cases change one thing in that evidence and cover every
`REFUTED` reason code; 31 gate cases break one capture or closure rule each.

## Licence

The data and vectors in this package (`vectors.json`, `expected.json` and the
captured files under `upstream/`, other than `upstream/erc-8510/`) are released
under CC0-1.0. The files under `upstream/erc-8510/` are CC0-1.0 as published
with ERC-8510. The code follows this repository's licence, Apache-2.0.
