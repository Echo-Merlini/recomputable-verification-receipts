# AOTrust PDR v3 anchored profile v0

This directory is an executable external Verification Profile for RVR. It
verifies that an exact AOTrust PDR v3 receipt is committed as a leaf of an
RFC 9162 anchor log and that the anchor root is the committed anchor root.

The profile executes five deterministic relations against bytes vendored in
`upstream/`:

1. Ed25519 signature over the NEP-413 envelope
   `u32_le(2147484061) || u32_le(175) || payload175` under the pinned
   `notary-node.near` JWKS key.
2. `sha256(receipt_239b.bin)` equals `leaf_data` bytes `33..65`.
3. `leaf_data` is the exact 145-byte log record
   `kind(0x10) || prev_leaf_hash || pdr_digest || ts_ns || payload_hash ||
   agent_pubkey || global_seq`.
4. The RFC 9162 §2.1.3 fn/sn inclusion proof for `leaf = SHA-256(0x00 ||
   leaf_data)` at `index=290`, `size=292` reproduces `anchor_root`.
5. The committed anchor record (`seq`, `size`, `root`, `near_tx`) agrees with
   the proof snapshot and the claim's committed anchor root.

No network, RPC, producer implementation, mutable key endpoint, or ambient
input is used. The JWKS is a pinned normative dependency: deleting it or
changing its bytes yields `CANNOT_RECOMPUTE` without evaluation.

Run the exact gate from the repository root:

```bash
env -u PYTHONPATH python3 profiles/aotrust-pdr-v3-anchored-v0/adapter.py --check
```

Run the focused tests:

```bash
env -u PYTHONPATH python3 profiles/aotrust-pdr-v3-anchored-v0/test_profile.py
```

This profile is experimental and non-normative with respect to the frozen RVR
`v0.0.1-rc.2` core. The profile contracts are authority; the adapter is an
independent, standard-library-only implementation and is not authoritative.
