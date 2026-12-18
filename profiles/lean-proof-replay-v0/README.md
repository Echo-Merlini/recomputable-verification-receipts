# lean-proof-replay-v0

An ERC-8404 (Recomputable Verification Receipts) profile for Lean proof
replays. Status: experimental, for review.

A receipt says whether the Lean kernel re-accepts every target module of a Lean
library built from one pinned commit. Anyone holding the evidence closure (the
module verdict table, the replay tools' controls, the dependency check and the
build result) can recompute it in seconds, without running Lean. Running Lean
again produces new evidence for the same claim; two such runs agree on the
outcome, and are REPRODUCED only when their evidence is identical too.

`SPEC.md` is the authority. `adapter.py` is an independent, standard-library
Python implementation; it does not run Lean. Its generic scaffolding is changed
from the reference profiles in pipavlo82/recomputable-verification-receipts
(Apache License 2.0), by way of `judge-protocol-rvr-v0`.

Run the gate from the package root (the directory holding `profiles/` and
`conformance/`):

```bash
python profiles/lean-proof-replay-v0/adapter.py --check
python profiles/lean-proof-replay-v0/test_profile.py
```

The vectors are four real runs, converted from their logs by `convert_run.py`:
EthLib `c4474ed4` and lean-sphincs `d06a1ad1` `formal/`, each on x86_64 and on
aarch64 with two C compilers, all built from source. EthLib's aarch64 run
reproduces its x86_64 run exactly; lean-sphincs' two runs agree on the outcome
with evidence differing in one row.

The single-module replay tool named `leanvm-kernel-replay` is leanVM's
`formal/tools/KernelReplay.lean` (Apache License 2.0); this package names it by
digest and does not include it.
