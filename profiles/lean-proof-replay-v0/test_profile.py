"""Focused test for lean-proof-replay-v0.

Modeled, with changes, on the profile tests in pipavlo82/recomputable-verification-receipts (Apache License 2.0).
"""
import json
import subprocess
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
ADAPTER = Path(__file__).with_name("adapter.py")


class LeanProofReplayProfileTests(unittest.TestCase):
    def test_exact_gate(self) -> None:
        completed = subprocess.run([sys.executable, str(ADAPTER), "--check"], cwd=ROOT, check=True, capture_output=True, text=True)
        report = json.loads(completed.stdout)
        cases = report["cases"]
        self.assertEqual(report["gate"], "RVR_LEAN_PROOF_REPLAY_V0_PASS")
        for run in ("ETHLIB_X86_64_REPRODUCED", "ETHLIB_AARCH64_REPRODUCED", "LEAN_SPHINCS_X86_64_REPRODUCED", "LEAN_SPHINCS_AARCH64_REPRODUCED"):
            self.assertEqual(cases[run]["recomputationStatus"], "REPRODUCED")
            self.assertEqual(cases[run]["verificationOutcome"], "VERIFIED")
        self.assertEqual(cases["ARCHITECTURE_PAIR"], {"agreement": "OUTCOME", "rowsDiffering": "1", "sameClaim": True})
        self.assertEqual(cases["ETHLIB_ARCHITECTURE_PAIR"], {"agreement": "REPRODUCED", "sameClaim": True, "sameEvidence": True})
        self.assertEqual(cases["FALLBACK_PAIR"]["agreement"], "OUTCOME")
        self.assertEqual(cases["DIVERGED_REFUTED"]["recomputationStatus"], "DIVERGED")
        self.assertEqual(cases["DIVERGED_REFUTED"]["verificationOutcome"], "REFUTED")
        self.assertEqual(cases["UNVERIFIABLE_CRASH_REPRODUCED"]["recomputationStatus"], "REPRODUCED")
        for name in ("CANNOT_RECOMPUTE_MISSING_DEPENDENCY", "CANNOT_RECOMPUTE_WRONG_DEPENDENCY_BYTES",
                     "CANNOT_RECOMPUTE_COMMITTED_EVIDENCE_UNAVAILABLE"):
            self.assertEqual(cases[name]["recomputationStatus"], "CANNOT_RECOMPUTE")
            self.assertFalse(cases[name]["evaluationPerformed"])
        self.assertEqual(cases["HIDDEN_INPUT_COUNTERFACTUAL"], {"ifHonoured": "VERIFIED", "withoutInput": "UNVERIFIABLE"})
        self.assertEqual(report["semanticCases"]["passed"], 18)
        self.assertEqual(report["gateCases"]["passed"], 23)


if __name__ == "__main__":
    unittest.main()
