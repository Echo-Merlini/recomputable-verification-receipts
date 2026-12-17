import json
import subprocess
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
ADAPTER = Path(__file__).with_name("adapter.py")


class AoTrustPdrAnchoredProfileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        completed = subprocess.run(
            [sys.executable, str(ADAPTER), "--check"],
            cwd=ROOT,
            check=True,
            capture_output=True,
            text=True,
        )
        cls.report = json.loads(completed.stdout)

    def test_gate_identity(self) -> None:
        self.assertEqual(self.report["gate"], "RVR_AOTRUST_PDR_ANCHORED_PASS")
        self.assertEqual(self.report["profileId"], "aotrust-pdr-v3-anchored-v0")
        self.assertEqual(len(self.report["verificationProfileDigest"]), 64)

    def test_exact_case(self) -> None:
        case = self.report["cases"]["REPRODUCED"]
        self.assertEqual(case["verificationOutcome"], "VERIFIED")
        self.assertEqual(case["verificationReasonCode"], "aotrust.pdr.v0.receipt_verified")
        self.assertEqual(case["recomputationStatus"], "REPRODUCED")
        self.assertTrue(case["evaluationPerformed"])
        self.assertEqual(case["signatureCheck"], "VALID")
        self.assertEqual(case["leafCheck"], "MATCH")
        self.assertEqual(case["inclusionCheck"], "MATCH")
        self.assertEqual(case["anchorCheck"], "MATCH")

    def test_required_falsification_sections(self) -> None:
        for section in (
            "REPRODUCED",
            "DIVERGED",
            "UNVERIFIABLE_REPRODUCED",
            "CANNOT_RECOMPUTE",
            "NORMATIVE_DEPENDENCY_CANNOT_RECOMPUTE",
            "TAMPERED_PROFILE_CONSTRAINTS_PIN",
            "HIDDEN_AMBIENT_INPUT_REJECTED",
        ):
            self.assertIn(section, self.report["cases"])

    def test_receipt_unavailable_case(self) -> None:
        case = self.report["cases"]["PDR_RECEIPT_UNAVAILABLE_REPRODUCED"]
        self.assertEqual(case["verificationOutcome"], "UNVERIFIABLE")
        self.assertEqual(case["verificationReasonCode"], "aotrust.pdr.v0.required_evidence_unavailable")
        self.assertEqual(case["recomputationStatus"], "REPRODUCED")
        self.assertTrue(case["evaluationPerformed"])

    def test_semantic_failures(self) -> None:
        self.assertEqual(self.report["semanticFailures"]["passed"], 6)
        self.assertEqual(self.report["semanticFailures"]["total"], 6)

    def test_pinned_dependency_failures_do_not_evaluate(self) -> None:
        for section in ("CANNOT_RECOMPUTE", "NORMATIVE_DEPENDENCY_CANNOT_RECOMPUTE", "DEPENDENCY_IDENTITY_MISMATCH"):
            self.assertFalse(self.report["cases"][section]["evaluationPerformed"])

    def test_upstream_paths_are_posix(self) -> None:
        profile_dir = Path(__file__).resolve().parent
        vectors = json.loads((profile_dir / "vectors.json").read_text(encoding="utf-8"))
        for name, meta in vectors["upstream"].items():
            self.assertNotIn("\\", meta["path"], f"{name}: path must use '/' separators")
            self.assertFalse(meta["path"].startswith("/"), f"{name}: path must be relative")


if __name__ == "__main__":
    unittest.main()
