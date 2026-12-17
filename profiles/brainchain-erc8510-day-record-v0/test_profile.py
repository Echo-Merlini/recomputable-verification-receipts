"""Focused test for brainchain-erc8510-day-record-v0.

Modeled, with changes, on the profile tests in pipavlo82/recomputable-verification-receipts
(commit 9dd36e8, Apache License 2.0).
"""
import json
import subprocess
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
ADAPTER = Path(__file__).with_name("adapter.py")


class BrainChainErc8510ProfileTests(unittest.TestCase):
    def test_exact_gate(self) -> None:
        completed = subprocess.run(
            [sys.executable, str(ADAPTER), "--check"],
            cwd=ROOT,
            check=True,
            capture_output=True,
            text=True,
        )
        report = json.loads(completed.stdout)
        cases = report["cases"]
        semantic = report["semanticCases"]["results"]
        self.assertEqual(report["gate"], "RVR_BRAINCHAIN_ERC8510_DAY_RECORD_V0_PASS")
        self.assertEqual(report["pinnedSigner"], "0x70D882879E1954Ac9A06b693379334Fd131B786D")

        base = cases["REPRODUCED"]
        self.assertEqual(base["recomputationStatus"], "REPRODUCED")
        self.assertEqual(base["verificationOutcome"], "VERIFIED")
        self.assertEqual(base["evaluation"]["record"]["block"], "3719")
        self.assertEqual(base["evaluation"]["record"]["logIndex"], "0")
        self.assertEqual(base["evaluation"]["listRoot"], "0xf8529c2cbf9e0160ff1892d1fe9da8e941024bb8d13875ca503ef1f1ceb8d064")

        for name in ("NO_RPC_ANSWER_CANNOT_RECOMPUTE", "DAY_LIST_UNAVAILABLE_CANNOT_RECOMPUTE",
                     "PINNED_SIGNER_UNAVAILABLE", "PINNED_SIGNER_SUBSTITUTED"):
            self.assertEqual(cases[name]["recomputationStatus"], "CANNOT_RECOMPUTE", name)
            self.assertFalse(cases[name]["evaluationPerformed"], name)
        self.assertEqual(cases["UNAVAILABLE_CAPTURE_REJECTED"]["reasonCode"], "rvr.gate.schema_invalid")
        self.assertEqual(cases["FORGED_STORED_RESULT_DIVERGES"]["recomputationStatus"], "DIVERGED")

        refuted = {result["verificationReasonCode"] for result in semantic.values() if result["verificationOutcome"] == "REFUTED"}
        self.assertEqual(refuted, {
            "brainchain.erc8510.v0.receipt_invalid",
            "brainchain.erc8510.v0.signer_not_pinned",
            "brainchain.erc8510.v0.list_invalid",
            "brainchain.erc8510.v0.receipt_not_in_list",
            "brainchain.erc8510.v0.record_missing",
            "brainchain.erc8510.v0.record_not_from_publisher",
            "brainchain.erc8510.v0.record_before_close",
            "brainchain.erc8510.v0.record_root_mismatch",
            "brainchain.erc8510.v0.record_position_mismatch",
        })
        self.assertTrue(all(result["recomputationStatus"] == "DIVERGED" for result in semantic.values()))
        self.assertTrue(all(result["ownReceiptStatus"] == "REPRODUCED" for result in semantic.values()))
        self.assertEqual(len(cases), 38)
        self.assertEqual(report["semanticCases"]["passed"], 20)
        self.assertEqual(report["gateCases"]["passed"], 31)
        self.assertEqual(report["ercVectors"]["invalidReceipts"], 28)


if __name__ == "__main__":
    unittest.main()
