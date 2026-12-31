import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import bastion_diff  # noqa: E402


class TestBastionDiff(unittest.TestCase):
    def test_detects_regressions_and_builds_sarif(self) -> None:
        root = Path(__file__).resolve().parents[1]
        base = bastion_diff.load_snapshot(root / "samples" / "baseline-host.json")
        curr = bastion_diff.load_snapshot(root / "samples" / "drifted-host.json")
        drift = bastion_diff.compute_drift(base, curr)

        self.assertEqual(drift["score_delta"], -13)
        self.assertEqual(len(drift["regressions"]), 2)
        ids = {r["id"] for r in drift["regressions"]}
        self.assertEqual(ids, {"SSH-002", "FW-001"})

        sarif = bastion_diff.to_sarif(curr)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["results"]), 2)


if __name__ == "__main__":
    unittest.main()
