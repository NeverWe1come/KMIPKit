"""Verify sanitized multipart Hash provider observations."""

import json
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[4]
EVIDENCE = ROOT / "verification/interop/shared/evidence/cosmian-kms-5.28-multipart-hash-rust.json"


class MultipartHashLiveEvidenceTests(unittest.TestCase):
    def test_provider_response_mismatch_is_recorded_for_each_affected_table_row(self):
        report = json.loads(EVIDENCE.read_text(encoding="utf-8"))
        self.assertEqual(("1.0", "live"), (report["schema_version"], report["scope"]))
        self.assertEqual(("cosmian-kms-5-28", "5.28.0"),
                         (report["provider"]["id"], report["provider"]["version"]))
        expected = {
            (version, row, api)
            for version in ("2.0", "2.1")
            for row in ("Data", "Correlation Value", "Init Indicator", "Final Indicator")
            for api in ("typed-protocol", "fluent", "high-level")
        }
        results = report["results"]
        identities = [(item["protocol_version"], item["row_name"], item["api_level"]) for item in results]
        self.assertEqual(expected, set(identities))
        self.assertEqual(24, len(results))
        self.assertEqual(6, len({item["run_id"] for item in results}))

        for item in results:
            with self.subTest(route=(item["protocol_version"], item["row_name"], item["api_level"])):
                self.assertEqual("test-multipart-hash-sha256", item["case_id"])
                self.assertEqual(("failed", "passed", 0),
                                 (item["status"], item["library_correctness"], item["result_status_code"]))
                self.assertEqual("multipart Hash returned unexpected Update fields", item["diagnostic"])
                self.assertRegex(item["library_commit"], re.compile(r"^[0-9a-f]{40}$"))
                self.assertRegex(item["artifact_sha256"], re.compile(r"^[0-9a-f]{64}$"))
                self.assertEqual(("cosmian-kms-5-28", "5.28.0"),
                                 (item["server"]["id"], item["server"]["version"]))
                self.assertFalse(any("correlation" in key.lower() or "data" == key.lower() for key in item))


if __name__ == "__main__":
    unittest.main()
