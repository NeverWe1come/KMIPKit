"""Verify the latest Rust Query field observations against Cosmian KMS."""

import json
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[4]
EVIDENCE = ROOT / "verification/interop/shared/evidence/cosmian-kms-5.28-query-information-rust.json"


class QueryInformationLiveEvidenceTests(unittest.TestCase):
    def test_all_rust_api_routes_are_recorded_for_both_kmip_versions(self):
        report = json.loads(EVIDENCE.read_text(encoding="utf-8"))
        self.assertEqual(("1.0", "live"), (report["schema_version"], report["scope"]))
        self.assertEqual(("cosmian-kms-5-28", "5.28.0"),
                         (report["provider"]["id"], report["provider"]["version"]))

        names = {
            "Server Information": "test-query-server-information",
            "Extension Information": "test-query-extension-information",
            "RNG Parameters": "test-query-rng-parameters",
            "Validation Information": "test-query-validation-information",
            "Profile Information": "test-query-profile-information",
            "Capability Information": "test-query-capability-information",
        }
        expected = {
            (version, name, api)
            for version in ("2.0", "2.1")
            for name in names
            for api in ("generic-ttlv", "typed-protocol", "fluent", "high-level")
        }
        results = report["results"]
        identities = [(item["protocol_version"], item["row_name"], item["api_level"]) for item in results]
        self.assertEqual(expected, set(identities))
        self.assertEqual(48, len(results))
        self.assertEqual(48, len({item["run_id"] for item in results}))

        for item in results:
            with self.subTest(route=(item["protocol_version"], item["row_name"], item["api_level"])):
                self.assertEqual(names[item["row_name"]], item["case_id"])
                self.assertEqual(0, item["result_status_code"])
                self.assertEqual("passed" if item["row_name"] == "Server Information" else "failed",
                                 item["status"])
                self.assertIn(item["library_correctness"], ("passed", "not_checked"))
                self.assertRegex(item["library_commit"], re.compile(r"^[0-9a-f]{40}$"))
                self.assertRegex(item["artifact_sha256"], re.compile(r"^[0-9a-f]{64}$"))
                self.assertEqual(("cosmian-kms-5-28", "5.28.0"),
                                 (item["server"]["id"], item["server"]["version"]))
                if item["row_name"] != "Server Information":
                    self.assertIn(item["diagnostic"], {
                        "generic response returned Success with an invalid payload",
                        "Query did not return the requested nonempty structure",
                    })


if __name__ == "__main__":
    unittest.main()
