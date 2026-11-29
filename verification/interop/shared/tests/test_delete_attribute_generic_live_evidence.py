"""Verify sanitized generic TTLV Delete Attribute provider observations."""

import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[4]
EVIDENCE_FILES = (
    ROOT / "verification/interop/shared/evidence/cosmian-kms-5.28-delete-attribute-generic.json",
    ROOT / "verification/interop/shared/evidence/cosmian-kms-5.29-delete-attribute-generic.json",
)


class DeleteAttributeGenericLiveEvidenceTests(unittest.TestCase):
    def test_success_status_with_unchanged_description_is_recorded_per_route(self):
        for evidence_path in EVIDENCE_FILES:
            with self.subTest(evidence=evidence_path.name):
                report = json.loads(evidence_path.read_text(encoding="utf-8"))
                self.assertEqual(("1.0", "live"), (report["schema_version"], report["scope"]))
                provider = report["provider"]
                provider_id = "cosmian-kms-" + "-".join(provider["version"].split(".")[:2])
                self.assertEqual((provider_id, provider["version"]),
                                 (provider["id"], provider["version"]))
                expected = {
                    (version, language)
                    for version in ("2.0", "2.1")
                    for language in (("c", "java", "python") if provider["version"] == "5.28.0"
                                     else ("c", "java", "python", "rust"))
                }
                results = report["results"]
                self.assertEqual(expected, {
                    (item["protocol_version"], item["language"]) for item in results
                })
                self.assertEqual(len(expected), len(results))
                for item in results:
                    with self.subTest(version=item["protocol_version"], language=item["language"]):
                        self.assertEqual("generic-ttlv", item["api_level"])
                        self.assertEqual("test-op-delete-attribute", item["case_id"])
                        self.assertEqual(("failed", "passed", "supported", 0), (
                            item["status"], item["library_correctness"],
                            item["server_compatibility"], item["result_status_code"],
                        ))
                        self.assertIn("Description remained present", item["diagnostic"])
                        self.assertEqual((provider["id"], provider["version"]),
                                         (item["server"]["id"], item["server"]["version"]))
                        self.assertNotIn("request", item)
                        self.assertNotIn("response", item)


if __name__ == "__main__":
    unittest.main()
