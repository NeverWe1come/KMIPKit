"""Sanitized, route-specific live evidence for KMIP 2.x Credential handling."""

import json
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[4]
EVIDENCE = ROOT / "verification/interop/shared/evidence/cosmian-kms-5.28-credential.json"


class CredentialLiveEvidenceTests(unittest.TestCase):
    def test_all_versions_languages_and_api_routes_have_fresh_live_results(self):
        report = json.loads(EVIDENCE.read_text(encoding="utf-8"))
        self.assertEqual(("1.0", "live", "base_object", "Credential"),
                         (report["schema_version"], report["scope"], report["row_kind"], report["row_name"]))
        self.assertEqual(("cosmian-kms-5-28", "Cosmian KMS", "5.28.0"),
                         (report["provider"]["id"], report["provider"]["product"], report["provider"]["version"]))

        expected = {
            (version, language, api)
            for version in ("2.0", "2.1")
            for language in ("rust", "c", "java", "python")
            for api in ("generic-ttlv", "typed-protocol", "fluent", "high-level")
        }
        results = report["results"]
        identities = [(result["protocol_version"], result["language"], result["api_level"])
                      for result in results]
        self.assertEqual(expected, set(identities))
        self.assertEqual(len(expected), len(results))
        self.assertEqual(len(results), len({result["run_id"] for result in results}))

        for result in results:
            with self.subTest(route=(result["protocol_version"], result["language"], result["api_level"])):
                self.assertEqual("test-query-username-password-credential", result["case_id"])
                self.assertEqual(("passed", 0, "supported"),
                                 (result["status"], result["result_status_code"], result["server_compatibility"]))
                self.assertRegex(result["library_commit"], re.compile(r"^[0-9a-f]{40}$"))
                self.assertRegex(result["artifact_sha256"], re.compile(r"^[0-9a-f]{64}$"))
                self.assertEqual(("cosmian-kms-5-28", "5.28.0"),
                                 (result["server"]["id"], result["server"]["version"]))
                self.assertFalse(any("password" in key.lower() or "username" in key.lower()
                                     for key in result))


if __name__ == "__main__":
    unittest.main()
