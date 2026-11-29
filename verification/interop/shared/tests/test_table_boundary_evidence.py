import json
import tempfile
import unittest
from pathlib import Path

from verification.interop.shared.tools.table_boundary_evidence import attach_evidence


class TableBoundaryEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.inventory = {
            "protocol_version": "2.0",
            "rows": [{
                "kind": "attribute", "name": "Rotate Date",
                "boundary_cases": ["test-v20-locate-rotate-date"],
                "obligations": [
                    {"language": "rust", "api_level": "generic-ttlv",
                     "expectation": "verify_version_boundary"},
                    {"language": "rust", "api_level": "fluent",
                     "expectation": "verify_version_boundary"},
                ],
            }],
        }
        self.report = {
            "schema_version": "2.0", "protocol_version": "2.0", "language": "rust",
            "run_id": "run-1", "catalog_sha256": "d" * 64,
            "server": {"id": "controlled-fixture", "product": "controlled", "version": "1",
                       "configuration_fingerprint": "a" * 64},
            "execution": {"api_level": "generic-ttlv", "encoding": "TTLV", "transport": "raw_tls",
                          "library_commit": "b" * 40, "artifact_sha256": "c" * 64},
            "cases": [{"case_id": "test-v20-locate-rotate-date", "status": "passed",
                       "library_correctness": "passed", "diagnostic": "Rotate tag rejected before transport."}],
        }

    def write_report(self, report):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        path = Path(temporary.name) / "results.json"
        path.write_text(json.dumps(report), encoding="utf-8")
        return path

    def test_attaches_pretransport_evidence_to_its_exact_route(self):
        attach_evidence(self.inventory, [self.write_report(self.report)], ("rust",))
        row = self.inventory["rows"][0]
        generic, fluent = row["obligations"]
        self.assertEqual("generic-ttlv", generic["local_boundary_results"][0]["api_level"])
        self.assertEqual("local_preflight", generic["local_boundary_results"][0]["scope"])
        self.assertNotIn("local_boundary_results", fluent)

    def test_accepts_the_python_local_peer_profile_without_claiming_a_server(self):
        self.report["server"] = {
            "id": "controlled-fixture", "product": "unverified server", "version": "unverified",
            "configuration_fingerprint": "a" * 64,
        }
        attach_evidence(self.inventory, [self.write_report(self.report)], ("rust",))
        generic, = [item for item in self.inventory["rows"][0]["obligations"]
                    if item["api_level"] == "generic-ttlv"]
        self.assertEqual("local_preflight", generic["local_boundary_results"][0]["scope"])

    def test_rejects_response_only_evidence_for_a_not_sent_boundary(self):
        self.report["cases"][0]["diagnostic"] = "response verified"
        with self.assertRaisesRegex(ValueError, "before transport"):
            attach_evidence(self.inventory, [self.write_report(self.report)], ("rust",))

    def test_rejects_missing_boundary_cases(self):
        self.report["cases"] = []
        with self.assertRaisesRegex(ValueError, "exactly cover"):
            attach_evidence(self.inventory, [self.write_report(self.report)], ("rust",))


if __name__ == "__main__":
    unittest.main()
