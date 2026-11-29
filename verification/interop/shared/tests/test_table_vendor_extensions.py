"""A provider fixture is evidence for a table row and its exact endpoint."""

import json
from pathlib import Path
import tempfile
import unittest

from verification.interop.shared.tools.cosmian_minimum import ROOT, SUPPORT_TABLE
from verification.interop.shared.tools.table_vendor_extensions import (
    GROUP_MEMBER_VALUES, HTTP_CHECKS, HTTP_CHECKS_BY_VERSION, ROWS,
    attach_evidence, attach_tag_route_evidence,
)
from verification.interop.shared.tools.cosmian_minimum import build_selection
from verification.interop.shared.tools.table_evidence_summary import summarize
from verification.interop.shared.tools.table_server_capabilities import attach_provider_operation_evidence
from verification.interop.shared.tools.catalog_reports import recipe_digest


class VendorExtensionEvidenceTests(unittest.TestCase):
    def test_provider_evidence_requires_the_observed_version_and_preserves_binding_gaps(self):
        table = json.loads((ROOT / SUPPORT_TABLE).read_text(encoding="utf-8"))
        report = {
            "schema_version": "1.0", "scope": "live", "transport": "https", "encoding": "JSON",
            "protocol_version": "2.1", "source_sha256": table["source_sha256"],
            "server": {"id": "cosmian-fixture", "product": "Cosmian KMS", "version": "5.28.0",
                       "configuration_fingerprint": "a" * 64},
            "observations": {
                tag: {"representation": representation, "http_checks": checks.copy()}
                for tag, (_, representation) in ROWS.items()
                for checks in (HTTP_CHECKS[tag],)
            },
        }
        report["observations"]["ObjectGroupMember"]["omitted_values"] = list(GROUP_MEMBER_VALUES)
        rows = [
            {"name": name, "declared_support": "vendor_extension",
             "obligations": [{"language": "rust", "api_level": "generic-ttlv"}]}
            for name, _ in ROWS.values()
        ]
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "provider.json"
            path.write_text(json.dumps(report), encoding="utf-8")
            attach_evidence(ROOT, {"protocol_version": "2.0", "rows": rows}, [path])
            self.assertFalse(any("provider_fixture_results" in row for row in rows))

            # A report for one protocol version must not populate another
            # version's matrix cells.
            report["protocol_version"] = "2.0"
            report["observations"] = {
                tag: {
                    "representation": representation, "endpoint_status": 404,
                    "fallback_path": "/kmip", "fallback_http_status": 200,
                    "fallback_result_status": "OperationFailed",
                    "fallback_result_reason": "Invalid_Message",
                }
                for tag, (_, representation) in ROWS.items()
            }
            path.write_text(json.dumps(report), encoding="utf-8")
            inventory = {"protocol_version": "2.0", "rows": rows}
            attach_evidence(ROOT, inventory, [path])
            for row in rows:
                observation, = [item for item in row["provider_fixture_results"]
                                if item["protocol_version"] == "2.0"]
                self.assertEqual(("2.0", 404, False),
                                 (observation["protocol_version"], observation["endpoint_status"],
                                  observation["provider_route_available"]))

            report["protocol_version"] = "2.1"
            report["observations"] = {
                tag: {"representation": representation, "http_checks": HTTP_CHECKS[tag].copy()}
                for tag, (_, representation) in ROWS.items()
            }
            report["observations"]["ObjectGroupMember"]["omitted_values"] = list(GROUP_MEMBER_VALUES)
            path.write_text(json.dumps(report), encoding="utf-8")
            inventory = {"protocol_version": "2.1", "rows": rows}
            attach_evidence(ROOT, inventory, [path])
            for row in rows:
                observation, = [item for item in row["provider_fixture_results"]
                                if item["protocol_version"] == "2.1"]
                self.assertEqual(("2.1", "https", "JSON"),
                                 (observation["protocol_version"], observation["transport"], observation["encoding"]))
                self.assertNotIn("case_results", row["obligations"][0])

            report["observations"]["AttributeIndex"]["http_checks"]["read_back"] = 200
            path.write_text(json.dumps(report), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "unexpected AttributeIndex extension evidence"):
                attach_evidence(ROOT, inventory, [path])

    def test_accepts_cosmian_529_provider_fixture(self):
        table = json.loads((ROOT / SUPPORT_TABLE).read_text(encoding="utf-8"))
        report = {
            "schema_version": "1.0", "scope": "live", "transport": "https", "encoding": "JSON",
            "protocol_version": "2.1", "source_sha256": table["source_sha256"],
            "server": {"id": "cosmian-529", "product": "Cosmian KMS", "version": "5.29.0",
                       "configuration_fingerprint": "a" * 64},
            "observations": {
                tag: {"representation": representation,
                      "http_checks": HTTP_CHECKS_BY_VERSION["5.29.0"][tag].copy()}
                for tag, (_, representation) in ROWS.items()
            },
        }
        report["observations"]["ObjectGroupMember"]["omitted_values"] = list(GROUP_MEMBER_VALUES)
        rows = [{"name": name, "declared_support": "vendor_extension", "obligations": []}
                for name, _ in ROWS.values()]
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "provider.json"
            path.write_text(json.dumps(report), encoding="utf-8")
            attach_evidence(ROOT, {"protocol_version": "2.1", "rows": rows}, [path])
        self.assertTrue(all(row["provider_fixture_results"][0]["server"]["version"] == "5.29.0"
                            for row in rows))

    def test_attaches_recorded_528_and_529_provider_observations(self):
        evidence = ROOT / "verification/interop/shared/evidence"
        for version in ("5.28.0", "5.29.0"):
            with self.subTest(provider_version=version):
                path = evidence / f"cosmian-kms-{version.removesuffix('.0')}-vendor-extensions.json"
                report = json.loads(path.read_text(encoding="utf-8"))
                rows = [{"name": name, "declared_support": "vendor_extension", "obligations": []}
                        for name, _ in ROWS.values()]
                attach_evidence(ROOT, {"protocol_version": "2.1", "rows": rows}, [path])
                observed = {item["tag"]: item for row in rows for item in row["provider_fixture_results"]}
                self.assertEqual(set(ROWS), set(observed))
                for tag in ROWS:
                    self.assertEqual(HTTP_CHECKS_BY_VERSION[version][tag], observed[tag]["http_checks"])

    def test_529_raw_tag_routes_complete_vendor_rows_for_all_languages_and_apis(self):
        evidence = ROOT / "verification/interop/shared/evidence"
        for version in ("2.0", "2.1"):
            with self.subTest(protocol_version=version):
                catalog, inventory = build_selection(ROOT, version)
                attach_evidence(ROOT, inventory, [
                    evidence / ("cosmian-kms-5.29-vendor-extensions-20.json" if version == "2.0"
                                else "cosmian-kms-5.29-vendor-extensions.json"),
                ])
                attach_tag_route_evidence(ROOT, inventory, [
                    evidence / f"cosmian-kms-5.29-vendor-tag-routes-{version.replace('.', '')}.json",
                ])
                summarize(inventory, catalog)
                rows = {row["name"]: row for row in inventory["rows"]
                        if row["declared_support"] == "vendor_extension"}
                self.assertEqual(set(ROWS[name][0] for name in ROWS), set(rows))
                for name, row in rows.items():
                    self.assertEqual(12, len(row["local_catalog_results"]))
                    cells = {(cell["language"], cell["api_level"]): cell
                             for cell in row["obligations"]}
                    self.assertEqual(12, len(cells))
                    expected_status = "provider_route_unavailable" if version == "2.0" else "complete"
                    self.assertTrue(all(cell["completion_status"] == expected_status for cell in cells.values()))
                    self.assertTrue(all(cell["evidence_summary"]["local"].get("passed") == 1
                                        for cell in cells.values()))

    def test_tag_route_evidence_rejects_incomplete_or_failed_api_rows(self):
        report_path = ROOT / "verification/interop/shared/evidence/cosmian-kms-5.29-vendor-tag-routes-21.json"
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / report_path.name
            report = json.loads(report_path.read_text(encoding="utf-8"))
            report["rows"]["Critical"].pop()
            path.write_text(json.dumps(report), encoding="utf-8")
            _, inventory = build_selection(ROOT, "2.1")
            with self.assertRaisesRegex(ValueError, "does not have all 12"):
                attach_tag_route_evidence(ROOT, inventory, [path])

    def test_live_query_operations_closes_server_initiated_provider_evidence(self):
        report = ROOT / "verification/interop/shared/evidence/cosmian-kms-5.29-query-operations.json"
        for version in ("2.0", "2.1"):
            with self.subTest(protocol_version=version):
                catalog, inventory = build_selection(ROOT, version)
                attach_provider_operation_evidence(ROOT, inventory, [report])
                recipes = {case["case_id"]: case for case in catalog["test_cases"]}
                for row in inventory["rows"]:
                    if row["kind"] != "operation" or row["name"] not in {"Notify", "Put"}:
                        continue
                    case_id = row["server_cases"][0]
                    recipe = recipes[case_id]
                    for cell in row["obligations"]:
                        cell["case_results"] = [{
                            "case_id": case_id, "scope": "controlled", "status": "passed",
                            "library_correctness": "passed", "result_status_code": 0,
                            "assertions": recipe["execution"]["assertions"],
                            "recipe_sha256": recipe_digest(recipe),
                        }]
                summarize(inventory, catalog)
                for name in ("Notify", "Put"):
                    row = next(row for row in inventory["rows"]
                               if row["kind"] == "operation" and row["name"] == name)
                    self.assertEqual(1, len(row["provider_operation_results"]))
                    self.assertFalse(row["provider_operation_results"][0]["listed_as_supported"])
                    self.assertTrue(all(cell["completion_status"] ==
                                        "provider_capability_confirmed_unsupported"
                                        for cell in row["obligations"]))

    def test_live_query_evidence_is_tied_to_each_reported_raw_ttlv_exchange(self):
        report_path = ROOT / "verification/interop/shared/evidence/cosmian-kms-5.29-query-operations.json"
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / report_path.name
            report = json.loads(report_path.read_text(encoding="utf-8"))
            report["protocol_versions"][1]["supported_operation_codes"].append(27)
            path.write_text(json.dumps(report), encoding="utf-8")
            _, inventory = build_selection(ROOT, "2.1")
            with self.assertRaisesRegex(ValueError, "does not match the raw Query response"):
                attach_provider_operation_evidence(ROOT, inventory, [path])
