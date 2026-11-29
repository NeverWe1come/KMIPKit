import unittest

from verification.interop.shared.tools.table_evidence_summary import summarize


class TableEvidenceSummaryTests(unittest.TestCase):
    def test_local_vendor_tag_evidence_is_counted_only_on_its_language_and_route(self):
        result = {"case_id": "test-norm-tag-tag-4200ac", "language": "c",
                  "actual_api_level": "generic-ttlv", "status": "passed"}
        cells = [
            {"language": "c", "api_level": "generic-ttlv", "expectation": "verify_provider_fixture",
             "case_ids": [], "case_results": []},
            {"language": "c", "api_level": "fluent", "expectation": "verify_provider_fixture",
             "case_ids": [], "case_results": []},
            {"language": "java", "api_level": "generic-ttlv", "expectation": "verify_provider_fixture",
             "case_ids": [], "case_results": []},
        ]
        row = {"name": "Object Group Member", "declared_support": "vendor_extension",
               "provider_fixture_results": [{"transport": "https", "encoding": "JSON"}],
               "server_cases": [], "local_catalog_results": [result], "obligations": cells}
        summary = summarize({"protocol_version": "2.1", "rows": [row]},
                            {"test_cases": [{"case_id": result["case_id"], "requires": {}}]})
        self.assertEqual({"passed": 1}, cells[0]["evidence_summary"]["local"])
        self.assertEqual("complete", cells[0]["completion_status"])
        self.assertEqual({}, cells[1]["evidence_summary"]["local"])
        self.assertEqual({}, cells[2]["evidence_summary"]["local"])
        self.assertEqual({"complete": 1, "missing_binding_route_evidence": 2},
                         summary["completion"]["cells_by_status"])

    def test_vendor_extension_needs_a_binding_route_and_reports_unavailable_provider_routes(self):
        for version, expected in (("2.0", "provider_route_unavailable"), ("2.1", "complete")):
            with self.subTest(version=version):
                cell = {"language": "rust", "api_level": "generic-ttlv",
                        "expectation": "verify_provider_fixture", "case_ids": [], "case_results": []}
                row = {
                    "name": "Object Group Member", "declared_support": "vendor_extension",
                    "server_cases": [], "obligations": [cell],
                    "provider_fixture_results": [{"provider_route_available": version != "2.0"}],
                    "local_catalog_results": [{"case_id": "test-norm-tag-tag-4200ac",
                                                "language": "rust", "actual_api_level": "generic-ttlv",
                                                "status": "passed"}],
                }
                summary = summarize({"protocol_version": version, "rows": [row]},
                                   {"test_cases": [{"case_id": "test-norm-tag-tag-4200ac", "requires": {}}]})
                self.assertEqual(expected, cell["completion_status"])
                self.assertEqual({expected: 1}, summary["completion"]["cells_by_status"])
                self.assertTrue(summary["completion"]["evidence_complete"])

    def test_normative_case_evidence_satisfies_its_declared_baseline_case(self):
        baseline = {"case_id": "test-attr-comment", "requires": {}}
        normative = {"case_id": "test-attr-comment-normative",
                     "requires": {"baseline_case_id": "test-attr-comment"}}
        record = {"case_id": normative["case_id"], "scope": "controlled", "status": "passed",
                  "library_correctness": "passed", "result_status_code": 0}
        cell = {"language": "rust", "api_level": "typed-protocol", "expectation": "verify_result",
                "case_ids": [baseline["case_id"], normative["case_id"]], "case_results": [record]}
        summary = summarize({"protocol_version": "2.0", "rows": [
            {"server_cases": cell["case_ids"], "obligations": [cell]},
        ]}, {"test_cases": [baseline, normative]})
        self.assertEqual({"matched": cell["case_ids"], "missing": []},
                         cell["expected_case_outcomes"]["controlled"])
        self.assertEqual("missing_provider_evidence", cell["completion_status"])
        self.assertEqual(1, summary["routes"][0]["controlled_cells"])

    def test_incoming_success_matches_controlled_but_not_provider_expectation(self):
        case_id = "test-s2c-notify"
        success = {"case_id": case_id, "status": "passed", "library_correctness": "passed",
                   "result_status_code": 0}
        cell = {"language": "java", "api_level": "typed-protocol",
                "expectation": "verify_unsupported_response",
                "case_results": [{**success, "scope": "controlled"}]}
        inventory = {"protocol_version": "2.1", "rows": [{"server_cases": [case_id], "obligations": [cell]}]}
        catalog = {"test_cases": [{"case_id": case_id, "requires": {"workflow_type": "server_to_client"}}]}
        summarize(inventory, catalog)
        self.assertEqual({"matched": [case_id], "missing": []}, cell["expected_case_outcomes"]["controlled"])
        self.assertEqual({"matched": [], "missing": [case_id]}, cell["expected_case_outcomes"]["live"])
        self.assertEqual("missing_provider_evidence", cell["completion_status"])

    def test_scope_and_route_counts_need_actual_evidence(self):
        controlled = {"case_id": "archive", "scope": "controlled", "status": "server_unsupported",
                      "library_correctness": "passed", "result_status_code": 1, "result_reason_code": 5}
        live = {**controlled, "scope": "live", "status": "passed", "result_status_code": 0,
                "result_reason_code": None}
        generic = {"language": "rust", "api_level": "generic-ttlv",
                   "expectation": "verify_unsupported_response", "case_results": [
            controlled, live, {**live, "scope": "live", "status": "not_run"},
        ], "oasis_fixture_results": [{"checks": {"request": "passed", "response": "failed"}}]}
        fluent = {"language": "rust", "api_level": "fluent", "expectation": "verify_unsupported_response",
                  "case_results": [
            {**controlled, "status": "not_run", "library_correctness": "not_checked"},
        ]}
        inventory = {"protocol_version": "2.1", "rows": [{"server_cases": ["archive"], "obligations": [generic, fluent]}]}
        summary = summarize(inventory, {"test_cases": [{"case_id": "archive", "requires": {}}]})
        self.assertEqual({"local": {"passed": 1, "failed": 1},
                          "controlled": {"unsupported": 1}, "live": {"success": 1}}, generic["evidence_summary"])
        self.assertEqual({"local": {}, "controlled": {}, "live": {}}, fluent["evidence_summary"])
        first, second = summary["routes"]
        self.assertEqual((0, 1), (first["live_cells"], second["live_cells"]))
        self.assertEqual((1, 0), (first["no_evidence"], second["no_evidence"]))
        self.assertEqual((0, 1), (first["failed_cells"], second["failed_cells"]))
        self.assertEqual({"controlled": {"matched": ["archive"], "missing": []},
                          "live": {"matched": [], "missing": ["archive"]}}, generic["expected_case_outcomes"])
        self.assertEqual((0, 1), (first["controlled_expected_cases_met_cells"],
                                 second["controlled_expected_cases_met_cells"]))
        self.assertEqual((0, 0), (first["live_expected_cases_met_cells"],
                                 second["live_expected_cases_met_cells"]))

    def test_unlisted_table_recipe_is_reported_as_missing_instead_of_crashing(self):
        missing_id = "test-attr-certificate-attributes-normative"
        cell = {"language": "rust", "api_level": "typed-protocol", "expectation": "verify_result",
                "case_ids": [missing_id], "case_results": [{
                    "case_id": missing_id, "scope": "controlled", "status": "passed",
                    "library_correctness": "passed", "result_status_code": 0,
                }]}
        inventory = {"protocol_version": "2.0", "rows": [{
            "server_cases": [missing_id], "obligations": [cell],
        }]}

        summary = summarize(inventory, {"test_cases": []})

        self.assertEqual([missing_id], cell["missing_catalog_case_ids"])
        self.assertEqual("missing_exchange_recipe", cell["completion_status"])
        self.assertEqual({"missing_exchange_recipe": 1}, summary["completion"]["cells_by_status"])

    def test_controlled_success_does_not_confirm_provider_support_expectation(self):
        case_id = "returned-key-value"
        success = {"case_id": case_id, "status": "passed", "library_correctness": "passed",
                   "result_status_code": 0}
        cell = {"language": "rust", "api_level": "typed-protocol",
                "expectation": "verify_unsupported_response",
                "case_results": [{**success, "scope": "controlled"}, {**success, "scope": "live"}]}
        row = {"server_cases": [case_id], "obligations": [cell]}
        catalog = {"test_cases": [{"case_id": case_id, "requires": {"controlled_expected_status": "Success"}}]}
        summary = summarize({"protocol_version": "2.1", "rows": [row]}, catalog)
        self.assertTrue(summary["completion"]["evidence_complete"])
        self.assertFalse(summary["completion"]["complete"])
        self.assertEqual({"matched": [case_id], "missing": []}, cell["expected_case_outcomes"]["controlled"])
        self.assertEqual({"matched": [], "missing": [case_id]}, cell["expected_case_outcomes"]["live"])

        self.assertEqual("provider_behavior_differs", cell["completion_status"])

    def test_provider_prerequisite_rejection_is_preserved_as_distinct_evidence(self):
        case_id = "test-op-re-certify"
        cell = {
            "language": "rust", "api_level": "generic-ttlv", "expectation": "verify_result",
            "case_results": [
                {"case_id": case_id, "scope": "controlled", "status": "passed",
                 "library_correctness": "passed", "result_status_code": 0},
                {"case_id": case_id, "scope": "live", "status": "not_run",
                 "library_correctness": "not_checked",
                 "provider_prerequisite_issue": "provider_setup_rejected"},
            ],
        }
        inventory = {"protocol_version": "2.1", "rows": [{"server_cases": [case_id], "obligations": [cell]}]}
        catalog = {"test_cases": [{"case_id": case_id, "requires": {}}]}

        summary = summarize(inventory, catalog)

        self.assertEqual("provider_prerequisite_rejected", cell["completion_status"])
        self.assertTrue(summary["completion"]["evidence_complete"])
        self.assertFalse(summary["completion"]["complete"])

    def test_provider_recipe_absence_is_not_misreported_as_prerequisite_rejection(self):
        case_id = "test-query-username-password-credential"
        cell = {
            "language": "java", "api_level": "fluent", "expectation": "verify_result",
            "case_results": [
                {"case_id": case_id, "scope": "controlled", "status": "passed",
                 "library_correctness": "passed", "result_status_code": 0},
                {"case_id": case_id, "scope": "live", "status": "not_run",
                 "library_correctness": "not_checked"},
            ],
        }
        inventory = {"protocol_version": "2.1", "rows": [{"server_cases": [case_id], "obligations": [cell]}]}
        catalog = {"test_cases": [{"case_id": case_id, "requires": {}}]}

        summarize(inventory, catalog)

        self.assertEqual("missing_provider_evidence", cell["completion_status"])

    def test_completion_requires_evidence_for_the_selected_route(self):
        archive = {"case_id": "archive", "status": "server_unsupported", "library_correctness": "passed",
                   "result_status_code": 1, "result_reason_code": 5}
        cell = {"language": "rust", "api_level": "typed-protocol", "expectation": "verify_unsupported_response",
                "case_results": [{**archive, "scope": "controlled"}, {**archive, "scope": "live"}]}
        missing = {"language": "c", "api_level": "fluent", "expectation": "verify_unsupported_response"}
        inventory = {"protocol_version": "2.0", "rows": [{"server_cases": ["archive"],
                                                         "obligations": [cell, missing]}]}
        catalog = {"test_cases": [{"case_id": "archive", "requires": {}}]}
        self.assertEqual({"complete": False, "evidence_complete": False, "cells_by_status": {
            "complete": 1, "missing_controlled_evidence": 1,
        }}, summarize(inventory, catalog)["completion"])
        self.assertTrue(summarize(inventory, catalog, {"rust"})["completion"]["complete"])

    def test_boundary_needs_a_rejection_and_vendor_fixture_needs_binding_evidence(self):
        boundary = {"language": "c", "api_level": "generic-ttlv", "expectation": "verify_version_boundary",
                    "local_fixture_results": [{"expected": "rejected", "checks": {"construction": "rejected"}}]}
        vendor = {"language": "c", "api_level": "generic-ttlv", "expectation": "verify_provider_fixture"}
        inventory = {"protocol_version": "2.1", "rows": [
            {"obligations": [boundary]},
            {"obligations": [vendor], "provider_fixture_results": [{"scope": "live"}]},
        ]}
        summary = summarize(inventory, {"test_cases": []})
        self.assertEqual({"complete": 1, "missing_binding_route_evidence": 1},
                         summary["completion"]["cells_by_status"])
        self.assertEqual("missing_binding_route_evidence", vendor["completion_status"])
        no_fixture = {"language": "java", "api_level": "fluent", "expectation": "verify_provider_fixture"}
        inventory["rows"].append({"obligations": [no_fixture]})
        summary = summarize(inventory, {"test_cases": []})
        self.assertEqual("missing_provider_fixture", no_fixture["completion_status"])
        boundary["local_fixture_results"][0]["checks"]["construction"] = "accepted"
        summarize(inventory, {"test_cases": []})
        self.assertEqual("failed_local_assertion", boundary["completion_status"])

    def test_boundary_evidence_closes_only_the_route_it_covers(self):
        boundary = {"language": "rust", "api_level": "generic-ttlv", "status": "passed",
                    "case_ids": ["test-v20-locate-rotate-automatic"]}
        generic = {"language": "rust", "api_level": "generic-ttlv",
                   "expectation": "verify_version_boundary"}
        typed = {"language": "rust", "api_level": "typed-protocol",
                 "expectation": "verify_version_boundary"}
        fluent = {"language": "rust", "api_level": "fluent", "expectation": "verify_version_boundary"}
        row = {"boundary_cases": ["test-v20-locate-rotate-automatic"],
               "obligations": [generic, typed, fluent]}
        generic["local_boundary_results"] = [boundary]
        catalog = {"test_cases": [{"case_id": "test-v20-locate-rotate-automatic",
                                   "requires": {"expected_status": "NotSent"}}]}
        summary = summarize({"protocol_version": "2.0", "rows": [row]}, catalog)
        self.assertEqual("complete", generic["completion_status"])
        self.assertEqual("missing_version_boundary", typed["completion_status"])
        self.assertEqual("missing_version_boundary", fluent["completion_status"])
        self.assertEqual({"complete": 1, "missing_version_boundary": 2},
                         summary["completion"]["cells_by_status"])

    def test_route_boundary_report_must_cover_every_boundary_case(self):
        cell = {"language": "rust", "api_level": "fluent", "expectation": "verify_version_boundary",
                "local_boundary_results": [{"language": "rust", "api_level": "fluent",
                                            "case_ids": ["test-v20-locate-rotate-automatic"],
                                            "status": "passed"}]}
        row = {"boundary_cases": ["test-v20-locate-rotate-automatic", "test-v20-locate-rotate-date"],
               "obligations": [cell]}
        catalog = {"test_cases": [
            {"case_id": "test-v20-locate-rotate-automatic", "requires": {"expected_status": "NotSent"}},
            {"case_id": "test-v20-locate-rotate-date", "requires": {"expected_status": "NotSent"}},
        ]}
        summarize({"protocol_version": "2.0", "rows": [row]}, catalog)
        self.assertEqual("missing_version_boundary", cell["completion_status"])

    def test_not_applicable_evidence_is_limited_to_the_named_language_and_routes(self):
        applicability = {
            "language": "rust", "api_levels": ["typed-protocol", "fluent"],
            "status": "passed", "basis": "legacy value is not assigned in KMIP 2.x",
            "library_commit": "a" * 40, "artifact_sha256": "b" * 64,
        }
        typed = {"language": "rust", "api_level": "typed-protocol", "expectation": "verify_version_boundary"}
        fluent = {"language": "rust", "api_level": "fluent", "expectation": "verify_version_boundary"}
        generic = {"language": "rust", "api_level": "generic-ttlv", "expectation": "verify_version_boundary"}
        other_language = {"language": "c", "api_level": "typed-protocol", "expectation": "verify_version_boundary"}
        row = {"local_applicability_results": [applicability],
               "obligations": [typed, fluent, generic, other_language]}
        summary = summarize({"protocol_version": "2.0", "rows": [row]}, {"test_cases": []})
        self.assertEqual(["complete", "complete", "missing_version_boundary", "missing_version_boundary"],
                         [cell["completion_status"] for cell in row["obligations"]])
        self.assertEqual({"complete": 2, "missing_version_boundary": 2},
                         summary["completion"]["cells_by_status"])
