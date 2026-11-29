"""Attach route-specific, pre-transport version-boundary observations."""

import json
import re


BOUNDARY_APIS = {"generic-ttlv", "typed-protocol", "fluent", "high-level"}
PRE_TRANSPORT_MARKERS = (
    "before transport", "before sending", "rejected before transport",
    "rejected before sending",
)


def attach_evidence(inventory, paths, languages, expected_commit=None):
    """Attach a boundary result only to the exact language/API route it exercised."""
    version = inventory["protocol_version"]
    boundary_rows = [row for row in inventory["rows"] if row.get("boundary_cases")]
    if not boundary_rows:
        return
    obligations = {
        (row["kind"], row["name"], cell["language"], cell["api_level"]): cell
        for row in inventory["rows"] for cell in row["obligations"]
    }
    seen = set()
    for path in paths:
        report = json.loads(path.read_text(encoding="utf-8"))
        if report.get("schema_version") != "2.0" or report.get("protocol_version") != version:
            raise ValueError(f"{path.name}: unexpected boundary report schema or protocol version")
        language = report.get("language")
        execution = report.get("execution", {})
        api_level = execution.get("api_level")
        if language not in languages or api_level not in BOUNDARY_APIS:
            raise ValueError(f"{path.name}: unexpected boundary language or API route")
        if (execution.get("encoding"), execution.get("transport")) != ("TTLV", "raw_tls"):
            raise ValueError(f"{path.name}: boundary report must identify its TTLV transport")
        if expected_commit is not None and execution.get("library_commit") != expected_commit:
            raise ValueError(f"{path.name}: boundary evidence does not match the requested library commit")
        if not re.fullmatch(r"[0-9a-f]{40}", execution.get("library_commit", "")):
            raise ValueError(f"{path.name}: invalid library commit provenance")
        if not re.fullmatch(r"[0-9a-f]{64}", execution.get("artifact_sha256", "")):
            raise ValueError(f"{path.name}: invalid artifact provenance")
        if not re.fullmatch(r"[0-9a-f]{64}", report.get("catalog_sha256", "")):
            raise ValueError(f"{path.name}: invalid execution catalog provenance")
        server = report.get("server", {})
        fingerprint = server.get("configuration_fingerprint", "")
        cosmian_profile = (
            server.get("product"), server.get("version")
        ) in {("Cosmian KMS", "5.28.0"), ("Cosmian KMS", "5.29.0")} and bool(server.get("id")) \
            and re.fullmatch(r"[0-9a-f]{64}", fingerprint)
        controlled_profile = (
            server.get("id"), server.get("product"), server.get("version"), fingerprint
        ) == ("controlled-fixture", "controlled", "1", "a" * 64)
        unverified_local_profile = (
            server.get("id"), server.get("product"), server.get("version"), fingerprint
        ) == ("controlled-fixture", "unverified server", "unverified", "a" * 64)
        if not (cosmian_profile or controlled_profile or unverified_local_profile):
            raise ValueError(f"{path.name}: invalid server provenance")
        run_id = report.get("run_id")
        run_key = language, api_level, run_id
        if not run_id or run_key in seen:
            raise ValueError(f"{path.name}: missing or duplicate boundary run ID")
        seen.add(run_key)

        report_cases = report.get("cases", ())
        case_ids = [case.get("case_id") for case in report_cases]
        if len(case_ids) != len(set(case_ids)):
            raise ValueError(f"{path.name}: duplicate case in boundary report")
        applicable = {
            tuple((row["kind"], row["name"])): row
            for row in inventory["rows"]
            if row.get("boundary_cases")
            and (row["kind"], row["name"], language, api_level) in obligations
        }
        expected_cases = {case_id for row in applicable.values() for case_id in row["boundary_cases"]}
        if set(case_ids) != expected_cases:
            raise ValueError(f"{path.name}: boundary cases do not exactly cover this language/API route")
        for result in report_cases:
            diagnostic = result.get("diagnostic", "").casefold()
            if (result.get("status") != "passed" or result.get("library_correctness") != "passed"
                    or (result.get("actual_api_level") is not None
                        and result["actual_api_level"] != api_level)
                    or not any(marker in diagnostic for marker in PRE_TRANSPORT_MARKERS)):
                raise ValueError(f"{path.name}: boundary case did not prove rejection before transport")

        for key, row in applicable.items():
            selected = sorted(row["boundary_cases"])
            cell = obligations[(*key, language, api_level)]
            cell.setdefault("local_boundary_results", []).append({
                "language": language, "api_level": api_level, "status": "passed", "case_ids": selected,
                "run_id": run_id, "library_commit": execution["library_commit"],
                "artifact_sha256": execution["artifact_sha256"], "server": server,
                "scope": "local_preflight",
            })
