"""Attach results from the provider-specific HTTPS JSON extension fixture."""

import json
import re

from verification.interop.shared.tools.cosmian_minimum import SUPPORT_TABLE

ROWS = {
    "AttributeIndex": ("Attribute Index", "Integer"),
    "Critical": ("Critical", "Boolean"),
    "ObjectGroupMember": ("Object Group Member", "Enumeration"),
}
TAG_ROUTE_CASES = {
    "Attribute Index": ("AttributeIndex", "test-norm-tag-tag-420009"),
    "Critical": ("Critical", "test-norm-tag-tag-420026"),
    "Object Group Member": ("ObjectGroupMember", "test-norm-tag-tag-4200ac"),
}
TAG_ROUTE_APIS = ("typed-protocol", "fluent", "generic-ttlv")
GROUP_MEMBER_VALUES = ("Group_Member_Fresh", "Group_Member_Default")
HTTP_CHECKS = {
    "AttributeIndex": {"reject_wrong_type": 422, "set": 200, "read_back": 422, "destroy": 422},
    "Critical": {"reject_wrong_type": 422, "set": 200, "read_back": 422, "destroy": 422},
    "ObjectGroupMember": {"reject_wrong_type": 422, "set": 200, "read_back": 200, "destroy": 200},
}
HTTP_CHECKS_BY_VERSION = {
    "5.28.0": HTTP_CHECKS,
    "5.29.0": {
        **HTTP_CHECKS,
        "AttributeIndex": {**HTTP_CHECKS["AttributeIndex"], "read_back": 200, "destroy": 200},
        "Critical": {**HTTP_CHECKS["Critical"], "read_back": 200, "destroy": 200},
    },
}


def attach_evidence(root, inventory, paths):
    """Join provider behavior to table rows without assigning a binding route."""
    version = inventory["protocol_version"]
    rows = {r["name"]: r for r in inventory["rows"] if r["declared_support"] == "vendor_extension"}
    source = json.loads((root / SUPPORT_TABLE).read_text(encoding="utf-8"))
    seen = set()
    for path in paths:
        report = json.loads(path.read_text(encoding="utf-8"))
        if ((report["schema_version"], report["scope"], report["transport"], report["encoding"])
                != ("1.0", "live", "https", "JSON") or report["protocol_version"] not in {"2.0", "2.1"}
                or report["source_sha256"] != source["source_sha256"]):
            raise ValueError(f"{path.name}: unexpected extension fixture, version, or table source")
        server = report["server"]
        fingerprint = server["configuration_fingerprint"]
        if (server["product"], server["version"]) not in {
            ("Cosmian KMS", version) for version in HTTP_CHECKS_BY_VERSION
        } or not re.fullmatch(
            r"[0-9a-f]{64}", fingerprint
        ) or not server["id"]:
            raise ValueError(f"{path.name}: unexpected extension provider identity")
        if set(report["observations"]) != ROWS.keys():
            raise ValueError(f"{path.name}: incomplete extension observations")
        for tag, observation in report["observations"].items():
            row_name, representation = ROWS[tag]
            if report["protocol_version"] == "2.0":
                if observation != {
                    "representation": representation, "endpoint_status": 404,
                    "fallback_path": "/kmip", "fallback_http_status": 200,
                    "fallback_result_status": "OperationFailed",
                    "fallback_result_reason": "Invalid_Message",
                }:
                    raise ValueError(f"{path.name}: unexpected KMIP 2.0 JSON endpoint evidence")
                if version == report["protocol_version"]:
                    key = row_name, server["id"], fingerprint
                    if key in seen:
                        raise ValueError(f"{path.name}: duplicate {tag} extension evidence")
                    seen.add(key)
                    rows[row_name].setdefault("provider_fixture_results", []).append({
                        "scope": "live", "transport": "https", "encoding": "JSON",
                        "protocol_version": version, "server": server, "tag": tag,
                        **observation,
                        "provider_route_available": False,
                    })
                continue
            expected = {"representation": representation,
                        "http_checks": HTTP_CHECKS_BY_VERSION[server["version"]][tag]}
            if tag == "ObjectGroupMember":
                expected["omitted_values"] = list(GROUP_MEMBER_VALUES)
            if observation != expected:
                raise ValueError(f"{path.name}: unexpected {tag} extension evidence")
            if version != report["protocol_version"]:
                continue
            key = row_name, server["id"], fingerprint
            if key in seen:
                raise ValueError(f"{path.name}: duplicate {tag} extension evidence")
            seen.add(key)
            rows[row_name].setdefault("provider_fixture_results", []).append({
                "scope": "live", "transport": "https", "encoding": "JSON",
                "protocol_version": version, "server": server, "tag": tag, **observation,
            })


def attach_tag_route_evidence(root, inventory, paths):
    """Join the 5.29 raw-tag construction checks to their three vendor table rows."""
    version = inventory["protocol_version"]
    rows = {row["name"]: row for row in inventory["rows"]
            if row["kind"] == "attribute" and row["declared_support"] == "vendor_extension"}
    source = json.loads((root / SUPPORT_TABLE).read_text(encoding="utf-8"))
    required_languages = {"rust", "c", "java", "python"}
    required_routes = {(language, api) for language in required_languages for api in TAG_ROUTE_APIS}
    seen = set()
    for path in paths:
        report = json.loads(path.read_text(encoding="utf-8"))
        server = report.get("server", {})
        if (report.get("schema_version"), report.get("protocol_version"),
                report.get("scope"), report.get("source_sha256")) != (
                "1.0", version, "live", source["source_sha256"]):
            raise ValueError(f"{path.name}: unexpected tag-route fixture, version, or table source")
        if (server.get("product"), server.get("version")) != ("Cosmian KMS", "5.29.0"):
            raise ValueError(f"{path.name}: expected Cosmian KMS 5.29.0 tag-route evidence")
        if set(report.get("rows", {})) != set(TAG_ROUTE_CASES):
            raise ValueError(f"{path.name}: incomplete vendor tag-route rows")
        for row_name, (tag_name, case_id) in TAG_ROUTE_CASES.items():
            if row_name not in rows:
                continue
            route_records = report["rows"][row_name]
            routes = {(record.get("language"), record.get("api_level")) for record in route_records}
            if routes != required_routes or len(route_records) != len(required_routes):
                raise ValueError(f"{path.name}: {row_name} does not have all 12 language/API routes")
            for record in route_records:
                language, api = record["language"], record["api_level"]
                key = row_name, language, api, server.get("id"), version
                if key in seen:
                    raise ValueError(f"{path.name}: duplicate {row_name} {language}/{api} tag evidence")
                seen.add(key)
                if (record.get("case_id"), record.get("status"), record.get("library_correctness"),
                        record.get("transport"), record.get("encoding")) != (
                        case_id, "PASSED", "passed", "raw_tls", "TTLV"):
                    raise ValueError(f"{path.name}: unexpected {tag_name} {language}/{api} result")
                if not re.fullmatch(r"[0-9a-f]{64}", record.get("artifact_sha256", "")):
                    raise ValueError(f"{path.name}: missing artifact digest for {language}/{api}")
                rows[row_name].setdefault("local_catalog_results", []).append({
                    "case_id": case_id, "language": language, "actual_api_level": api,
                    "status": "passed", "scope": "live", "transport": "raw_tls",
                    "encoding": "TTLV", "server": server,
                    "library_commit": record["library_commit"],
                    "artifact_sha256": record["artifact_sha256"],
                    "catalog_sha256": record["catalog_sha256"],
                    "run_id": record["run_id"], "tag_name": tag_name,
                })
