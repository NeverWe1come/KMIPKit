"""Attach KMIP Query Operations evidence for server-initiated operations."""

import json
import hashlib
import re

from verification.interop.shared.tools.cosmian_minimum import SUPPORT_TABLE

SERVER_INITIATED_CODES = {"Notify": 27, "Put": 28}


def _ttlv_items(data):
    items = []

    def visit(start, end):
        while start < end:
            if start + 8 > end:
                raise ValueError("truncated TTLV item header")
            tag = int.from_bytes(data[start:start + 3], "big")
            kind = data[start + 3]
            length = int.from_bytes(data[start + 4:start + 8], "big")
            value_start = start + 8
            value_end = value_start + length
            padded_end = value_start + ((length + 7) // 8) * 8
            if value_end > end or padded_end > end or any(data[value_end:padded_end]):
                raise ValueError("invalid TTLV item length or padding")
            raw = data[value_start:value_end]
            items.append((tag, kind, raw))
            if kind == 1:
                visit(value_start, value_end)
            start = padded_end
        if start != end:
            raise ValueError("invalid TTLV structure boundary")

    visit(0, len(data))
    return items


def attach_provider_operation_evidence(root, inventory, paths):
    """Use a live Query Operations response when the provider cannot initiate exchanges."""
    version = inventory["protocol_version"]
    source = json.loads((root / SUPPORT_TABLE).read_text(encoding="utf-8"))
    rows = {row["name"]: row for row in inventory["rows"]
            if row["kind"] == "operation" and row["name"] in SERVER_INITIATED_CODES}
    seen = set()
    for path in paths:
        report = json.loads(path.read_text(encoding="utf-8"))
        server = report.get("server", {})
        if (report.get("schema_version"), report.get("scope"), report.get("probe"),
                report.get("transport"), report.get("encoding"), report.get("source_sha256")) != (
                "1.0", "live", "KMIP Query Operations", "raw_tls", "TTLV", source["source_sha256"]):
            raise ValueError(f"{path.name}: unexpected Query Operations evidence source")
        if (server.get("product"), server.get("version")) != ("Cosmian KMS", "5.29.0"):
            raise ValueError(f"{path.name}: expected Cosmian KMS 5.29.0 capability evidence")
        versions = {item.get("protocol_version"): item for item in report.get("protocol_versions", ())}
        result = versions.get(version)
        if result is None or result.get("result_status") != 0:
            raise ValueError(f"{path.name}: missing successful KMIP {version} Query Operations response")
        if (not re.fullmatch(r"[0-9a-f]{64}", result.get("request_sha256", ""))
                or not re.fullmatch(r"[0-9a-f]{64}", result.get("response_sha256", ""))
                or not result.get("request_ttlv_hex") or not result.get("response_ttlv_hex")):
            raise ValueError(f"{path.name}: Query Operations request/response digest is missing")
        try:
            request = bytes.fromhex(result["request_ttlv_hex"])
            response = bytes.fromhex(result["response_ttlv_hex"])
            request_items, response_items = _ttlv_items(request), _ttlv_items(response)
        except (ValueError, TypeError) as error:
            raise ValueError(f"{path.name}: malformed Query Operations TTLV: {error}") from error
        if (hashlib.sha256(request).hexdigest() != result["request_sha256"]
                or hashlib.sha256(response).hexdigest() != result["response_sha256"]):
            raise ValueError(f"{path.name}: Query Operations TTLV digest mismatch")
        request_operations = [int.from_bytes(raw, "big") for tag, kind, raw in request_items
                              if tag == 0x42005C and kind == 5]
        query_functions = [int.from_bytes(raw, "big") for tag, kind, raw in request_items
                           if tag == 0x420074 and kind == 5]
        response_statuses = [int.from_bytes(raw, "big") for tag, kind, raw in response_items
                             if tag == 0x42007F and kind == 5]
        response_operations = [int.from_bytes(raw, "big") for tag, kind, raw in response_items
                               if tag == 0x42005C and kind == 5]
        if request_operations != [24] or query_functions != [1] or response_statuses != [0]:
            raise ValueError(f"{path.name}: TTLV exchange is not a successful Query Operations probe")
        decoded_codes = response_operations[1:]
        if decoded_codes != result.get("supported_operation_codes"):
            raise ValueError(f"{path.name}: operation inventory does not match the raw Query response")
        codes = set(decoded_codes)
        if not codes or any(code in codes for code in SERVER_INITIATED_CODES.values()):
            raise ValueError(f"{path.name}: provider operation inventory does not confirm unsupported operations")
        for name, code in SERVER_INITIATED_CODES.items():
            row = rows.get(name)
            if row is None:
                continue
            source_row = next(entry for entry in source["rows"]
                              if entry["kind"] == "operation" and entry["name"] == name)
            if source_row[version] != "not_implemented":
                raise ValueError(f"{name} is not declared unsupported for KMIP {version}")
            key = name, server.get("id"), version
            if key in seen:
                raise ValueError(f"{path.name}: duplicate {name} capability evidence")
            seen.add(key)
            row.setdefault("provider_operation_results", []).append({
                "scope": "live", "transport": "raw_tls", "encoding": "TTLV",
                "protocol_version": version, "server": server,
                "probe": "KMIP Query Operations", "queried_operation": "Query",
                "supported_operation_count": len(codes),
                "operation": name, "operation_code": code,
                "listed_as_supported": code in codes,
                "request_sha256": result["request_sha256"],
                "response_sha256": result["response_sha256"],
                "request_ttlv_hex": result["request_ttlv_hex"],
                "response_ttlv_hex": result["response_ttlv_hex"],
            })
