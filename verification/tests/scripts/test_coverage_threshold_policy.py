"""Temporary threshold policy for the active Phase 5 implementation stack."""

from __future__ import annotations

import unittest

from verification.coverage import coverage_gate


class CoverageThresholdPolicyTests(unittest.TestCase):
    def test_changed_rust_scope_keeps_the_approved_ninety_percent_gate(self) -> None:
        self.assertEqual(coverage_gate._CHANGED_PRODUCTION_COVERAGE_MINIMUM, 90)
        self.assertEqual(coverage_gate._CHANGED_SCOPE_COVERAGE_MINIMUMS["rust"], 90)

    def test_workspace_scope_uses_the_approved_ninety_percent_gate(self) -> None:
        self.assertEqual(coverage_gate._WORKSPACE_COVERAGE_MINIMUM, 90)

    def test_ffi_scope_retains_its_eighty_five_percent_gate(self) -> None:
        self.assertEqual(coverage_gate._FFI_COVERAGE_MINIMUM, 85)

    def test_jni_scope_retains_its_eighty_five_percent_gate(self) -> None:
        self.assertEqual(coverage_gate._JNI_COVERAGE_MINIMUM, 85)

    def test_changed_binding_scopes_use_their_component_eighty_five_percent_floor(self) -> None:
        for scope in ("ffi-c", "java", "python", "jni"):
            with self.subTest(scope=scope):
                self.assertEqual(coverage_gate._CHANGED_SCOPE_COVERAGE_MINIMUMS[scope], 85)

    def test_protocol_crate_uses_the_approved_ninety_percent_gate(self) -> None:
        self.assertEqual(coverage_gate._RUST_CRATE_COVERAGE_MINIMUMS["kmipkit-protocol"], 90)


if __name__ == "__main__":
    unittest.main()
