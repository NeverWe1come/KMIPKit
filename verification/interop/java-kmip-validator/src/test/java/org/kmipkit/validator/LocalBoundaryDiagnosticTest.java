package org.kmipkit.validator;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class LocalBoundaryDiagnosticTest {
    @Test
    void successfulLocalBoundaryCarriesItsBeforeTransportDiagnostic() {
        var result = JavaKmipDriver.CaseOutcome.localModelPassed(
                "KMIPKit rejected the Rotate attribute before transport.", 1.0);

        assertEquals("passed", result.status());
        assertEquals("passed", result.libraryCorrectness());
        assertEquals("unknown", result.serverCompatibility());
        assertEquals("KMIPKit rejected the Rotate attribute before transport.", result.diagnostic());
    }
}
