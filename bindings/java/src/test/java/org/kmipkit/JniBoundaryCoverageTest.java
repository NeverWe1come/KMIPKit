package org.kmipkit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;

final class JniBoundaryCoverageTest {
    @Test
    void versionTwoCryptographicParametersBridgeRoundTripsSensitiveByteFields() {
        NativeExtensionRegistry.ensureLoaded();
        boolean[] present = new boolean[23];
        present[16] = true;
        present[20] = true;
        present[21] = true;
        present[22] = true;
        long[] values = new long[23];
        byte[] pSource = new byte[] {1, 2, 3};
        byte[] contextString = new byte[] {4, 5};
        byte[] seed = new byte[] {6, 7, 8, 9};
        byte[] inputKeyMaterial = new byte[] {10, 11, 12};
        long parameters = NativeExtensionRegistry.cryptographicParametersFromFieldsV2(
                present, values, pSource, contextString, seed, inputKeyMaterial);
        try {
            boolean[] outPresent = new boolean[23];
            long[] outValues = new long[23];
            byte[][] byteFields = NativeExtensionRegistry.cryptographicParametersReadFieldsV2(
                    parameters, outPresent, outValues);

            assertArrayEquals(present, outPresent);
            assertArrayEquals(values, outValues);
            assertEquals(4, byteFields.length);
            assertArrayEquals(pSource, byteFields[0]);
            assertArrayEquals(contextString, byteFields[1]);
            assertArrayEquals(seed, byteFields[2]);
            assertArrayEquals(inputKeyMaterial, byteFields[3]);
        } finally {
            NativeExtensionRegistry.release(
                    NativeExtensionRegistry.CRYPTOGRAPHIC_PARAMETERS, parameters);
        }
    }

    @Test
    void nativeBridgeRejectsInvalidTypedInputsAndHandles() {
        assertThrows(RuntimeException.class,
                () -> NativeExtensionRegistry.cryptographicParametersFromFields(null, null, null));

        boolean[] present = new boolean[18];
        long[] values = new long[18];
        values[6] = 2;
        assertThrows(RuntimeException.class,
                () -> NativeExtensionRegistry.cryptographicParametersFromFields(
                        present, values, null));
        values[6] = 0;
        assertThrows(RuntimeException.class,
                () -> NativeExtensionRegistry.cryptographicParametersFromFields(
                        present, values, new byte[0]));
        assertThrows(RuntimeException.class,
                () -> NativeExtensionRegistry.cryptographicParametersReadFields(
                        0, present, values));
        assertThrows(RuntimeException.class,
                () -> NativeExtensionRegistry.clientBatchSetAuthentication(0, 0));

        assertThrows(RuntimeException.class,
                () -> NativeExtensionRegistry.clientBatchItemResponseQueryFieldCount(0));
        assertThrows(RuntimeException.class,
                () -> NativeExtensionRegistry.clientBatchItemResponseQueryFieldAt(0, -1));

        assertThrows(RuntimeException.class,
                () -> NativeExtensionRegistry.managedObjectFromFields(1, null));
        assertThrows(RuntimeException.class,
                () -> NativeExtensionRegistry.keyBlockFromFields(null));
        assertThrows(RuntimeException.class,
                () -> NativeExtensionRegistry.keyValueFromFields(1, null));
        assertThrows(RuntimeException.class,
                () -> NativeExtensionRegistry.keyMaterialFromFields(1, null));
        assertThrows(RuntimeException.class,
                () -> NativeExtensionRegistry.keyWrappingDataFromFields(null));
        assertThrows(RuntimeException.class,
                () -> NativeExtensionRegistry.managedValueFieldRead(
                        0, 0, 0, 0x0042_001d, 1, null, null));
        assertThrows(RuntimeException.class,
                () -> NativeExtensionRegistry.managedValueFieldItemRead(
                        0, 0, 0, 0x0042_001d));
        assertThrows(RuntimeException.class,
                () -> NativeExtensionRegistry.attributeSetTypedAt(0, null, 0));

        assertThrows(RuntimeException.class,
                () -> NativeExtensionRegistry.validationStructure(0, null));
        assertThrows(RuntimeException.class,
                () -> NativeExtensionRegistry.validationRequest(0));
        assertFalse(NativeExtensionRegistry.validationReportIsValid(0));
        assertEquals(0, NativeExtensionRegistry.validationReportIssueCount(0));
        assertThrows(RuntimeException.class,
                () -> NativeExtensionRegistry.validationReportIssueAt(0, 0));
    }
}
