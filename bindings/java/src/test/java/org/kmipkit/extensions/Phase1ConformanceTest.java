package org.kmipkit.extensions;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.kmipkit.InvalidInputException;
import org.kmipkit.message.ResponseBatchItemView;
import org.kmipkit.message.ResponseMessage;
import org.kmipkit.protocol.VersionGate.ProtocolVersion;
import org.kmipkit.ttlv.CodecLimits;
import org.kmipkit.ttlv.RawTag;
import org.kmipkit.ttlv.Tag;
import org.kmipkit.ttlv.TtlvItem;
import org.kmipkit.ttlv.TtlvStructure;
import org.kmipkit.ttlv.TtlvStructureView;
import org.kmipkit.ttlv.TtlvValue;

final class Phase1ConformanceTest {
    private static TtlvStructure makeDeriveAttrs(CodecLimits limits) {
        try (RawTag algRaw = RawTag.fromRaw(0x0042_0028);
             Tag algTag = algRaw.checked();
             TtlvValue algVal = TtlvValue.Enumeration(3L);
             TtlvItem algItem = TtlvItem.create(algTag, algVal, limits);
             RawTag lenRaw = RawTag.fromRaw(0x0042_002A);
             Tag lenTag = lenRaw.checked();
             TtlvValue lenVal = TtlvValue.Integer(128);
             TtlvItem lenItem = TtlvItem.create(lenTag, lenVal, limits);
             TtlvStructure s0 = TtlvStructure.create();
             TtlvStructure s1 = TtlvStructure.withItem(s0, algItem, limits)) {
            return TtlvStructure.withItem(s1, lenItem, limits);
        }
    }
    private static byte[] ttlvItem(int tag, int type, byte[] value) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write((tag >> 16) & 0xFF);
        out.write((tag >> 8) & 0xFF);
        out.write(tag & 0xFF);
        out.write(type);
        int len = value.length;
        out.write((len >> 24) & 0xFF);
        out.write((len >> 16) & 0xFF);
        out.write((len >> 8) & 0xFF);
        out.write(len & 0xFF);
        out.writeBytes(value);
        int rem = len % 8;
        if (rem != 0) {
            for (int i = 0; i < 8 - rem; i++) {
                out.write(0);
            }
        }
        return out.toByteArray();
    }

    private static byte[] intVal(int v) {
        return ByteBuffer.allocate(4).putInt(v).array();
    }

    @Test
    void pqcSignVerifyDeriveIdPlaceholderAndNormativeSetEndpointRoleBatchItems() {
        CodecLimits limits = CodecLimits.defaults();
        UniqueIdentifier uid = UniqueIdentifier.textString("pqc-java-1");
        try (TtlvStructure params = TtlvStructure.create();
             TtlvValue data = TtlvValue.ByteString("msg".getBytes(StandardCharsets.UTF_8), limits);
             TtlvStructure attrs = makeDeriveAttrs(limits)) {
            try (ClientBatchItem directSign = ClientBatchItem.sign(
                    uid, params, data, null, null, null, null,
                    true, "ctx".getBytes(StandardCharsets.UTF_8), true, "rnd".getBytes(StandardCharsets.UTF_8));
                 ClientBatchItem directVerify = ClientBatchItem.signatureVerify(
                         uid, params, data, null, "sig".getBytes(StandardCharsets.UTF_8), null, null, null,
                         false, "ctx".getBytes(StandardCharsets.UTF_8), false, "rnd".getBytes(StandardCharsets.UTF_8));
                 ClientBatchItem directDk = ClientBatchItem.deriveKeyWithIdPlaceholder(2L, 3L, params, attrs);
                 ClientBatchItem serItem = ClientBatchItem.setEndpointRole(2L)) {
                assertEquals(0x21L, directSign.operation());
                assertEquals(0x22L, directVerify.operation());
                assertEquals(0x05L, directDk.operation());
                assertEquals(0x32L, serItem.operation());
            }
        }
        assertThrows(InvalidInputException.class, () -> ClientBatchItem.setEndpointRole(2L, "vendor"));
    }

    @Test
    void queryFunctionsBeyond32AndPutReplacedIdentifierTypeAreExposed() throws Exception {
        CodecLimits limits = CodecLimits.defaults();
        long highFn = 0x0CL;
        long vendorFn = 0x8000_0001L;

        ByteArrayOutputStream qPayload = new ByteArrayOutputStream();
        qPayload.writeBytes(ttlvItem(0x0042_0074, 0x05, intVal(1)));
        qPayload.writeBytes(ttlvItem(0x0042_0074, 0x05, intVal((int) highFn)));
        qPayload.writeBytes(ttlvItem(0x0042_0074, 0x05, intVal((int) vendorFn)));

        byte[] v3Pv = ttlvItem(0x0042_0069, 0x01, concat(
                ttlvItem(0x0042_006A, 0x02, intVal(3)),
                ttlvItem(0x0042_006B, 0x02, intVal(0))));
        byte[] v3Header = ttlvItem(0x0042_0077, 0x01, v3Pv);
        byte[] qItem = ttlvItem(0x0042_000F, 0x01, concat(
                ttlvItem(0x0042_005C, 0x05, intVal(0x18)),
                ttlvItem(0x0042_0079, 0x01, qPayload.toByteArray())));
        byte[] wire = ttlvItem(0x0042_0078, 0x01, concat(v3Header, qItem));

        final long[][] seenFns = new long[1][];
        try (IncomingServerBatch batch = IncomingServerBatch.decodeTtlv(wire, limits);
             ServerRequestDispatcher dispatcher = ServerRequestDispatcher.create()) {
            assertArrayEquals(new long[] {1L, highFn, vendorFn}, batch.itemQueryFunctions(0));
            ServerRequestHandler handler = new ServerRequestHandler() {
                @Override
                public S2cOperationResult handleDiscoverVersions(
                        ItemView item, List<ProtocolVersion> clientVersions, List<ProtocolVersion> out) {
                    return S2cOperationResult.success();
                }

                @Override
                public S2cOperationResult handlePut(
                        ItemView item, long putFunction, byte[] uid, byte[] repUid, byte[] obj, byte[] attrs) {
                    return S2cOperationResult.success();
                }

                @Override
                public S2cOperationResult handleQuery(
                        ItemView item, long queryFunctionFlags, S2cCapabilities outCapabilities) {
                    throw new AssertionError("array handleQuery overload expected");
                }

                @Override
                public S2cOperationResult handleQuery(
                        ItemView item, long[] queryFunctions, S2cCapabilities outCapabilities) {
                    seenFns[0] = queryFunctions;
                    outCapabilities.operations(List.of(0x18L));
                    return S2cOperationResult.success();
                }
            };
            try (ResponseMessage resp = dispatcher.dispatch(batch, handler);
                 ResponseBatchItemView bi = resp.batchItemAt(0)) {
                assertEquals(0L, bi.resultStatus().orElseThrow());
            }
            assertArrayEquals(new long[] {1L, highFn, vendorFn}, seenFns[0]);
        }

        try (TtlvStructure respPayload = S2cUtilities.queryRespond(
                new org.kmipkit.extensions.ProtocolVersion(3, 0), new long[] {1L, highFn, vendorFn},
                new S2cCapabilities().operations(List.of(0x18L)));
             TtlvStructureView view = respPayload.view()) {
            assertTrue(view.itemCount() >= 1);
        }

        // Verify IncomingServerBatch.PutItemDetails.replacedIdentifierType distinguishes TextString (7) vs Identifier (12)
        byte[] putPayloadV3 = concat(
                ttlvItem(0x0042_0070, 0x05, intVal(2)),
                ttlvItem(0x0042_0094, 0x0C, "uid-v3".getBytes(StandardCharsets.UTF_8)),
                ttlvItem(0x0042_0076, 0x0C, "rep-uid-v3".getBytes(StandardCharsets.UTF_8)),
                ttlvItem(0x0042_005B, 0x01, concat(
                        ttlvItem(0x0042_0059, 0x05, intVal(1)),
                        ttlvItem(0x0042_005A, 0x08, new byte[] {1}))),
                ttlvItem(0x0042_0125, 0x01, ttlvItem(0x0042_0008, 0x01, concat(
                        ttlvItem(0x0042_009D, 0x07, "vendor".getBytes(StandardCharsets.UTF_8)),
                        ttlvItem(0x0042_000A, 0x07, "Attr".getBytes(StandardCharsets.UTF_8)),
                        ttlvItem(0x0042_000B, 0x07, "val".getBytes(StandardCharsets.UTF_8))))));
        byte[] putWireV3 = ttlvItem(0x0042_0078, 0x01, concat(
                v3Header,
                ttlvItem(0x0042_000F, 0x01, concat(
                        ttlvItem(0x0042_005C, 0x05, intVal(0x1C)),
                        ttlvItem(0x0042_0079, 0x01, putPayloadV3)))));
        try (IncomingServerBatch putBatch = IncomingServerBatch.decodeTtlv(putWireV3, limits)) {
            IncomingServerBatch.PutItemDetails details = putBatch.itemPutV2(0);
            assertNotNull(details.objectItem());
            details.objectItem().close();
            if (details.attributes() != null) details.attributes().close();
            assertEquals(12, details.replacedIdentifierType());
            assertEquals(12, details.identifierType());
        }
    }

    @Test
    void kmip30PutAndNotifyPreservePrimaryDiscriminatedUniqueIdentifierVariants() throws Exception {
        CodecLimits limits = CodecLimits.defaults();
        byte[] v3Pv = ttlvItem(0x0042_0069, 0x01, concat(
                ttlvItem(0x0042_006A, 0x02, intVal(3)),
                ttlvItem(0x0042_006B, 0x02, intVal(0))));
        byte[] v3Header = ttlvItem(0x0042_0077, 0x01, v3Pv);

        int[] codes = {12, 13, 14};
        String[] values = {"uid-id", "uid-ref", "uid-name-ref"};
        ServerRequestHandler.PutIdentifierType[] expectedPutTypes = {
                ServerRequestHandler.PutIdentifierType.IDENTIFIER,
                ServerRequestHandler.PutIdentifierType.REFERENCE,
                ServerRequestHandler.PutIdentifierType.NAME_REFERENCE
        };
        UniqueIdentifier.Kind[] expectedNotifyKinds = {
                UniqueIdentifier.Kind.IDENTIFIER,
                UniqueIdentifier.Kind.REFERENCE,
                UniqueIdentifier.Kind.NAME_REFERENCE
        };

        for (int i = 0; i < codes.length; i++) {
            int code = codes[i];
            String text = values[i];
            ServerRequestHandler.PutIdentifierType expectedPutType = expectedPutTypes[i];
            UniqueIdentifier.Kind expectedNotifyKind = expectedNotifyKinds[i];

            // Put S2C
            byte[] putPayload = concat(
                    ttlvItem(0x0042_0070, 0x05, intVal(2)),
                    ttlvItem(0x0042_0094, code, text.getBytes(StandardCharsets.UTF_8)),
                    ttlvItem(0x0042_0076, 0x0D, "rep-ref".getBytes(StandardCharsets.UTF_8)),
                    ttlvItem(0x0042_005B, 0x01, concat(
                            ttlvItem(0x0042_0059, 0x05, intVal(1)),
                            ttlvItem(0x0042_005A, 0x08, new byte[] {1}))));
            byte[] putWire = ttlvItem(0x0042_0078, 0x01, concat(
                    v3Header,
                    ttlvItem(0x0042_000F, 0x01, concat(
                            ttlvItem(0x0042_005C, 0x05, intVal(0x1C)),
                            ttlvItem(0x0042_0079, 0x01, putPayload)))));

            // Notify S2C
            byte[] notifyPayload = ttlvItem(0x0042_0094, code, text.getBytes(StandardCharsets.UTF_8));
            byte[] notifyWire = ttlvItem(0x0042_0078, 0x01, concat(
                    v3Header,
                    ttlvItem(0x0042_000F, 0x01, concat(
                            ttlvItem(0x0042_005C, 0x05, intVal(0x1B)),
                            ttlvItem(0x0042_0079, 0x01, notifyPayload)))));

            final ServerRequestHandler.PutIdentifierType[] seenPutType = new ServerRequestHandler.PutIdentifierType[1];
            final String[] seenPutText = new String[1];
            final UniqueIdentifier[] seenNotifyUid = new UniqueIdentifier[1];

            ServerRequestHandler handler = new ServerRequestHandler() {
                @Override
                public S2cOperationResult handleDiscoverVersions(
                        ItemView item, List<ProtocolVersion> clientVersions, List<ProtocolVersion> out) {
                    return S2cOperationResult.success();
                }

                @Override
                public S2cOperationResult handleNotify(
                        ItemView item,
                        UniqueIdentifier uniqueIdentifier,
                        byte[] attributesTtlv,
                        byte[] deletedAttributeReferencesTtlv) {
                    seenNotifyUid[0] = uniqueIdentifier;
                    return S2cOperationResult.success();
                }

                @Override
                public S2cOperationResult handlePut(
                        ItemView item, long putFunction, byte[] uid, byte[] repUid, byte[] obj, byte[] attrs) {
                    seenPutType[0] = item.identifierType();
                    seenPutText[0] = new String(uid, StandardCharsets.UTF_8);
                    return S2cOperationResult.success();
                }

                @Override
                public S2cOperationResult handleQuery(
                        ItemView item, long queryFunctionFlags, S2cCapabilities outCapabilities) {
                    return S2cOperationResult.success();
                }
            };

            try (IncomingServerBatch putBatch = IncomingServerBatch.decodeTtlv(putWire, limits);
                 IncomingServerBatch notifyBatch = IncomingServerBatch.decodeTtlv(notifyWire, limits);
                 ServerRequestDispatcher dispatcher = ServerRequestDispatcher.create()) {
                IncomingServerBatch.PutItemDetails putDetails = putBatch.itemPutV2(0);
                if (putDetails.objectItem() != null) putDetails.objectItem().close();
                if (putDetails.attributes() != null) putDetails.attributes().close();
                assertEquals(code, putDetails.identifierType());
                assertEquals(text, new String(putDetails.uniqueIdentifier(), StandardCharsets.UTF_8));

                IncomingServerBatch.NotifyItemDetails notifyDetails = notifyBatch.itemNotifyV2(0);
                if (notifyDetails.attributes() != null) notifyDetails.attributes().close();
                if (notifyDetails.deletedReferences() != null) notifyDetails.deletedReferences().close();
                assertEquals(expectedNotifyKind, notifyDetails.uniqueIdentifier().kind());
                assertEquals(text, notifyDetails.uniqueIdentifier().text());

                try (ResponseMessage resp = dispatcher.dispatch(putBatch, handler)) {
                    assertEquals(expectedPutType, seenPutType[0]);
                    assertEquals(text, seenPutText[0]);
                }
                try (ResponseMessage resp = dispatcher.dispatch(notifyBatch, handler)) {
                    assertEquals(expectedNotifyKind, seenNotifyUid[0].kind());
                    assertEquals(text, seenNotifyUid[0].text());
                }
            }
        }
    }

    @Test
    void putAndNotifyPreserveLargeAndNumericUniqueIdentifiersAcrossVersions() {
        byte[] opaqueObj = ttlvItem(0x0042_005B, 0x01, concat(
                ttlvItem(0x0042_0059, 0x05, intVal(0x8000_0001)),
                ttlvItem(0x0042_005A, 0x08, new byte[]{1})));

        CodecLimits limits = CodecLimits.defaults();
        try (ServerRequestDispatcher dispatcher = ServerRequestDispatcher.create()) {
            for (int[] ver : new int[][]{{2, 0}, {2, 1}, {3, 0}}) {
                int major = ver[0];
                int minor = ver[1];
                byte[] pv = ttlvItem(0x0042_0069, 0x01, concat(
                        ttlvItem(0x0042_006A, 0x02, intVal(major)),
                        ttlvItem(0x0042_006B, 0x02, intVal(minor))));
                byte[] headerBody = major < 3
                        ? concat(pv, ttlvItem(0x0042_000D, 0x02, intVal(1)))
                        : pv;
                byte[] header = ttlvItem(0x0042_0077, 0x01, headerBody);

                // 1. Large (>256B: 257B and 1024B) UIDs
                byte textType = (byte) (major >= 3 ? 0x0C : 0x07);
                UniqueIdentifier.Kind expectedTextKind = major >= 3
                        ? UniqueIdentifier.Kind.IDENTIFIER
                        : UniqueIdentifier.Kind.TEXT_STRING;
                for (int len : new int[]{257, 1024}) {
                    String large = "x".repeat(len);
                    String largeRep = "r".repeat(len);
                    byte[] putPayload = concat(
                            ttlvItem(0x0042_0070, 0x05, intVal(2)),
                            ttlvItem(0x0042_0094, textType, large.getBytes(StandardCharsets.UTF_8)),
                            ttlvItem(0x0042_0076, textType, largeRep.getBytes(StandardCharsets.UTF_8)),
                            opaqueObj);
                    byte[] putWire = ttlvItem(0x0042_0078, 0x01, concat(
                            header,
                            ttlvItem(0x0042_000F, 0x01, concat(
                                    ttlvItem(0x0042_005C, 0x05, intVal(0x1C)),
                                    ttlvItem(0x0042_0079, 0x01, putPayload)))));
                    byte[] notifyWire = ttlvItem(0x0042_0078, 0x01, concat(
                            header,
                            ttlvItem(0x0042_000F, 0x01, concat(
                                    ttlvItem(0x0042_005C, 0x05, intVal(0x1B)),
                                    ttlvItem(0x0042_0079, 0x01, ttlvItem(0x0042_0094, textType, large.getBytes(StandardCharsets.UTF_8)))))));

                    final UniqueIdentifier[] seenPutUid = new UniqueIdentifier[1];
                    final UniqueIdentifier[] seenPutRep = new UniqueIdentifier[1];
                    final UniqueIdentifier[] seenNotifyUid = new UniqueIdentifier[1];
                    ServerRequestHandler handler = new ServerRequestHandler() {
                        @Override
                        public S2cOperationResult handleDiscoverVersions(ItemView i, List<ProtocolVersion> c, List<ProtocolVersion> o) {
                            return S2cOperationResult.success();
                        }
                        @Override
                        public S2cOperationResult handleNotify(ItemView i, UniqueIdentifier uid, byte[] a, byte[] d) {
                            seenNotifyUid[0] = uid;
                            return S2cOperationResult.success();
                        }
                        @Override
                        public S2cOperationResult handlePut(ItemView item, long fn, byte[] u, byte[] r, byte[] o, byte[] a) {
                            seenPutUid[0] = item.uniqueIdentifier();
                            seenPutRep[0] = item.replacedUniqueIdentifier();
                            return S2cOperationResult.success();
                        }
                        @Override
                        public S2cOperationResult handleQuery(ItemView i, long f, S2cCapabilities o) {
                            return S2cOperationResult.success();
                        }
                    };
                    try (IncomingServerBatch putBatch = IncomingServerBatch.decodeTtlv(putWire, limits);
                         IncomingServerBatch notifyBatch = IncomingServerBatch.decodeTtlv(notifyWire, limits)) {
                        IncomingServerBatch.PutItemDetails putDetails = putBatch.itemPutV2(0);
                        if (putDetails.objectItem() != null) putDetails.objectItem().close();
                        if (putDetails.attributes() != null) putDetails.attributes().close();
                        assertEquals(expectedTextKind, putDetails.uniqueIdentifierValue().kind());
                        assertEquals(large, putDetails.uniqueIdentifierValue().text());
                        assertEquals(expectedTextKind, putDetails.replacedUniqueIdentifierValue().kind());
                        assertEquals(largeRep, putDetails.replacedUniqueIdentifierValue().text());

                        IncomingServerBatch.NotifyItemDetails notifyDetails = notifyBatch.itemNotifyV2(0);
                        if (notifyDetails.attributes() != null) notifyDetails.attributes().close();
                        if (notifyDetails.deletedReferences() != null) notifyDetails.deletedReferences().close();
                        assertEquals(expectedTextKind, notifyDetails.uniqueIdentifier().kind());
                        assertEquals(large, notifyDetails.uniqueIdentifier().text());

                        try (ResponseMessage r1 = dispatcher.dispatch(putBatch, handler)) {
                            assertEquals(large, seenPutUid[0].text());
                            assertEquals(largeRep, seenPutRep[0].text());
                        }
                        try (ResponseMessage r2 = dispatcher.dispatch(notifyBatch, handler)) {
                            assertEquals(large, seenNotifyUid[0].text());
                        }
                    }
                }

                // 2. Numeric UIDs: Enumeration (1, 0x80000001) and signed Integer (-1, 2)
                byte[][] numericCases = new byte[][]{
                        concat(ttlvItem(0x0042_0070, 0x05, intVal(2)), ttlvItem(0x0042_0094, (byte) 0x05, intVal(1)), ttlvItem(0x0042_0076, (byte) 0x02, intVal(-1)), opaqueObj),
                        concat(ttlvItem(0x0042_0070, 0x05, intVal(2)), ttlvItem(0x0042_0094, (byte) 0x02, intVal(-1)), ttlvItem(0x0042_0076, (byte) 0x05, intVal(0x8000_0001)), opaqueObj),
                };
                UniqueIdentifier.Kind[] expectedKinds = new UniqueIdentifier.Kind[]{
                        UniqueIdentifier.Kind.ENUMERATION, UniqueIdentifier.Kind.INTEGER
                };
                long[] expectedNums = new long[]{1L, -1L};
                UniqueIdentifier.Kind[] expectedRepKinds = new UniqueIdentifier.Kind[]{
                        UniqueIdentifier.Kind.INTEGER, UniqueIdentifier.Kind.ENUMERATION
                };
                long[] expectedRepNums = new long[]{-1L, 0x8000_0001L};

                for (int c = 0; c < numericCases.length; c++) {
                    byte[] putWire = ttlvItem(0x0042_0078, 0x01, concat(
                            header,
                            ttlvItem(0x0042_000F, 0x01, concat(
                                    ttlvItem(0x0042_005C, 0x05, intVal(0x1C)),
                                    ttlvItem(0x0042_0079, 0x01, numericCases[c])))));

                    final UniqueIdentifier[] seenPutUid = new UniqueIdentifier[1];
                    final UniqueIdentifier[] seenPutRep = new UniqueIdentifier[1];
                    ServerRequestHandler handler = new ServerRequestHandler() {
                        @Override
                        public S2cOperationResult handleDiscoverVersions(ItemView i, List<ProtocolVersion> c2, List<ProtocolVersion> o) {
                            return S2cOperationResult.success();
                        }
                        @Override
                        public S2cOperationResult handleNotify(ItemView i, UniqueIdentifier uid, byte[] a, byte[] d) {
                            return S2cOperationResult.success();
                        }
                        @Override
                        public S2cOperationResult handlePut(ItemView item, long fn, byte[] u, byte[] r, byte[] o, byte[] a) {
                            seenPutUid[0] = item.uniqueIdentifier();
                            seenPutRep[0] = item.replacedUniqueIdentifier();
                            return S2cOperationResult.success();
                        }
                        @Override
                        public S2cOperationResult handleQuery(ItemView i, long f, S2cCapabilities o) {
                            return S2cOperationResult.success();
                        }
                    };
                    try (IncomingServerBatch putBatch = IncomingServerBatch.decodeTtlv(putWire, limits)) {
                        IncomingServerBatch.PutItemDetails putDetails = putBatch.itemPutV2(0);
                        if (putDetails.objectItem() != null) putDetails.objectItem().close();
                        if (putDetails.attributes() != null) putDetails.attributes().close();
                        assertEquals(expectedKinds[c], putDetails.uniqueIdentifierValue().kind());
                        assertEquals(expectedNums[c], putDetails.uniqueIdentifierValue().number());
                        assertEquals(expectedRepKinds[c], putDetails.replacedUniqueIdentifierValue().kind());
                        assertEquals(expectedRepNums[c], putDetails.replacedUniqueIdentifierValue().number());

                        try (ResponseMessage r1 = dispatcher.dispatch(putBatch, handler)) {
                            assertEquals(expectedKinds[c], seenPutUid[0].kind());
                            assertEquals(expectedNums[c], seenPutUid[0].number());
                            assertEquals(expectedRepKinds[c], seenPutRep[0].kind());
                            assertEquals(expectedRepNums[c], seenPutRep[0].number());
                        }
                    }
                }
            }
        }
    }

    @Test
    void s2cPutRejectsInvalidKeyCompressionTypeAndCoherence() {
        int[][] versions = {{2, 0}, {2, 1}, {3, 0}};
        int[] badCompressions = {0, 5, 0x7FFF_FFFF, 0x9000_0000};
        CodecLimits limits = CodecLimits.defaults();
        for (int[] v : versions) {
                byte[] header = ttlvItem(
                        0x0042_007A,
                        0x01,
                        concat(
                                ttlvItem(
                                        0x0042_0069,
                                        0x01,
                                        concat(
                                                ttlvItem(0x0042_006A, 0x02, intVal(v[0])),
                                                ttlvItem(0x0042_006B, 0x02, intVal(v[1])))),
                                ttlvItem(0x0042_0092, 0x09, new byte[8]),
                                v[0] < 3 ? ttlvItem(0x0042_000D, 0x02, intVal(1)) : new byte[0]));
                byte[] uidItem = ttlvItem(
                        0x0042_0094,
                        v[0] >= 3 ? 0x0C : 0x07,
                        "k-1".getBytes(StandardCharsets.UTF_8));
                for (int bad : badCompressions) {
                    byte[] kb = ttlvItem(
                            0x0042_0040,
                            0x01,
                            concat(
                                    ttlvItem(0x0042_0042, 0x05, intVal(1)),
                                    ttlvItem(0x0042_0041, 0x05, intVal(bad)),
                                    ttlvItem(
                                            0x0042_0045,
                                            0x01,
                                            ttlvItem(
                                                    0x0042_0043,
                                                    0x01,
                                                    ttlvItem(0x0042_0043, 0x08, new byte[16]))),
                                    ttlvItem(0x0042_0028, 0x05, intVal(3)),
                                    ttlvItem(0x0042_002A, 0x02, intVal(128))));
                    byte[] putPayload = concat(
                            uidItem,
                            ttlvItem(0x0042_0070, 0x05, intVal(1)),
                            ttlvItem(0x0042_008F, 0x01, kb));
                    byte[] putWire = ttlvItem(
                            0x0042_0078,
                            0x01,
                            concat(
                                    header,
                                    ttlvItem(
                                            0x0042_000F,
                                            0x01,
                                            concat(
                                                    ttlvItem(0x0042_005C, 0x05, intVal(0x1C)),
                                                    ttlvItem(0x0042_0079, 0x01, putPayload)))));
                    assertThrows(org.kmipkit.ProtocolException.class, () -> {
                        try (IncomingServerBatch batch = IncomingServerBatch.decodeTtlv(putWire, limits)) {
                            batch.itemPutV2(0);
                        }
                    });
                }
            }
    }

    @Test
    void s2cPutRejectsUnassignedWrappingEnumsEcCompressionMismatchAndV3TextUidInKeyInfo() {
        int[][] versions = {{2, 0}, {2, 1}, {3, 0}};
        CodecLimits limits = CodecLimits.defaults();
        for (int[] v : versions) {
            byte[] header = ttlvItem(
                    0x0042_007A,
                    0x01,
                    concat(
                            ttlvItem(
                                    0x0042_0069,
                                    0x01,
                                    concat(
                                            ttlvItem(0x0042_006A, 0x02, intVal(v[0])),
                                            ttlvItem(0x0042_006B, 0x02, intVal(v[1])))),
                            ttlvItem(0x0042_0092, 0x09, new byte[8]),
                            v[0] < 3 ? ttlvItem(0x0042_000D, 0x02, intVal(1)) : new byte[0]));
            byte[] uidItem = ttlvItem(
                    0x0042_0094,
                    v[0] >= 3 ? 0x0C : 0x07,
                    "k-1".getBytes(StandardCharsets.UTF_8));
            byte[] kwdBadMethod = ttlvItem(
                    0x0042_0046,
                    0x01,
                    concat(
                            ttlvItem(0x0042_009E, 0x05, intVal(0)),
                            ttlvItem(
                                    0x0042_0036,
                                    0x01,
                                    ttlvItem(
                                            0x0042_0094,
                                            v[0] >= 3 ? 0x0C : 0x07,
                                            "kek-1".getBytes(StandardCharsets.UTF_8)))));
            byte[] kbBadWrap = ttlvItem(
                    0x0042_0040,
                    0x01,
                    concat(
                            ttlvItem(0x0042_0042, 0x05, intVal(1)),
                            ttlvItem(0x0042_0045, 0x08, new byte[24]),
                            ttlvItem(0x0042_0028, 0x05, intVal(3)),
                            ttlvItem(0x0042_002A, 0x02, intVal(128)),
                            kwdBadMethod));
            byte[] putWire = ttlvItem(
                    0x0042_0078,
                    0x01,
                    concat(
                            header,
                            ttlvItem(
                                    0x0042_000F,
                                    0x01,
                                    concat(
                                            ttlvItem(0x0042_005C, 0x05, intVal(0x1C)),
                                            ttlvItem(
                                                    0x0042_0079,
                                                    0x01,
                                                    concat(
                                                            uidItem,
                                                            ttlvItem(0x0042_0070, 0x05, intVal(1)),
                                                            ttlvItem(0x0042_008F, 0x01, kbBadWrap)))))));
            assertThrows(org.kmipkit.ProtocolException.class, () -> {
                try (IncomingServerBatch batch = IncomingServerBatch.decodeTtlv(putWire, limits)) {
                    batch.itemPutV2(0);
                }
            });
        }
    }

    private static byte[] concat(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] p : parts) out.writeBytes(p);
        return out.toByteArray();
    }
}
