package org.kmipkit.extensions;

import org.junit.jupiter.api.Test;
import org.kmipkit.InvalidInputException;
import org.kmipkit.NativeExtensionRegistry;
import org.kmipkit.internal.NativeHandle;
import org.kmipkit.message.RequestBatchItemView;
import org.kmipkit.message.RequestMessage;
import org.kmipkit.message.ResponseBatchItemView;
import org.kmipkit.message.ResponseMessage;
import org.kmipkit.protocol.CryptographicParameters;
import org.kmipkit.protocol.EphemeralMode;
import org.kmipkit.protocol.LeaseContext;
import org.kmipkit.protocol.LinkNormalizer;
import org.kmipkit.protocol.NistKeyLifecycle;
import org.kmipkit.protocol.VersionGate;
import org.kmipkit.protocol.VersionGate.ProtocolVersion;
import org.kmipkit.ttlv.CodecLimits;
import org.kmipkit.ttlv.RawTag;
import org.kmipkit.ttlv.Tag;
import org.kmipkit.ttlv.TtlvCodec;
import org.kmipkit.ttlv.TtlvItem;
import org.kmipkit.ttlv.TtlvItemType;
import org.kmipkit.ttlv.TtlvItemView;
import org.kmipkit.ttlv.TtlvStructure;
import org.kmipkit.ttlv.TtlvStructureView;
import org.kmipkit.ttlv.TtlvValue;
import org.kmipkit.ttlv.TtlvValueView;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;

import static org.junit.jupiter.api.Assertions.*;

class V3AndS2cParityTest {

    @Test
    void ttlvV3PrimitiveTypesRoundTrip() {
        CodecLimits limits = CodecLimits.defaults();

        try (TtlvValue identVal = TtlvValue.Identifier("id-12345", limits);
             TtlvValueView view = identVal.view()) {
            assertEquals(TtlvItemType.Identifier, view.itemType());
        }

        try (TtlvValue refVal = TtlvValue.Reference("ref-67890", limits);
             TtlvValueView view = refVal.view()) {
            assertEquals(TtlvItemType.Reference, view.itemType());
        }

        try (TtlvValue nameRefVal = TtlvValue.NameReference("nameref-abc", limits);
             TtlvValueView view = nameRefVal.view()) {
            assertEquals(TtlvItemType.NameReference, view.itemType());
        }
    }

    @Test
    void ttlvItemWithV3Value() {
        CodecLimits limits = CodecLimits.defaults();
        try (RawTag rawTag = RawTag.fromRaw(0x00420094);
             Tag tag = rawTag.checked();
             TtlvValue val = TtlvValue.Identifier("id-test", limits);
             TtlvItem item = TtlvItem.create(tag, val, limits);
             TtlvItemView itemView = item.view()) {
            assertEquals(0x00420094, itemView.tag().raw());
            assertEquals(TtlvItemType.Identifier, itemView.itemType());
        }
    }

    @Test
    void uniqueIdentifierIdentifierKind() {
        UniqueIdentifier uid = UniqueIdentifier.identifier("oasis-kmip-v3-id");
        assertEquals(UniqueIdentifier.Kind.IDENTIFIER, uid.kind());
        assertEquals("oasis-kmip-v3-id", uid.text());
        assertThrows(InvalidInputException.class, uid::number);

        byte[] raw = uid.nativeText();
        assertNotNull(raw);
        assertEquals("oasis-kmip-v3-id", new String(raw, StandardCharsets.UTF_8));
    }

    @Test
    void cryptographicParametersV2PqcFieldsRoundTrip() {
        byte[] contextStr = "kem-context-1".getBytes(StandardCharsets.UTF_8);
        byte[] seed = new byte[] {0x10, 0x20, 0x30, 0x40};
        byte[] ikm = new byte[] {0x50, 0x60, 0x70, (byte) 0x80};
        byte[] random = new byte[] {0x01, 0x02, 0x03, 0x04};

        CryptographicParameters params = CryptographicParameters.builder()
                .cryptographicAlgorithm(0x03L) // AES
                .blockCipherMode(0x02L)
                .kemAlgorithm(0x0AL)
                .deterministic(true)
                .contextString(contextStr)
                .seed(seed)
                .inputKeyMaterial(ikm)
                .internal(true)
                .externalMu(false)
                .random(random)
                .build();

        assertEquals(OptionalLong.of(0x03L), params.cryptographicAlgorithm());
        assertEquals(OptionalLong.of(0x02L), params.blockCipherMode());
        assertEquals(OptionalLong.of(0x0AL), params.kemAlgorithm());
        assertEquals(Optional.of(true), params.deterministic());
        assertArrayEquals(contextStr, params.contextString().orElse(null));
        assertArrayEquals(seed, params.seed().orElse(null));
        assertArrayEquals(ikm, params.inputKeyMaterial().orElse(null));
        assertEquals(Optional.of(true), params.internal());
        assertEquals(Optional.of(false), params.externalMu());
        assertArrayEquals(random, params.random().orElse(null));
    }

    @Test
    void versionGateValidationAndSpans() {
        // Create operation (1) is valid in KMIP 2.1
        assertTrue(VersionGate.validateOperation(2, 1, 1));
        assertFalse(VersionGate.validateOperation(2, 1, 0x1_0000_0001L));
        assertTrue(VersionGate.operationSpan(0x1_0000_0001L).isEmpty());
        // Bogus operation 0x7FFFFFFF should fail
        assertFalse(VersionGate.validateOperation(2, 1, 0x7FFFFFFF));

        // Activation Date tag (0x00420001) is valid
        assertTrue(VersionGate.validateTag(2, 1, 0x00420001));
        assertFalse(VersionGate.validateAttributeMutation(2, 0, 0x00420028));
        assertTrue(VersionGate.validateAttributeMutation(2, 1, 0x00420028));

        // Operation span for Create (1): base catalog in KMIP 2.0
        VersionGate.VersionSpan opSpan = VersionGate.operationSpan(1).orElseThrow();
        assertEquals(2, opSpan.introducedMajor());
        assertEquals(0, opSpan.introducedMinor());

        // Tag span for KEM Algorithm (0x004201C3 introduced in 3.0)
        VersionGate.VersionSpan tagSpan = VersionGate.tagSpan(0x004201C3).orElseThrow();
        assertEquals(3, tagSpan.introducedMajor());
        assertEquals(0, tagSpan.introducedMinor());

        // Tag span for 2.1 tag (0x00420166)
        VersionGate.VersionSpan tagSpan21 = VersionGate.tagSpan(0x00420166).orElseThrow();
        assertEquals(2, tagSpan21.introducedMajor());
        assertEquals(1, tagSpan21.introducedMinor());
    }

    @Test
    void nistKeyLifecycleOperationalGuards() {
        // KMIP State enumeration: 1 = Pre-Active, 2 = Active, 3 = Deactivated, 4 = Compromised, 5 = Destroyed
        // Active (2) can originate and process
        assertTrue(NistKeyLifecycle.canOriginate(2));
        assertTrue(NistKeyLifecycle.canProcess(2));

        // Compromised / Destroyed cannot originate
        assertFalse(NistKeyLifecycle.canOriginate(5));
        assertFalse(NistKeyLifecycle.canProcess(5));
    }

    @Test
    void leaseContextLifecycleAndExpiration() {
        UniqueIdentifier uid = UniqueIdentifier.textString("key-lease-1");
        long start = 1_000_000L;
        long duration = 300L; // 5 minutes

        try (LeaseContext ctx = LeaseContext.create(uid, start, duration)) {
            assertEquals("key-lease-1", ctx.uniqueIdentifier().text());
            assertEquals(1_000_300L, ctx.expiresAt());

            assertFalse(ctx.isExpired(1_000_100L));
            assertTrue(ctx.isExpired(1_000_301L));

            // checkValid at 1_000_100L should succeed without exception
            ctx.checkValid(1_000_100L);

            // checkValid at expired time should fail
            assertThrows(Exception.class, () -> ctx.checkValid(1_000_301L));
        }
    }

    @Test
    void ephemeralModeConstantsAndNames() {
        assertEquals(1L, EphemeralMode.DATA);
        assertEquals(2L, EphemeralMode.EMPTY);
        assertEquals(3L, EphemeralMode.UNIQUE_IDENTIFIER);

        assertEquals("Data", EphemeralMode.name(EphemeralMode.DATA));
        assertEquals("Empty", EphemeralMode.name(EphemeralMode.EMPTY));
        assertEquals("Unique Identifier", EphemeralMode.name(EphemeralMode.UNIQUE_IDENTIFIER));
        assertNull(EphemeralMode.name(999L));
    }

    @Test
    void s2cCapabilitiesZeroOperationsDoesNotInjectDefaults() {
        S2cCapabilities caps = new S2cCapabilities();
        assertEquals(0, caps.operations().size());
        assertEquals(0, caps.objectTypes().size());
        assertNull(caps.vendorIdentification());
    }

    @Test
    void s2cCapabilitiesCustomLists() {
        S2cCapabilities caps = new S2cCapabilities()
                .operations(List.of(1L, 2L, 3L))
                .objectTypes(List.of(0x01L, 0x02L))
                .vendorIdentification("CustomVendor");

        assertEquals(List.of(1L, 2L, 3L), caps.operations());
        assertEquals(List.of(0x01L, 0x02L), caps.objectTypes());
        assertEquals("CustomVendor", caps.vendorIdentification());
    }

    @Test
    void serverRequestDispatcherLifecycle() {
        try (ServerRequestDispatcher dispatcher = ServerRequestDispatcher.create()) {
            assertNotNull(dispatcher);
        }
    }

    @Test
    void linkNormalizerRoundTrip() {
        CodecLimits limits = CodecLimits.defaults();
        try (RawTag rawLinkTypeTag = RawTag.fromRaw(0x0042004B);
             Tag linkTypeTag = rawLinkTypeTag.checked();
             TtlvValue linkTypeVal = TtlvValue.Enumeration(0x00000101L);
             TtlvItem linkTypeItem = TtlvItem.create(linkTypeTag, linkTypeVal, limits);
             RawTag rawIdTag = RawTag.fromRaw(0x0042004C);
             Tag idTag = rawIdTag.checked();
             TtlvValue idVal = TtlvValue.Enumeration(0xCAFEBABEL);
             TtlvItem idItem = TtlvItem.create(idTag, idVal, limits)) {

            TtlvStructure struct = TtlvStructure.create();
            struct = TtlvStructure.withItem(struct, linkTypeItem, limits);
            struct = TtlvStructure.withItem(struct, idItem, limits);
            TtlvValue structVal = TtlvValue.structure(struct, limits);

            try (RawTag rawLinkTag = RawTag.fromRaw(0x0042004A);
                 Tag linkTag = rawLinkTag.checked();
                 TtlvItem genericLink = TtlvItem.create(linkTag, structVal, limits)) {

                try (TtlvItem v3 = LinkNormalizer.v2ToV3(genericLink)) {
                    assertNotNull(v3);
                    assertEquals(0x00420190, v3.view().tag().raw());
                    try (TtlvItem backV2 = LinkNormalizer.v3ToV2(v3)) {
                        assertNotNull(backV2);
                        assertEquals(0x0042004A, backV2.view().tag().raw());
                    }
                }
            }
        }
    }

    @Test
    void s2cCapabilitiesValidationConstraints() {
        // Negative elements rejected
        assertThrows(InvalidInputException.class, () ->
                new S2cCapabilities().operations(List.of(-1L)));
        assertThrows(InvalidInputException.class, () ->
                new S2cCapabilities().objectTypes(List.of(-1L)));
        assertThrows(InvalidInputException.class, () ->
                new S2cCapabilities().extensionTags(List.of(-1L)));

        // Out-of-uint32 elements rejected (> 0xFFFFFFFFL)
        assertThrows(InvalidInputException.class, () ->
                new S2cCapabilities().operations(List.of(0x1_0000_0000L)));
        assertThrows(InvalidInputException.class, () ->
                new S2cCapabilities().objectTypes(List.of(0x1_0000_0000L)));
        assertThrows(InvalidInputException.class, () ->
                new S2cCapabilities().extensionTags(List.of(0x1_0000_0000L)));

        // Null elements rejected
        assertThrows(InvalidInputException.class, () ->
                new S2cCapabilities().operations(Collections.singletonList(null)));
        assertThrows(InvalidInputException.class, () ->
                new S2cCapabilities().objectTypes(Collections.singletonList(null)));
        assertThrows(InvalidInputException.class, () ->
                new S2cCapabilities().extensionTags(Collections.singletonList(null)));

        // Capacity > 1024 items rejected
        List<Long> tooMany = Collections.nCopies(1025, 1L);
        assertThrows(InvalidInputException.class, () ->
                new S2cCapabilities().operations(tooMany));
        assertThrows(InvalidInputException.class, () ->
                new S2cCapabilities().objectTypes(tooMany));
        assertThrows(InvalidInputException.class, () ->
                new S2cCapabilities().extensionTags(tooMany));
    }

    @Test
    void listenerAndTimeoutValidation() {
        assertThrows(InvalidInputException.class, () ->
                ListenerTransportConfiguration.builder().readTimeout(Duration.ofMillis(-1)));
        assertThrows(InvalidInputException.class, () ->
                ListenerTransportConfiguration.builder().readTimeout(null));

        assertThrows(InvalidInputException.class, () ->
                ListenerTransportConfiguration.builder().writeTimeout(Duration.ofMillis(-1)));
        assertThrows(InvalidInputException.class, () ->
                ListenerTransportConfiguration.builder().writeTimeout(null));

        assertThrows(InvalidInputException.class, () ->
                ListenerTransportConfiguration.builder().maxRequestBytes(0));
        assertThrows(InvalidInputException.class, () ->
                ListenerTransportConfiguration.builder().maxRequestBytes(-10));
    }

    private static byte[] ttlvTestItem(int tag, int itemType, byte[] value) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write((tag >> 16) & 0xFF);
        out.write((tag >> 8) & 0xFF);
        out.write(tag & 0xFF);
        out.write(itemType);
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

    private static byte[] intVal(int val) {
        return ByteBuffer.allocate(4).putInt(val).array();
    }

    private static byte[] buildS2cBatchItem1Bytes() throws Exception {
        ByteArrayOutputStream putPayload = new ByteArrayOutputStream();
        putPayload.writeBytes(ttlvTestItem(0x00420070, 0x05, intVal(2))); // PutFunction = Replace (2)
        putPayload.writeBytes(ttlvTestItem(0x00420094, 0x07, "sym-key-uid".getBytes(StandardCharsets.UTF_8))); // UniqueIdentifier
        putPayload.writeBytes(ttlvTestItem(0x00420076, 0x07, "replaced-sym-uid".getBytes(StandardCharsets.UTF_8))); // ReplacedUniqueIdentifier
        ByteArrayOutputStream opaque = new ByteArrayOutputStream();
        opaque.writeBytes(ttlvTestItem(0x00420059, 0x05, intVal(1)));
        opaque.writeBytes(ttlvTestItem(0x0042005A, 0x08, new byte[] {0x01}));
        putPayload.writeBytes(ttlvTestItem(0x0042005B, 0x01, opaque.toByteArray()));
        ByteArrayOutputStream attrSt = new ByteArrayOutputStream();
        ByteArrayOutputStream vaSt = new ByteArrayOutputStream();
        vaSt.writeBytes(ttlvTestItem(0x0042009D, 0x07, "vendor".getBytes(StandardCharsets.UTF_8)));
        vaSt.writeBytes(ttlvTestItem(0x0042000A, 0x07, "CustomAttr".getBytes(StandardCharsets.UTF_8)));
        vaSt.writeBytes(ttlvTestItem(0x0042000B, 0x07, "value".getBytes(StandardCharsets.UTF_8)));
        attrSt.writeBytes(ttlvTestItem(0x00420008, 0x01, vaSt.toByteArray()));
        byte[] attrStruct = ttlvTestItem(0x00420125, 0x01, attrSt.toByteArray());
        putPayload.writeBytes(attrStruct);

        ByteArrayOutputStream item1 = new ByteArrayOutputStream();
        item1.writeBytes(ttlvTestItem(0x0042005C, 0x05, intVal(0x0000001C))); // Put
        item1.writeBytes(ttlvTestItem(0x00420093, 0x08, "item-put".getBytes(StandardCharsets.UTF_8)));
        item1.writeBytes(ttlvTestItem(0x00420079, 0x01, putPayload.toByteArray()));
        return ttlvTestItem(0x0042000F, 0x01, item1.toByteArray());
    }

    private static byte[] buildS2cBatchItem2Bytes() throws Exception {
        ByteArrayOutputStream queryPayload = new ByteArrayOutputStream();
        queryPayload.writeBytes(ttlvTestItem(0x00420074, 0x05, intVal(1))); // Operations (1)
        queryPayload.writeBytes(ttlvTestItem(0x00420074, 0x05, intVal(3))); // ServerInformation (3)

        ByteArrayOutputStream item2 = new ByteArrayOutputStream();
        item2.writeBytes(ttlvTestItem(0x0042005C, 0x05, intVal(0x00000018))); // Query
        item2.writeBytes(ttlvTestItem(0x00420093, 0x08, "item-query".getBytes(StandardCharsets.UTF_8)));
        item2.writeBytes(ttlvTestItem(0x00420079, 0x01, queryPayload.toByteArray()));
        return ttlvTestItem(0x0042000F, 0x01, item2.toByteArray());
    }

    private static byte[] buildS2cBatchItem3Bytes() throws Exception {
        ByteArrayOutputStream discPv = new ByteArrayOutputStream();
        discPv.writeBytes(ttlvTestItem(0x0042006A, 0x02, intVal(2)));
        discPv.writeBytes(ttlvTestItem(0x0042006B, 0x02, intVal(1)));
        byte[] pvItem = ttlvTestItem(0x00420069, 0x01, discPv.toByteArray());

        ByteArrayOutputStream discPayload = new ByteArrayOutputStream();
        discPayload.writeBytes(pvItem);

        ByteArrayOutputStream item3 = new ByteArrayOutputStream();
        item3.writeBytes(ttlvTestItem(0x0042005C, 0x05, intVal(0x0000001E))); // DiscoverVersions
        item3.writeBytes(ttlvTestItem(0x00420093, 0x08, "item-disc".getBytes(StandardCharsets.UTF_8)));
        item3.writeBytes(ttlvTestItem(0x00420079, 0x01, discPayload.toByteArray()));
        return ttlvTestItem(0x0042000F, 0x01, item3.toByteArray());
    }

    private static byte[] buildS2cBatchItem4Bytes() throws Exception {
        ByteArrayOutputStream attrSt = new ByteArrayOutputStream();
        attrSt.writeBytes(ttlvTestItem(0x00420048, 0x09, new byte[] {0, 0, 0, 0, 0x65, 0x53, (byte) 0xF1, 0x00}));
        ByteArrayOutputStream vaSt = new ByteArrayOutputStream();
        vaSt.writeBytes(ttlvTestItem(0x0042009D, 0x07, "vendor".getBytes(StandardCharsets.UTF_8)));
        vaSt.writeBytes(ttlvTestItem(0x0042000A, 0x07, "CustomAttr".getBytes(StandardCharsets.UTF_8)));
        vaSt.writeBytes(ttlvTestItem(0x0042000B, 0x07, "value".getBytes(StandardCharsets.UTF_8)));
        attrSt.writeBytes(ttlvTestItem(0x00420008, 0x01, vaSt.toByteArray()));
        byte[] attrStruct = ttlvTestItem(0x00420125, 0x01, attrSt.toByteArray());

        ByteArrayOutputStream notifyPayload = new ByteArrayOutputStream();
        notifyPayload.writeBytes(ttlvTestItem(0x00420094, 0x07, "notify-uid".getBytes(StandardCharsets.UTF_8)));
        notifyPayload.writeBytes(attrStruct);
        ByteArrayOutputStream ref1 = new ByteArrayOutputStream();
        ref1.writeBytes(ttlvTestItem(0x42009d, 0x07, "vendor".getBytes(StandardCharsets.UTF_8)));
        ref1.writeBytes(ttlvTestItem(0x42000a, 0x07, "first".getBytes(StandardCharsets.UTF_8)));
        notifyPayload.writeBytes(ttlvTestItem(0x42013b, 0x01, ref1.toByteArray()));
        ByteArrayOutputStream ref2 = new ByteArrayOutputStream();
        ref2.writeBytes(ttlvTestItem(0x42009d, 0x07, "vendor".getBytes(StandardCharsets.UTF_8)));
        ref2.writeBytes(ttlvTestItem(0x42000a, 0x07, "second".getBytes(StandardCharsets.UTF_8)));
        notifyPayload.writeBytes(ttlvTestItem(0x42013b, 0x01, ref2.toByteArray()));

        ByteArrayOutputStream item4 = new ByteArrayOutputStream();
        item4.writeBytes(ttlvTestItem(0x0042005C, 0x05, intVal(0x0000001B))); // Notify
        item4.writeBytes(ttlvTestItem(0x00420093, 0x08, "item-notify".getBytes(StandardCharsets.UTF_8)));
        item4.writeBytes(ttlvTestItem(0x00420079, 0x01, notifyPayload.toByteArray()));
        return ttlvTestItem(0x0042000F, 0x01, item4.toByteArray());
    }

    private static byte[] buildS2cBatchItem5Bytes() throws Exception {
        ByteArrayOutputStream rolePayload = new ByteArrayOutputStream();
        rolePayload.writeBytes(ttlvTestItem(0x00420151, 0x05, intVal(2))); // EndpointRole = SERVER (2)
        ByteArrayOutputStream item5 = new ByteArrayOutputStream();
        item5.writeBytes(ttlvTestItem(0x0042005C, 0x05, intVal(0x00000032))); // SetEndpointRole
        item5.writeBytes(ttlvTestItem(0x00420093, 0x08, "item-role".getBytes(StandardCharsets.UTF_8)));
        item5.writeBytes(ttlvTestItem(0x00420079, 0x01, rolePayload.toByteArray()));
        return ttlvTestItem(0x0042000F, 0x01, item5.toByteArray());
    }

    private static byte[] buildS2cRequestHeaderBytes(int batchCount) throws Exception {
        return buildS2cRequestHeaderBytes(batchCount, 1);
    }

    private static byte[] buildS2cRequestHeaderBytes(int batchCount, int continuation) throws Exception {
        ByteArrayOutputStream hdrPv = new ByteArrayOutputStream();
        hdrPv.writeBytes(ttlvTestItem(0x0042006A, 0x02, intVal(2)));
        hdrPv.writeBytes(ttlvTestItem(0x0042006B, 0x02, intVal(1)));
        ByteArrayOutputStream header = new ByteArrayOutputStream();
        header.writeBytes(ttlvTestItem(0x00420069, 0x01, hdrPv.toByteArray()));
        if (batchCount > 1) {
            header.writeBytes(ttlvTestItem(0x0042000E, 0x05, intVal(continuation)));
        }
        header.writeBytes(ttlvTestItem(0x0042000D, 0x02, intVal(batchCount)));
        return ttlvTestItem(0x00420077, 0x01, header.toByteArray());
    }

    private static byte[] buildFullS2cBatchBytes() throws Exception {
        byte[] batchItem1 = buildS2cBatchItem1Bytes();
        byte[] batchItem2 = buildS2cBatchItem2Bytes();
        byte[] batchItem3 = buildS2cBatchItem3Bytes();
        byte[] batchItem4 = buildS2cBatchItem4Bytes();
        byte[] batchItem5 = buildS2cBatchItem5Bytes();
        byte[] requestHeader = buildS2cRequestHeaderBytes(5);

        ByteArrayOutputStream root = new ByteArrayOutputStream();
        root.writeBytes(requestHeader);
        root.writeBytes(batchItem1);
        root.writeBytes(batchItem2);
        root.writeBytes(batchItem3);
        root.writeBytes(batchItem4);
        root.writeBytes(batchItem5);

        return ttlvTestItem(0x00420078, 0x01, root.toByteArray());
    }

    private static RequestMessage buildTestS2cRequestMessage() throws Exception {
        CodecLimits limits = CodecLimits.defaults();
        TtlvStructure root = TtlvStructure.create();
        root = TtlvStructure.withItem(root, TtlvCodec.decodeWithLimits(buildS2cRequestHeaderBytes(5), limits), limits);
        root = TtlvStructure.withItem(root, TtlvCodec.decodeWithLimits(buildS2cBatchItem1Bytes(), limits), limits);
        root = TtlvStructure.withItem(root, TtlvCodec.decodeWithLimits(buildS2cBatchItem2Bytes(), limits), limits);
        root = TtlvStructure.withItem(root, TtlvCodec.decodeWithLimits(buildS2cBatchItem3Bytes(), limits), limits);
        root = TtlvStructure.withItem(root, TtlvCodec.decodeWithLimits(buildS2cBatchItem4Bytes(), limits), limits);
        root = TtlvStructure.withItem(root, TtlvCodec.decodeWithLimits(buildS2cBatchItem5Bytes(), limits), limits);
        return RequestMessage.fromTtlv(root);
    }

    private static TtlvStructure buildTestResponseBatchItem(long operation, TtlvStructure payload) {
        CodecLimits limits = CodecLimits.defaults();
        TtlvStructure item = TtlvStructure.create();
        try (RawTag opTag = RawTag.fromRaw(0x42005C);
             Tag checkedOpTag = opTag.checked();
             TtlvValue opVal = TtlvValue.Enumeration(operation);
             TtlvItem opItem = TtlvItem.create(checkedOpTag, opVal, limits)) {
            item = TtlvStructure.withItem(item, opItem, limits);
        }
        try (RawTag stTag = RawTag.fromRaw(0x42007F);
             Tag checkedStTag = stTag.checked();
             TtlvValue stVal = TtlvValue.Enumeration(0);
             TtlvItem stItem = TtlvItem.create(checkedStTag, stVal, limits)) {
            item = TtlvStructure.withItem(item, stItem, limits);
        }
        if (payload != null) {
            try (RawTag plTag = RawTag.fromRaw(0x42007C);
                 Tag checkedPlTag = plTag.checked();
                 TtlvValue plVal = TtlvValue.structure(payload, limits);
                 TtlvItem plItem = TtlvItem.create(checkedPlTag, plVal, limits)) {
                item = TtlvStructure.withItem(item, plItem, limits);
            }
        }
        return item;
    }

    @Test
    void serverRequestDispatcherEndToEndFullDispatch() throws Exception {
        byte[] batchBytes = buildFullS2cBatchBytes();
        CodecLimits limits = CodecLimits.defaults();

        try (IncomingServerBatch batch = IncomingServerBatch.decodeTtlv(batchBytes, limits);
             ServerRequestDispatcher dispatcher = ServerRequestDispatcher.create()) {
            assertEquals(5, batch.itemCount());

            AtomicBoolean discCalled = new AtomicBoolean(false);
            AtomicBoolean notifyCalled = new AtomicBoolean(false);
            AtomicBoolean putCalled = new AtomicBoolean(false);
            AtomicBoolean queryCalled = new AtomicBoolean(false);
            AtomicBoolean roleCalled = new AtomicBoolean(false);

            ServerRequestHandler handler = new ServerRequestHandler() {
                @Override
                public S2cOperationResult handleDiscoverVersions(ItemView item, List<ProtocolVersion> clientVersions, List<ProtocolVersion> supportedVersionsOut) {
                    discCalled.set(true);
                    assertTrue(clientVersions.contains(new ProtocolVersion(2, 1)));
                    supportedVersionsOut.add(new ProtocolVersion(2, 1));
                    return S2cOperationResult.success();
                }

                @Override
                public S2cOperationResult handleNotify(ItemView item, byte[] uniqueIdentifier, byte[] attributesTtlv) {
                    notifyCalled.set(true);
                    assertNotNull(uniqueIdentifier);
                    assertEquals("notify-uid", new String(uniqueIdentifier, StandardCharsets.UTF_8));
                    assertNotNull(attributesTtlv);
                    return S2cOperationResult.success();
                }

                @Override
                public S2cOperationResult handlePut(ItemView item, long putFunction, byte[] uniqueIdentifier, byte[] replacedUniqueIdentifier, byte[] objectTtlv, byte[] attributesTtlv) {
                    putCalled.set(true);
                    assertEquals(2L, putFunction);
                    assertEquals("sym-key-uid", new String(uniqueIdentifier, StandardCharsets.UTF_8));
                    assertEquals("replaced-sym-uid", new String(replacedUniqueIdentifier, StandardCharsets.UTF_8));
                    assertNotNull(objectTtlv);
                    assertNotNull(attributesTtlv);
                    return S2cOperationResult.success();
                }

                @Override
                public S2cOperationResult handleQuery(ItemView item, long queryFunctionFlags, S2cCapabilities outCapabilities) {
                    queryCalled.set(true);
                    outCapabilities.operations(List.of(0x0000001CL, 0x00000018L))
                            .objectTypes(List.of(0x01L, 0x02L))
                            .vendorIdentification("KMIPKitJavaQuery");
                    return S2cOperationResult.success();
                }

                @Override
                public S2cOperationResult handleSetEndpointRole(ItemView item, long targetRole) {
                    roleCalled.set(true);
                    assertEquals(2L, targetRole);
                    return S2cOperationResult.success();
                }
            };

            try (ResponseMessage response = dispatcher.dispatch(batch, handler)) {
                assertNotNull(response);
                assertEquals(5, response.batchItemCount());
                for (int i = 0; i < 5; i++) {
                    try (ResponseBatchItemView item = response.batchItemAt(i)) {
                        assertEquals(0L, item.resultStatus().orElseThrow(), "Item " + i + " resultStatus failed, reason: " + item.resultReason() + ", msg: " + item.resultMessage());
                        assertTrue(item.resultReason().isEmpty(), "Item " + i + " reason not empty");
                    }
                }
            }

            assertTrue(discCalled.get(), "handleDiscoverVersions must be called");
            assertTrue(notifyCalled.get(), "handleNotify must be called");
            assertTrue(putCalled.get(), "handlePut must be called");
            assertTrue(queryCalled.get(), "handleQuery must be called");
            assertTrue(roleCalled.get(), "handleSetEndpointRole must be called");
        }
    }

    @Test
    void strictEndpointRoleRejectsLegacyBatchBeforeInvokingAnyHandler() throws Exception {
        CodecLimits limits = CodecLimits.defaults();
        try (ClientExtensionRegistry registry = ClientExtensionRegistry.create(
                     List.of(), ExtensionRegistryLimits.defaults());
             ClientConfiguration base = ClientConfiguration.create(registry);
             ClientConfiguration strict = base.withStrictEndpointRole();
             IncomingServerBatch normativeBatch = IncomingServerBatch.decodeTtlv(buildFullS2cBatchBytes(), limits);
             ServerRequestDispatcher dispatcher = ServerRequestDispatcher.createStrictEndpointRole()) {
            assertEquals(base.protocolVersion(), strict.protocolVersion());
            // Legacy batch carries non-normative Vendor Identification (0x42009D) on SetEndpointRole.
            byte[] legacyRolePayload = concat(
                    ttlvTestItem(0x00420151, 0x05, intVal(2)),
                    ttlvTestItem(0x0042009D, 0x07, "legacy-vendor".getBytes(StandardCharsets.UTF_8)));
            byte[] legacyItem5 = ttlvTestItem(0x0042000F, 0x01, concat(
                    ttlvTestItem(0x0042005C, 0x05, intVal(0x00000032)),
                    ttlvTestItem(0x00420093, 0x08, "item-role".getBytes(StandardCharsets.UTF_8)),
                    ttlvTestItem(0x00420079, 0x01, legacyRolePayload)));
            byte[] legacyBatchBytes = ttlvTestItem(0x00420078, 0x01, concat(
                    buildS2cRequestHeaderBytes(1),
                    legacyItem5));
            try (IncomingServerBatch legacyBatch = IncomingServerBatch.decodeTtlv(legacyBatchBytes, limits)) {
                ServerRequestHandler handler = (ServerRequestHandler) java.lang.reflect.Proxy.newProxyInstance(
                        getClass().getClassLoader(), new Class<?>[] {ServerRequestHandler.class},
                        (proxy, method, args) -> { throw new AssertionError("unexpected callback"); });
                assertThrows(org.kmipkit.ProtocolException.class, () -> dispatcher.dispatch(legacyBatch, handler));
            }
            assertNotNull(normativeBatch);
        }
    }

    @Test
    void s2cCriticalExtensionUsesTheRegistryRetainedByTheBatch() throws Exception {
        CodecLimits limits = CodecLimits.defaults();
        byte[] marker = "registered".getBytes(StandardCharsets.UTF_8);
        byte[] criticality = ByteBuffer.allocate(Long.BYTES).putLong(1).array();
        ByteArrayOutputStream extension = new ByteArrayOutputStream();
        extension.writeBytes(ttlvTestItem(0x42009D, 7, "example.vendor".getBytes(StandardCharsets.UTF_8)));
        extension.writeBytes(ttlvTestItem(0x420026, 6, criticality));
        extension.writeBytes(ttlvTestItem(0x42009C, 1, ttlvTestItem(0x540092, 7, marker)));
        byte[] second = buildS2cBatchItem4Bytes();
        ByteArrayOutputStream secondWithExtension = new ByteArrayOutputStream();
        secondWithExtension.write(second, 8, second.length - 8);
        secondWithExtension.writeBytes(ttlvTestItem(0x420051, 1, extension.toByteArray()));
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        body.writeBytes(buildS2cRequestHeaderBytes(2));
        body.writeBytes(buildS2cBatchItem3Bytes());
        body.writeBytes(ttlvTestItem(0x42000F, 1, secondWithExtension.toByteArray()));
        byte[] message = ttlvTestItem(0x420078, 1, body.toByteArray());
        AtomicInteger calls = new AtomicInteger();
        ServerRequestHandler handler = new ServerRequestHandler() {
            @Override
            public S2cOperationResult handleDiscoverVersions(ItemView item, List<ProtocolVersion> versions,
                    List<ProtocolVersion> supported) {
                calls.incrementAndGet();
                supported.add(new ProtocolVersion(2, 1));
                return S2cOperationResult.success();
            }

            @Override
            public S2cOperationResult handleNotify(ItemView item, byte[] identifier, byte[] attributes) {
                calls.incrementAndGet();
                return S2cOperationResult.success();
            }

            @Override
            public S2cOperationResult handlePut(ItemView item, long function, byte[] identifier,
                    byte[] replaced, byte[] object, byte[] attributes) {
                throw new AssertionError("unexpected Put");
            }

            @Override
            public S2cOperationResult handleQuery(ItemView item, long functions, S2cCapabilities capabilities) {
                throw new AssertionError("unexpected Query");
            }
        };
        try (ServerRequestDispatcher dispatcher = ServerRequestDispatcher.create()) {
            try (IncomingServerBatch batch = IncomingServerBatch.decodeTtlv(message, limits)) {
                assertThrows(org.kmipkit.ClientOperationException.class, () -> dispatcher.dispatch(batch, handler));
                assertEquals(0, calls.get());
            }
            IncomingServerBatch decoded;
            try (RawTag raw = RawTag.fromRaw(0x540092);
                 Tag tag = raw.checked();
                 ExtensionIdentity identity = ExtensionIdentity.create("example.vendor", "s2c-fixture", "1");
                 Compatibility compatibility = Compatibility.create(2, 1, 2, 1, "0.0.0", "99.0.0");
                 TtlvPath path = TtlvPath.create(tag);
                 TtlvValue value = TtlvValue.TextString(marker, limits);
                 Discriminator discriminator = Discriminator.create(path, value);
                 ExtensionSchema text = ExtensionSchema.scalar(TtlvItemType.TextString);
                 ExtensionChildRule rule = ExtensionChildRule.required(tag, text);
                 ExtensionSchema schema = ExtensionSchema.structure(List.of(rule), List.of(), false);
                 ExtensionDefinition definition = ExtensionDefinition.create(identity, compatibility, discriminator, schema);
                 ClientExtensionRegistry registry = ClientExtensionRegistry.create(
                         List.of(definition), ExtensionRegistryLimits.defaults())) {
                decoded = IncomingServerBatch.decode(message, WireEncoding.TTLV, limits, registry);
            }
            try (decoded; ResponseMessage reply = dispatcher.dispatch(decoded, handler)) {
                assertEquals(2, reply.batchItemCount());
                assertEquals(2, calls.get());
            }
        }
    }

    @Test
    void s2cUndoTransactionRollsBackPreviousOperations() throws Exception {
        ByteArrayOutputStream request = new ByteArrayOutputStream();
        request.writeBytes(buildS2cRequestHeaderBytes(2, 3));
        request.writeBytes(buildS2cBatchItem4Bytes());
        request.writeBytes(buildS2cBatchItem2Bytes());
        List<String> calls = new ArrayList<>();
        List<String> state = new ArrayList<>();

        ServerRequestHandler handler = new ServerRequestHandler() {
            @Override
            public boolean beginUndoBatch() {
                calls.add("begin");
                return true;
            }

            @Override
            public void commitUndoBatch() {
                calls.add("commit");
            }

            @Override
            public void rollbackUndoBatch() {
                calls.add("rollback");
                state.clear();
            }

            @Override
            public S2cOperationResult handleDiscoverVersions(ItemView item, List<ProtocolVersion> versions,
                    List<ProtocolVersion> supportedVersions) {
                throw new AssertionError();
            }

            @Override
            public S2cOperationResult handleNotify(ItemView item, byte[] identifier, byte[] attributes) {
                state.add("notify");
                return S2cOperationResult.success();
            }

            @Override
            public S2cOperationResult handlePut(ItemView item, long function, byte[] identifier,
                    byte[] replaced, byte[] object, byte[] attributes) {
                throw new AssertionError();
            }

            @Override
            public S2cOperationResult handleQuery(ItemView item, long functions, S2cCapabilities capabilities) {
                return S2cOperationResult.failure(7);
            }
        };

        byte[] bytes = ttlvTestItem(0x00420078, 0x01, request.toByteArray());
        try (IncomingServerBatch batch = IncomingServerBatch.decodeTtlv(bytes, CodecLimits.defaults());
             ServerRequestDispatcher dispatcher = ServerRequestDispatcher.create();
             ResponseMessage response = dispatcher.dispatch(batch, handler);
             ResponseBatchItemView first = response.batchItemAt(0);
             ResponseBatchItemView failed = response.batchItemAt(1)) {
            assertEquals(3L, first.resultStatus().orElseThrow());
            assertEquals(1L, failed.resultStatus().orElseThrow());
        }
        assertEquals(List.of("begin", "rollback"), calls);
        assertTrue(state.isEmpty());
    }

    @Test
    void reversesEndpointRoleOnExistingTlsSocket() throws Exception {
        byte[] serverCert = testFixture("server-cert.pem");
        byte[] clientCert = testFixture("client-cert.pem");
        SSLContext serverContext = clientMtlsContext(serverCert, testFixture("server-key.pem"), clientCert);
        CodecLimits limits = CodecLimits.defaults();
        ExecutorService executor = Executors.newSingleThreadExecutor();

        try (SSLServerSocket server = (SSLServerSocket) serverContext.getServerSocketFactory().createServerSocket(
                     0, 1, java.net.InetAddress.getByName("127.0.0.1"));
             ClientExtensionRegistry registry = ClientExtensionRegistry.create(
                     List.of(), ExtensionRegistryLimits.defaults());
             ClientConfiguration config = ClientConfiguration.create(registry);
             TransportConfiguration transport = TransportConfiguration.builder()
                     .rawTls("127.0.0.1", server.getLocalPort())
                     .tlsServerName("localhost")
                     .clientIdentityPem(new byte[][] {clientCert}, testFixture("client-key.pem"))
                     .trustCertificatesPem(new byte[][] {serverCert})
                     .build();
             Client client = Client.create(config, transport)) {
            server.setNeedClientAuth(true);
            server.setSoTimeout(10_000);
            Future<?> peer = executor.submit(() -> {
                try (SSLSocket socket = (SSLSocket) server.accept()) {
                    socket.setSoTimeout(10_000);
                    InputStream input = socket.getInputStream();
                    byte[] header = input.readNBytes(8);
                    assertEquals(8, header.length);
                    int length = ByteBuffer.wrap(header, 4, 4).getInt();
                    assertEquals(length, input.readNBytes(length).length);

                    ByteArrayOutputStream version = new ByteArrayOutputStream();
                    version.writeBytes(ttlvTestItem(0x42006A, 2, intVal(2)));
                    version.writeBytes(ttlvTestItem(0x42006B, 2, intVal(1)));
                    ByteArrayOutputStream responseHeader = new ByteArrayOutputStream();
                    responseHeader.writeBytes(ttlvTestItem(0x420069, 1, version.toByteArray()));
                    responseHeader.writeBytes(ttlvTestItem(0x420092, 9, new byte[8]));
                    responseHeader.writeBytes(ttlvTestItem(0x42000D, 2, intVal(1)));
                    ByteArrayOutputStream responseItem = new ByteArrayOutputStream();
                    responseItem.writeBytes(ttlvTestItem(0x42005C, 5, intVal(0x32)));
                    responseItem.writeBytes(ttlvTestItem(0x42007F, 5, intVal(0)));
                    responseItem.writeBytes(ttlvTestItem(0x42007C, 1, ttlvTestItem(0x420151, 5, intVal(1))));
                    ByteArrayOutputStream response = new ByteArrayOutputStream();
                    response.writeBytes(ttlvTestItem(0x42007A, 1, responseHeader.toByteArray()));
                    response.writeBytes(ttlvTestItem(0x42000F, 1, responseItem.toByteArray()));
                    OutputStream output = socket.getOutputStream();
                    output.write(ttlvTestItem(0x42007B, 1, response.toByteArray()));
                    output.write(ttlvTestItem(0x420078, 1, concat(
                            buildS2cRequestHeaderBytes(1), buildS2cBatchItem3Bytes())));
                    output.flush();
                    byte[] discoverHeader = input.readNBytes(8);
                    assertEquals(8, discoverHeader.length);
                    byte[] discoverBody = input.readNBytes(ByteBuffer.wrap(discoverHeader, 4, 4).getInt());
                    assertTrue(java.util.HexFormat.of().formatHex(discoverBody).contains(
                            java.util.HexFormat.of().formatHex(ttlvTestItem(0x42005C, 5, intVal(0x1E)))));
                    assertTrue(java.util.HexFormat.of().formatHex(discoverBody).contains(
                            java.util.HexFormat.of().formatHex(ttlvTestItem(0x42007F, 5, intVal(0)))));
                    byte[] requestHeader = ttlvTestItem(0x420077, 1, concat(
                            ttlvTestItem(0x420069, 1, version.toByteArray()),
                            ttlvTestItem(0x42000D, 2, intVal(1))));
                    byte[] returnItem = ttlvTestItem(0x42000F, 1, concat(
                            ttlvTestItem(0x42005C, 5, intVal(0x32)),
                            ttlvTestItem(0x420079, 1, ttlvTestItem(0x420151, 5, intVal(1)))));
                    output.write(ttlvTestItem(0x420078, 1, concat(requestHeader, returnItem)));
                    output.flush();
                    for (int operation : new int[] {0x32, 0x3B}) {
                        byte[] frame = input.readNBytes(8);
                        assertEquals(8, frame.length);
                        byte[] body = input.readNBytes(ByteBuffer.wrap(frame, 4, 4).getInt());
                        assertTrue(java.util.HexFormat.of().formatHex(body).contains(
                                java.util.HexFormat.of().formatHex(ttlvTestItem(0x42005C, 5, intVal(operation)))));
                    }
                    byte[] ping = ttlvTestItem(0x42000F, 1, concat(
                            ttlvTestItem(0x42005C, 5, intVal(0x3B)),
                            ttlvTestItem(0x42007F, 5, intVal(0)), ttlvTestItem(0x42007C, 1, new byte[0])));
                    output.write(ttlvTestItem(0x42007B, 1, concat(
                            ttlvTestItem(0x42007A, 1, responseHeader.toByteArray()), ping)));
                    output.flush();
                }
                return null;
            });

            try (RoleReversedSession session = client.reverseEndpointRole(limits, RequestOptions.defaults());
                 IncomingServerBatch batch = session.recvBatch(limits, Duration.ofSeconds(10));
                 ServerRequestDispatcher dispatcher = ServerRequestDispatcher.create()) {
                assertEquals(1, batch.itemCount());
                assertEquals(0x1E, batch.itemOperation(0));
                ServerRequestHandler handler = (ServerRequestHandler) java.lang.reflect.Proxy.newProxyInstance(
                        getClass().getClassLoader(), new Class<?>[] {ServerRequestHandler.class},
                        (proxy, method, args) -> {
                            assertEquals("handleDiscoverVersions", method.getName());
                            @SuppressWarnings("unchecked")
                            List<ProtocolVersion> supportedVersions = (List<ProtocolVersion>) args[2];
                            supportedVersions.add(new ProtocolVersion(2, 1));
                            return S2cOperationResult.success();
                        });
                try (var response = dispatcher.dispatch(batch, handler)) {
                    session.sendResponse(response, Duration.ofSeconds(10));
                }
                try (Client resumed = session.resumeClient(limits, Duration.ofSeconds(10));
                        ClientBatch request = ClientBatch.create()) {
                    request.add(ClientBatchItem.ping());
                    try (ClientBatchResponse response = resumed.execute(request, limits);
                            ClientBatchItemResult item = response.itemAt(0)) {
                        assertEquals(0, item.resultStatus());
                    }
                }
            }
            peer.get(10, TimeUnit.SECONDS);
        } finally {
            executor.shutdownNow();
        }
    }

    @Test
    void fluentConformancePayloadsOnWire() throws Exception {
        for (int major : new int[] {2, 3}) {
            assertFluentConformancePayloadsOnWire(major);
        }
    }

    private void assertFluentConformancePayloadsOnWire(int major) throws Exception {
        byte[] serverCert = testFixture("server-cert.pem");
        byte[] clientCert = testFixture("client-cert.pem");
        SSLContext context = clientMtlsContext(serverCert, testFixture("server-key.pem"), clientCert);
        ExecutorService executor = Executors.newSingleThreadExecutor();
        try (SSLServerSocket server = (SSLServerSocket) context.getServerSocketFactory().createServerSocket(
                    0, 1, java.net.InetAddress.getLoopbackAddress());
                ClientExtensionRegistry registry = ClientExtensionRegistry.create(
                        List.of(), ExtensionRegistryLimits.defaults());
                ClientConfiguration base = ClientConfiguration.create(registry);
                ClientConfiguration config = base.withProtocolVersion(
                        new org.kmipkit.extensions.ProtocolVersion(major, major == 2 ? 1 : 0));
                TransportConfiguration transport = TransportConfiguration.builder()
                        .rawTls(server.getInetAddress().getHostAddress(), server.getLocalPort())
                        .tlsServerName("localhost")
                        .clientIdentityPem(new byte[][] {clientCert}, testFixture("client-key.pem"))
                        .trustCertificatesPem(new byte[][] {serverCert}).build();
                var client = org.kmipkit.client.KmipClient.create(config, transport);
                ClientBatch batch = ClientBatch.create();
                TtlvStructure empty = TtlvStructure.create();
                var attributes = AttributeSet.tryNew(empty)) {
            server.setNeedClientAuth(true);
            server.setSoTimeout(10_000);
            Future<byte[]> peer = executor.submit(() -> {
                try (SSLSocket socket = (SSLSocket) server.accept()) {
                    socket.setSoTimeout(10_000);
                    InputStream input = socket.getInputStream();
                    byte[] prefix = input.readNBytes(8);
                    assertEquals(8, prefix.length);
                    return input.readNBytes(ByteBuffer.wrap(prefix, 4, 4).getInt());
                }
            });
            var request = client.request();
            if (major == 3) {
                var groupLinks = List.of(
                        UniqueIdentifier.reference("group-ref"),
                        UniqueIdentifier.nameReference("group-name"));
                try (var badConstraints = request.setConstraints();
                        var badRights = request.delegatedLogin()) {
                    assertThrows(org.kmipkit.InvalidInputException.class, () ->
                            badConstraints.addGroupLinkConstraint(new long[] {2},
                                    List.of(UniqueIdentifier.textString("bad")), null));
                    assertThrows(org.kmipkit.InvalidInputException.class, () ->
                            badRights.addGroupLinkRight(new long[] {0x0A},
                                    List.of(UniqueIdentifier.reference("object")),
                                    List.of(UniqueIdentifier.identifier("bad")), null));
                }
                try (var locate = request.locate(attributes).objectClassMask(1);
                        var pair = request.createKeyPair().algorithm(3).length(2048).seed(new byte[] {1, 2, 3});
                        var constraints = request.setConstraints().addGroupLinkConstraint(new long[] {2}, groupLinks, null);
                        var rights = request.delegatedLogin().addGroupLinkRight(new long[] {0x0A},
                                List.of(UniqueIdentifier.reference("object")), groupLinks,
                                new org.kmipkit.fluent.DelegatedLoginBuilder.RightUsageLimits(5, 3, 1));
                        var locateItem = locate.build(); var pairItem = pair.build();
                        var revokeItem = request.revokeWithoutReason(UniqueIdentifier.reference("object")).build();
                        var constraintsItem = constraints.build(); var rightsItem = rights.build()) {
                    batch.add(locateItem).add(pairItem).add(revokeItem).add(constraintsItem).add(rightsItem);
                }
            } else {
                try (var create = request.createSymmetricKey().aes256().usageMask(12);
                        var function = request.pkcs11Code(1); var vendor = request.pkcs11Vendor(-42);
                        var constraints = request.setConstraints().addConstraint(new long[] {2}, List.of("group"), null)
                                .allowLegacyObjectGroups(true);
                        var rights = request.delegatedLogin().addRight(new long[] {0x0A},
                                List.of(UniqueIdentifier.textString("object")), List.of("group"),
                                new org.kmipkit.fluent.DelegatedLoginBuilder.RightUsageLimits(5, 3, 1))
                                .allowLegacyObjectGroups(true);
                        var createItem = create.build(); var destroyItem = request.destroy().build();
                        var functionItem = function.build(); var vendorItem = vendor.build();
                        var constraintsItem = constraints.build(); var rightsItem = rights.build()) {
                    int index = 0;
                    for (var item : List.of(createItem, destroyItem, functionItem, vendorItem, constraintsItem, rightsItem)) {
                        try (var identified = item.withUniqueBatchItemId(new byte[] {(byte) index++})) {
                            batch.add(identified);
                        }
                    }
                }
            }
            assertThrows(org.kmipkit.TransportException.class, () -> client.execute(batch, CodecLimits.defaults()));
            var hex = java.util.HexFormat.of();
            String wire = hex.formatHex(peer.get(10, TimeUnit.SECONDS));
            byte[][] expected = major == 3 ? new byte[][] {
                    ttlvTestItem(0x42019F, 2, intVal(1)), ttlvTestItem(0x4201C6, 8, new byte[] {1, 2, 3}),
                    concat(ttlvTestItem(0x42005C, 5, intVal(0x13)),
                            ttlvTestItem(0x420079, 1, ttlvTestItem(0x420094, 13, "object".getBytes(StandardCharsets.UTF_8)))),
                    ttlvTestItem(0x420166, 1, concat(
                            ttlvTestItem(0x4201B3, 13, "group-ref".getBytes(StandardCharsets.UTF_8)),
                            ttlvTestItem(0x4201B3, 14, "group-name".getBytes(StandardCharsets.UTF_8)))),
                } : new byte[][] {
                    concat(ttlvTestItem(0x42005C, 5, intVal(0x14)), ttlvTestItem(0x420093, 8, new byte[] {1}),
                            ttlvTestItem(0x420079, 1, new byte[0])),
                    ttlvTestItem(0x42015A, 5, intVal(1)), ttlvTestItem(0x42015A, 2, intVal(-42)),
                    ttlvTestItem(0x420167, 1, ttlvTestItem(0x420057, 5, intVal(2))),
                    ttlvTestItem(0x42014F, 1, ttlvTestItem(0x42005C, 5, intVal(0x0A))),
                    ttlvTestItem(0x42014E, 1, ttlvTestItem(0x420094, 7, "object".getBytes(StandardCharsets.UTF_8))),
                };
            for (byte[] field : expected) {
                assertTrue(wire.contains(hex.formatHex(field)), () -> "missing field " + hex.formatHex(field));
            }
        } finally {
            executor.shutdownNow();
        }
    }

    @Test
    void ephemeralGetExposesTypedIdentifierOverTls() throws Exception {
        byte[] serverCert = testFixture("server-cert.pem");
        byte[] clientCert = testFixture("client-cert.pem");
        SSLContext context = clientMtlsContext(serverCert, testFixture("server-key.pem"), clientCert);
        CodecLimits limits = CodecLimits.defaults();
        ExecutorService executor = Executors.newSingleThreadExecutor();
        try (SSLServerSocket server = (SSLServerSocket) context.getServerSocketFactory().createServerSocket(
                    0, 1, java.net.InetAddress.getLoopbackAddress());
                ClientExtensionRegistry registry = ClientExtensionRegistry.create(
                        List.of(), ExtensionRegistryLimits.defaults());
                ClientConfiguration base = ClientConfiguration.create(registry);
                ClientConfiguration config = base.withProtocolVersion(new org.kmipkit.extensions.ProtocolVersion(3, 0));
                TransportConfiguration transport = TransportConfiguration.builder()
                        .rawTls(server.getInetAddress().getHostAddress(), server.getLocalPort())
                        .tlsServerName("localhost")
                        .clientIdentityPem(new byte[][] {clientCert}, testFixture("client-key.pem"))
                        .trustCertificatesPem(new byte[][] {serverCert}).build();
                Client client = Client.create(config, transport);
                ClientBatch request = ClientBatch.create();
                ClientBatchItem get = ClientBatchItem.get(UniqueIdentifier.reference("retained"), null, null, null, null);
                ClientBatchItem ephemeral = get.withEphemeral(EphemeralMode.UNIQUE_IDENTIFIER)) {
            server.setNeedClientAuth(true);
            server.setSoTimeout(10_000);
            Future<?> peer = executor.submit(() -> {
                try (SSLSocket socket = (SSLSocket) server.accept()) {
                    socket.setSoTimeout(10_000);
                    InputStream input = socket.getInputStream();
                    byte[] frame = input.readNBytes(8);
                    assertEquals(8, frame.length);
                    byte[] requestBody = input.readNBytes(ByteBuffer.wrap(frame, 4, 4).getInt());
                    assertTrue(java.util.HexFormat.of().formatHex(requestBody).contains(
                            java.util.HexFormat.of().formatHex(ttlvTestItem(0x420154, 5, intVal(3)))));
                    byte[] version = ttlvTestItem(0x420069, 1, concat(
                            ttlvTestItem(0x42006A, 2, intVal(3)), ttlvTestItem(0x42006B, 2, intVal(0))));
                    byte[] header = ttlvTestItem(0x42007A, 1, concat(version, ttlvTestItem(0x420092, 9, new byte[8])));
                    byte[] item = ttlvTestItem(0x42000F, 1, concat(
                            ttlvTestItem(0x42005C, 5, intVal(0x0A)), ttlvTestItem(0x42007F, 5, intVal(0)),
                            ttlvTestItem(0x42007C, 1, ttlvTestItem(0x420094, 12, "retained".getBytes(StandardCharsets.UTF_8)))));
                    socket.getOutputStream().write(ttlvTestItem(0x42007B, 1, concat(header, item)));
                    socket.getOutputStream().flush();
                }
                return null;
            });
            request.add(ephemeral);
            try (ClientBatchResponse response = client.execute(request, limits);
                    ClientBatchItemResult result = response.itemAt(0)) {
                var identifiers = result.ephemeralUniqueIdentifiers();
                assertEquals(1, identifiers.size());
                assertEquals(UniqueIdentifier.Kind.IDENTIFIER, identifiers.get(0).kind());
                assertEquals("retained", identifiers.get(0).text());
            }
            peer.get(10, TimeUnit.SECONDS);
        } finally {
            executor.shutdownNow();
        }
    }

    @Test
    void dispatchedPutDistinguishesReferenceTypes() throws Exception {
        for (String type : List.of("Reference", "NameReference")) {
            String filename = type.equals("Reference")
                    ? "3.0-Put-typed-reference-req.xml" : "3.0-Put-typed-name-reference-req.xml";
            byte[] xml = testFixture("s2c", filename);
            var expected = type.equals("Reference")
                    ? ServerRequestHandler.PutIdentifierType.REFERENCE
                    : ServerRequestHandler.PutIdentifierType.NAME_REFERENCE;
            var observed = new java.util.concurrent.atomic.AtomicReference<ServerRequestHandler.ItemView>();
            ServerRequestHandler handler = (ServerRequestHandler) java.lang.reflect.Proxy.newProxyInstance(
                    getClass().getClassLoader(), new Class<?>[] {ServerRequestHandler.class},
                    (proxy, method, args) -> {
                        if (method.getName().equals("handlePut")) {
                            observed.set((ServerRequestHandler.ItemView) args[0]);
                            assertArrayEquals("same-id".getBytes(StandardCharsets.UTF_8), (byte[]) args[3]);
                        }
                        return S2cOperationResult.success();
                    });
            try (IncomingServerBatch batch = IncomingServerBatch.decode(xml, WireEncoding.XML, CodecLimits.defaults());
                 ServerRequestDispatcher dispatcher = ServerRequestDispatcher.create();
                 var response = dispatcher.dispatch(batch, handler)) {
                assertNotNull(observed.get());
                assertEquals(expected, observed.get().replacedIdentifierType());
            }
        }
    }

    @Test
    void dispatchedHashedPasswordAuthenticatesAndEmitsProof() throws Exception {
        byte[] s1 = new byte[32];
        byte[] s2 = new byte[32];
        Arrays.fill(s1, (byte) 1);
        Arrays.fill(s2, (byte) 2);
        var sha = java.security.MessageDigest.getInstance("SHA-256");
        byte[] timestamp = ByteBuffer.allocate(8).putLong(1234).array();
        String valid = java.util.HexFormat.of().formatHex(concat(sha.digest(concat(s1, timestamp)), s2));
        for (int[] version : new int[][] {{2, 0}, {2, 1}, {3, 0}}) {
            var observed = new java.util.concurrent.atomic.AtomicInteger();
            ServerRequestHandler handler = (ServerRequestHandler) java.lang.reflect.Proxy.newProxyInstance(
                    getClass().getClassLoader(), new Class<?>[] {ServerRequestHandler.class},
                    (proxy, method, args) -> {
                        if (method.getName().startsWith("handleNotify")) observed.incrementAndGet();
                        return S2cOperationResult.success();
                    });
            try (ServerRequestDispatcher dispatcher = ServerRequestDispatcher.create()) {
                dispatcher.setHashedPassword("test-peer", 6, s1, s2, true);
                for (String credential : new String[] {null, "00".repeat(64), valid}) {
                    String auth = credential == null ? "" : """
                            <Authentication><Credential><CredentialType type="Enumeration" value="HashedPassword"/>
                            <CredentialValue><Username type="TextString" value="test-peer"/>
                            <TimeStamp type="DateTimeExtended" value="1234"/><HashedPassword type="ByteString" value="%s"/>
                            </CredentialValue></Credential></Authentication>
                            """.formatted(credential);
                    byte[] message = """
                            <RequestMessage><RequestHeader><ProtocolVersion><ProtocolVersionMajor type="Integer" value="%d"/>
                            <ProtocolVersionMinor type="Integer" value="%d"/></ProtocolVersion>%s%s</RequestHeader>
                            <BatchItem><Operation type="Enumeration" value="Notify"/><RequestPayload>
                            <UniqueIdentifier type="%s" value="id"/></RequestPayload></BatchItem></RequestMessage>
                            """.formatted(version[0], version[1], auth,
                                    version[0] == 2 ? "<BatchCount type=\"Integer\" value=\"1\"/>" : "",
                                    version[0] == 2 ? "TextString" : "Identifier").getBytes(StandardCharsets.UTF_8);
                    try (var batch = IncomingServerBatch.decode(message, WireEncoding.XML, CodecLimits.defaults());
                            var response = dispatcher.dispatch(batch, handler);
                            var item = response.batchItemAt(0);
                            var header = response.header()) {
                        boolean accepted = valid.equals(credential);
                        assertEquals(accepted ? 0 : 1, item.resultStatus().orElseThrow());
                        byte[] expected = sha.digest(concat(ByteBuffer.allocate(8).putLong(header.timeStamp()).array(),
                                s1, sha.digest(s2)));
                        assertEquals(accepted, header.withServerHashedPassword(proof -> Arrays.equals(expected, proof))
                                .orElse(false));
                    }
                }
                assertEquals(1, observed.get());
            }
        }
    }

    @Test
    void configuresServerHashedPasswordSecrets() {
        try (ClientExtensionRegistry registry = ClientExtensionRegistry.create(
                     List.of(), ExtensionRegistryLimits.defaults());
             ClientConfiguration config = ClientConfiguration.create(registry);
             ClientConfiguration verified = config.withServerHashedPasswordSecrets(new byte[32], new byte[32]);
             ClientConfiguration versioned = verified.withProtocolVersion(new org.kmipkit.extensions.ProtocolVersion(3, 0))) {
            assertEquals(new org.kmipkit.extensions.ProtocolVersion(3, 0), versioned.protocolVersion());
            assertThrows(InvalidInputException.class,
                    () -> config.withServerHashedPasswordSecrets(new byte[0], new byte[32]));
        }
    }

    @Test
    void serverRequestDispatcherEmptyCapabilitiesQuery() throws Exception {
        byte[] batchBytes = buildFullS2cBatchBytes();
        CodecLimits limits = CodecLimits.defaults();

        try (IncomingServerBatch batch = IncomingServerBatch.decodeTtlv(batchBytes, limits);
             ServerRequestDispatcher dispatcher = ServerRequestDispatcher.create()) {

            ServerRequestHandler handler = new ServerRequestHandler() {
                @Override
                public S2cOperationResult handleDiscoverVersions(ItemView item, List<ProtocolVersion> clientVersions, List<ProtocolVersion> supportedVersionsOut) {
                    supportedVersionsOut.add(new ProtocolVersion(2, 1));
                    return S2cOperationResult.success();
                }

                @Override
                public S2cOperationResult handleNotify(ItemView item, byte[] uniqueIdentifier, byte[] attributesTtlv) {
                    return S2cOperationResult.success();
                }

                @Override
                public S2cOperationResult handlePut(ItemView item, long putFunction, byte[] uniqueIdentifier, byte[] replacedUniqueIdentifier, byte[] objectTtlv, byte[] attributesTtlv) {
                    return S2cOperationResult.success();
                }

                @Override
                public S2cOperationResult handleQuery(ItemView item, long queryFunctionFlags, S2cCapabilities outCapabilities) {
                    // Intentionally leave empty
                    outCapabilities.operations(List.of())
                            .objectTypes(List.of())
                            .vendorIdentification(null);
                    return S2cOperationResult.success();
                }

                @Override
                public S2cOperationResult handleSetEndpointRole(ItemView item, long targetRole) {
                    return S2cOperationResult.success();
                }
            };

            try (ResponseMessage response = dispatcher.dispatch(batch, handler)) {
                assertNotNull(response);
                try (ResponseBatchItemView qItem = response.batchItemAt(3)) {
                    assertEquals(0L, qItem.resultStatus().orElseThrow());
                }
            }
        }
    }

    @Test
    void serverRequestDispatcherHandlerErrorPropagation() throws Exception {
        byte[] batchBytes = buildFullS2cBatchBytes();
        CodecLimits limits = CodecLimits.defaults();

        try (IncomingServerBatch batch = IncomingServerBatch.decodeTtlv(batchBytes, limits);
             ServerRequestDispatcher dispatcher = ServerRequestDispatcher.create()) {

            ServerRequestHandler failingHandler = new ServerRequestHandler() {
                @Override
                public S2cOperationResult handleDiscoverVersions(ItemView item, List<ProtocolVersion> clientVersions, List<ProtocolVersion> supportedVersionsOut) {
                    return S2cOperationResult.failure(0x05L, "version mismatch unsupported");
                }

                @Override
                public S2cOperationResult handleNotify(ItemView item, byte[] uniqueIdentifier, byte[] attributesTtlv) {
                    return S2cOperationResult.failure(0x01L, "notify object not found");
                }

                @Override
                public S2cOperationResult handlePut(ItemView item, long putFunction, byte[] uniqueIdentifier, byte[] replacedUniqueIdentifier, byte[] objectTtlv, byte[] attributesTtlv) {
                    return S2cOperationResult.failure(0x02L, "put permission denied");
                }

                @Override
                public S2cOperationResult handleQuery(ItemView item, long queryFunctionFlags, S2cCapabilities outCapabilities) {
                    return S2cOperationResult.failure(0x05L, "query unsupported");
                }

                @Override
                public S2cOperationResult handleSetEndpointRole(ItemView item, long targetRole) {
                    return S2cOperationResult.failure(0x08L, "invalid role request");
                }
            };

            try (ResponseMessage response = dispatcher.dispatch(batch, failingHandler)) {
                assertNotNull(response);
                assertEquals(5, response.batchItemCount());

                // Item 0: Put
                try (ResponseBatchItemView item = response.batchItemAt(0)) {
                    assertEquals(1L, item.resultStatus().orElseThrow());
                    assertEquals(0x02L, item.resultReason().orElseThrow());
                    assertEquals("put permission denied", item.resultMessage().orElseThrow());
                }
                // Item 1: Query
                try (ResponseBatchItemView item = response.batchItemAt(1)) {
                    assertEquals(1L, item.resultStatus().orElseThrow());
                    assertEquals(0x05L, item.resultReason().orElseThrow());
                    assertEquals("query unsupported", item.resultMessage().orElseThrow());
                }
                // Item 2: DiscoverVersions
                try (ResponseBatchItemView item = response.batchItemAt(2)) {
                    assertEquals(1L, item.resultStatus().orElseThrow());
                    assertEquals(0x05L, item.resultReason().orElseThrow());
                    assertEquals("version mismatch unsupported", item.resultMessage().orElseThrow());
                }
                // Item 3: Notify
                try (ResponseBatchItemView item = response.batchItemAt(3)) {
                    assertEquals(1L, item.resultStatus().orElseThrow());
                    assertEquals(0x01L, item.resultReason().orElseThrow());
                    assertEquals("notify object not found", item.resultMessage().orElseThrow());
                }
                // Item 4: SetEndpointRole
                try (ResponseBatchItemView item = response.batchItemAt(4)) {
                    assertEquals(1L, item.resultStatus().orElseThrow());
                    assertEquals(0x08L, item.resultReason().orElseThrow());
                    assertEquals("invalid role request", item.resultMessage().orElseThrow());
                }
            }
        }
    }

    @Test
    void serverRequestDispatcherCustomFailureWithoutMessage() throws Exception {
        byte[] batchBytes = buildFullS2cBatchBytes();
        CodecLimits limits = CodecLimits.defaults();

        try (IncomingServerBatch batch = IncomingServerBatch.decodeTtlv(batchBytes, limits);
             ServerRequestDispatcher dispatcher = ServerRequestDispatcher.create()) {

            ServerRequestHandler pendingHandler = new ServerRequestHandler() {
                @Override
                public S2cOperationResult handleDiscoverVersions(ItemView item, List<ProtocolVersion> clientVersions, List<ProtocolVersion> supportedVersionsOut) {
                    supportedVersionsOut.add(new ProtocolVersion(2, 1));
                    return S2cOperationResult.success();
                }

                @Override
                public S2cOperationResult handleNotify(ItemView item, byte[] uniqueIdentifier, byte[] attributesTtlv) {
                    return S2cOperationResult.success();
                }

                @Override
                public S2cOperationResult handlePut(ItemView item, long putFunction, byte[] uniqueIdentifier, byte[] replacedUniqueIdentifier, byte[] objectTtlv, byte[] attributesTtlv) {
                    return S2cOperationResult.failure(0x04L);
                }

                @Override
                public S2cOperationResult handleQuery(ItemView item, long queryFunctionFlags, S2cCapabilities outCapabilities) {
                    return S2cOperationResult.success();
                }

                @Override
                public S2cOperationResult handleSetEndpointRole(ItemView item, long targetRole) {
                    return S2cOperationResult.success();
                }
            };

            try (ResponseMessage response = dispatcher.dispatch(batch, pendingHandler)) {
                assertNotNull(response);
                try (ResponseBatchItemView item = response.batchItemAt(0)) {
                    assertEquals(1L, item.resultStatus().orElseThrow());
                    assertEquals(0x04L, item.resultReason().orElseThrow());
                    assertTrue(item.resultMessage().isEmpty());
                }
            }
        }
    }

    @Test
    void serverRequestDispatcherHandlerExceptionResilience() throws Exception {
        byte[] batchBytes = buildFullS2cBatchBytes();
        CodecLimits limits = CodecLimits.defaults();

        try (IncomingServerBatch batch = IncomingServerBatch.decodeTtlv(batchBytes, limits);
             ServerRequestDispatcher dispatcher = ServerRequestDispatcher.create()) {

            ServerRequestHandler throwingHandler = new ServerRequestHandler() {
                @Override
                public S2cOperationResult handleDiscoverVersions(ItemView item, List<ProtocolVersion> clientVersions, List<ProtocolVersion> supportedVersionsOut) {
                    throw new RuntimeException("DiscoverVersions unexpected error");
                }

                @Override
                public S2cOperationResult handleNotify(ItemView item, byte[] uniqueIdentifier, byte[] attributesTtlv) {
                    throw new RuntimeException("Notify unexpected error");
                }

                @Override
                public S2cOperationResult handlePut(ItemView item, long putFunction, byte[] uniqueIdentifier, byte[] replacedUniqueIdentifier, byte[] objectTtlv, byte[] attributesTtlv) {
                    throw new RuntimeException("Put unexpected error");
                }

                @Override
                public S2cOperationResult handleQuery(ItemView item, long queryFunctionFlags, S2cCapabilities outCapabilities) {
                    throw new RuntimeException("Query unexpected error");
                }

                @Override
                public S2cOperationResult handleSetEndpointRole(ItemView item, long targetRole) {
                    throw new RuntimeException("SetEndpointRole unexpected error");
                }
            };

            try (ResponseMessage response = dispatcher.dispatch(batch, throwingHandler)) {
                assertNotNull(response);
                assertEquals(5, response.batchItemCount());
                for (int i = 0; i < 5; i++) {
                    try (ResponseBatchItemView item = response.batchItemAt(i)) {
                        assertEquals(1L, item.resultStatus().orElseThrow());
                        assertEquals(0x100L, item.resultReason().orElseThrow());
                        assertEquals("Handler exception", item.resultMessage().orElseThrow());
                    }
                }
            }
        }
    }

    @Test
    void serverRequestDispatcherHandlerNullReturn() throws Exception {
        byte[] batchBytes = buildFullS2cBatchBytes();
        CodecLimits limits = CodecLimits.defaults();

        try (IncomingServerBatch batch = IncomingServerBatch.decodeTtlv(batchBytes, limits);
             ServerRequestDispatcher dispatcher = ServerRequestDispatcher.create()) {

            ServerRequestHandler nullHandler = new ServerRequestHandler() {
                @Override public S2cOperationResult handleDiscoverVersions(ItemView item, List<ProtocolVersion> clientVersions, List<ProtocolVersion> supportedVersionsOut) { return null; }
                @Override public S2cOperationResult handleNotify(ItemView item, byte[] uniqueIdentifier, byte[] attributesTtlv) { return null; }
                @Override public S2cOperationResult handlePut(ItemView item, long putFunction, byte[] uniqueIdentifier, byte[] replacedUniqueIdentifier, byte[] objectTtlv, byte[] attributesTtlv) { return null; }
                @Override public S2cOperationResult handleQuery(ItemView item, long queryFunctionFlags, S2cCapabilities outCapabilities) { return null; }
                @Override public S2cOperationResult handleSetEndpointRole(ItemView item, long targetRole) { return null; }
            };

            try (ResponseMessage response = dispatcher.dispatch(batch, nullHandler)) {
                assertNotNull(response);
                assertEquals(5, response.batchItemCount());
                for (int i = 0; i < 5; i++) {
                    try (ResponseBatchItemView item = response.batchItemAt(i)) {
                        assertEquals(1L, item.resultStatus().orElseThrow());
                        assertEquals(0x100L, item.resultReason().orElseThrow());
                        assertEquals("Handler returned null", item.resultMessage().orElseThrow());
                    }
                }
            }
        }
    }

    @Test
    void s2cOperationResultValidation() {
        S2cOperationResult success = S2cOperationResult.success();
        assertTrue(success.isSuccess());
        assertEquals(0L, success.status());
        assertTrue(success.reason().isEmpty());
        assertTrue(success.message().isEmpty());

        S2cOperationResult fail = S2cOperationResult.failure(0x05L, "custom fail");
        assertFalse(fail.isSuccess());
        assertEquals(1L, fail.status());
        assertEquals(0x05L, fail.reason().orElseThrow());
        assertEquals("custom fail", fail.message().orElseThrow());

        assertEquals(fail, S2cOperationResult.of(1L, 0x05L, "custom fail"));
        assertEquals(fail.hashCode(), S2cOperationResult.of(1L, 0x05L, "custom fail").hashCode());
        assertTrue(fail.toString().contains("custom fail"));

        assertThrows(IllegalArgumentException.class, () -> S2cOperationResult.of(0L, 0x01L, null));
        assertThrows(IllegalArgumentException.class, () -> S2cOperationResult.of(1L, null, "msg"));
        assertThrows(IllegalArgumentException.class, () -> S2cOperationResult.of(-1L, null, null));
        assertThrows(IllegalArgumentException.class, () -> S2cOperationResult.of(0x1_0000_0000L, null, null));
        assertThrows(IllegalArgumentException.class, () -> S2cOperationResult.of(1L, -1L, null));
        assertThrows(IllegalArgumentException.class, () -> S2cOperationResult.of(1L, 0x1_0000_0000L, null));
    }

    @Test
    void clientListenerRawTlsLoopbackRoundTrip() throws Exception {
        checkRawTlsRoundTrip("TLSv1.3", false);
        checkRawTlsRoundTrip("TLSv1.2", true);
    }

    @Test
    void legacyClientEndpointRoleBridgeRejectsInvalidClientHandles() {
        assertThrows(InvalidInputException.class, () -> ClientBatchItem.setEndpointRole(2, "KMIPKit"));
        try (ClientBatchItem item = ClientBatchItem.setEndpointRole(2)) {
            assertEquals(0x32, item.operation());
        }

        long[] limits = NativeExtensionRegistry.codecLimitValues(CodecLimits.defaults());
        assertThrows(InvalidInputException.class,
                () -> NativeExtensionRegistry.clientSetEndpointRole(0, 2, null, limits));
        assertThrows(InvalidInputException.class,
                () -> NativeExtensionRegistry.clientSetEndpointRoleWithOptions(0, 2, null, limits, new long[12]));
    }

    @Test
    void legacyServerDispatcherV2ProcessesEachSupportedS2cOperation() throws Exception {
        NativeExtensionRegistry.ensureLoaded();
        try (IncomingServerBatch batch = IncomingServerBatch.decodeTtlv(
                buildFullS2cBatchBytes(), CodecLimits.defaults())) {
            NativeHandle dispatcher = NativeHandle.owned(
                    NativeExtensionRegistry.serverRequestDispatcherCreate(),
                    NativeExtensionRegistry.SERVER_REQUEST_DISPATCHER);
            try {
                ServerRequestHandler handler = new ServerRequestHandler() {
                    @Override
                    public S2cOperationResult handleDiscoverVersions(
                            ItemView item, List<ProtocolVersion> clientVersions,
                            List<ProtocolVersion> supportedVersionsOut) {
                        supportedVersionsOut.add(new ProtocolVersion(2, 1));
                        return S2cOperationResult.success();
                    }

                    @Override
                    public S2cOperationResult handleNotify(
                            ItemView item, byte[] uniqueIdentifier, byte[] attributesTtlv) {
                        return S2cOperationResult.success();
                    }

                    @Override
                    public S2cOperationResult handlePut(
                            ItemView item, long putFunction, byte[] uniqueIdentifier,
                            byte[] replacedUniqueIdentifier, byte[] objectTtlv, byte[] attributesTtlv) {
                        return S2cOperationResult.success();
                    }

                    @Override
                    public S2cOperationResult handleQuery(
                            ItemView item, long queryFunctionFlags, S2cCapabilities outCapabilities) {
                        outCapabilities.operations(List.of(1L, 3L)).objectTypes(List.of(2L));
                        return S2cOperationResult.success();
                    }

                    @Override
                    public S2cOperationResult handleSetEndpointRole(ItemView item, long targetRole) {
                        return S2cOperationResult.success();
                    }
                };
                long responseHandle = NativeExtensionRegistry.serverRequestDispatcherDispatchV2(
                        dispatcher.get(), batch.nativeHandleOwner().get(), handler);
                try (ResponseMessage response = ResponseMessage.fromNative(responseHandle)) {
                    assertEquals(5, response.batchItemCount());
                }
            } finally {
                dispatcher.close();
            }
        }
    }

    @Test
    void legacyQueryCapabilityBridgeBuildsOwnedPayload() {
        NativeExtensionRegistry.ensureLoaded();
        long responseHandle = NativeExtensionRegistry.s2cQueryRespondWithCapabilities(
                0x07L, new long[] {1L, 3L}, new long[] {2L},
                "KMIPKitVendor".getBytes(StandardCharsets.UTF_8), new long[] {0x00540001L});
        try (TtlvStructure response = TtlvStructure.fromNative(responseHandle, null);
                TtlvStructureView view = response.view()) {
            assertTrue(view.itemCount() > 0);
        }
    }

    @Test
    void legacyListenerBindersAcceptValidPemConfiguration() throws Exception {
        byte[][] serverCertificates = {testFixture("server-cert.pem")};
        byte[] serverKey = testFixture("server-key.pem");
        byte[][] trustCertificates = {testFixture("client-cert.pem")};
        NativeExtensionRegistry.ensureLoaded();
        try {
            long rawTls = NativeExtensionRegistry.clientListenerBindRawTls(
                    "127.0.0.1", 0, 0, serverCertificates, 1, serverKey, 1,
                    trustCertificates, 1, 1000, 1000, 65536);
            assertTrue(rawTls != 0);
            closeListenerAndAssertBound(rawTls);

            long https = NativeExtensionRegistry.clientListenerBindHttps(
                    "127.0.0.1", 0, 0, serverCertificates, 1, serverKey, 1,
                    trustCertificates, 1, 1000, 1000, 65536);
            assertTrue(https != 0);
            closeListenerAndAssertBound(https);
        } finally {
            java.util.Arrays.fill(serverKey, (byte) 0);
        }
    }

    private static void closeListenerAndAssertBound(long rawListener) {
        NativeHandle listener = NativeHandle.owned(rawListener, NativeExtensionRegistry.CLIENT_LISTENER);
        try {
            assertTrue(NativeExtensionRegistry.clientListenerGetPort(listener.get()) > 0);
        } finally {
            listener.close();
        }
    }

    @Test
    void listenerRejectsInvalidRevocationListAfterCopyingIdentity() throws Exception {
        byte[][] certificates = {testFixture("server-cert.pem")};
        byte[] key = testFixture("server-key.pem");
        byte[][] trusted = {testFixture("client-cert.pem")};
        NativeExtensionRegistry.ensureLoaded();
        try {
            for (boolean https : new boolean[]{false, true}) {
                assertThrows(InvalidInputException.class, () ->
                        NativeExtensionRegistry.clientListenerBindWithOptions(
                                https, "127.0.0.1", 0, 0, certificates, 1, key, 1, trusted, 1,
                                1000, 1000, 65536, null, new byte[][]{null}, 1, 0));
            }
        } finally {
            java.util.Arrays.fill(key, (byte) 0);
        }
    }

    private static void checkRawTlsRoundTrip(String protocol, boolean compatibility) throws Exception {
        byte[] serverCert = testFixture("server-cert.pem");
        byte[] serverKey = testFixture("server-key.pem");
        byte[] clientCert = testFixture("client-cert.pem");
        byte[] clientKey = testFixture("client-key.pem");

        try (ListenerTransportConfiguration config = ListenerTransportConfiguration.builder()
                .bind("127.0.0.1", 0)
                .tls12Compat(compatibility)
                .serverIdentityPem(new byte[][] {serverCert}, serverKey)
                .trustCertificatesPem(new byte[][] {clientCert})
                .readTimeout(Duration.ofSeconds(10))
                .writeTimeout(Duration.ofSeconds(10))
                .build();
             ClientListener listener = ClientListener.bindRawTls(config)) {

            int port = listener.port();
            assertTrue(port > 0, "bound port should be positive");

            // Test negative duration rejection on listener.accept
            assertThrows(InvalidInputException.class, () -> listener.accept(Duration.ofMillis(-1)));

            byte[] batchBytes = buildFullS2cBatchBytes();
            SSLContext clientCtx = clientMtlsContext(clientCert, clientKey, serverCert);

            ExecutorService exec = Executors.newSingleThreadExecutor();
            try {
                Future<byte[]> clientFuture = exec.submit(() -> {
                    try (SSLSocket socket = (SSLSocket) clientCtx.getSocketFactory().createSocket("127.0.0.1", port)) {
                        socket.setSoTimeout(10_000);
                        socket.setEnabledProtocols(new String[]{protocol});
                        socket.startHandshake();
                        assertEquals(protocol, socket.getSession().getProtocol());
                        OutputStream out = socket.getOutputStream();
                        out.write(batchBytes);
                        out.flush();

                        InputStream in = socket.getInputStream();
                        byte[] hdr = in.readNBytes(8);
                        assertEquals(8, hdr.length);
                        int payloadLen = ByteBuffer.wrap(hdr, 4, 4).getInt();
                        byte[] payload = in.readNBytes(payloadLen);
                        assertEquals(payloadLen, payload.length);

                        ByteArrayOutputStream fullResp = new ByteArrayOutputStream();
                        fullResp.write(hdr);
                        fullResp.write(payload);
                        return fullResp.toByteArray();
                    }
                });

                try (ClientListenerConnection conn = listener.accept(Duration.ofSeconds(10));
                     RoleReversedSession session = conn.intoRoleReversed()) {
                    assertNotNull(conn);

                    // Test negative duration rejection on recvBatch
                    CodecLimits limits = CodecLimits.defaults();
                    assertThrows(InvalidInputException.class, () -> conn.recvBatch(limits, Duration.ofMillis(-1)));

                    try (IncomingServerBatch batch = session.recvBatch(limits, Duration.ofSeconds(10));
                         ServerRequestDispatcher dispatcher = ServerRequestDispatcher.create()) {
                        assertEquals(5, batch.itemCount());
                        assertEquals(new ProtocolVersion(2, 1), batch.protocolVersion());
                        assertEquals(0x1C, batch.itemOperation(0));
                        assertEquals(0x18, batch.itemOperation(1));
                        assertEquals(0x1E, batch.itemOperation(2));
                        assertEquals(0x1B, batch.itemOperation(3));
                        assertEquals(0x32, batch.itemOperation(4));
                        assertArrayEquals("notify-uid".getBytes(StandardCharsets.UTF_8), batch.itemNotifyUid(3));
                        IncomingServerBatch.PutItemDetails putDetails = batch.itemPutV2(0);
                        assertEquals(2, putDetails.putFunction());
                        assertNotNull(putDetails.objectItem());
                        assertNotNull(putDetails.attributes());
                        try (TtlvItem object = putDetails.objectItem();
                             TtlvStructure attributes = putDetails.attributes()) {
                            assertNotNull(object);
                            assertNotNull(attributes);
                        }
                        assertTrue(batch.itemQueryFlags(1) != 0);
                        assertEquals(2, batch.itemSetEndpointRole(4));

                        ServerRequestHandler handler = new ServerRequestHandler() {
                            @Override
                            public S2cOperationResult handleDiscoverVersions(ItemView item, List<ProtocolVersion> clientVersions, List<ProtocolVersion> supportedVersionsOut) {
                                supportedVersionsOut.add(new ProtocolVersion(2, 1));
                                return S2cOperationResult.success();
                            }

                            @Override
                            public S2cOperationResult handleNotify(ItemView item, byte[] uniqueIdentifier, byte[] attributesTtlv) {
                                return S2cOperationResult.success();
                            }

                            @Override
                            public S2cOperationResult handlePut(ItemView item, long putFunction, byte[] uniqueIdentifier, byte[] replacedUniqueIdentifier, byte[] objectTtlv, byte[] attributesTtlv) {
                                return S2cOperationResult.failure(0x02L, "net-put-denied");
                            }

                            @Override
                            public S2cOperationResult handleQuery(ItemView item, long queryFunctionFlags, S2cCapabilities outCapabilities) {
                                return S2cOperationResult.success();
                            }

                            @Override
                            public S2cOperationResult handleSetEndpointRole(ItemView item, long targetRole) {
                                return S2cOperationResult.success();
                            }
                        };

                        try (ResponseMessage resp = dispatcher.dispatch(batch, handler)) {
                            // Test negative duration rejection on sendResponse
                            assertEquals(5, resp.batchItemCount());
                            assertThrows(InvalidInputException.class,
                                    () -> session.sendResponse(resp, Duration.ofMillis(-1)));
                            session.sendResponse(resp, Duration.ofSeconds(10));
                        }
                    }
                }

                byte[] clientReceivedBytes = clientFuture.get(10, TimeUnit.SECONDS);
                assertNotNull(clientReceivedBytes);
                assertTrue(clientReceivedBytes.length > 8);

                String receivedStr = new String(clientReceivedBytes, StandardCharsets.UTF_8);
                assertTrue(receivedStr.contains("net-put-denied"), "client must receive the custom failure message over TLS");
            } finally {
                exec.shutdownNow();
            }
        }
    }

    @Test
    void s2cUtilitiesDiscoverVersionsNegotiate() {
        ProtocolVersion req21 = new ProtocolVersion(2, 1);
        List<ProtocolVersion> supported = List.of(
                new ProtocolVersion(1, 4),
                new ProtocolVersion(2, 0),
                new ProtocolVersion(2, 1));

        Optional<ProtocolVersion> negotiated = S2cUtilities.negotiateDiscoverVersions(req21, supported);
        assertTrue(negotiated.isPresent());
        assertEquals(2, negotiated.get().major());
        assertEquals(1, negotiated.get().minor());

        // Higher version requested
        ProtocolVersion req30 = new ProtocolVersion(3, 0);
        List<ProtocolVersion> serverVersions = List.of(
                new ProtocolVersion(2, 1),
                new ProtocolVersion(3, 0));
        Optional<ProtocolVersion> negotiated30 = S2cUtilities.negotiateDiscoverVersions(req30, serverVersions);
        assertTrue(negotiated30.isPresent());
        assertEquals(3, negotiated30.get().major());
        assertEquals(0, negotiated30.get().minor());

        // No mutual version matches
        ProtocolVersion req20 = new ProtocolVersion(2, 0);
        List<ProtocolVersion> disjoint = List.of(new ProtocolVersion(2, 1), new ProtocolVersion(3, 0));
        Optional<ProtocolVersion> none = S2cUtilities.negotiateDiscoverVersions(req20, disjoint);
        assertTrue(none.isEmpty());

        // Parameter validation
        assertThrows(InvalidInputException.class, () -> S2cUtilities.negotiateDiscoverVersions(null, supported));
        assertThrows(InvalidInputException.class, () -> S2cUtilities.negotiateDiscoverVersions(req21, null));
        assertThrows(InvalidInputException.class, () -> S2cUtilities.negotiateDiscoverVersions(
                new ProtocolVersion(-1, 0), supported));
        assertThrows(InvalidInputException.class, () -> S2cUtilities.negotiateDiscoverVersions(
                req21, Collections.singletonList(null)));
    }

    @Test
    void discoversAllVersionsInLocalOrder() {
        var v21 = new ProtocolVersion(2, 1);
        var v30 = new ProtocolVersion(3, 0);
        var v20 = new ProtocolVersion(2, 0);
        var supported = List.of(v30, v21, v20);
        assertEquals(supported, S2cUtilities.negotiateDiscoverVersionsList(List.of(), supported));
        assertEquals(List.of(v30, v21), S2cUtilities.negotiateDiscoverVersionsList(List.of(v21, v30), supported));
        assertEquals(List.of(), S2cUtilities.negotiateDiscoverVersionsList(List.of(v30), List.of(v21)));
    }

    @Test
    void incomingDiscoverVersionsUsesReportedBufferLengths() throws Exception {
        byte[] version = ttlvTestItem(0x420069, 1,
                concat(ttlvTestItem(0x42006A, 2, intVal(2)), ttlvTestItem(0x42006B, 2, intVal(1))));
        ByteArrayOutputStream versions = new ByteArrayOutputStream();
        for (int i = 0; i < 1025; i++) versions.writeBytes(version);
        byte[] id = new byte[257];
        java.util.Arrays.fill(id, (byte) 0xA5);
        byte[] item = ttlvTestItem(0x42000F, 1,
                concat(ttlvTestItem(0x42005C, 5, intVal(0x1E)), ttlvTestItem(0x420093, 8, id),
                        ttlvTestItem(0x420079, 1, versions.toByteArray())));
        byte[] request = ttlvTestItem(0x420078, 1, concat(buildS2cRequestHeaderBytes(1), item));
        var expected = Collections.nCopies(1025, new ProtocolVersion(2, 1));
        ServerRequestHandler handler = (ServerRequestHandler) java.lang.reflect.Proxy.newProxyInstance(
                getClass().getClassLoader(), new Class<?>[]{ServerRequestHandler.class},
                (proxy, method, args) -> {
                    assertEquals("handleDiscoverVersions", method.getName());
                    assertEquals(expected, args[1]);
                    return S2cOperationResult.success();
                });
        try (var batch = IncomingServerBatch.decodeTtlv(request, CodecLimits.defaults());
             var dispatcher = ServerRequestDispatcher.create();
             var response = dispatcher.dispatch(batch, handler);
             var result = response.batchItemAt(0)) {
            assertEquals(expected, batch.itemDiscoverVersions(0));
            assertArrayEquals(id, batch.itemUniqueBatchItemId(0));
            assertEquals(0, result.resultStatus().orElseThrow());
        }
    }

    private static byte[] concat(byte[]... parts) {
        var bytes = new ByteArrayOutputStream();
        for (byte[] part : parts) bytes.writeBytes(part);
        return bytes.toByteArray();
    }

    @Test
    void s2cUtilitiesPutEffectiveFunction() {
        // Replace (2) degrades to New (1) if object does not exist locally
        assertEquals(1L, S2cUtilities.effectivePutFunction(2L, false));
        // Replace (2) stays Replace (2) if object exists locally
        assertEquals(2L, S2cUtilities.effectivePutFunction(2L, true));
        // New (1) always remains New (1)
        assertEquals(1L, S2cUtilities.effectivePutFunction(1L, false));
        assertEquals(1L, S2cUtilities.effectivePutFunction(1L, true));
        // Custom PutFunction remains unchanged
        assertEquals(0x80000001L, S2cUtilities.effectivePutFunction(0x80000001L, false));

        // Bounds checks
        assertThrows(InvalidInputException.class, () -> S2cUtilities.effectivePutFunction(-1L, false));
        assertThrows(InvalidInputException.class, () -> S2cUtilities.effectivePutFunction(0x100000000L, true));
    }

    @Test
    void s2cUtilitiesQueryRespondTtlv() {
        // Default capabilities with vendor ID
        try (TtlvStructure struct = S2cUtilities.buildQueryResponseTtlv(1L, "KMIPKitVendor")) {
            assertNotNull(struct);
            assertTrue(struct.handle() != 0);
        }

        // Default capabilities without vendor ID
        try (TtlvStructure struct = S2cUtilities.buildQueryResponseTtlv(3L)) {
            assertNotNull(struct);
            assertTrue(struct.handle() != 0);
        }

        // Custom S2cCapabilities
        S2cCapabilities caps = new S2cCapabilities()
                .operations(List.of(0x0000001CL, 0x00000018L))
                .objectTypes(List.of(1L, 2L, 7L))
                .vendorIdentification("CustomVendor");
        try (TtlvStructure struct = S2cUtilities.buildQueryResponseTtlv(7L, caps)) {
            assertNotNull(struct);
            assertTrue(struct.handle() != 0);
        }

        // Deliberately empty lists in S2cCapabilities for Query Operations are rejected
        S2cCapabilities emptyCaps = new S2cCapabilities();
        assertThrows(InvalidExtensionSchemaException.class,
                () -> S2cUtilities.buildQueryResponseTtlv(1L, emptyCaps));

        try (var info = extensionForQuery(TtlvItemType.TextString)) {
            var extensions = new S2cCapabilities().extensionInformation(List.of(info));
            try (var response = S2cUtilities.buildQueryResponseTtlv(0x08, extensions);
                 var fields = response.view()) {
                assertEquals(0, fields.itemCount());
            }
        }

        // Validation bounds
        assertThrows(InvalidInputException.class, () -> S2cUtilities.buildQueryResponseTtlv(-1L, "Vendor"));
        assertThrows(InvalidInputException.class, () -> S2cUtilities.buildQueryResponseTtlv(0x100000000L, "Vendor"));
        assertThrows(InvalidInputException.class, () -> S2cUtilities.buildQueryResponseTtlv(1L, (S2cCapabilities) null));
    }

    @Test
    void extensionQueryListAndMapInAllProtocolVersions() throws Exception {
        try (var info = extensionForQuery(TtlvItemType.TextString);
             var dispatcher = ServerRequestDispatcher.create();
             var richStructure = TtlvStructure.create()) {
            var capabilities = new S2cCapabilities().extensionInformation(List.of(info));
            for (var version : List.of(new ProtocolVersion(2, 0), new ProtocolVersion(2, 1),
                    new ProtocolVersion(3, 0))) {
                ServerRequestHandler handler = (ServerRequestHandler) java.lang.reflect.Proxy.newProxyInstance(
                        getClass().getClassLoader(), new Class<?>[]{ServerRequestHandler.class},
                        (proxy, method, args) -> {
                            assertEquals("handleQuery", method.getName());
                            if (args[1] instanceof long[] functions) {
                                assertArrayEquals(new long[]{5L, 6L}, functions);
                            } else {
                                assertEquals(0x30L, args[1]);
                            }
                            var out = (S2cCapabilities) args[2];
                            out.extensionInformation(List.of(info));
                            if (version.major() == 3) {
                                out.operations(List.of(0x18L, 0x1CL))
                                        .objectTypes(List.of(1L, 2L))
                                        .vendorIdentification("callback-v3")
                                        .serverInformation(richStructure)
                                        .applicationNamespaces(List.of("urn:callback"))
                                        .attestationTypes(List.of(1L))
                                        .rngParameters(List.of(richStructure))
                                        .profileInformation(List.of(richStructure))
                                        .validationInformation(List.of(richStructure))
                                        .capabilityInformation(List.of(richStructure))
                                        .clientRegistrationMethods(List.of(1L))
                                        .defaultsInformation(richStructure)
                                        .protectionStorageMasks(richStructure)
                                        .credentialInformation(List.of(richStructure));
                            }
                            return S2cOperationResult.success();
                        });
                for (long flags : new long[]{0x10, 0x20, 0x30}) {
                    try (var response = S2cUtilities.buildQueryResponseTtlv(version, flags, capabilities);
                         var payload = response.view()) {
                        assertExtensionInformation(payload, flags != 0x10, TtlvItemType.TextString.code());
                    }
                }

                try (var batch = IncomingServerBatch.decodeTtlv(extensionQueryBatch(version), CodecLimits.defaults());
                     var response = dispatcher.dispatch(batch, handler);
                     var item = response.batchItemAt(0)) {
                    assertEquals(0, item.resultStatus().orElseThrow());
                    item.withResponsePayload(payload -> {
                        assertExtensionInformation(payload, true, TtlvItemType.TextString.code());
                        return true;
                    });
                }
            }
        }
    }

    @Test
    @SuppressWarnings("deprecation")
    void extensionQueryRejectsLegacyTagsAndDraftTypesInKmip2() throws Exception {
        var legacy = new S2cCapabilities().extensionTags(List.of(0x540001L));
        assertThrows(InvalidExtensionSchemaException.class,
                () -> S2cUtilities.buildQueryResponseTtlv(0x20, legacy));
        try (var info = extensionForQuery(TtlvItemType.NameReference);
             var dispatcher = ServerRequestDispatcher.create()) {
            var capabilities = new S2cCapabilities().extensionInformation(List.of(info));
            for (var version : List.of(new ProtocolVersion(2, 0), new ProtocolVersion(2, 1))) {
                assertThrows(InvalidExtensionSchemaException.class,
                        () -> S2cUtilities.buildQueryResponseTtlv(version, 0x20, capabilities));
                ServerRequestHandler handler = (ServerRequestHandler) java.lang.reflect.Proxy.newProxyInstance(
                        getClass().getClassLoader(), new Class<?>[]{ServerRequestHandler.class},
                        (proxy, method, args) -> {
                            ((S2cCapabilities) args[2]).extensionInformation(List.of(info));
                            return S2cOperationResult.success();
                        });
                try (var batch = IncomingServerBatch.decodeTtlv(extensionQueryBatch(version), CodecLimits.defaults());
                     var response = dispatcher.dispatch(batch, handler);
                     var item = response.batchItemAt(0)) {
                    assertEquals(1, item.resultStatus().orElseThrow());
                    assertEquals(7, item.resultReason().orElseThrow());
                }
            }
            assertDoesNotThrow(
                    () -> S2cUtilities.buildQueryResponseTtlv(new ProtocolVersion(3, 0), 0x20, capabilities));
        }
    }

    private static ExtensionInformation extensionForQuery(TtlvItemType itemType) {
        return ExtensionInformation.with_type(
                ExtensionInformation.with_tag(ExtensionInformation.create("Tenant🔑"), 0x540001), itemType);
    }

    private static byte[] extensionQueryBatch(ProtocolVersion version) throws Exception {
        byte[] headerVersion = ttlvTestItem(0x420069, 1,
                concat(ttlvTestItem(0x42006A, 2, intVal(version.major())),
                        ttlvTestItem(0x42006B, 2, intVal(version.minor()))));
        byte[] headerFields = version.major() == 3 ? headerVersion
                : concat(headerVersion, ttlvTestItem(0x42000D, 2, intVal(1)));
        byte[] header = ttlvTestItem(0x420077, 1, headerFields);
        byte[] item = ttlvTestItem(0x42000F, 1,
                concat(ttlvTestItem(0x42005C, 5, intVal(0x18)),
                        ttlvTestItem(0x420079, 1, concat(ttlvTestItem(0x420074, 5, intVal(5)),
                                ttlvTestItem(0x420074, 5, intVal(6))))));
        return ttlvTestItem(0x420078, 1, concat(header, item));
    }

    private static void assertExtensionInformation(TtlvStructureView payload, boolean map, int itemType) {
        assertEquals(1, payload.itemCount());
        try (var item = payload.itemAt(0); var typeTag = item.tag(); var value = item.value();
             var fields = value.structure(); var name = fields.itemAt(0); var nameTag = name.tag();
             var nameValue = name.value()) {
            assertEquals(0x4200a4L, typeTag.raw());
            assertEquals(0x4200a5L, nameTag.raw());
            assertEquals("Tenant🔑", new String(nameValue.bytes(), StandardCharsets.UTF_8));
            assertEquals(map ? 3 : 1, fields.itemCount());
            if (map) {
                try (var tag = fields.itemAt(1); var tagTag = tag.tag(); var tagValue = tag.value();
                     var type = fields.itemAt(2); var extensionTypeTag = type.tag(); var typeValue = type.value()) {
                    assertEquals(0x4200a6L, tagTag.raw());
                    assertEquals(0x540001, tagValue.integer());
                    assertEquals(0x4200a7L, extensionTypeTag.raw());
                    assertEquals(itemType, typeValue.enumeration());
                }
            }
        }
    }

    @Test
    void s2cUtilitiesRequestValidationAndBuildResponseTtlv() throws Exception {
        try (RequestMessage reqMsg = buildTestS2cRequestMessage()) {
            assertEquals(5, reqMsg.batchItemCount());

            // Item 0 is Put
            try (RequestBatchItemView item0 = reqMsg.batchItemAt(0)) {
                assertTrue(S2cUtilities.validatePutRequest(item0));
                assertFalse(S2cUtilities.validateNotifyRequest(item0));
                assertFalse(S2cUtilities.validateQueryRequest(item0));
                assertFalse(S2cUtilities.validateDiscoverVersionsRequest(item0));
            }

            // Item 1 is Query
            try (RequestBatchItemView item1 = reqMsg.batchItemAt(1)) {
                assertTrue(S2cUtilities.validateQueryRequest(item1));
                assertFalse(S2cUtilities.validatePutRequest(item1));
                assertFalse(S2cUtilities.validateNotifyRequest(item1));
                assertFalse(S2cUtilities.validateDiscoverVersionsRequest(item1));
            }

            // Item 2 is DiscoverVersions
            try (RequestBatchItemView item2 = reqMsg.batchItemAt(2)) {
                assertTrue(S2cUtilities.validateDiscoverVersionsRequest(item2));
                assertFalse(S2cUtilities.validatePutRequest(item2));
                assertFalse(S2cUtilities.validateNotifyRequest(item2));
                assertFalse(S2cUtilities.validateQueryRequest(item2));
            }

            // Item 3 is Notify
            try (RequestBatchItemView item3 = reqMsg.batchItemAt(3)) {
                assertTrue(S2cUtilities.validateNotifyRequest(item3));
                assertFalse(S2cUtilities.validatePutRequest(item3));
                assertFalse(S2cUtilities.validateQueryRequest(item3));
                assertFalse(S2cUtilities.validateDiscoverVersionsRequest(item3));
            }
        }

        // Test buildResponseTtlv
        try (TtlvStructure payload1 = S2cUtilities.buildQueryResponseTtlv(1L, "Vendor1");
             TtlvStructure batchItem1 = buildTestResponseBatchItem(0x18, payload1);
             TtlvStructure response = S2cUtilities.buildResponseTtlv(
                     new ProtocolVersion(2, 1), List.of(batchItem1))) {
            assertNotNull(response);
            assertTrue(response.handle() != 0);
        }

        // Negative parameter validation
        assertThrows(InvalidInputException.class, () -> S2cUtilities.validateNotifyRequest(null));
        assertThrows(InvalidInputException.class, () -> S2cUtilities.validatePutRequest(null));
        assertThrows(InvalidInputException.class, () -> S2cUtilities.validateQueryRequest(null));
        assertThrows(InvalidInputException.class, () -> S2cUtilities.validateDiscoverVersionsRequest(null));
        assertThrows(InvalidInputException.class, () -> S2cUtilities.buildResponseTtlv(null, Collections.emptyList()));
        assertThrows(InvalidInputException.class, () -> S2cUtilities.buildResponseTtlv(new ProtocolVersion(2, 1), null));
    }

    @Test
    void richServerCallbacksPreserveDeletedReferencesAndEndpointVendor() throws Exception {
        AtomicBoolean notifySeen = new AtomicBoolean();
        AtomicBoolean roleSeen = new AtomicBoolean();
        ServerRequestHandler handler = (ServerRequestHandler) java.lang.reflect.Proxy.newProxyInstance(
                getClass().getClassLoader(), new Class<?>[] {ServerRequestHandler.class},
                (proxy, method, args) -> {
                    if (method.getName().equals("handleNotify")) {
                        assertEquals(4, args.length);
                        try (TtlvItem references = TtlvCodec.decode((byte[]) args[3]);
                             TtlvItemView item = references.view();
                             TtlvValueView value = item.value();
                             var children = value.structure()) {
                            assertEquals(2, children.itemCount());
                            for (int index = 0; index < 2; index++) {
                                try (var reference = children.itemAt(index);
                                     var referenceValue = reference.value();
                                     var fields = referenceValue.structure();
                                     var field = fields.itemAt(1);
                                     var text = field.value()) {
                                    assertEquals(index == 0 ? "first" : "second",
                                            new String(text.bytes(), StandardCharsets.UTF_8));
                                }
                            }
                        }
                        notifySeen.set(true);
                    }
                    if (method.getName().equals("handleSetEndpointRole")) {
                        assertEquals(4, args.length);
                        assertNull(args[2]);
                        ((S2cEndpointRoleResponse) args[3]).endpointRole(1);
                        roleSeen.set(true);
                    }
                    return S2cOperationResult.success();
                });
        try (IncomingServerBatch batch = IncomingServerBatch.decodeTtlv(buildFullS2cBatchBytes(), CodecLimits.defaults());
             ServerRequestDispatcher dispatcher = ServerRequestDispatcher.create();
             ResponseMessage response = dispatcher.dispatch(batch, handler);
             ResponseBatchItemView role = response.batchItemAt(4)) {
            assertTrue(notifySeen.get());
            assertTrue(roleSeen.get());
            assertEquals(0, role.resultStatus().orElseThrow());
            role.withResponsePayload(payload -> {
                assertEquals(1, payload.itemCount());
                try (var field = payload.itemAt(0); var tag = field.tag(); var value = field.value()) {
                    assertEquals(0x420151, tag.raw());
                    assertEquals(1, value.enumeration());
                }
                return true;
            });
        }
    }

    private static byte[] testFixture(String filename) throws Exception {
        return testFixture("login-mtls", filename);
    }

    private static byte[] testFixture(String group, String filename) throws Exception {
        Path directory = Path.of("").toAbsolutePath();
        while (directory != null) {
            Path candidate = directory.resolve(Path.of("bindings", "shared", "fixtures", group, filename));
            if (Files.isRegularFile(candidate)) return Files.readAllBytes(candidate);
            directory = directory.getParent();
        }
        throw new IllegalStateException("shared fixture is missing: " + filename);
    }

    private static X509Certificate testCertificate(byte[] pem) throws Exception {
        return (X509Certificate) CertificateFactory.getInstance("X.509")
                .generateCertificate(new java.io.ByteArrayInputStream(pem));
    }

    private static PrivateKey testPrivateKey(byte[] pem) throws Exception {
        String encoded = new String(pem, StandardCharsets.US_ASCII)
                .replace("-----BEGIN PRIVATE KEY-----", "")
                .replace("-----END PRIVATE KEY-----", "")
                .replaceAll("\\s", "");
        byte[] der = Base64.getDecoder().decode(encoded);
        return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(der));
    }

    private static SSLContext clientMtlsContext(
            byte[] clientCertPem, byte[] clientKeyPem, byte[] serverCertPem) throws Exception {
        X509Certificate clientCert = testCertificate(clientCertPem);
        X509Certificate serverCert = testCertificate(serverCertPem);
        char[] pwd = "password".toCharArray();

        KeyStore clientStore = KeyStore.getInstance("PKCS12");
        clientStore.load(null, pwd);
        clientStore.setKeyEntry("client", testPrivateKey(clientKeyPem), pwd, new Certificate[] {clientCert});
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(clientStore, pwd);

        KeyStore trustStore = KeyStore.getInstance("PKCS12");
        trustStore.load(null, pwd);
        trustStore.setCertificateEntry("server", serverCert);
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(trustStore);

        SSLContext ctx = SSLContext.getInstance("TLSv1.3");
        ctx.init(kmf.getKeyManagers(), tmf.getTrustManagers(), new SecureRandom());
        return ctx;
    }

    // KMIP 3.0 §6.1.11, §6.1.16 and §6.1.34: Seed, client Protocol Versions and
    // Object Class Mask are settable from Java.
    @Test
    void kmip30RequestFieldsAreExposed() {
        try (TtlvStructure attributes = TtlvStructure.create();
                ClientBatchItem locate = ClientBatchItem.locateWithObjectClassMask(
                        null, null, null, 1L, attributes);
                ClientBatchItem keyPair = ClientBatchItem.createKeyPair(
                        null, null, null, null, null, null, new byte[32]);
                ClientBatchItem discover = ClientBatchItem.discoverVersions(List.of(
                        new org.kmipkit.extensions.ProtocolVersion(3, 0),
                        new org.kmipkit.extensions.ProtocolVersion(2, 1)))) {
            assertEquals(8, locate.operation());
            assertEquals(2, keyPair.operation());
            assertEquals(0x1E, discover.operation());
        }
    }

    // KMIP 2.1 §8.2-8.3 / KMIP 3.0 §8.1: Request Header options and Ephemeral.
    @Test
    void requestHeaderOptionsAndEphemeralAreExposed() {
        try (ClientBatch batch = ClientBatch.create()) {
            assertSame(batch, batch.maximumResponseSize(4096));
            assertSame(batch, batch.serverCorrelationValue("server-42".getBytes(StandardCharsets.UTF_8)));
            assertSame(batch, batch.attestationCapableIndicator(false));
            assertSame(batch, batch.addAttestationType(1));
        }
        try (ClientBatchItem item = ClientBatchItem.discoverVersions().withEphemeral(EphemeralMode.DATA)) {
            assertEquals(0x1E, item.operation());
        }
    }

    @Test
    void s2cCapabilitiesV3AndNotifyV2AreExposed() throws Exception {
        CodecLimits limits = CodecLimits.defaults();
        try (TtlvStructure empty = TtlvStructure.create();
                Tag vendorTag = RawTag.fromRaw(0x0042_009D).checked();
                TtlvValue val = TtlvValue.TextString("v3-vendor".getBytes(StandardCharsets.UTF_8), limits);
                TtlvItem infoItem = TtlvItem.create(vendorTag, val, limits);
                TtlvStructure serverInfo = TtlvStructure.withItem(empty, infoItem, limits);
                Tag rngTag = RawTag.fromRaw(0x0042_00DA).checked();
                TtlvValue rngVal = TtlvValue.Enumeration(1);
                TtlvItem rngItem = TtlvItem.create(rngTag, rngVal, limits);
                TtlvStructure rngEmpty = TtlvStructure.create();
                TtlvStructure rngParams = TtlvStructure.withItem(rngEmpty, rngItem, limits)) {
            S2cCapabilities caps = new S2cCapabilities()
                    .operations(List.of(0x18L, 0x1CL))
                    .objectTypes(List.of(1L, 2L))
                    .vendorIdentification("v3-vendor")
                    .serverInformation(serverInfo)
                    .applicationNamespaces(List.of("urn:example:ns"))
                    .attestationTypes(List.of(1L))
                    .rngParameters(List.of(rngParams))
                    .profileInformation(List.of(serverInfo))
                    .validationInformation(List.of(serverInfo))
                    .capabilityInformation(List.of(serverInfo))
                    .clientRegistrationMethods(List.of(1L))
                    .defaultsInformation(serverInfo)
                    .protectionStorageMasks(serverInfo)
                    .credentialInformation(List.of(serverInfo));
            assertEquals(List.of(0x18L, 0x1CL), caps.operations());
            assertEquals(List.of(1L, 2L), caps.objectTypes());
            assertEquals("v3-vendor", caps.vendorIdentification());
            assertSame(serverInfo, caps.serverInformation());
            assertEquals(List.of("urn:example:ns"), caps.applicationNamespaces());
            assertEquals(List.of(1L), caps.attestationTypes());
            assertEquals(List.of(rngParams), caps.rngParameters());
            assertEquals(List.of(serverInfo), caps.profileInformation());
            assertEquals(List.of(serverInfo), caps.validationInformation());
            assertEquals(List.of(serverInfo), caps.capabilityInformation());
            assertEquals(List.of(1L), caps.clientRegistrationMethods());
            assertSame(serverInfo, caps.defaultsInformation());
            assertSame(serverInfo, caps.protectionStorageMasks());
            assertEquals(List.of(serverInfo), caps.credentialInformation());
            try (TtlvStructure payload = S2cUtilities.buildQueryResponseTtlv(
                    new VersionGate.ProtocolVersion(3, 0), 0x7FFL, caps);
                    TtlvStructureView view = payload.view()) {
                assertTrue(view.itemCount() >= 4);
            }
        }

        byte[] notifyPayload = concat(
                ttlvTestItem(0x0042_0094, 0x0C, "id-uid-1".getBytes(StandardCharsets.UTF_8)),
                ttlvTestItem(0x0042_013B, 0x05, intVal(0x0042_0028))
        );
        byte[] item = concat(
                ttlvTestItem(0x0042_005C, 0x05, intVal(0x1B)),
                ttlvTestItem(0x0042_0079, 0x01, notifyPayload)
        );
        byte[] v3Pv = concat(
                ttlvTestItem(0x0042_006A, 0x02, intVal(3)),
                ttlvTestItem(0x0042_006B, 0x02, intVal(0))
        );
        byte[] v3Header = ttlvTestItem(0x0042_0077, 0x01,
                ttlvTestItem(0x0042_0069, 0x01, v3Pv));
        byte[] batchBytes = ttlvTestItem(0x0042_0078, 0x01, concat(
                v3Header,
                ttlvTestItem(0x0042_000F, 0x01, item)
        ));
        try (IncomingServerBatch batch = IncomingServerBatch.decodeTtlv(batchBytes, limits)) {
            IncomingServerBatch.NotifyItemDetails details = batch.itemNotifyV2(0);
            assertEquals(UniqueIdentifier.Kind.IDENTIFIER, details.uniqueIdentifier().kind());
            assertEquals("id-uid-1", details.uniqueIdentifier().text());
            try (TtlvStructureView delView = details.deletedReferences().view()) {
                assertEquals(1L, delView.itemCount());
            }
            List<AttributeReference> parsedRefs = details.deletedAttributeReferenceList();
            assertEquals(1, parsedRefs.size());
            assertEquals(0x0042_0028L, parsedRefs.get(0).tagValue().orElseThrow());
            assertEquals(List.of(), AttributeReference.parseFromStructure(null));
            assertEquals(List.of(), AttributeReference.parseAttributeReferences(null));
            assertEquals(List.of(), AttributeReference.parseAttributeReferences(new byte[0]));
            byte[] incompleteReference = ttlvTestItem(
                    0x0042_0125, 0x01,
                    ttlvTestItem(0x0042_013B, 0x01,
                            ttlvTestItem(0x0042_009D, 0x07, "vendor".getBytes(StandardCharsets.UTF_8))));
            assertThrows(InvalidInputException.class,
                    () -> AttributeReference.parseAttributeReferences(incompleteReference));
            byte[] invalidReferenceType = ttlvTestItem(
                    0x0042_0125, 0x01,
                    ttlvTestItem(0x0042_013B, 0x07, "invalid".getBytes(StandardCharsets.UTF_8)));
            assertThrows(InvalidInputException.class,
                    () -> AttributeReference.parseAttributeReferences(invalidReferenceType));
            byte[] notAReferenceStructure = ttlvTestItem(
                    0x0042_0125, 0x07, "not-structure".getBytes(StandardCharsets.UTF_8));
            assertThrows(InvalidInputException.class,
                    () -> AttributeReference.parseAttributeReferences(notAReferenceStructure));
            details.deletedReferences().close();
            if (details.attributes() != null) details.attributes().close();

            final UniqueIdentifier[] seenUid = new UniqueIdentifier[1];
            final byte[][] seenDeleted = new byte[1][];
            final List<AttributeReference>[] seenParsedRefs = new List[1];
            try (ServerRequestDispatcher dispatcher = ServerRequestDispatcher.create();
                    ResponseMessage response = dispatcher.dispatch(batch, new ServerRequestHandler() {
                        @Override
                        public S2cOperationResult handleDiscoverVersions(
                                ItemView itemView,
                                List<ProtocolVersion> clientVersions,
                                List<ProtocolVersion> supportedVersionsOut) {
                            return S2cOperationResult.success();
                        }

                        @Override
                        public S2cOperationResult handleNotify(
                                ItemView itemView,
                                UniqueIdentifier uniqueIdentifier,
                                byte[] attributesTtlv,
                                byte[] deletedAttributeReferencesTtlv) {
                            seenUid[0] = uniqueIdentifier;
                            seenDeleted[0] = deletedAttributeReferencesTtlv;
                            seenParsedRefs[0] = parseDeletedAttributeReferences(deletedAttributeReferencesTtlv);
                            return S2cOperationResult.success();
                        }

                        @Override
                        public S2cOperationResult handlePut(
                                ItemView itemView,
                                long putFunction,
                                byte[] uniqueIdentifier,
                                byte[] replacedUniqueIdentifier,
                                byte[] objectTtlv,
                                byte[] attributesTtlv) {
                            return S2cOperationResult.success();
                        }

                        @Override
                        public S2cOperationResult handleQuery(
                                ItemView itemView,
                                long queryFunctionFlags,
                                S2cCapabilities capabilitiesOut) {
                            return S2cOperationResult.success();
                        }
                    })) {
                assertNotNull(response);
                assertNotNull(seenUid[0]);
                assertEquals(UniqueIdentifier.Kind.IDENTIFIER, seenUid[0].kind());
                assertEquals("id-uid-1", seenUid[0].text());
                assertNotNull(seenDeleted[0]);
                assertTrue(seenDeleted[0].length > 0);
                assertNotNull(seenParsedRefs[0]);
                assertEquals(1, seenParsedRefs[0].size());
                assertEquals(0x0042_0028L, seenParsedRefs[0].get(0).tagValue().orElseThrow());
            }
        }
    }

    @Test
    void reverseRoleResumeClientVerifiesHashedPasswordAndEmitsProof() throws Exception {
        byte[] s1 = new byte[32];
        byte[] s2 = new byte[32];
        java.util.Arrays.fill(s1, (byte) 0xA5);
        java.util.Arrays.fill(s2, (byte) 0x73);
        long reqTimestamp = 1234L;
        java.security.MessageDigest sha = java.security.MessageDigest.getInstance("SHA-256");
        sha.update(s1);
        sha.update(ByteBuffer.allocate(8).putLong(reqTimestamp).array());
        byte[] prefix = sha.digest();
        byte[] validHash = concat(prefix, s2);
        byte[] invalidHash = new byte[64];

        byte[] serverCert = testFixture("server-cert.pem");
        byte[] clientCert = testFixture("client-cert.pem");
        SSLContext context = clientMtlsContext(serverCert, testFixture("server-key.pem"), clientCert);

        for (boolean accept : new boolean[] {false, true}) {
            ExecutorService executor = Executors.newSingleThreadExecutor();
            byte[] credHash = accept ? validHash : invalidHash;
            CodecLimits limits = CodecLimits.defaults();
            try (SSLServerSocket server = (SSLServerSocket) context.getServerSocketFactory().createServerSocket(
                        0, 1, java.net.InetAddress.getLoopbackAddress());
                    ClientExtensionRegistry registry = ClientExtensionRegistry.create(
                            List.of(), ExtensionRegistryLimits.defaults());
                    ClientConfiguration config = ClientConfiguration.create(registry);
                    TransportConfiguration transport = TransportConfiguration.builder()
                            .rawTls(server.getInetAddress().getHostAddress(), server.getLocalPort())
                            .tlsServerName("localhost")
                            .clientIdentityPem(new byte[][] {clientCert}, testFixture("client-key.pem"))
                            .trustCertificatesPem(new byte[][] {serverCert}).build();
                    Client client = Client.create(config, transport)) {
                server.setNeedClientAuth(true);
                server.setSoTimeout(10_000);
                Future<Void> peer = executor.submit(() -> {
                    try (SSLSocket socket = (SSLSocket) server.accept()) {
                        socket.setSoTimeout(10_000);
                        InputStream input = socket.getInputStream();
                        OutputStream output = socket.getOutputStream();
                        byte[] firstHead = input.readNBytes(8);
                        assertEquals(8, firstHead.length);
                        int firstLen = ByteBuffer.wrap(firstHead, 4, 4).getInt();
                        assertEquals(firstLen, input.readNBytes(firstLen).length);

                        byte[] ver = concat(ttlvTestItem(0x42006A, 2, intVal(2)), ttlvTestItem(0x42006B, 2, intVal(1)));
                        byte[] hdr = concat(
                                ttlvTestItem(0x420069, 1, ver),
                                ttlvTestItem(0x420092, 9, new byte[8]),
                                ttlvTestItem(0x42000D, 2, intVal(1)));
                        byte[] roleOk = ttlvTestItem(0x42007B, 1, concat(
                                ttlvTestItem(0x42007A, 1, hdr),
                                ttlvTestItem(0x42000F, 1, concat(
                                        ttlvTestItem(0x42005C, 5, intVal(0x32)),
                                        ttlvTestItem(0x42007F, 5, intVal(0)),
                                        ttlvTestItem(0x42007C, 1, ttlvTestItem(0x420151, 5, intVal(1)))))));
                        output.write(roleOk);
                        output.write(ttlvTestItem(0x420078, 1, concat(
                                buildS2cRequestHeaderBytes(1), buildS2cBatchItem3Bytes())));
                        output.flush();

                        byte[] ackHead = input.readNBytes(8);
                        assertEquals(8, ackHead.length);
                        int ackLen = ByteBuffer.wrap(ackHead, 4, 4).getInt();
                        assertEquals(ackLen, input.readNBytes(ackLen).length);

                        byte[] auth = ttlvTestItem(0x42000C, 1, ttlvTestItem(0x420023, 1, concat(
                                ttlvTestItem(0x420024, 5, intVal(5)),
                                ttlvTestItem(0x420025, 1, concat(
                                        ttlvTestItem(0x420099, 7, "test-peer".getBytes(StandardCharsets.UTF_8)),
                                        ttlvTestItem(0x420092, 0x0B, ByteBuffer.allocate(8).putLong(reqTimestamp).array()),
                                        ttlvTestItem(0x420157, 8, credHash))))));
                        byte[] reqHdr = ttlvTestItem(0x420077, 1, concat(
                                ttlvTestItem(0x420069, 1, ver),
                                auth,
                                ttlvTestItem(0x42000D, 2, intVal(1))));
                        byte[] retItem = ttlvTestItem(0x42000F, 1, concat(
                                ttlvTestItem(0x42005C, 5, intVal(0x32)),
                                ttlvTestItem(0x420079, 1, ttlvTestItem(0x420151, 5, intVal(1)))));
                        output.write(ttlvTestItem(0x420078, 1, concat(reqHdr, retItem)));
                        output.flush();

                        byte[] confHead = input.readNBytes(8);
                        assertEquals(8, confHead.length);
                        int confLen = ByteBuffer.wrap(confHead, 4, 4).getInt();
                        byte[] confFrame = concat(confHead, input.readNBytes(confLen));
                        String confHex = java.util.HexFormat.of().formatHex(confFrame);
                        if (accept) {
                            assertTrue(confHex.contains(java.util.HexFormat.of().formatHex(
                                    ttlvTestItem(0x42007F, 5, intVal(0)))));
                            assertTrue(confHex.contains("4201550800000020"));
                            byte[] pingHead = input.readNBytes(8);
                            int pingLen = ByteBuffer.wrap(pingHead, 4, 4).getInt();
                            assertEquals(pingLen, input.readNBytes(pingLen).length);
                            byte[] pingItem = ttlvTestItem(0x42000F, 1, concat(
                                    ttlvTestItem(0x42005C, 5, intVal(0x3B)),
                                    ttlvTestItem(0x42007F, 5, intVal(0)),
                                    ttlvTestItem(0x42007C, 1, new byte[0])));
                            output.write(ttlvTestItem(0x42007B, 1, concat(ttlvTestItem(0x42007A, 1, hdr), pingItem)));
                            output.flush();
                        } else {
                            assertTrue(confHex.contains(java.util.HexFormat.of().formatHex(
                                    ttlvTestItem(0x42007F, 5, intVal(1)))));
                            assertTrue(confHex.contains(java.util.HexFormat.of().formatHex(
                                    ttlvTestItem(0x42007E, 5, intVal(3)))));
                            assertFalse(confHex.contains("42015508"));
                        }
                    }
                    return null;
                });

                try (RoleReversedSession session = client.reverseEndpointRole(limits, RequestOptions.defaults());
                        IncomingServerBatch batch = session.recvBatch(limits, Duration.ofSeconds(10));
                        ServerRequestDispatcher dispatcher = ServerRequestDispatcher.create()) {
                    session.setHashedPassword("test-peer", 6L, s1, s2, true);
                    ServerRequestHandler handler = (ServerRequestHandler) java.lang.reflect.Proxy.newProxyInstance(
                            getClass().getClassLoader(), new Class<?>[] {ServerRequestHandler.class},
                            (proxy, method, args) -> {
                                @SuppressWarnings("unchecked")
                                List<ProtocolVersion> out = (List<ProtocolVersion>) args[2];
                                out.add(new ProtocolVersion(2, 1));
                                return S2cOperationResult.success();
                            });
                    try (var resp = dispatcher.dispatch(batch, handler)) {
                        session.sendResponse(resp, Duration.ofSeconds(10));
                    }
                    if (accept) {
                        try (Client resumed = session.resumeClient(limits, Duration.ofSeconds(10));
                                ClientBatch req = ClientBatch.create()) {
                            req.add(ClientBatchItem.ping());
                            try (ClientBatchResponse res = resumed.execute(req, limits);
                                    ClientBatchItemResult item = res.itemAt(0)) {
                                assertEquals(0, item.resultStatus());
                            }
                        }
                    } else {
                        assertThrows(Exception.class,
                                () -> session.resumeClient(limits, Duration.ofSeconds(10)));
                    }
                }
                peer.get(10, TimeUnit.SECONDS);
            } finally {
                executor.shutdownNow();
            }
        }
    }

    @Test
    void fluentPollOriginalOperationValidatesExternalCorrelation() throws Exception {
        byte[] serverCert = testFixture("server-cert.pem");
        byte[] clientCert = testFixture("client-cert.pem");
        SSLContext context = clientMtlsContext(serverCert, testFixture("server-key.pem"), clientCert);
        CodecLimits limits = CodecLimits.defaults();
        for (boolean accept : new boolean[] {false, true}) {
            ExecutorService executor = Executors.newSingleThreadExecutor();
            try (SSLServerSocket server = (SSLServerSocket) context.getServerSocketFactory().createServerSocket(
                        0, 1, java.net.InetAddress.getLoopbackAddress());
                    ClientExtensionRegistry registry = ClientExtensionRegistry.create(
                            List.of(), ExtensionRegistryLimits.defaults());
                    ClientConfiguration config = ClientConfiguration.create(registry);
                    TransportConfiguration transport = TransportConfiguration.builder()
                            .rawTls(server.getInetAddress().getHostAddress(), server.getLocalPort())
                            .tlsServerName("localhost")
                            .clientIdentityPem(new byte[][] {clientCert}, testFixture("client-key.pem"))
                            .trustCertificatesPem(new byte[][] {serverCert}).build();
                    var client = org.kmipkit.client.KmipClient.create(config, transport)) {
                server.setNeedClientAuth(true);
                server.setSoTimeout(10_000);
                Future<Void> peer = executor.submit(() -> {
                    try (SSLSocket socket = (SSLSocket) server.accept()) {
                        socket.setSoTimeout(10_000);
                        InputStream input = socket.getInputStream();
                        OutputStream output = socket.getOutputStream();
                        byte[] prefix = input.readNBytes(8);
                        assertEquals(8, prefix.length);
                        int len = ByteBuffer.wrap(prefix, 4, 4).getInt();
                        assertEquals(len, input.readNBytes(len).length);
                        byte[] ver = ttlvTestItem(0x420069, 1, concat(
                                ttlvTestItem(0x42006A, 2, intVal(2)),
                                ttlvTestItem(0x42006B, 2, intVal(1))));
                        byte[] hdr = ttlvTestItem(0x42007A, 1, concat(
                                ver, ttlvTestItem(0x420092, 9, new byte[8]),
                                ttlvTestItem(0x42000D, 2, intVal(1))));
                        byte[] payloadBody = accept
                                ? ttlvTestItem(0x420094, 7, "revoked-obj".getBytes(StandardCharsets.UTF_8))
                                : new byte[0];
                        byte[] item = ttlvTestItem(0x42000F, 1, concat(
                                ttlvTestItem(0x42005C, 5, intVal(0x1A)),
                                ttlvTestItem(0x42007F, 5, intVal(0)),
                                ttlvTestItem(0x42007C, 1, payloadBody)));
                        output.write(ttlvTestItem(0x42007B, 1, concat(hdr, item)));
                        output.flush();
                    }
                    return null;
                });

                try (var poll = client.request().poll("external-java-corr".getBytes(StandardCharsets.UTF_8))
                        .originalOperation(0x12)) {
                    if (accept) {
                        try (ClientBatchResponse res = poll.execute(limits);
                                ClientBatchItemResult item = res.itemAt(0)) {
                            assertEquals(0, item.resultStatus());
                        }
                    } else {
                        assertThrows(Exception.class, () -> poll.execute(limits));
                    }
                }
                peer.get(10, TimeUnit.SECONDS);
            } finally {
                executor.shutdownNow();
            }
        }
    }

    @Test
    void kmip30GroupBuildersRejectLegacyObjectGroupByDefault() throws Exception {
        CodecLimits limits = CodecLimits.defaults();
        try (ClientExtensionRegistry registry = ClientExtensionRegistry.create(
                        List.of(), ExtensionRegistryLimits.defaults());
                ClientConfiguration base = ClientConfiguration.create(registry);
                ClientConfiguration config = base.withProtocolVersion(
                        new org.kmipkit.extensions.ProtocolVersion(3, 0));
                TransportConfiguration transport = TransportConfiguration.builder()
                        .rawTls("127.0.0.1", 5696)
                        .tlsServerName("localhost")
                        .clientIdentityPem(new byte[][] {testFixture("client-cert.pem")},
                                testFixture("client-key.pem"))
                        .trustCertificatesPem(new byte[][] {testFixture("server-cert.pem")})
                        .build();
                var client = org.kmipkit.client.KmipClient.create(config, transport)) {
            var request = client.request();
            var groupLinks = List.of(
                    UniqueIdentifier.reference("ref-group"),
                    UniqueIdentifier.nameReference("name-group"));

            try (var badConstraints = request.setConstraints()
                    .addConstraint(new long[] {2}, List.of("legacy-group"), null)) {
                assertThrows(InvalidInputException.class, badConstraints::validate);
                assertThrows(InvalidInputException.class, badConstraints::build);
                badConstraints.allowLegacyObjectGroups(true);
                try (var item = badConstraints.build()) {
                    assertEquals(0x37L, item.operation());
                }
            }
            try (var okConstraints = request.setConstraints()
                    .addGroupLinkConstraint(new long[] {2}, groupLinks, null);
                    var item = okConstraints.build()) {
                assertEquals(0x37L, item.operation());
            }

            try (var badLogin = request.delegatedLogin()
                    .addRight(new long[] {0x0A}, List.of(), List.of("legacy-group"), null)) {
                assertThrows(InvalidInputException.class, badLogin::validate);
                badLogin.allowLegacyObjectGroups(true);
                try (var item = badLogin.build()) {
                    assertEquals(0x2FL, item.operation());
                }
            }
            try (var okLogin = request.delegatedLogin()
                    .addGroupLinkRight(new long[] {0x0A}, List.of(), groupLinks, null);
                    var item = okLogin.build()) {
                assertEquals(0x2FL, item.operation());
            }

            try (TtlvItem otItem = TtlvItem.create(RawTag.fromRaw(0x0042_0057).checked(),
                            TtlvValue.Enumeration(2L), limits);
                    TtlvItem attrsItem = TtlvItem.create(RawTag.fromRaw(0x0042_0125).checked(),
                            TtlvValue.structure(TtlvStructure.create(), limits), limits);
                    TtlvItem ogItem = TtlvItem.create(RawTag.fromRaw(0x0042_0056).checked(),
                            TtlvValue.TextString("legacy-group".getBytes(StandardCharsets.UTF_8), limits), limits);
                    TtlvStructure groupsStruct = TtlvStructure.withItem(TtlvStructure.create(), ogItem, limits);
                    TtlvItem groupsItem = TtlvItem.create(RawTag.fromRaw(0x0042_0166).checked(),
                            TtlvValue.structure(groupsStruct, limits), limits);
                    TtlvStructure odWithType = TtlvStructure.withItem(TtlvStructure.create(), otItem, limits);
                    TtlvStructure odWithAttrs = TtlvStructure.withItem(odWithType, attrsItem, limits);
                    TtlvStructure odStruct = TtlvStructure.withItem(odWithAttrs, groupsItem, limits);
                    TtlvItem odItem = TtlvItem.create(RawTag.fromRaw(0x0042_0153).checked(),
                            TtlvValue.structure(odStruct, limits), limits);
                    TtlvStructure diLegacy = TtlvStructure.withItem(TtlvStructure.create(), odItem, limits);
                    var defaults = request.setDefaults().defaultsInformation(diLegacy)) {
                assertThrows(InvalidInputException.class, defaults::validate);
                defaults.allowLegacyObjectGroups(true);
                try (var item = defaults.build()) {
                    assertEquals(0x36L, item.operation());
                }
            }

            try (var pkcsItem = ClientBatchItem.pkcs11(
                    1, "PKCS#11", null, new byte[] {0x01})) {
                assertEquals(0x33L, pkcsItem.operation());
            }
        }
    }

    @Test
    void fluentPkcs11DirectBytesFullFlowAcrossKmipVersions() throws Exception {
        byte[] serverCert = testFixture("server-cert.pem");
        byte[] clientCert = testFixture("client-cert.pem");
        SSLContext context = clientMtlsContext(serverCert, testFixture("server-key.pem"), clientCert);
        CodecLimits limits = CodecLimits.defaults();
        int[][] versions = new int[][] {{2, 0}, {2, 1}, {3, 0}};
        for (int[] ver : versions) {
            ExecutorService executor = Executors.newSingleThreadExecutor();
            try (SSLServerSocket server = (SSLServerSocket) context.getServerSocketFactory().createServerSocket(
                        0, 1, java.net.InetAddress.getLoopbackAddress());
                    ClientExtensionRegistry registry = ClientExtensionRegistry.create(
                            List.of(), ExtensionRegistryLimits.defaults());
                    ClientConfiguration base = ClientConfiguration.create(registry);
                    ClientConfiguration config = base.withProtocolVersion(
                            new org.kmipkit.extensions.ProtocolVersion(ver[0], ver[1]));
                    TransportConfiguration transport = TransportConfiguration.builder()
                            .rawTls(server.getInetAddress().getHostAddress(), server.getLocalPort())
                            .tlsServerName("localhost")
                            .clientIdentityPem(new byte[][] {clientCert}, testFixture("client-key.pem"))
                            .trustCertificatesPem(new byte[][] {serverCert}).build();
                    var client = org.kmipkit.client.KmipClient.create(config, transport)) {
                server.setNeedClientAuth(true);
                server.setSoTimeout(10_000);
                Future<Void> peer = executor.submit(() -> {
                    for (int step = 0; step < 3; step++) {
                        try (SSLSocket socket = (SSLSocket) server.accept()) {
                            socket.setSoTimeout(10_000);
                            InputStream input = socket.getInputStream();
                            OutputStream output = socket.getOutputStream();
                            byte[] prefix = input.readNBytes(8);
                            assertEquals(8, prefix.length);
                            int len = ByteBuffer.wrap(prefix, 4, 4).getInt();
                            byte[] body = input.readNBytes(len);
                            assertEquals(len, body.length);
                            byte[] reqBytes = concat(prefix, body);
                            if (step == 0) {
                                // Verify 0x42015B (PKCS#11 Input Parameters) is encoded as ByteString (0x08), len 1, [0x01]
                                byte[] expectedField = ttlvTestItem(0x42015B, 8, new byte[] {0x01});
                                boolean found = false;
                                for (int i = 0; i <= reqBytes.length - expectedField.length; i++) {
                                    if (Arrays.equals(reqBytes, i, i + expectedField.length, expectedField, 0, expectedField.length)) {
                                        found = true;
                                        break;
                                    }
                                }
                                assertTrue(found, "0x42015B must be encoded as ByteString (0x08)");
                            }
                            byte[] verItem = ttlvTestItem(0x420069, 1, concat(
                                    ttlvTestItem(0x42006A, 2, intVal(ver[0])),
                                    ttlvTestItem(0x42006B, 2, intVal(ver[1]))));
                            byte[] hdr = ver[0] >= 3
                                    ? ttlvTestItem(0x42007A, 1, concat(
                                            verItem, ttlvTestItem(0x420092, 9, new byte[8])))
                                    : ttlvTestItem(0x42007A, 1, concat(
                                            verItem, ttlvTestItem(0x420092, 9, new byte[8]),
                                            ttlvTestItem(0x42000D, 2, intVal(1))));
                            byte[] ifaceItem = ttlvTestItem(0x420159, 7, "PKCS 11".getBytes(StandardCharsets.UTF_8));
                            long fnCode = step == 0 ? 1L : (step == 1 ? 3L : 2L);
                            byte[] fnItem = ttlvTestItem(0x42015A, 5, intVal((int) fnCode));
                            byte[] rcItem = ttlvTestItem(0x42015D, 5, intVal(0));
                            byte[] payloadBody = step == 1
                                    ? concat(ifaceItem, fnItem, ttlvTestItem(0x42015C, 8, new byte[] {0x0A, 0x0B}), rcItem)
                                    : concat(ifaceItem, fnItem, rcItem);
                            byte[] item = ttlvTestItem(0x42000F, 1, concat(
                                    ttlvTestItem(0x42005C, 5, intVal(0x33)),
                                    ttlvTestItem(0x42007F, 5, intVal(0)),
                                    ttlvTestItem(0x42007C, 1, payloadBody)));
                            output.write(ttlvTestItem(0x42007B, 1, concat(hdr, item)));
                            output.flush();
                        }
                    }
                    return null;
                });

                try (var init = client.request().pkcs11Code(0x00000001L)
                        .interfaceName("PKCS 11")
                        .inputParameterBytes(new byte[] {0x01});
                        ClientBatchResponse initRes = init.execute(limits);
                        ClientBatchItemResult initItem = initRes.itemAt(0)) {
                    assertEquals(0, initItem.resultStatus());
                }
                try (var info = client.request().pkcs11Code(0x00000003L)
                        .interfaceName("PKCS 11");
                        ClientBatchResponse infoRes = info.execute(limits);
                        ClientBatchItemResult infoItem = infoRes.itemAt(0)) {
                    assertEquals(0, infoItem.resultStatus());
                    assertArrayEquals(new byte[] {0x0A, 0x0B},
                            infoItem.pkcs11Response().orElseThrow().outputParametersBytes().orElseThrow());
                }
                try (var fin = client.request().pkcs11Code(0x00000002L)
                        .interfaceName("PKCS 11");
                        ClientBatchResponse finRes = fin.execute(limits);
                        ClientBatchItemResult finItem = finRes.itemAt(0)) {
                    assertEquals(0, finItem.resultStatus());
                }
                peer.get(10, TimeUnit.SECONDS);
            } finally {
                executor.shutdownNow();
            }
        }
    }

    @Test
    void s2cInitiatorAllOperationsAndLongUidsOverTls() throws Exception {
        byte[] clientCert = testFixture("client-cert.pem");
        byte[] serverCert = testFixture("server-cert.pem");
        byte[] serverKey = testFixture("server-key.pem");
        byte[] clientKey = testFixture("client-key.pem");
        CodecLimits limits = CodecLimits.defaults();
        ExecutorService executor = Executors.newSingleThreadExecutor();
        String longUid = "s2c-uid-" + "x".repeat(300);
        ListenerTransportConfiguration listenerCfg = ListenerTransportConfiguration.builder()
                .bind("127.0.0.1", 0)
                .serverIdentityPem(new byte[][] {serverCert}, serverKey)
                .trustCertificatesPem(new byte[][] {clientCert})
                .readTimeout(Duration.ofSeconds(10))
                .writeTimeout(Duration.ofSeconds(10))
                .build();
        SSLContext clientCtx = clientMtlsContext(clientCert, clientKey, serverCert);
        try (listenerCfg;
             ClientListener listener = ClientListener.bindRawTls(listenerCfg)) {
            int port = listener.port();
            Future<?> peer = executor.submit(() -> {
                try (SSLSocket socket = (SSLSocket) clientCtx.getSocketFactory().createSocket("127.0.0.1", port)) {
                    socket.setSoTimeout(10_000);
                    socket.startHandshake();
                    InputStream input = socket.getInputStream();
                    OutputStream output = socket.getOutputStream();

                    ByteArrayOutputStream v30 = new ByteArrayOutputStream();
                    v30.writeBytes(ttlvTestItem(0x42006A, 2, intVal(3)));
                    v30.writeBytes(ttlvTestItem(0x42006B, 2, intVal(0)));
                    ByteArrayOutputStream respHdr30 = new ByteArrayOutputStream();
                    respHdr30.writeBytes(ttlvTestItem(0x420069, 1, v30.toByteArray()));
                    respHdr30.writeBytes(ttlvTestItem(0x420092, 9, new byte[8]));

                    int[] ops = {0x1E, 0x1B, 0x1C, 0x18, 0x32};
                    for (int op : ops) {
                        byte[] fh = input.readNBytes(8);
                        assertEquals(8, fh.length);
                        int flen = ByteBuffer.wrap(fh, 4, 4).getInt();
                        byte[] fbody = input.readNBytes(flen);
                        assertEquals(flen, fbody.length);
                        assertTrue(java.util.HexFormat.of().formatHex(fbody).contains(
                                java.util.HexFormat.of().formatHex(ttlvTestItem(0x42005C, 5, intVal(op)))));
                        if (op == 0x1B || op == 0x1C) {
                            assertTrue(java.util.HexFormat.of().formatHex(fbody).contains(
                                    java.util.HexFormat.of().formatHex(longUid.getBytes(StandardCharsets.UTF_8))));
                        }
                        byte[] payload;
                        if (op == 0x1E) {
                            payload = ttlvTestItem(0x42007C, 1, ttlvTestItem(0x420069, 1, v30.toByteArray()));
                        } else if (op == 0x18) {
                            payload = ttlvTestItem(0x42007C, 1, ttlvTestItem(0x42005C, 5, intVal(0x01)));
                        } else if (op == 0x32) {
                            payload = ttlvTestItem(0x42007C, 1, ttlvTestItem(0x420151, 5, intVal(1)));
                        } else {
                            payload = new byte[0];
                        }
                        byte[] rItem = ttlvTestItem(0x42000F, 1, concat(
                                ttlvTestItem(0x42005C, 5, intVal(op)),
                                ttlvTestItem(0x42007F, 5, intVal(0)),
                                payload));
                        output.write(ttlvTestItem(0x42007B, 1, concat(
                                ttlvTestItem(0x42007A, 1, respHdr30.toByteArray()), rItem)));
                        output.flush();
                    }
                }
                return null;
            });

            try (ClientExtensionRegistry s2cRegistry = ClientExtensionRegistry.create(
                    List.of(), ExtensionRegistryLimits.defaults());
                 ClientListenerConnection conn = listener.accept(Duration.ofSeconds(10));
                 RoleReversedSession session = conn.intoRoleReversed()) {
                session.setExtensionRegistry(s2cRegistry);
                var v30Ext = org.kmipkit.extensions.ProtocolVersion.V3_0;
                var v21Ext = org.kmipkit.extensions.ProtocolVersion.V2_1;
                try (ClientBatchItemResult dv = session.sendDiscoverVersions(
                        v30Ext, List.of(v30Ext, v21Ext),
                        limits, Duration.ofSeconds(10))) {
                    assertEquals(0, dv.resultStatus());
                    assertEquals(List.of(v30Ext), dv.supportedVersions().orElseThrow());
                }
                try (ClientBatchItemResult notify = session.sendNotify(
                        v30Ext,
                        UniqueIdentifier.identifier(longUid),
                        null,
                        List.of(AttributeReference.tag(0x420028L)),
                        limits,
                        Duration.ofSeconds(10))) {
                    assertEquals(0, notify.resultStatus());
                }
                byte[] symKeyBytes = ttlvTestItem(0x42008F, 1, ttlvTestItem(0x420040, 1, concat(
                        ttlvTestItem(0x420042, 5, intVal(1)),
                        ttlvTestItem(0x420045, 1, ttlvTestItem(0x420043, 8, new byte[16])),
                        ttlvTestItem(0x420028, 5, intVal(3)),
                        ttlvTestItem(0x42002A, 2, intVal(128)))));
                try (TtlvItem symKeyItem = TtlvCodec.decode(symKeyBytes);
                     ClientBatchItemResult put = session.sendPut(
                             v30Ext,
                             1L,
                             UniqueIdentifier.identifier(longUid),
                             null,
                             symKeyItem,
                             null,
                             limits,
                             Duration.ofSeconds(10))) {
                    assertEquals(0, put.resultStatus());
                }
                try (ClientBatchItemResult query = session.sendQuery(
                        v30Ext, List.of(1L), limits, Duration.ofSeconds(10))) {
                    assertEquals(0, query.resultStatus());
                    assertTrue(query.queryResponse().isPresent());
                }
                try (ClientBatchItemResult ser = session.sendSetEndpointRole(
                        v30Ext, 1L, limits, Duration.ofSeconds(10))) {
                    assertEquals(0, ser.resultStatus());
                    assertEquals(1L, ser.setEndpointRoleResponse().orElseThrow().endpointRole());
                }
            }
            peer.get(10, TimeUnit.SECONDS);
        } finally {
            executor.shutdownNow();
        }
    }
}
