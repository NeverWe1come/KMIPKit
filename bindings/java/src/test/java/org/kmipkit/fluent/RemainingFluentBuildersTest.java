package org.kmipkit.fluent;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.kmipkit.client.KmipClient;
import org.kmipkit.InvalidInputException;
import org.kmipkit.extensions.AttributeReference;
import org.kmipkit.extensions.AttributeSet;
import org.kmipkit.extensions.ClientConfiguration;
import org.kmipkit.extensions.ClientExtensionRegistry;
import org.kmipkit.extensions.ClientBatch;
import org.kmipkit.extensions.ClientBatchItem;
import org.kmipkit.extensions.ExtensionRegistryLimits;
import org.kmipkit.extensions.ProtectionStorageMasks;
import org.kmipkit.extensions.ProtocolVersion;
import org.kmipkit.extensions.RevocationReason;
import org.kmipkit.extensions.SplitKeyReference;
import org.kmipkit.extensions.TransportConfiguration;
import org.kmipkit.extensions.UniqueIdentifier;
import org.kmipkit.protocol.KmipValues;
import org.kmipkit.protocol.VersionGate;
import org.kmipkit.ttlv.CodecLimits;
import org.kmipkit.ttlv.RawTag;
import org.kmipkit.ttlv.Tag;
import org.kmipkit.ttlv.TtlvItem;
import org.kmipkit.ttlv.TtlvStructure;
import org.kmipkit.ttlv.TtlvValue;

class RemainingFluentBuildersTest {
    private static final UniqueIdentifier ID = UniqueIdentifier.textString("parity-key");

    @Test
    void fluentRequestFactoryCreatesAllOperationBuilders() throws Exception {
        try (ClientExtensionRegistry registry = ClientExtensionRegistry.create(
                     List.of(), ExtensionRegistryLimits.defaults());
             ClientConfiguration configuration = ClientConfiguration.create(registry);
             TransportConfiguration transport = TransportConfiguration.builder()
                     .rawTls("127.0.0.1", 5696)
                     .clientIdentityPem(new byte[][]{testFixture("client-cert.pem")},
                             testFixture("client-key.pem"))
                     .trustCertificatesPem(new byte[][]{testFixture("server-cert.pem")})
                     .build();
             KmipClient client = KmipClient.create(configuration, transport);
             TtlvStructure empty = TtlvStructure.create();
             AttributeSet attributes = AttributeSet.tryNew(empty);
             RevocationReason reason = RevocationReason.create(1, "audit");
             CreateCredentialObject credential = CreateCredentialObject.device(
                     "serial", "identifier", "network", "machine", "media")) {
            FluentRequest request = client.request();
            List<Object> builders = List.of(
                    request.ping(), request.create(), request.createSplitKey(), request.register(),
                    request.activate(), request.archive(), request.recover(), request.rekey(),
                    request.rekeyKeyPair(), request.recertify(), request.createSymmetricKey(),
                    request.createKeyPair(), request.addAttribute(), request.setAttribute(),
                    request.deleteAttribute(), request.locate(attributes), request.revoke(1),
                    request.revoke(1, "audit"), request.revoke(ID, reason),
                    request.revokeWithoutReason(), request.revokeWithoutReason(ID), request.get(ID),
                    request.get(), request.destroy(ID), request.destroy(), request.activate(ID),
                    request.archive(ID), request.recover(ID),
                    request.createCredential(attributes, credential), request.createGroup(attributes),
                    request.createUser(attributes), request.deactivate(ID), request.decapsulate(ID, new byte[]{1}),
                    request.encapsulate(ID), request.obliterate(ID),
                    request.getAttributes(ID, List.of(AttributeReference.tag(0x0042_009C))),
                    request.getAttributeList(), request.getAttributeList(ID), request.encrypt(),
                    request.decrypt(), request.sign(), request.signatureVerify(), request.mac(),
                    request.macVerify(), request.hash(), request.adjustAttribute(), request.cancel(new byte[]{1}),
                    request.certify(), request.check(), request.delegatedLogin(),
                    request.delegatedLogin(empty), request.deriveKey(), request.discoverVersions(),
                    request.export(), request.getConstraints(), request.getUsageAllocation(),
                    request.importObject(ID, 2, empty, empty), request.importObject(ID, 2, attributes, empty),
                    request.interop(1, new byte[]{1}),
                    request.joinSplitKey(2, List.of(new SplitKeyReference(ID, 1))),
                    request.log(new byte[]{1}), request.log("message"), request.login(),
                    request.logout(empty), request.modifyAttribute(), request.obtainLease(),
                    request.pkcs11Code(1), request.pkcs11Vendor(1), request.pkcs11(empty),
                    request.poll(new byte[]{1}), request.process(new byte[]{1}), request.query(),
                    request.queryAsyncRequests(), request.reprovision(), request.rngRetrieve(8),
                    request.rngSeed(new byte[]{1}), request.setConstraints(), request.setConstraints(empty),
                    request.setDefaults(), request.setEndpointRole(1), request.validate());
            assertTrue(builders.size() >= 70);
            for (Object builder : builders) {
                if (builder instanceof AutoCloseable closeable) {
                    closeable.close();
                }
            }
        }
    }

    @Test
    void protectionStorageMasksAndProtocolVersionWork() {
        ProtectionStorageMasks masks = ProtectionStorageMasks.of(1, 2);
        assertEquals(List.of(1, 2), masks.masks());
        try (TtlvStructure encoded = masks.toTtlv()) {
            assertEquals(2, encoded.view().itemCount());
            assertEquals(masks.masks(), ProtectionStorageMasks.fromTtlv(encoded).masks());
        }
        CodecLimits limits = CodecLimits.defaults();
        try (Tag vendorTag = RawTag.fromRaw(0x0054_0001).checked();
                TtlvValue vendorValue = TtlvValue.TextString(
                        "vendor".getBytes(StandardCharsets.UTF_8), limits);
                TtlvItem vendorItem = TtlvItem.create(vendorTag, vendorValue, limits);
                TtlvStructure vendorFields = TtlvStructure.withItem(
                        TtlvStructure.create(), vendorItem, limits)) {
            assertTrue(ProtectionStorageMasks.fromTtlv(vendorFields).masks().isEmpty());
        }
        try (ClientBatch batch = ClientBatch.create()) {
            batch.protocolVersion(new VersionGate.ProtocolVersion(3, 0));
        }
        assertEquals(0x3CL, KmipValues.Operation.CREATE_GROUP);
        assertEquals(0x42L, KmipValues.Operation.DECAPSULATE);
    }

    @Test
    void createKeyPairAndRekeyAndRecertifyAcceptTypedAttributesAndPsm() {
        ProtectionStorageMasks masks = ProtectionStorageMasks.of(1);
        try (TtlvStructure empty = TtlvStructure.create();
             AttributeSet attrs = AttributeSet.tryNew(empty);
             CreateKeyPairBuilder ckp = new CreateKeyPairBuilder(null)
                     .algorithm(3)
                     .length(2048)
                     .commonProtectionStorageMasks(masks)
                     .privateProtectionStorageMasks(masks)
                     .publicProtectionStorageMasks(masks);
             RekeyBuilder rekey = new RekeyBuilder(null)
                     .uniqueIdentifier(ID)
                     .attributeSet(attrs)
                     .protectionStorageMasks(masks);
             RecertifyBuilder recertify = new RecertifyBuilder(null)
                     .uniqueIdentifier(ID)
                     .attributeSet(attrs)
                     .protectionStorageMasks(masks)) {
            ckp.validate();
            rekey.validate();
            recertify.validate();
        }
    }

    @Test
    void allRemainingThirtyFluentBuildersValidateAndBuild() {
        byte[] utf8 = "msg".getBytes(StandardCharsets.UTF_8);
        CodecLimits limits = CodecLimits.defaults();
        ProtectionStorageMasks masks = ProtectionStorageMasks.of(1, 2);
        try (TtlvStructure emptyStruct = TtlvStructure.create();
             TtlvStructure certificate = validCertificate();
             TtlvStructure usageLimits = validUsageLimits();
             TtlvStructure wrappingSpecification = validKeyWrappingSpecification();
             AttributeSet emptyAttrs = AttributeSet.tryNew(emptyStruct);
             Tag descTag = RawTag.fromRaw(0x004200E8).checked();
             Tag ticketTypeTag = RawTag.fromRaw(0x0042014A).checked();
             Tag ticketValTag = RawTag.fromRaw(0x0042014B).checked();
             TtlvValue textVal = TtlvValue.TextString(utf8, limits);
             TtlvValue ticketTypeVal = TtlvValue.Enumeration(1L);
             TtlvValue ticketBytesVal = TtlvValue.ByteString(new byte[]{1, 2}, limits);
             TtlvItem descItem = TtlvItem.create(descTag, textVal, limits);
             TtlvStructure unexpectedMasks = TtlvStructure.withItem(
                     TtlvStructure.create(), descItem.copy(), limits);
             TtlvItem ttItem = TtlvItem.create(ticketTypeTag, ticketTypeVal, limits);
             TtlvItem tvItem = TtlvItem.create(ticketValTag, ticketBytesVal, limits);
             TtlvStructure ticketStruct = TtlvStructure.withItem(
                     TtlvStructure.withItem(TtlvStructure.create(), ttItem, limits),
                     tvItem,
                     limits);
             Tag derivDataTag = RawTag.fromRaw(0x00420030).checked();
             TtlvValue derivDataVal = TtlvValue.ByteString(new byte[]{1, 2, 3, 4}, limits);
             TtlvItem derivDataItem = TtlvItem.create(derivDataTag, derivDataVal, limits);
             TtlvStructure derivParams = TtlvStructure.withItem(TtlvStructure.create(), derivDataItem, limits);
             Tag lenTag = RawTag.fromRaw(0x0042002A).checked();
             TtlvValue lenVal = TtlvValue.Integer(128);
             TtlvItem lenItem = TtlvItem.create(lenTag, lenVal, limits);
             TtlvStructure dkAttrStruct = TtlvStructure.withItem(TtlvStructure.create(), lenItem, limits);
             AttributeSet dkAttrs = AttributeSet.tryNew(dkAttrStruct);
             SplitKeyReference splitRef = new SplitKeyReference(ID, 1L);
             CancelBuilder cancel = new CancelBuilder(null, new byte[]{1, 2});
             CertifyBuilder certify = new CertifyBuilder(null)
                     .uniqueIdentifier(ID)
                     .certificateRequestType(1)
                     .certificateRequestValue(utf8)
                     .attributes(emptyStruct)
                     .protectionStorageMasks(masks);
             CheckBuilder check = new CheckBuilder(null).uniqueIdentifier(ID)
                     .usageLimitsCount(1).cryptographicUsageMask(1).leaseTime(60);
             DelegatedLoginBuilder delLogin = new DelegatedLoginBuilder(null, emptyStruct)
                     .addRight(new long[]{1}, List.of(UniqueIdentifier.reference("parity-key")), List.of("group"),
                             new DelegatedLoginBuilder.RightUsageLimits(10, 2, 1))
                     .allowLegacyObjectGroups(true)
                     .leaseTimeInterval(60).requestCount(2).usageLimits(usageLimits);
             DeriveKeyBuilder deriveKey = new DeriveKeyBuilder(null)
                     .objectType(7).uniqueIdentifier(ID).derivationMethod(3)
                     .derivationParameters(derivParams).attributeSet(dkAttrs);
             DiscoverVersionsBuilder disc = new DiscoverVersionsBuilder(null)
                     .protocolVersions(List.of(new ProtocolVersion(2, 1)));
             ExportBuilder export = new ExportBuilder(null).uniqueIdentifier(ID)
                     .keyFormatType(1).keyWrapType(1).keyCompressionType(1)
                     .keyWrappingSpecification(wrappingSpecification);
             GetConstraintsBuilder getCons = new GetConstraintsBuilder(null);
             GetUsageAllocationBuilder getUsage = new GetUsageAllocationBuilder(null)
                     .uniqueIdentifier(ID).usageLimitsCount(5);
             Tag kftTag = RawTag.fromRaw(0x00420042).checked();
             Tag kvTag = RawTag.fromRaw(0x00420045).checked();
             Tag kbTag = RawTag.fromRaw(0x00420040).checked();
             Tag objTag = RawTag.fromRaw(0x0042008F).checked();
             TtlvItem kftItem = TtlvItem.create(kftTag, TtlvValue.Enumeration(1L), limits);
             TtlvItem kvItem = TtlvItem.create(kvTag, TtlvValue.ByteString(new byte[]{1, 2, 3, 4}, limits), limits);
             TtlvStructure kbStruct = TtlvStructure.withItem(
                     TtlvStructure.withItem(TtlvStructure.create(), kftItem, limits), kvItem, limits);
             TtlvItem kbItem = TtlvItem.create(kbTag, TtlvValue.structure(kbStruct, limits), limits);
             TtlvStructure keyInnerStruct = TtlvStructure.withItem(TtlvStructure.create(), kbItem, limits);
             TtlvItem objItem = TtlvItem.create(objTag, TtlvValue.structure(keyInnerStruct, limits), limits);
             TtlvStructure anyObjectStruct = TtlvStructure.withItem(TtlvStructure.create(), objItem, limits);
             ImportBuilder imp = new ImportBuilder(null, ID, 2, emptyAttrs, anyObjectStruct)
                     .replaceExisting(true).keyWrapType(1);
             InteropBuilder interop = new InteropBuilder(null, 1, utf8);
             JoinSplitKeyBuilder join = new JoinSplitKeyBuilder(null, 2, List.of(splitRef))
                     .secretDataType(1).attributeSet(emptyAttrs).protectionStorageMasks(masks);
             LogBuilder log = new LogBuilder(null, utf8);
             LoginBuilder login = new LoginBuilder(null).leaseTimeInterval(60)
                     .requestCount(2).usageLimits(usageLimits);
             LogoutBuilder logout = new LogoutBuilder(null, ticketStruct);
             ModifyAttributeBuilder modAttr = new ModifyAttributeBuilder(null)
                     .uniqueIdentifier(ID).newAttribute(descItem.copy());
             ObtainLeaseBuilder lease = new ObtainLeaseBuilder(null).uniqueIdentifier(ID);
             Tag pkcsTag = RawTag.fromRaw(0x0042015A).checked();
             TtlvItem pkcsItem = TtlvItem.create(pkcsTag, TtlvValue.Enumeration(1L), limits);
             TtlvStructure pkcsFuncStruct = TtlvStructure.withItem(TtlvStructure.create(), pkcsItem, limits);
             TtlvStructure pkcsInterfaceStruct = validPkcs11Interface();
             TtlvStructure pkcsInputParameters = validPkcs11InputParameters();
             Pkcs11Builder pkcs11 = new Pkcs11Builder(null, pkcsFuncStruct)
                     .interfaceStructure(pkcsInterfaceStruct)
                     .correlationValue(new byte[]{1, 2})
                     .inputParameters(pkcsInputParameters)
                     .extension(descItem.copy());
             PollBuilder poll = new PollBuilder(null, new byte[]{1, 2});
             ProcessBuilder process = new ProcessBuilder(null, new byte[]{1, 2});
             QueryBuilder query = new QueryBuilder(null).function(1).functions(2, 3)
                     .objectGroup("SymmetricKey");
             QueryAsyncRequestsBuilder qar = new QueryAsyncRequestsBuilder(null)
                     .correlationValues(List.of(new byte[]{1, 2})).operations(List.of(1L, 2L));
             ReProvisionBuilder reprov = new ReProvisionBuilder(null);
             RngRetrieveBuilder rngRet = new RngRetrieveBuilder(null, 16);
             RngSeedBuilder rngSeed = new RngSeedBuilder(null, new byte[]{1, 2, 3, 4});
             SetConstraintsBuilder setCons = new SetConstraintsBuilder(null, emptyStruct);
             SetDefaultsBuilder setDef = new SetDefaultsBuilder(null).defaultsInformation(emptyStruct);
             SetEndpointRoleBuilder setRole = new SetEndpointRoleBuilder(null, 1);
             ValidateBuilder validate = new ValidateBuilder(null).uniqueIdentifier(ID)
                     .certificate(certificate).validityDate(1_700_000_000L).extension(descItem);
             AdjustAttributeBuilder adjAttr = new AdjustAttributeBuilder(null)
                     .uniqueIdentifier(ID)
                     .attributeReference(AttributeReference.tag(0x0042009CL))
                     .adjustmentType(1)) {
            try (DelegatedLoginBuilder dateTimeLogin = new DelegatedLoginBuilder(null, emptyStruct)
                    .addRight(new long[]{1}, List.of(UniqueIdentifier.reference("parity-key")), List.of("group"),
                            new DelegatedLoginBuilder.RightUsageLimits(10, 2, 1))
                    .allowLegacyObjectGroups(true)
                    .leaseTimeDateTime(1_700_000_000L)) {
                dateTimeLogin.validate();
            }
            try (LoginBuilder dateTimeLogin = new LoginBuilder(null)
                    .leaseTimeDateTime(1_700_000_000L)
                    .requestCount(2)
                    .usageLimits(usageLimits)) {
                dateTimeLogin.validate();
            }
            List<TypedOperationBuilder<?>> all = List.of(
                    cancel, certify, check, delLogin, deriveKey, disc, export, getCons, getUsage,
                    imp, interop, join, log, login, logout, modAttr, lease, pkcs11, poll, process,
                    query, qar, reprov, rngRet, rngSeed, setCons, setDef, setRole, validate, adjAttr);
            assertEquals(30, all.size());
            assertThrows(InvalidInputException.class,
                    () -> ProtectionStorageMasks.fromTtlv(unexpectedMasks));
            for (TypedOperationBuilder<?> b : all) {
                b.validate();
                try (ClientBatchItem item = b.toBatchItem()) {
                    assertTrue(item.operation() > 0);
                }
            }
        }
    }

    private static TtlvStructure validUsageLimits() {
        CodecLimits limits = CodecLimits.defaults();
        TtlvStructure structure = TtlvStructure.create();
        int[][] fields = {
            {0x0042_0097, 10},
            {0x0042_0096, 2},
        };
        for (int[] field : fields) {
            try (Tag tag = RawTag.fromRaw(field[0]).checked();
                    TtlvValue value = TtlvValue.LongInteger(field[1]);
                    TtlvItem item = TtlvItem.create(tag, value, limits)) {
                structure = TtlvStructure.withItem(structure, item, limits);
            }
        }
        try (Tag tag = RawTag.fromRaw(0x0042_0098).checked();
                TtlvValue value = TtlvValue.Enumeration(1L);
                TtlvItem item = TtlvItem.create(tag, value, limits)) {
            structure = TtlvStructure.withItem(structure, item, limits);
        }
        return structure;
    }

    private static TtlvStructure validCertificate() {
        CodecLimits limits = CodecLimits.defaults();
        TtlvStructure structure = TtlvStructure.create();
        try (Tag typeTag = RawTag.fromRaw(0x0042_001D).checked();
                TtlvValue typeValue = TtlvValue.Enumeration(1L);
                TtlvItem typeItem = TtlvItem.create(typeTag, typeValue, limits)) {
            structure = TtlvStructure.withItem(structure, typeItem, limits);
        }
        try (Tag valueTag = RawTag.fromRaw(0x0042_001E).checked();
                TtlvValue value = TtlvValue.ByteString(new byte[] {1, 2, 3}, limits);
                TtlvItem valueItem = TtlvItem.create(valueTag, value, limits)) {
            structure = TtlvStructure.withItem(structure, valueItem, limits);
        }
        return structure;
    }

    private static TtlvStructure validKeyWrappingSpecification() {
        CodecLimits limits = CodecLimits.defaults();
        TtlvStructure keyInformation = TtlvStructure.create();
        try (Tag tag = RawTag.fromRaw(0x0042_0094).checked();
                TtlvValue value = TtlvValue.TextString(
                        "wrapping-key-id".getBytes(StandardCharsets.UTF_8), limits);
                TtlvItem item = TtlvItem.create(tag, value, limits)) {
            keyInformation = TtlvStructure.withItem(keyInformation, item, limits);
        }
        TtlvStructure specification = TtlvStructure.create();
        try (Tag tag = RawTag.fromRaw(0x0042_009E).checked();
                TtlvValue value = TtlvValue.Enumeration(1L);
                TtlvItem item = TtlvItem.create(tag, value, limits)) {
            specification = TtlvStructure.withItem(specification, item, limits);
        }
        try (Tag tag = RawTag.fromRaw(0x0042_0036).checked();
                TtlvValue value = TtlvValue.structure(keyInformation, limits);
                TtlvItem item = TtlvItem.create(tag, value, limits)) {
            specification = TtlvStructure.withItem(specification, item, limits);
        }
        return specification;
    }

    private static TtlvStructure validPkcs11Interface() {
        CodecLimits limits = CodecLimits.defaults();
        try (Tag tag = RawTag.fromRaw(0x0042_0159).checked();
                TtlvValue value = TtlvValue.TextString(
                        "PKCS#11".getBytes(StandardCharsets.UTF_8), limits);
                TtlvItem item = TtlvItem.create(tag, value, limits)) {
            return TtlvStructure.withItem(TtlvStructure.create(), item, limits);
        }
    }

    private static TtlvStructure validPkcs11InputParameters() {
        CodecLimits limits = CodecLimits.defaults();
        try (Tag tag = RawTag.fromRaw(0x0042_015B).checked();
                TtlvValue value = TtlvValue.ByteString(new byte[]{1, 2}, limits);
                TtlvItem item = TtlvItem.create(tag, value, limits)) {
            return TtlvStructure.withItem(TtlvStructure.create(), item, limits);
        }
    }

    private static byte[] testFixture(String filename) throws Exception {
        Path directory = Path.of("").toAbsolutePath();
        while (directory != null) {
            Path candidate = directory.resolve(Path.of(
                    "bindings", "shared", "fixtures", "login-mtls", filename));
            if (Files.isRegularFile(candidate)) return Files.readAllBytes(candidate);
            directory = directory.getParent();
        }
        throw new IllegalStateException("the shared deterministic mTLS fixture is missing");
    }
}
