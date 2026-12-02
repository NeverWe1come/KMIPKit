package org.kmipkit.fluent;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.kmipkit.InvalidInputException;
import org.kmipkit.client.KmipClient;
import org.kmipkit.credentials.OneTimePasswordCredential;
import org.kmipkit.extensions.AttributeReference;
import org.kmipkit.extensions.AttributeSet;
import org.kmipkit.extensions.ClientBatch;
import org.kmipkit.extensions.ClientBatchItem;
import org.kmipkit.extensions.ProtectionStorageMasks;
import org.kmipkit.extensions.ProtocolVersion;
import org.kmipkit.extensions.UniqueIdentifier;
import org.kmipkit.protocol.CryptographicParameters;
import org.kmipkit.protocol.KeyUsage;
import org.kmipkit.protocol.KmipValues;
import org.kmipkit.protocol.VersionGate;
import org.kmipkit.ttlv.CodecLimits;
import org.kmipkit.ttlv.KeyBlock;
import org.kmipkit.ttlv.KeyMaterial;
import org.kmipkit.ttlv.KeyValue;
import org.kmipkit.ttlv.KeyWrappingData;
import org.kmipkit.ttlv.ManagedObject;
import org.kmipkit.ttlv.RawTag;
import org.kmipkit.ttlv.Tag;
import org.kmipkit.ttlv.TtlvItem;
import org.kmipkit.ttlv.TtlvStructure;
import org.kmipkit.ttlv.TtlvStructureView;
import org.kmipkit.ttlv.TtlvValue;

final class Phase2FluentAndParityTest {
    private static TtlvItem textItem(int rawTag, String text) {
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        try (RawTag raw = RawTag.fromRaw(rawTag);
                Tag tag = raw.checked();
                TtlvValue val = TtlvValue.TextString(bytes, CodecLimits.defaults())) {
            return TtlvItem.create(tag, val, CodecLimits.defaults());
        }
    }

    private static TtlvItem enumItem(int rawTag, long value) {
        try (RawTag raw = RawTag.fromRaw(rawTag);
                Tag tag = raw.checked();
                TtlvValue val = TtlvValue.Enumeration(value)) {
            return TtlvItem.create(tag, val, CodecLimits.defaults());
        }
    }

    private static TtlvItem intItem(int rawTag, int value) {
        try (RawTag raw = RawTag.fromRaw(rawTag);
                Tag tag = raw.checked();
                TtlvValue val = TtlvValue.Integer(value)) {
            return TtlvItem.create(tag, val, CodecLimits.defaults());
        }
    }

    private static TtlvItem bytesItem(int rawTag, byte[] bytes) {
        try (RawTag raw = RawTag.fromRaw(rawTag);
                Tag tag = raw.checked();
                TtlvValue val = TtlvValue.ByteString(bytes, CodecLimits.defaults())) {
            return TtlvItem.create(tag, val, CodecLimits.defaults());
        }
    }

    private static AttributeSet emptyAttributeSet() {
        try (var builder = AttributeSet.builder()) {
            return builder.build();
        }
    }

    @Test
    void offlineFluentFactoryBuildsAndValidatesWithoutClient() {
        FluentRequest offline = FluentRequest.offline();
        ProtectionStorageMasks masks = ProtectionStorageMasks.of(1);

        try (CreateBuilder create = offline.create()
                .objectType(1)
                .protectionStorageMasks(masks);
                ClientBatchItem item = create.build()) {
            assertEquals(1, item.operation());
        }

        try (SymmetricKeyBuilder sym = offline.createSymmetricKey()
                .algorithm(KmipValues.CryptographicAlgorithm.AES)
                .length(256)
                .usageMask(KeyUsage.ENCRYPT, KeyUsage.DECRYPT)
                .protectionStorageMasks(masks);
                ClientBatchItem item = sym.build()) {
            assertEquals(1, item.operation());
        }

        try (OperationBuilder op = offline.get(UniqueIdentifier.textString("id-1"));
                ClientBatchItem item = op.build()) {
            assertEquals(10, item.operation());
            assertThrows(InvalidInputException.class, () -> op.execute(CodecLimits.defaults()));
        }

        try (PingBuilder ping = offline.ping();
                RevokeBuilder revoke = offline.revoke(1L).uniqueIdentifier(UniqueIdentifier.textString("id-1"));
                GetAttributesBuilder getAttrs = offline.getAttributes(
                        UniqueIdentifier.textString("id-1"),
                        List.of(AttributeReference.tag(0x0042_0028L)));
                GetAttributeListBuilder getAttrList = offline.getAttributeList(UniqueIdentifier.textString("id-1"))) {
            try (ClientBatchItem p = ping.build();
                    ClientBatchItem r = revoke.build();
                    ClientBatchItem ga = getAttrs.build();
                    ClientBatchItem gal = getAttrList.build()) {
                assertEquals(KmipValues.Operation.PING, p.operation());
                assertEquals(KmipValues.Operation.REVOKE, r.operation());
                assertEquals(KmipValues.Operation.GET_ATTRIBUTES, ga.operation());
                assertEquals(KmipValues.Operation.GET_ATTRIBUTE_LIST, gal.operation());
            }
            assertThrows(InvalidInputException.class, () -> ping.execute(CodecLimits.defaults()));
        }
    }

    @Test
    void kmip30OfflineBuildersAndDeactivationReasonTypedWork() {
        FluentRequest offline = FluentRequest.offline();
        try (AttributeSet emptyAttrs = emptyAttributeSet();
                DeactivateBuilder deactivate = offline.deactivate(UniqueIdentifier.identifier("obj-30"))
                        .deactivationReason(DeactivationReason.of(1L, "retired early"))
                        .deactivationDate(1_700_000_000L);
                EncapsulateBuilder encapsulate = offline.encapsulate(UniqueIdentifier.identifier("kem-1"))
                        .attributes(emptyAttrs);
                DecapsulateBuilder decapsulate = offline.decapsulate(
                        UniqueIdentifier.identifier("kem-1"), new byte[] {1, 2, 3, 4});
                ObliterateBuilder obliterate = offline.obliterate(UniqueIdentifier.identifier("obj-30"));
                CreateGroupBuilder group = offline.createGroup(emptyAttrs);
                CreateUserBuilder user = offline.createUser(emptyAttrs)) {
            deactivate.validate();
            encapsulate.validate();
            decapsulate.validate();
            obliterate.validate();
            group.validate();
            user.validate();
            try (ClientBatchItem item = deactivate.build()) {
                assertEquals(KmipValues.V3_0_OPERATION_DEACTIVATE, item.operation());
            }
            assertThrows(InvalidInputException.class, () -> deactivate.execute(CodecLimits.defaults()));
        }
    }

    @Test
    void typedFluentBuildersAndHelpersAssembleValidPayloads() {
        FluentRequest offline = FluentRequest.offline();

        try (CryptographicParameters params = CryptographicParameters.builder()
                .blockCipherMode(1L)
                .build();
                TtlvItem algItem = enumItem(0x0042_0028, 3L);
                TtlvItem lenItem = intItem(0x0042_002A, 128);
                var deriveAttrBuilder = AttributeSet.builder()
                        .push(algItem)
                        .push(lenItem);
                AttributeSet deriveAttrs = deriveAttrBuilder.build();
                DerivationParametersBuilder dp = DerivationParametersBuilder.create()
                        .cryptographicParameters(params)
                        .initializationVector(new byte[] {1, 2, 3, 4})
                        .derivationData(new byte[] {5, 6})
                        .salt(new byte[] {7, 8, 9, 10})
                        .iterationCount(1000);
                DeriveKeyBuilder derive = offline.deriveKey()
                        .objectType(2L)
                        .uniqueIdentifier(UniqueIdentifier.textString("base-key"))
                        .derivationMethod(1L)
                        .derivationParameters(dp)
                        .attributeSet(deriveAttrs);
                ClientBatchItem item = derive.build()) {
            assertEquals(KmipValues.Operation.DERIVE_KEY, item.operation());
        }

        try (AttributeSet defaultsAttrs = emptyAttributeSet();
                DefaultsInformationBuilder di = DefaultsInformationBuilder.create()
                        .objectDefaults(
                                2L,
                                defaultsAttrs,
                                List.of(UniqueIdentifier.textString("grp-1")));
                SetDefaultsBuilder setDefaults = offline.setDefaults().defaultsInformation(di);
                ClientBatchItem item = setDefaults.build()) {
            assertNotNull(item);
        }

        try (KeyWrappingSpecificationBuilder kwSpec = KeyWrappingSpecificationBuilder
                .wrappingMethod(1L)
                .encryptionKeyInformation(UniqueIdentifier.textString("wrap-key-1"))
                .attributeName("Name")
                .encodingOption(1L);
                GetBuilder get = offline.get()
                        .uniqueIdentifier(UniqueIdentifier.textString("sym-1"))
                        .keyWrappingSpecificationBuilder(kwSpec);
                ExportBuilder export = offline.export()
                        .uniqueIdentifier(UniqueIdentifier.textString("sym-1"))
                        .keyWrappingSpecificationBuilder(kwSpec);
                ClientBatchItem getItem = get.build();
                ClientBatchItem exportItem = export.build()) {
            assertEquals(0x0A, getItem.operation());
            assertEquals(0x2B, exportItem.operation());
        }

        try (LoginBuilder login = offline.login().usageLimits(UsageLimits.of(100L, 50L, 1L));
                DelegatedLoginBuilder dlogin = offline.delegatedLogin().usageLimits(UsageLimits.of(10L, 5L, 1L));
                Ticket ticket = Ticket.of(1L, new byte[] {0x0A, 0x0B, 0x0C});
                LogoutBuilder logout = offline.logout(ticket);
                ReProvisionBuilder reprov = offline.reprovision()
                        .certificate(1L, new byte[] {0x30, 0x03});
                ClientBatchItem loginItem = login.build();
                ClientBatchItem dloginItem = dlogin.build();
                ClientBatchItem logoutItem = logout.build();
                ClientBatchItem reprovItem = reprov.build()) {
            assertEquals(1L, ticket.ticketType());
            assertEquals(3, ticket.ticketValue().length);
            assertNotNull(loginItem);
            assertNotNull(dloginItem);
            assertNotNull(logoutItem);
            assertNotNull(reprovItem);
        }
    }

    @Test
    void protectionStorageMasksOverloadsAndBuilderFactoriesWork() {
        FluentRequest offline = FluentRequest.offline();
        ProtectionStorageMasks masks = ProtectionStorageMasks.of(1);

        try (CreateSplitKeyBuilder split = offline.createSplitKey()
                .objectType(2L)
                .parts(3)
                .threshold(2)
                .method(1L)
                .protectionStorageMasks(masks);
                RekeyKeyPairBuilder rekeyKp = offline.rekeyKeyPair()
                        .privateKeyUniqueIdentifier(UniqueIdentifier.textString("priv-1"))
                        .commonProtectionStorageMasks(masks)
                        .privateProtectionStorageMasks(masks)
                        .publicProtectionStorageMasks(masks);
                TtlvItem usageItem = intItem(0x0042_002C, KeyUsage.mask(KeyUsage.ENCRYPT));
                var regAttrBuilder = AttributeSet.builder().push(usageItem);
                AttributeSet attrs = regAttrBuilder.build();
                KeyMaterial km = KeyMaterial.builder(KmipValues.KeyFormatType.TRANSPARENT_SYMMETRIC_KEY)
                        .keyByteString(new byte[16])
                        .build();
                KeyValue kv = KeyValue.builder(KmipValues.KeyFormatType.TRANSPARENT_SYMMETRIC_KEY)
                        .keyMaterial(km)
                        .build();
                TtlvStructure encKeyInfo = FluentTtlvSupport.appendTextString(
                        TtlvStructure.create(), 0x0042_0094, "wrap-key-1", CodecLimits.defaults());
                KeyWrappingData kwd = KeyWrappingData.builder()
                        .wrappingMethod(1L)
                        .encryptionKeyInformation(encKeyInfo)
                        .build();
                KeyBlock wrappedKb = KeyBlock.builder()
                        .keyFormatType(KmipValues.KeyFormatType.TRANSPARENT_SYMMETRIC_KEY)
                        .cryptographicAlgorithm(3L)
                        .cryptographicLength(128)
                        .keyValueWrapped(new byte[32])
                        .keyWrappingData(kwd)
                        .build();
                KeyBlock kb = KeyBlock.builder()
                        .keyFormatType(KmipValues.KeyFormatType.TRANSPARENT_SYMMETRIC_KEY)
                        .cryptographicAlgorithm(3L)
                        .cryptographicLength(128)
                        .keyValue(kv)
                        .build();
                TtlvItem kbItem = kb.intoItem();
                ManagedObject obj = ManagedObject.symmetricKey(List.of(kbItem));
                RegisterBuilder register = offline.register()
                        .object(obj)
                        .attributes(attrs)
                        .protectionStorageMasks(masks)) {
            encKeyInfo.close();
            assertNotNull(wrappedKb);
            assertNotNull(split.build());
            assertNotNull(rekeyKp.build());
            assertNotNull(register.build());
        }
    }

    @Test
    void oneTimePasswordCredentialAndKmip30ManagedObjectsWork() {
        TtlvStructure otpSource = TtlvStructure.create();
        try (TtlvItem otpUser = textItem(0x0042_0099, "alice");
                TtlvItem otpVal = textItem(0x0042_0156, "123456")) {
            otpSource = TtlvStructure.withItem(otpSource, otpUser, CodecLimits.defaults());
            otpSource = TtlvStructure.withItem(otpSource, otpVal, CodecLimits.defaults());
        }
        try (OneTimePasswordCredential cred = OneTimePasswordCredential.fromTtlv(otpSource)) {
            assertFalse(cred.toString().contains("123456"));
            long count = cred.withTtlv(TtlvStructureView::itemCount);
            assertEquals(2L, count);
            try (TtlvStructure back = cred.intoTtlv();
                    TtlvStructureView view = back.view()) {
                assertEquals(2L, view.itemCount());
            }
        }

        try (TtlvItem pwText = textItem(0x0042_00A1, "secret-pw");
                TtlvItem serial = textItem(0x0042_00B0, "dev-001");
                TtlvItem otpAlg = enumItem((int) KmipValues.V3_0_TAG_OTP_ALGORITHM, KmipValues.V3_0_OTP_ALGORITHM_TOTP);
                TtlvItem seed = bytesItem((int) KmipValues.V3_0_TAG_OTP_SEED, new byte[] {1, 2, 3, 4});
                TtlvItem hashedPair = bytesItem((int) KmipValues.V3_0_TAG_HASHED_USERNAME_PASSWORD, new byte[] {1, 2});
                TtlvItem hashedUser = bytesItem((int) KmipValues.V3_0_TAG_HASHED_PASSWORD_USERNAME, new byte[] {3, 4});
                ManagedObject pw = ManagedObject.passwordCredential(List.of(pwText));
                ManagedObject dev = ManagedObject.deviceCredential(List.of(serial));
                ManagedObject otp = ManagedObject.oneTimePasswordCredential(List.of(otpAlg, seed));
                ManagedObject hashed = ManagedObject.hashedPasswordCredential(List.of(hashedPair, hashedUser))) {
            assertNotNull(pw);
            assertNotNull(dev);
            assertNotNull(otp);
            assertNotNull(hashed);
        }
    }

    @Test
    void protocolVersionConstantsAndClientBatchIsolationHold() {
        assertEquals(2, ProtocolVersion.V2_0.major());
        assertEquals(0, ProtocolVersion.V2_0.minor());
        assertEquals(1, ProtocolVersion.V2_1.minor());
        assertEquals(3, ProtocolVersion.V3_0.major());

        assertEquals(3, org.kmipkit.message.ProtocolVersion.V3_0.major());
        assertEquals(3, VersionGate.ProtocolVersion.V3_0.major());
        assertEquals(ProtocolVersion.V3_0, VersionGate.ProtocolVersion.V3_0.toExtensions());

        try (ClientBatch batch = ClientBatch.create();
                ClientBatchItem item = FluentRequest.offline().ping().build()) {
            batch.add(item);
            assertEquals(1, batch.itemCount());
            batch.serverCorrelationValue(new byte[] {1, 2, 3});
        }
        assertNotNull(KmipClient.class);
    }
}
