package org.kmipkit.fluent;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.charset.StandardCharsets;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.kmipkit.extensions.AttributeReference;
import org.kmipkit.extensions.AttributeSet;
import org.kmipkit.extensions.ClientBatch;
import org.kmipkit.extensions.ClientBatchItem;
import org.kmipkit.extensions.ProtectionStorageMasks;
import org.kmipkit.extensions.SplitKeyReference;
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
    void protectionStorageMasksAndProtocolVersionWork() {
        ProtectionStorageMasks masks = ProtectionStorageMasks.of(1, 2);
        assertEquals(List.of(1, 2), masks.masks());
        try (TtlvStructure encoded = masks.toTtlv()) {
            assertEquals(2, encoded.view().itemCount());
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
        try (TtlvStructure emptyStruct = TtlvStructure.create();
             AttributeSet emptyAttrs = AttributeSet.tryNew(emptyStruct);
             Tag descTag = RawTag.fromRaw(0x004200E8).checked();
             Tag ticketTypeTag = RawTag.fromRaw(0x0042014A).checked();
             Tag ticketValTag = RawTag.fromRaw(0x0042014B).checked();
             TtlvValue textVal = TtlvValue.TextString(utf8, limits);
             TtlvValue ticketTypeVal = TtlvValue.Enumeration(1L);
             TtlvValue ticketBytesVal = TtlvValue.ByteString(new byte[]{1, 2}, limits);
             TtlvItem descItem = TtlvItem.create(descTag, textVal, limits);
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
                     .certificateRequestValue(utf8);
             CheckBuilder check = new CheckBuilder(null).uniqueIdentifier(ID);
             DelegatedLoginBuilder delLogin = new DelegatedLoginBuilder(null, emptyStruct);
             DeriveKeyBuilder deriveKey = new DeriveKeyBuilder(null)
                     .objectType(7).uniqueIdentifier(ID).derivationMethod(3)
                     .derivationParameters(derivParams).attributeSet(dkAttrs);
             DiscoverVersionsBuilder disc = new DiscoverVersionsBuilder(null);
             ExportBuilder export = new ExportBuilder(null).uniqueIdentifier(ID);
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
             ImportBuilder imp = new ImportBuilder(null, ID, 2, emptyAttrs, anyObjectStruct);
             InteropBuilder interop = new InteropBuilder(null, 1, utf8);
             JoinSplitKeyBuilder join = new JoinSplitKeyBuilder(null, 2, List.of(splitRef));
             LogBuilder log = new LogBuilder(null, utf8);
             LoginBuilder login = new LoginBuilder(null);
             LogoutBuilder logout = new LogoutBuilder(null, ticketStruct);
             ModifyAttributeBuilder modAttr = new ModifyAttributeBuilder(null)
                     .uniqueIdentifier(ID).newAttribute(descItem);
             ObtainLeaseBuilder lease = new ObtainLeaseBuilder(null).uniqueIdentifier(ID);
             Tag pkcsTag = RawTag.fromRaw(0x0042015A).checked();
             TtlvItem pkcsItem = TtlvItem.create(pkcsTag, TtlvValue.Enumeration(1L), limits);
             TtlvStructure pkcsFuncStruct = TtlvStructure.withItem(TtlvStructure.create(), pkcsItem, limits);
             Pkcs11Builder pkcs11 = new Pkcs11Builder(null, pkcsFuncStruct);
             PollBuilder poll = new PollBuilder(null, new byte[]{1, 2});
             ProcessBuilder process = new ProcessBuilder(null, new byte[]{1, 2});
             QueryBuilder query = new QueryBuilder(null).function(1);
             QueryAsyncRequestsBuilder qar = new QueryAsyncRequestsBuilder(null);
             ReProvisionBuilder reprov = new ReProvisionBuilder(null);
             RngRetrieveBuilder rngRet = new RngRetrieveBuilder(null, 16);
             RngSeedBuilder rngSeed = new RngSeedBuilder(null, new byte[]{1, 2, 3, 4});
             SetConstraintsBuilder setCons = new SetConstraintsBuilder(null, emptyStruct);
             SetDefaultsBuilder setDef = new SetDefaultsBuilder(null);
             SetEndpointRoleBuilder setRole = new SetEndpointRoleBuilder(null, 1);
             ValidateBuilder validate = new ValidateBuilder(null).uniqueIdentifier(ID);
             AdjustAttributeBuilder adjAttr = new AdjustAttributeBuilder(null)
                     .uniqueIdentifier(ID)
                     .attributeReference(AttributeReference.tag(0x0042009CL))
                     .adjustmentType(1)) {
            List<TypedOperationBuilder<?>> all = List.of(
                    cancel, certify, check, delLogin, deriveKey, disc, export, getCons, getUsage,
                    imp, interop, join, log, login, logout, modAttr, lease, pkcs11, poll, process,
                    query, qar, reprov, rngRet, rngSeed, setCons, setDef, setRole, validate, adjAttr);
            assertEquals(30, all.size());
            for (TypedOperationBuilder<?> b : all) {
                b.validate();
                try (ClientBatchItem item = b.toBatchItem()) {
                    assertTrue(item.operation() > 0);
                }
            }
        }
    }
}
