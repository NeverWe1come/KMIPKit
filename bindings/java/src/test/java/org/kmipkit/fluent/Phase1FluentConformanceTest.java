package org.kmipkit.fluent;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;
import org.kmipkit.extensions.ClientBatchItem;
import org.kmipkit.extensions.UniqueIdentifier;
import org.kmipkit.ttlv.CodecLimits;
import org.kmipkit.ttlv.RawTag;
import org.kmipkit.ttlv.Tag;
import org.kmipkit.ttlv.TtlvItem;
import org.kmipkit.ttlv.TtlvStructure;
import org.kmipkit.ttlv.TtlvValue;

final class Phase1FluentConformanceTest {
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

    @Test
    void phase1FluentBuildersCoverPqcLengthDerivePlaceholderAndSetEndpointRole() {
        CodecLimits limits = CodecLimits.defaults();
        UniqueIdentifier uid = UniqueIdentifier.textString("pqc-java-fluent-1");
        try (TtlvStructure params = TtlvStructure.create();
             TtlvValue data = TtlvValue.ByteString("msg".getBytes(StandardCharsets.UTF_8), limits);
             TtlvStructure dkAttrs = makeDeriveAttrs(limits)) {
            try (SignBuilder sign = new SignBuilder(null)
                    .uniqueIdentifier(uid)
                    .cryptographicParametersStructure(params)
                    .dataValue(data)
                    .deterministic(true)
                    .contextString("ctx".getBytes(StandardCharsets.UTF_8))
                    .externalMu(false)
                    .random("rnd".getBytes(StandardCharsets.UTF_8));
                 ClientBatchItem signItem = sign.build()) {
                assertEquals(0x21L, signItem.operation());
            }

            try (SignatureVerifyBuilder verify = new SignatureVerifyBuilder(null)
                    .uniqueIdentifier(uid)
                    .cryptographicParametersStructure(params)
                    .dataValue(data)
                    .signatureData("sig".getBytes(StandardCharsets.UTF_8))
                    .deterministic(false)
                    .contextString("ctx".getBytes(StandardCharsets.UTF_8))
                    .externalMu(true)
                    .random("rnd".getBytes(StandardCharsets.UTF_8));
                 ClientBatchItem verifyItem = verify.build()) {
                assertEquals(0x22L, verifyItem.operation());
            }

            try (CreateKeyPairBuilder kp = new CreateKeyPairBuilder(null)
                    .algorithm(3L).privateUsageMask(4).publicUsageMask(4)) {
                kp.validate();
                try (ClientBatchItem kpItem = kp.build()) {
                    assertEquals(0x02L, kpItem.operation());
                }
            }

            try (DeriveKeyBuilder dk = new DeriveKeyBuilder(null)
                    .objectType(2L)
                    .withIdPlaceholder()
                    .derivationMethod(3L)
                    .derivationParameters(params)
                    .attributes(dkAttrs);
                 ClientBatchItem dkItem = dk.build()) {
                assertEquals(0x05L, dkItem.operation());
            }

            try (SetEndpointRoleBuilder ser = new SetEndpointRoleBuilder(null, 2L);
                 ClientBatchItem serItem = ser.build()) {
                assertEquals(0x32L, serItem.operation());
            }
        }
    }
}
