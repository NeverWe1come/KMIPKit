package org.kmipkit.fluent;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import org.kmipkit.InvalidInputException;
import org.kmipkit.client.KmipClient;
import org.kmipkit.extensions.ClientBatchItem;
import org.kmipkit.ttlv.TtlvItem;
import org.kmipkit.ttlv.TtlvStructure;

/** Fluent typed PKCS#11 ({@code 0x33}) request builder. */
public final class Pkcs11Builder extends TypedOperationBuilder<Pkcs11Builder> {
    private final TtlvStructure function;
    private TtlvStructure interfaceStructure;
    private byte[] correlationValue;
    private TtlvStructure inputParameters;
    private final List<TtlvItem> payloadExtensions = new ArrayList<>();

    Pkcs11Builder(KmipClient client, TtlvStructure function) {
        super(client);
        if (function == null) {
            throw new InvalidInputException("PKCS#11 function structure is null");
        }
        this.function = own(function.copy());
    }

    @Override
    protected Pkcs11Builder self() {
        return this;
    }

    public Pkcs11Builder interfaceStructure(TtlvStructure value) {
        this.interfaceStructure = replace(this.interfaceStructure, value);
        return this;
    }

    public Pkcs11Builder correlationValue(byte[] value) {
        ensureOpen();
        if (this.correlationValue != null) {
            Arrays.fill(this.correlationValue, (byte) 0);
        }
        this.correlationValue = value == null ? null : Arrays.copyOf(value, value.length);
        return this;
    }

    public Pkcs11Builder inputParameters(TtlvStructure value) {
        this.inputParameters = replace(this.inputParameters, value);
        return this;
    }

    public Pkcs11Builder extension(TtlvItem item) {
        ensureOpen();
        if (item == null) {
            throw new InvalidInputException("extension item is null");
        }
        this.payloadExtensions.add(own(item.copy()));
        return this;
    }

    @Override
    public ClientBatchItem build() {
        ensureOpen();
        if (payloadExtensions.isEmpty()) {
            return validated(ClientBatchItem.pkcs11(
                    function, interfaceStructure, correlationValue, inputParameters));
        }
        return validated(ClientBatchItem.pkcs11(
                function, interfaceStructure, correlationValue, inputParameters, payloadExtensions));
    }

    @Override
    public void close() {
        if (correlationValue != null) {
            Arrays.fill(correlationValue, (byte) 0);
            correlationValue = null;
        }
        super.close();
    }
}
