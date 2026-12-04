package org.kmipkit.extensions;

import java.util.Arrays;
import java.util.Optional;
import java.util.OptionalLong;
import org.kmipkit.InvalidInputException;
import org.kmipkit.NativeExtensionRegistry;
import org.kmipkit.internal.NativeHandle;
import org.kmipkit.ttlv.TtlvStructure;

/** Typed Query Asynchronous Requests entry (Table 286). */
public final class AsyncRequestEntry implements AutoCloseable {
    private final long operation;
    private final long processingStage;
    private final long submissionDate;
    private final OptionalLong resultStatus;
    private final OptionalLong resultReason;
    private final boolean hasBatchItem;
    private final Optional<String> resultMessage;
    private final byte[] asynchronousCorrelationValue;
    private final NativeHandle handle;

    AsyncRequestEntry(long nativeHandle) {
        this.handle = NativeHandle.owned(nativeHandle, NativeExtensionRegistry.ASYNC_REQUEST_ENTRY);
        Object[] raw = handle.withValue(NativeExtensionRegistry::asyncRequestEntryMetadataV1);
        if (raw == null || raw.length != 3 || !(raw[0] instanceof long[] values)
                || values.length != 9) {
            handle.close();
            throw new InvalidInputException("native async request entry metadata is invalid");
        }
        this.operation = values[0];
        this.processingStage = values[1];
        this.submissionDate = values[2];
        this.resultStatus = values[3] == 0 ? OptionalLong.empty() : OptionalLong.of(values[4]);
        this.resultReason = values[5] == 0 ? OptionalLong.empty() : OptionalLong.of(values[6]);
        this.hasBatchItem = values[7] != 0;
        byte[] corr = (byte[]) raw[1];
        this.asynchronousCorrelationValue = corr == null ? new byte[0] : corr;
        byte[] msg = (byte[]) raw[2];
        if (values[8] == 0 || msg == null) {
            this.resultMessage = Optional.empty();
        } else {
            try {
                this.resultMessage = Optional.of(new String(msg, java.nio.charset.StandardCharsets.UTF_8));
            } finally {
                Arrays.fill(msg, (byte) 0);
            }
        }
    }

    public long operation() { return operation; }
    public long processingStage() { return processingStage; }
    public long submissionDate() { return submissionDate; }
    public OptionalLong resultStatus() { return resultStatus; }
    public OptionalLong resultReason() { return resultReason; }
    public boolean hasBatchItem() { return hasBatchItem; }
    public Optional<String> resultMessage() { return resultMessage; }
    public byte[] asynchronousCorrelationValue() { return asynchronousCorrelationValue.clone(); }

    public Optional<TtlvStructure> batchItemTtlv() {
        NativeExtensionRegistry.ensureLoaded();
        long raw = handle.withValue(NativeExtensionRegistry::asyncRequestEntryBatchItemTtlvV1);
        return raw == 0 ? Optional.empty() : Optional.of(TtlvStructure.fromNative(raw, null));
    }

    @Override
    public void close() {
        Arrays.fill(asynchronousCorrelationValue, (byte) 0);
        handle.close();
    }

    @Override
    public String toString() {
        return "AsyncRequestEntry[operation=" + operation + ", stage=" + processingStage + "]";
    }
}
