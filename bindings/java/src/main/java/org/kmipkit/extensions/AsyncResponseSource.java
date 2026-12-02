package org.kmipkit.extensions;

import java.nio.ByteBuffer;
import java.util.Optional;
import java.util.function.Consumer;
import org.kmipkit.ttlv.TtlvStructure;

/** Package-private abstraction sharing async response views between outcome and batch item handles. */
interface AsyncResponseSource {
    AsyncOperationMetadataV1 metadataV1();
    Optional<TtlvStructure> responsePayloadTtlv();
    void ensureOpen();
    boolean withCancelCorrelationValue(Consumer<ByteBuffer> callback);
    boolean withAsynchronousCorrelationValue(Consumer<ByteBuffer> callback);
}
