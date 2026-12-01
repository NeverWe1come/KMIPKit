package org.kmipkit.fluent;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import org.kmipkit.InvalidInputException;
import org.kmipkit.client.KmipClient;
import org.kmipkit.extensions.ClientBatchItem;

/** Fluent typed Log ({@code 0x2C}) request builder. */
public final class LogBuilder extends TypedOperationBuilder<LogBuilder> {
    private final byte[] logMessage;

    LogBuilder(KmipClient client, byte[] logMessage) {
        super(client);
        if (logMessage == null) {
            throw new InvalidInputException("log message is null");
        }
        this.logMessage = Arrays.copyOf(logMessage, logMessage.length);
    }

    LogBuilder(KmipClient client, String logMessage) {
        super(client);
        if (logMessage == null) {
            throw new InvalidInputException("log message is null");
        }
        this.logMessage = logMessage.getBytes(StandardCharsets.UTF_8);
    }

    @Override
    protected LogBuilder self() {
        return this;
    }

    @Override
    public ClientBatchItem build() {
        ensureOpen();
        return validated(ClientBatchItem.log(logMessage));
    }

    @Override
    public void close() {
        Arrays.fill(logMessage, (byte) 0);
        super.close();
    }
}
