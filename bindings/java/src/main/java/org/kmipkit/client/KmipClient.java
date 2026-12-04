package org.kmipkit.client;

import java.util.List;
import java.util.Objects;
import java.util.OptionalLong;
import org.jspecify.annotations.Nullable;
import org.kmipkit.fluent.FluentRequest;
import org.kmipkit.extensions.AsyncOperationOutcome;
import org.kmipkit.extensions.Client;
import org.kmipkit.extensions.ClientBatchItemResult;
import org.kmipkit.extensions.ClientConfiguration;
import org.kmipkit.extensions.ProfileValidationContext;
import org.kmipkit.extensions.ProfileValidationSelection;
import org.kmipkit.extensions.TransportConfiguration;
import org.kmipkit.extensions.UniqueIdentifier;
import org.kmipkit.extensions.RequestOptions;
import org.kmipkit.extensions.ClientBatchResponse;
import org.kmipkit.extensions.AttributeSet;
import org.kmipkit.extensions.RevocationReason;
import org.kmipkit.ttlv.CodecLimits;

/** Idiomatic task-oriented facade over the existing typed KMIP client. */
public final class KmipClient implements AutoCloseable {
    private final Client client;
    private KmipClient(Client client) { this.client = client; }
    public static KmipClient create(ClientConfiguration configuration, TransportConfiguration transport) {
        return new KmipClient(Client.create(configuration, transport));
    }
    /** Wraps an existing low-level {@link Client} (for example, resumed from {@link org.kmipkit.extensions.RoleReversedSession}). */
    public static KmipClient fromClient(Client client) {
        return new KmipClient(Objects.requireNonNull(client, "client"));
    }
    /** Returns the underlying low-level {@link Client}. */
    public Client client() { return client; }
    /** Consumes this client to reverse the endpoint role on the same raw TTLV/TLS socket. */
    public org.kmipkit.extensions.RoleReversedSession reverseEndpointRole(CodecLimits limits)
            throws org.kmipkit.ClientOperationException {
        return client.reverseEndpointRole(limits);
    }

    /** Reverses the endpoint role with exchange-local timeout overrides. */
    public org.kmipkit.extensions.RoleReversedSession reverseEndpointRole(CodecLimits limits, RequestOptions options)
            throws org.kmipkit.ClientOperationException {
        return client.reverseEndpointRole(limits, options);
    }

    public FluentRequest request() { return new FluentRequest(this); }
    /** Executes a typed Create Symmetric Key request with the client's inherited timeout policy. */
    public ClientBatchResponse createSymmetricKey(SymmetricKeyRequest request, CodecLimits limits)
            throws org.kmipkit.ClientOperationException {
        return createSymmetricKey(request, limits, null);
    }
    /** Executes a typed Create Symmetric Key request with exchange-local timeout overrides. */
    public ClientBatchResponse createSymmetricKey(
            SymmetricKeyRequest request, CodecLimits limits, RequestOptions options)
            throws org.kmipkit.ClientOperationException {
        if (request == null || limits == null) {
            throw new org.kmipkit.InvalidInputException("symmetric key request is invalid");
        }
        org.kmipkit.fluent.SymmetricKeyBuilder builder = request().createSymmetricKey()
                .algorithm(request.algorithm()).length(request.length()).usageMask(request.usageMask());
        if (request.name() != null) builder.name(request.name());
        if (options != null) builder.withOptions(options);
        try (builder) { return builder.execute(limits); }
    }
    /** Executes a typed Get request for an explicit identifier. */
    public ClientBatchResponse getById(UniqueIdentifier id, CodecLimits limits)
            throws org.kmipkit.ClientOperationException {
        return getById(id, limits, null);
    }
    /** Executes a typed Get request with exchange-local timeout overrides. */
    public ClientBatchResponse getById(UniqueIdentifier id, CodecLimits limits, RequestOptions options)
            throws org.kmipkit.ClientOperationException {
        org.kmipkit.fluent.OperationBuilder builder = request().get(id);
        if (options != null) builder.withOptions(options);
        return builder.execute(limits);
    }
    /** Executes a typed Destroy request for an explicit identifier. */
    public ClientBatchResponse destroyById(UniqueIdentifier id, CodecLimits limits)
            throws org.kmipkit.ClientOperationException {
        return destroyById(id, limits, null);
    }
    /** Executes a typed Destroy request with exchange-local timeout overrides. */
    public ClientBatchResponse destroyById(UniqueIdentifier id, CodecLimits limits, RequestOptions options)
            throws org.kmipkit.ClientOperationException {
        org.kmipkit.fluent.OperationBuilder builder = request().destroy(id);
        if (options != null) builder.withOptions(options);
        return builder.execute(limits);
    }
    /** Executes one Activate request for an explicit identifier. */
    public ClientBatchResponse activateById(UniqueIdentifier id, CodecLimits limits)
            throws org.kmipkit.ClientOperationException { return activateById(id, limits, null); }
    /** Executes one Activate request with exchange-local timeout overrides. */
    public ClientBatchResponse activateById(
            UniqueIdentifier id, CodecLimits limits, RequestOptions options)
            throws org.kmipkit.ClientOperationException {
        org.kmipkit.fluent.OperationBuilder builder = request().activate(id);
        if (options != null) builder.withOptions(options);
        return builder.execute(limits);
    }
    /** Executes one Archive request for an explicit identifier. */
    public ClientBatchResponse archiveById(UniqueIdentifier id, CodecLimits limits)
            throws org.kmipkit.ClientOperationException { return archiveById(id, limits, null); }
    /** Executes one Archive request with exchange-local timeout overrides. */
    public ClientBatchResponse archiveById(
            UniqueIdentifier id, CodecLimits limits, RequestOptions options)
            throws org.kmipkit.ClientOperationException {
        org.kmipkit.fluent.OperationBuilder builder = request().archive(id);
        if (options != null) builder.withOptions(options);
        return builder.execute(limits);
    }
    /** Executes one Recover request for an explicit identifier. */
    public ClientBatchResponse recoverById(UniqueIdentifier id, CodecLimits limits)
            throws org.kmipkit.ClientOperationException { return recoverById(id, limits, null); }
    /** Executes one Recover request with exchange-local timeout overrides. */
    public ClientBatchResponse recoverById(
            UniqueIdentifier id, CodecLimits limits, RequestOptions options)
            throws org.kmipkit.ClientOperationException {
        org.kmipkit.fluent.OperationBuilder builder = request().recover(id);
        if (options != null) builder.withOptions(options);
        return builder.execute(limits);
    }
    /** Executes one Locate request with an explicit Attribute collection. */
    public ClientBatchResponse locate(AttributeSet attributes, CodecLimits limits)
            throws org.kmipkit.ClientOperationException { return locate(attributes, limits, null); }
    /** Executes Locate with exchange-local timeout overrides. */
    public ClientBatchResponse locate(
            AttributeSet attributes, CodecLimits limits, RequestOptions options)
            throws org.kmipkit.ClientOperationException {
        org.kmipkit.fluent.LocateBuilder builder = request().locate(attributes);
        if (options != null) builder.withOptions(options);
        return builder.execute(limits);
    }
    /** Executes one Revoke request with an explicit reason and optional date. */
    public ClientBatchResponse revokeById(
            UniqueIdentifier id, RevocationReason reason, Long compromiseOccurrenceDate,
            CodecLimits limits) throws org.kmipkit.ClientOperationException {
        return revokeById(id, reason, compromiseOccurrenceDate, limits, null);
    }
    /** Executes Revoke with exchange-local timeout overrides. */
    public ClientBatchResponse revokeById(
            UniqueIdentifier id, RevocationReason reason, Long compromiseOccurrenceDate,
            CodecLimits limits, RequestOptions options)
            throws org.kmipkit.ClientOperationException {
        org.kmipkit.fluent.RevokeBuilder builder = request().revoke(id, reason);
        if (compromiseOccurrenceDate != null) builder.compromiseOccurrenceDate(compromiseOccurrenceDate);
        if (options != null) builder.withOptions(options);
        return builder.execute(limits);
    }
    public org.kmipkit.extensions.ClientBatchResponse execute(
            org.kmipkit.extensions.ClientBatch batch, org.kmipkit.ttlv.CodecLimits limits)
            throws org.kmipkit.ClientOperationException { return client.execute(batch, limits); }
    public org.kmipkit.extensions.ClientBatchResponse executeWithOptions(
            org.kmipkit.extensions.ClientBatch batch, org.kmipkit.ttlv.CodecLimits limits,
            org.kmipkit.extensions.RequestOptions options) throws org.kmipkit.ClientOperationException {
        return client.executeWithOptions(batch, limits, options);
    }
    public ClientBatchResponse executeWithProfiles(
            org.kmipkit.extensions.ClientBatch batch, CodecLimits limits,
            ProfileValidationSelection selection) throws org.kmipkit.ClientOperationException {
        return client.executeWithProfiles(batch, limits, selection);
    }
    public ClientBatchResponse executeWithProfilesAndOptions(
            org.kmipkit.extensions.ClientBatch batch, CodecLimits limits,
            ProfileValidationSelection selection, RequestOptions options)
            throws org.kmipkit.ClientOperationException {
        return client.executeWithProfilesAndOptions(batch, limits, selection, options);
    }
    public ClientBatchResponse executeWithProfilesAndContext(
            org.kmipkit.extensions.ClientBatch batch, CodecLimits limits,
            ProfileValidationSelection selection, ProfileValidationContext context)
            throws org.kmipkit.ClientOperationException {
        return client.executeWithProfilesAndContext(batch, limits, selection, context);
    }
    public ClientBatchResponse executeWithProfilesAndContextAndOptions(
            org.kmipkit.extensions.ClientBatch batch, CodecLimits limits,
            ProfileValidationSelection selection, ProfileValidationContext context,
            RequestOptions options) throws org.kmipkit.ClientOperationException {
        return client.executeWithProfilesAndContextAndOptions(
                batch, limits, selection, context, options);
    }
    public AsyncOperationOutcome executePoll(byte[] correlationValue, CodecLimits limits)
            throws org.kmipkit.ClientOperationException {
        return client.executePoll(correlationValue, limits);
    }
    public AsyncOperationOutcome executePollWithOptions(
            byte[] correlationValue, CodecLimits limits, RequestOptions options)
            throws org.kmipkit.ClientOperationException {
        return client.executePollWithOptions(correlationValue, limits, options);
    }
    public AsyncOperationOutcome executeCancel(byte[] correlationValue, CodecLimits limits)
            throws org.kmipkit.ClientOperationException {
        return client.executeCancel(correlationValue, limits);
    }
    public AsyncOperationOutcome executeCancelWithOptions(
            byte[] correlationValue, CodecLimits limits, RequestOptions options)
            throws org.kmipkit.ClientOperationException {
        return client.executeCancelWithOptions(correlationValue, limits, options);
    }
    public AsyncOperationOutcome executeProcess(
            byte[] correlationValue, CodecLimits limits, OptionalLong asynchronousIndicator)
            throws org.kmipkit.ClientOperationException {
        return client.executeProcess(correlationValue, limits, asynchronousIndicator);
    }
    public AsyncOperationOutcome executeProcessWithOptions(
            byte[] correlationValue, CodecLimits limits, OptionalLong asynchronousIndicator,
            RequestOptions options) throws org.kmipkit.ClientOperationException {
        return client.executeProcessWithOptions(
                correlationValue, limits, asynchronousIndicator, options);
    }
    public AsyncOperationOutcome executeQueryAsyncRequests(
            CodecLimits limits, @Nullable List<byte[]> correlationValues,
            @Nullable List<Long> operations, OptionalLong asynchronousIndicator)
            throws org.kmipkit.ClientOperationException {
        return client.executeQueryAsyncRequests(
                limits, correlationValues, operations, asynchronousIndicator);
    }
    public AsyncOperationOutcome executeQueryAsyncRequestsWithOptions(
            CodecLimits limits, @Nullable List<byte[]> correlationValues,
            @Nullable List<Long> operations, OptionalLong asynchronousIndicator,
            RequestOptions options) throws org.kmipkit.ClientOperationException {
        return client.executeQueryAsyncRequestsWithOptions(
                limits, correlationValues, operations, asynchronousIndicator, options);
    }
    /** Executes a normative Set Endpoint Role operation containing only Endpoint Role. */
    public ClientBatchItemResult setEndpointRole(long endpointRole, CodecLimits limits)
            throws org.kmipkit.ClientOperationException {
        return client.setEndpointRole(endpointRole, null, limits);
    }
    /** Executes a normative Set Endpoint Role operation with exchange-local timeout overrides. */
    public ClientBatchItemResult setEndpointRole(
            long endpointRole, CodecLimits limits, RequestOptions options)
            throws org.kmipkit.ClientOperationException {
        return client.setEndpointRole(endpointRole, null, limits, options);
    }
    @Override public void close() { client.close(); }
}
