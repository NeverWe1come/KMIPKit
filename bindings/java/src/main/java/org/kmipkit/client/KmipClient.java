package org.kmipkit.client;

import org.kmipkit.fluent.FluentRequest;
import org.kmipkit.extensions.ClientConfiguration;
import org.kmipkit.extensions.TransportConfiguration;
import org.kmipkit.extensions.UniqueIdentifier;
import org.kmipkit.extensions.RequestOptions;
import org.kmipkit.extensions.ClientBatchResponse;
import org.kmipkit.extensions.AttributeSet;
import org.kmipkit.extensions.RevocationReason;
import org.kmipkit.ttlv.CodecLimits;

/** Idiomatic task-oriented facade over the existing typed KMIP client. */
public final class KmipClient implements AutoCloseable {
    private final org.kmipkit.extensions.Client client;
    private KmipClient(org.kmipkit.extensions.Client client) { this.client = client; }
    public static KmipClient create(ClientConfiguration configuration, TransportConfiguration transport) {
        return new KmipClient(org.kmipkit.extensions.Client.create(configuration, transport));
    }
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
    @Override public void close() { client.close(); }
}
