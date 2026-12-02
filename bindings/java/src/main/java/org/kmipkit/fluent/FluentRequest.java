package org.kmipkit.fluent;

import org.kmipkit.extensions.UniqueIdentifier;
import org.kmipkit.extensions.AttributeSet;
import org.kmipkit.extensions.RevocationReason;
import java.util.List;

/** Entry point for one task-oriented, typed client operation. */
public final class FluentRequest {
    private final org.kmipkit.client.KmipClient client;

    private FluentRequest() {
        this.client = null;
    }

    public FluentRequest(org.kmipkit.client.KmipClient client) {
        if (client == null) throw new org.kmipkit.InvalidInputException("client is required");
        this.client = client;
    }

    /** Returns an offline request factory whose builders produce validated batch items without a client. */
    public static FluentRequest offline() {
        return new FluentRequest();
    }
    public PingBuilder ping() { return new PingBuilder(client); }
    public CreateBuilder create() { return new CreateBuilder(client); }
    public CreateSplitKeyBuilder createSplitKey() { return new CreateSplitKeyBuilder(client); }
    public RegisterBuilder register() { return new RegisterBuilder(client); }
    public ActivateBuilder activate() { return new ActivateBuilder(client); }
    public ArchiveBuilder archive() { return new ArchiveBuilder(client); }
    public RecoverBuilder recover() { return new RecoverBuilder(client); }
    public RekeyBuilder rekey() { return new RekeyBuilder(client); }
    public RekeyKeyPairBuilder rekeyKeyPair() { return new RekeyKeyPairBuilder(client); }
    public RecertifyBuilder recertify() { return new RecertifyBuilder(client); }
    public SymmetricKeyBuilder createSymmetricKey() { return new SymmetricKeyBuilder(client); }
    public CreateKeyPairBuilder createKeyPair() { return new CreateKeyPairBuilder(client); }
    public AddAttributeBuilder addAttribute() { return new AddAttributeBuilder(client); }
    public SetAttributeBuilder setAttribute() { return new SetAttributeBuilder(client); }
    public DeleteAttributeBuilder deleteAttribute() { return new DeleteAttributeBuilder(client); }
    public LocateBuilder locate(AttributeSet attributes) {
        return new LocateBuilder(client, attributes);
    }
    public RevokeBuilder revoke(long reasonCode) {
        return new RevokeBuilder(client, reasonCode, null);
    }
    public RevokeBuilder revoke(long reasonCode, String revocationMessage) {
        return new RevokeBuilder(client, reasonCode, revocationMessage);
    }
    public RevokeBuilder revoke(UniqueIdentifier id, RevocationReason reason) {
        if (reason == null) throw new org.kmipkit.InvalidInputException("revocation reason is required");
        RevokeBuilder builder = new RevokeBuilder(client, reason.rawCode(), reason.message().orElse(null));
        return builder.uniqueIdentifier(id);
    }
    /** Begins constructing a KMIP 3.0 Revoke request without a Revocation Reason. */
    public RevokeBuilder revokeWithoutReason() {
        return new RevokeBuilder(client);
    }
    /** Begins constructing a KMIP 3.0 Revoke request without a Revocation Reason for an identifier. */
    public RevokeBuilder revokeWithoutReason(UniqueIdentifier id) {
        return new RevokeBuilder(client).uniqueIdentifier(id);
    }
    public OperationBuilder get(UniqueIdentifier id) { return new OperationBuilder(client, id, false); }
    public GetBuilder get() { return new GetBuilder(client); }
    public OperationBuilder destroy(UniqueIdentifier id) {
        if (id == null) throw new org.kmipkit.InvalidInputException("unique identifier is required");
        return new OperationBuilder(client, id, true);
    }

    /** Omits the Unique Identifier so KMIP 2.x can use the batch ID Placeholder. */
    public OperationBuilder destroy() { return new OperationBuilder(client, null, true); }
    public OperationBuilder activate(UniqueIdentifier id) {
        return new OperationBuilder(client, id, OperationBuilder.Kind.ACTIVATE);
    }
    public OperationBuilder archive(UniqueIdentifier id) {
        return new OperationBuilder(client, id, OperationBuilder.Kind.ARCHIVE);
    }
    public OperationBuilder recover(UniqueIdentifier id) {
        return new OperationBuilder(client, id, OperationBuilder.Kind.RECOVER);
    }
    public CreateCredentialBuilder createCredential(
            AttributeSet attributes, CreateCredentialObject object) {
        return new CreateCredentialBuilder(client, attributes, object);
    }
    public CreateGroupBuilder createGroup(AttributeSet attributes) {
        return new CreateGroupBuilder(client, attributes);
    }
    public CreateUserBuilder createUser(AttributeSet attributes) {
        return new CreateUserBuilder(client, attributes);
    }
    public DeactivateBuilder deactivate(UniqueIdentifier identifier) {
        return new DeactivateBuilder(client, identifier);
    }
    public DecapsulateBuilder decapsulate(UniqueIdentifier identifier, byte[] ciphertext) {
        return new DecapsulateBuilder(client, identifier, ciphertext);
    }
    public EncapsulateBuilder encapsulate(UniqueIdentifier identifier) {
        return new EncapsulateBuilder(client, identifier);
    }
    public ObliterateBuilder obliterate(UniqueIdentifier identifier) {
        return new ObliterateBuilder(client, identifier);
    }
    public GetAttributesBuilder getAttributes(
            UniqueIdentifier id, List<org.kmipkit.extensions.AttributeReference> references) {
        return new GetAttributesBuilder(client, id, references);
    }
    public GetAttributeListBuilder getAttributeList() {
        return new GetAttributeListBuilder(client, null);
    }
    public GetAttributeListBuilder getAttributeList(UniqueIdentifier id) {
        return new GetAttributeListBuilder(client, id);
    }
    public EncryptBuilder encrypt() { return new EncryptBuilder(client); }
    public DecryptBuilder decrypt() { return new DecryptBuilder(client); }
    public SignBuilder sign() { return new SignBuilder(client); }
    public SignatureVerifyBuilder signatureVerify() { return new SignatureVerifyBuilder(client); }
    public MacBuilder mac() { return new MacBuilder(client); }
    public MacVerifyBuilder macVerify() { return new MacVerifyBuilder(client); }
    public HashBuilder hash() { return new HashBuilder(client); }
    public AdjustAttributeBuilder adjustAttribute() { return new AdjustAttributeBuilder(client); }
    public CancelBuilder cancel(byte[] asynchronousCorrelationValue) {
        return new CancelBuilder(client, asynchronousCorrelationValue);
    }
    public CertifyBuilder certify() { return new CertifyBuilder(client); }
    public CheckBuilder check() { return new CheckBuilder(client); }
    public DelegatedLoginBuilder delegatedLogin() {
        try (var empty = org.kmipkit.ttlv.TtlvStructure.create()) {
            return delegatedLogin(empty);
        }
    }

    public DelegatedLoginBuilder delegatedLogin(org.kmipkit.ttlv.TtlvStructure rights) {
        return new DelegatedLoginBuilder(client, rights);
    }
    public DeriveKeyBuilder deriveKey() { return new DeriveKeyBuilder(client); }
    public DiscoverVersionsBuilder discoverVersions() {
        return new DiscoverVersionsBuilder(client);
    }
    public ExportBuilder export() { return new ExportBuilder(client); }
    public GetConstraintsBuilder getConstraints() { return new GetConstraintsBuilder(client); }
    public GetUsageAllocationBuilder getUsageAllocation() {
        return new GetUsageAllocationBuilder(client);
    }
    public ImportBuilder importObject(
            UniqueIdentifier uniqueIdentifier,
            long objectType,
            org.kmipkit.ttlv.TtlvStructure attributes,
            org.kmipkit.ttlv.TtlvStructure anyObject) {
        return new ImportBuilder(client, uniqueIdentifier, objectType, attributes, anyObject);
    }
    public ImportBuilder importObject(
            UniqueIdentifier uniqueIdentifier,
            long objectType,
            AttributeSet attributes,
            org.kmipkit.ttlv.TtlvStructure anyObject) {
        return new ImportBuilder(client, uniqueIdentifier, objectType, attributes, anyObject);
    }
    public InteropBuilder interop(long interopFunction, byte[] interopIdentifier) {
        return new InteropBuilder(client, interopFunction, interopIdentifier);
    }
    public JoinSplitKeyBuilder joinSplitKey(
            long objectType, List<org.kmipkit.extensions.SplitKeyReference> references) {
        return new JoinSplitKeyBuilder(client, objectType, references);
    }
    public LogBuilder log(byte[] logMessage) { return new LogBuilder(client, logMessage); }
    public LogBuilder log(String logMessage) { return new LogBuilder(client, logMessage); }
    public LoginBuilder login() { return new LoginBuilder(client); }
    public LogoutBuilder logout(org.kmipkit.ttlv.TtlvStructure ticket) {
        return new LogoutBuilder(client, ticket);
    }

    public LogoutBuilder logout(Ticket ticket) {
        if (ticket == null) throw new org.kmipkit.InvalidInputException("ticket cannot be null");
        try (org.kmipkit.ttlv.TtlvStructure structure = ticket.toTtlv()) {
            return new LogoutBuilder(client, structure);
        }
    }

    public LogoutBuilder logout(long ticketType, byte[] ticketValue) {
        try (Ticket ticket = Ticket.of(ticketType, ticketValue)) {
            return logout(ticket);
        }
    }
    public ModifyAttributeBuilder modifyAttribute() { return new ModifyAttributeBuilder(client); }
    public ObtainLeaseBuilder obtainLease() { return new ObtainLeaseBuilder(client); }
    public Pkcs11Builder pkcs11Code(long function) {
        return pkcs11Scalar(org.kmipkit.ttlv.TtlvValue.Enumeration(function));
    }

    public Pkcs11Builder pkcs11Vendor(int function) {
        return pkcs11Scalar(org.kmipkit.ttlv.TtlvValue.Integer(function));
    }

    private Pkcs11Builder pkcs11Scalar(org.kmipkit.ttlv.TtlvValue value) {
        try (value; var empty = org.kmipkit.ttlv.TtlvStructure.create();
             var function = FluentPayloadFields.append(empty, 0x42015A, value)) {
            return pkcs11(function);
        }
    }

    public Pkcs11Builder pkcs11(org.kmipkit.ttlv.TtlvStructure function) {
        return new Pkcs11Builder(client, function);
    }
    public PollBuilder poll(byte[] asynchronousCorrelationValue) {
        return new PollBuilder(client, asynchronousCorrelationValue);
    }
    public ProcessBuilder process(byte[] asynchronousCorrelationValue) {
        return new ProcessBuilder(client, asynchronousCorrelationValue);
    }
    public QueryBuilder query() { return new QueryBuilder(client); }
    public QueryAsyncRequestsBuilder queryAsyncRequests() {
        return new QueryAsyncRequestsBuilder(client);
    }
    public ReProvisionBuilder reprovision() { return new ReProvisionBuilder(client); }
    public RngRetrieveBuilder rngRetrieve(int dataLength) {
        return new RngRetrieveBuilder(client, dataLength);
    }
    public RngSeedBuilder rngSeed(byte[] data) { return new RngSeedBuilder(client, data); }
    public SetConstraintsBuilder setConstraints() {
        try (var empty = org.kmipkit.ttlv.TtlvStructure.create()) {
            return setConstraints(empty);
        }
    }

    public SetConstraintsBuilder setConstraints(org.kmipkit.ttlv.TtlvStructure constraints) {
        return new SetConstraintsBuilder(client, constraints);
    }
    public SetDefaultsBuilder setDefaults() { return new SetDefaultsBuilder(client); }
    /**
     * Builds the protocol message only. Use the native client's
     * {@code reverseEndpointRole} to change the transport role on a live TLS channel.
     */
    public SetEndpointRoleBuilder setEndpointRole(long endpointRole) {
        return new SetEndpointRoleBuilder(client, endpointRole);
    }
    public ValidateBuilder validate() { return new ValidateBuilder(client); }
}
