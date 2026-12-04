package org.kmipkit.extensions;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import org.jspecify.annotations.Nullable;
import org.kmipkit.InvalidInputException;
import org.kmipkit.ttlv.TtlvStructure;

/** Server-to-Client capabilities advertised during Query negotiations. */
public final class S2cCapabilities {
    private static final int MAX_CAPABILITY_ITEMS = 1024;
    private static final long MAX_UINT32 = 0xFFFF_FFFFL;

    private List<Long> operations = new ArrayList<>();
    private List<Long> objectTypes = new ArrayList<>();
    private @Nullable String vendorIdentification;
    private List<Long> extensionTags = new ArrayList<>();
    private List<ExtensionInformation> extensionInformation = List.of();
    private @Nullable TtlvStructure serverInformation;
    private List<String> applicationNamespaces = List.of();
    private List<Long> attestationTypes = List.of();
    private List<TtlvStructure> rngParameters = List.of();
    private List<TtlvStructure> profileInformation = List.of();
    private List<TtlvStructure> validationInformation = List.of();
    private List<TtlvStructure> capabilityInformation = List.of();
    private List<Long> clientRegistrationMethods = List.of();
    private @Nullable TtlvStructure defaultsInformation;
    private @Nullable TtlvStructure protectionStorageMasks;
    private List<TtlvStructure> credentialInformation = List.of();

    public S2cCapabilities() {}

    public S2cCapabilities(
            List<Long> operations,
            List<Long> objectTypes,
            @Nullable String vendorIdentification,
            List<Long> extensionTags) {
        this.operations = validateAndCopy(operations, "operations");
        this.objectTypes = validateAndCopy(objectTypes, "objectTypes");
        this.vendorIdentification = vendorIdentification;
        this.extensionTags = validateAndCopy(extensionTags, "extensionTags");
    }

    private static List<Long> validateAndCopy(List<Long> values, String fieldName) {
        if (values == null) {
            return new ArrayList<>();
        }
        if (values.size() > MAX_CAPABILITY_ITEMS) {
            throw new InvalidInputException(fieldName + " exceeds maximum allowed items (" + MAX_CAPABILITY_ITEMS + ")");
        }
        List<Long> copy = new ArrayList<>(values.size());
        for (Long v : values) {
            if (v == null) {
                throw new InvalidInputException(fieldName + " contains null element");
            }
            if (v < 0L || v > MAX_UINT32) {
                throw new InvalidInputException(fieldName + " element out of uint32 range [0..0xFFFFFFFF]: " + v);
            }
            copy.add(v);
        }
        return copy;
    }

    public List<Long> operations() { return Collections.unmodifiableList(operations); }
    public S2cCapabilities operations(List<Long> ops) {
        this.operations = validateAndCopy(ops, "operations");
        return this;
    }

    public List<Long> objectTypes() { return Collections.unmodifiableList(objectTypes); }
    public S2cCapabilities objectTypes(List<Long> types) {
        this.objectTypes = validateAndCopy(types, "objectTypes");
        return this;
    }

    public @Nullable String vendorIdentification() { return vendorIdentification; }
    public S2cCapabilities vendorIdentification(@Nullable String vendorId) {
        this.vendorIdentification = vendorId;
        return this;
    }

    public List<Long> extensionTags() { return Collections.unmodifiableList(extensionTags); }
    /** @deprecated Supply named descriptors with {@link #extensionInformation(List)}. */
    @Deprecated
    public S2cCapabilities extensionTags(List<Long> tags) {
        this.extensionTags = validateAndCopy(tags, "extensionTags");
        this.extensionInformation = List.of();
        return this;
    }

    /**
     * Sets the ordered extension descriptors to advertise.
     * Values are borrowed and must remain open until building the payload or dispatching the batch returns.
     */
    public S2cCapabilities extensionInformation(List<ExtensionInformation> information) {
        if (information == null || information.size() > MAX_CAPABILITY_ITEMS) {
            throw new InvalidInputException("invalid extension information list");
        }
        var copy = new ArrayList<ExtensionInformation>(information.size());
        for (var entry : information) {
            if (entry == null) {
                throw new InvalidInputException("extension information entry is required");
            }
            copy.add(entry);
        }
        this.extensionInformation = List.copyOf(copy);
        this.extensionTags = List.of();
        return this;
    }

    /** Returns the advertised descriptors in wire order. */
    public List<ExtensionInformation> extensionInformation() {
        return extensionInformation;
    }

    long[] extensionInformationHandles() {
        long[] handles = new long[extensionInformation.size()];
        for (int i = 0; i < handles.length; i++) {
            handles[i] = extensionInformation.get(i).handle();
        }
        return handles;
    }

    public @Nullable TtlvStructure serverInformation() { return serverInformation; }
    public S2cCapabilities serverInformation(@Nullable TtlvStructure value) {
        this.serverInformation = value;
        return this;
    }

    public List<String> applicationNamespaces() { return applicationNamespaces; }
    public S2cCapabilities applicationNamespaces(List<String> namespaces) {
        if (namespaces == null || namespaces.size() > MAX_CAPABILITY_ITEMS) {
            throw new InvalidInputException("invalid application namespaces list");
        }
        var copy = new ArrayList<String>(namespaces.size());
        for (String ns : namespaces) {
            if (ns == null) throw new InvalidInputException("application namespace entry is required");
            copy.add(ns);
        }
        this.applicationNamespaces = List.copyOf(copy);
        return this;
    }

    public List<Long> attestationTypes() { return attestationTypes; }
    public S2cCapabilities attestationTypes(List<Long> types) {
        this.attestationTypes = List.copyOf(validateAndCopy(types, "attestationTypes"));
        return this;
    }

    public List<TtlvStructure> rngParameters() { return rngParameters; }
    public S2cCapabilities rngParameters(List<TtlvStructure> items) {
        this.rngParameters = validateStructureList(items, "rngParameters");
        return this;
    }

    public List<TtlvStructure> profileInformation() { return profileInformation; }
    public S2cCapabilities profileInformation(List<TtlvStructure> items) {
        this.profileInformation = validateStructureList(items, "profileInformation");
        return this;
    }

    public List<TtlvStructure> validationInformation() { return validationInformation; }
    public S2cCapabilities validationInformation(List<TtlvStructure> items) {
        this.validationInformation = validateStructureList(items, "validationInformation");
        return this;
    }

    public List<TtlvStructure> capabilityInformation() { return capabilityInformation; }
    public S2cCapabilities capabilityInformation(List<TtlvStructure> items) {
        this.capabilityInformation = validateStructureList(items, "capabilityInformation");
        return this;
    }

    public List<Long> clientRegistrationMethods() { return clientRegistrationMethods; }
    public S2cCapabilities clientRegistrationMethods(List<Long> methods) {
        this.clientRegistrationMethods = List.copyOf(validateAndCopy(methods, "clientRegistrationMethods"));
        return this;
    }

    public @Nullable TtlvStructure defaultsInformation() { return defaultsInformation; }
    public S2cCapabilities defaultsInformation(@Nullable TtlvStructure value) {
        this.defaultsInformation = value;
        return this;
    }

    public @Nullable TtlvStructure protectionStorageMasks() { return protectionStorageMasks; }
    public S2cCapabilities protectionStorageMasks(@Nullable TtlvStructure value) {
        this.protectionStorageMasks = value;
        return this;
    }

    public List<TtlvStructure> credentialInformation() { return credentialInformation; }
    public S2cCapabilities credentialInformation(List<TtlvStructure> items) {
        this.credentialInformation = validateStructureList(items, "credentialInformation");
        return this;
    }

    private static List<TtlvStructure> validateStructureList(List<TtlvStructure> items, String name) {
        if (items == null || items.size() > MAX_CAPABILITY_ITEMS) {
            throw new InvalidInputException("invalid " + name + " list");
        }
        var copy = new ArrayList<TtlvStructure>(items.size());
        for (var entry : items) {
            if (entry == null) throw new InvalidInputException(name + " entry is required");
            copy.add(entry);
        }
        return List.copyOf(copy);
    }

    static long[] structureHandles(List<TtlvStructure> items) {
        long[] handles = new long[items.size()];
        for (int i = 0; i < handles.length; i++) {
            handles[i] = items.get(i).handle();
        }
        return handles;
    }

    long serverInformationHandle() {
        return serverInformation == null ? 0L : serverInformation.handle();
    }

    long defaultsInformationHandle() {
        return defaultsInformation == null ? 0L : defaultsInformation.handle();
    }

    long protectionStorageMasksHandle() {
        return protectionStorageMasks == null ? 0L : protectionStorageMasks.handle();
    }

}
