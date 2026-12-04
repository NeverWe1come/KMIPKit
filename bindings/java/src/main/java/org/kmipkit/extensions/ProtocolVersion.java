package org.kmipkit.extensions;

/** An exact signed KMIP Protocol Version Major/Minor pair. */
public record ProtocolVersion(int major, int minor) {
    public static final ProtocolVersion V2_0 = new ProtocolVersion(2, 0);
    public static final ProtocolVersion V2_1 = new ProtocolVersion(2, 1);
    public static final ProtocolVersion V3_0 = new ProtocolVersion(3, 0);

    public org.kmipkit.message.ProtocolVersion toMessage() {
        return new org.kmipkit.message.ProtocolVersion(major, minor);
    }

    public org.kmipkit.protocol.VersionGate.ProtocolVersion toVersionGate() {
        return new org.kmipkit.protocol.VersionGate.ProtocolVersion(major, minor);
    }
}
