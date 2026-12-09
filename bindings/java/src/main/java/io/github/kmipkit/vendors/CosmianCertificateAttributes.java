package io.github.kmipkit.vendors;

import io.github.kmipkit.Item;
import io.github.kmipkit.spec.Tag;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * Cosmian KMS's <em>Certificate Attributes</em> ({@link
 * Cosmian#TAG_CERTIFICATE_ATTRIBUTES}): the subject and the issuer of the
 * certificate <em>Certify</em> makes, as that server reads them. Every field is
 * a Text String of KMIP's <em>Certificate Attributes</em> (KMIP 2.1 §4.6),
 * named as there: {@link #subjectCn} is <em>Certificate Subject CN</em>. A
 * field left empty is sent empty, as the server wants all of them.
 *
 * <pre>{@code
 * Item subject = new CosmianCertificateAttributes()
 *     .subjectCn("backup-signer")
 *     .subjectO("Example")
 *     .subjectC("ES")
 *     .item();
 * client.certify(new CertifyRequest()
 *     .uniqueIdentifier(publicKey)
 *     .attributes(new Attributes().addItem(subject)));
 * }</pre>
 *
 * <p>The standard way, one attribute per field ({@code
 * addText(Tag.CERTIFICATE_SUBJECT_CN, ...)}), is what KMIP says and what other
 * servers read; Cosmian KMS 5.30.0 refuses it ({@code docs/interop.md}). The
 * same structure as Rust's {@code vendors::cosmian::CertificateAttributes} and
 * C's {@code kmip_item_cosmian_certificate_attributes}. Not safe to change from
 * several threads at once.
 */
public final class CosmianCertificateAttributes {
    // INTEROP
    // Date:     2026-12-08
    // Server:   Cosmian KMS 5.30.0
    // Change:   the subject and issuer of Certify as the server's own
    //           structure (tag 0x540001), every field present, for a program
    //           to send instead of the standard attributes. Nothing sends it
    //           unless the program does; the standard attributes stay what
    //           the rest of the API writes.
    // Reason:   Certify with Certificate Subject CN and the other attributes
    //           of KMIP is refused: "Invalid Request: Certify from Subject:
    //           the subject name is not found in the attributes". With this
    //           structure it succeeds.
    // Standard: KMIP 2.1 §4.6 Certificate Attributes (one attribute per
    //           field) and §6.1.6 Certify.
    // Tested:   VendorsTest (the same item as C's); examples/Certificate.java
    //           with KMIP_VENDOR=cosmian; docs/interop.md.

    /** The tags of the fields, in the order the server's structure has them. */
    private static final int[] TAGS = {
        Tag.CERTIFICATE_SUBJECT_CN,
        Tag.CERTIFICATE_SUBJECT_O,
        Tag.CERTIFICATE_SUBJECT_OU,
        Tag.CERTIFICATE_SUBJECT_EMAIL,
        Tag.CERTIFICATE_SUBJECT_C,
        Tag.CERTIFICATE_SUBJECT_ST,
        Tag.CERTIFICATE_SUBJECT_L,
        Tag.CERTIFICATE_SUBJECT_UID,
        Tag.CERTIFICATE_SUBJECT_SERIAL_NUMBER,
        Tag.CERTIFICATE_SUBJECT_TITLE,
        Tag.CERTIFICATE_SUBJECT_DC,
        Tag.CERTIFICATE_SUBJECT_DN_QUALIFIER,
        Tag.CERTIFICATE_ISSUER_CN,
        Tag.CERTIFICATE_ISSUER_O,
        Tag.CERTIFICATE_ISSUER_OU,
        Tag.CERTIFICATE_ISSUER_EMAIL,
        Tag.CERTIFICATE_ISSUER_C,
        Tag.CERTIFICATE_ISSUER_ST,
        Tag.CERTIFICATE_ISSUER_L,
        Tag.CERTIFICATE_ISSUER_UID,
        Tag.CERTIFICATE_ISSUER_SERIAL_NUMBER,
        Tag.CERTIFICATE_ISSUER_TITLE,
        Tag.CERTIFICATE_ISSUER_DC,
        Tag.CERTIFICATE_ISSUER_DN_QUALIFIER,
    };

    private static final int SUBJECT_CN = 0;
    private static final int SUBJECT_O = 1;
    private static final int SUBJECT_OU = 2;
    private static final int SUBJECT_EMAIL = 3;
    private static final int SUBJECT_C = 4;
    private static final int SUBJECT_ST = 5;
    private static final int SUBJECT_L = 6;
    private static final int SUBJECT_UID = 7;
    private static final int SUBJECT_SERIAL_NUMBER = 8;
    private static final int SUBJECT_TITLE = 9;
    private static final int SUBJECT_DC = 10;
    private static final int SUBJECT_DN_QUALIFIER = 11;
    private static final int ISSUER = 12;

    private final String[] values = new String[TAGS.length];

    /** Every field empty. */
    public CosmianCertificateAttributes() {
        java.util.Arrays.fill(values, "");
    }

    /**
     * A subject with only its common name; every other field empty.
     *
     * @param commonName the <em>Certificate Subject CN</em>
     * @return the attributes
     */
    public static CosmianCertificateAttributes subject(String commonName) {
        return new CosmianCertificateAttributes().subjectCn(commonName);
    }

    private CosmianCertificateAttributes set(int index, String value) {
        values[index] = Objects.requireNonNull(value, "a field of the certificate attributes");
        return this;
    }

    /**
     * <em>Certificate Subject CN</em>: the common name.
     *
     * @param value the field; empty leaves it empty
     * @return these attributes
     */
    public CosmianCertificateAttributes subjectCn(String value) {
        return set(SUBJECT_CN, value);
    }

    /**
     * <em>Certificate Subject O</em>: the organization.
     *
     * @param value the field
     * @return these attributes
     */
    public CosmianCertificateAttributes subjectO(String value) {
        return set(SUBJECT_O, value);
    }

    /**
     * <em>Certificate Subject OU</em>: the organizational unit.
     *
     * @param value the field
     * @return these attributes
     */
    public CosmianCertificateAttributes subjectOu(String value) {
        return set(SUBJECT_OU, value);
    }

    /**
     * <em>Certificate Subject Email</em>.
     *
     * @param value the field
     * @return these attributes
     */
    public CosmianCertificateAttributes subjectEmail(String value) {
        return set(SUBJECT_EMAIL, value);
    }

    /**
     * <em>Certificate Subject C</em>: the country.
     *
     * @param value the field
     * @return these attributes
     */
    public CosmianCertificateAttributes subjectC(String value) {
        return set(SUBJECT_C, value);
    }

    /**
     * <em>Certificate Subject ST</em>: the state or province.
     *
     * @param value the field
     * @return these attributes
     */
    public CosmianCertificateAttributes subjectSt(String value) {
        return set(SUBJECT_ST, value);
    }

    /**
     * <em>Certificate Subject L</em>: the locality.
     *
     * @param value the field
     * @return these attributes
     */
    public CosmianCertificateAttributes subjectL(String value) {
        return set(SUBJECT_L, value);
    }

    /**
     * <em>Certificate Subject UID</em>: the user identifier.
     *
     * @param value the field
     * @return these attributes
     */
    public CosmianCertificateAttributes subjectUid(String value) {
        return set(SUBJECT_UID, value);
    }

    /**
     * <em>Certificate Subject Serial Number</em>.
     *
     * @param value the field
     * @return these attributes
     */
    public CosmianCertificateAttributes subjectSerialNumber(String value) {
        return set(SUBJECT_SERIAL_NUMBER, value);
    }

    /**
     * <em>Certificate Subject Title</em>.
     *
     * @param value the field
     * @return these attributes
     */
    public CosmianCertificateAttributes subjectTitle(String value) {
        return set(SUBJECT_TITLE, value);
    }

    /**
     * <em>Certificate Subject DC</em>: the domain component.
     *
     * @param value the field
     * @return these attributes
     */
    public CosmianCertificateAttributes subjectDc(String value) {
        return set(SUBJECT_DC, value);
    }

    /**
     * <em>Certificate Subject DN Qualifier</em>.
     *
     * @param value the field
     * @return these attributes
     */
    public CosmianCertificateAttributes subjectDnQualifier(String value) {
        return set(SUBJECT_DN_QUALIFIER, value);
    }

    /**
     * <em>Certificate Issuer CN</em>.
     *
     * @param value the field
     * @return these attributes
     */
    public CosmianCertificateAttributes issuerCn(String value) {
        return set(ISSUER + SUBJECT_CN, value);
    }

    /**
     * <em>Certificate Issuer O</em>.
     *
     * @param value the field
     * @return these attributes
     */
    public CosmianCertificateAttributes issuerO(String value) {
        return set(ISSUER + SUBJECT_O, value);
    }

    /**
     * <em>Certificate Issuer OU</em>.
     *
     * @param value the field
     * @return these attributes
     */
    public CosmianCertificateAttributes issuerOu(String value) {
        return set(ISSUER + SUBJECT_OU, value);
    }

    /**
     * <em>Certificate Issuer Email</em>.
     *
     * @param value the field
     * @return these attributes
     */
    public CosmianCertificateAttributes issuerEmail(String value) {
        return set(ISSUER + SUBJECT_EMAIL, value);
    }

    /**
     * <em>Certificate Issuer C</em>.
     *
     * @param value the field
     * @return these attributes
     */
    public CosmianCertificateAttributes issuerC(String value) {
        return set(ISSUER + SUBJECT_C, value);
    }

    /**
     * <em>Certificate Issuer ST</em>.
     *
     * @param value the field
     * @return these attributes
     */
    public CosmianCertificateAttributes issuerSt(String value) {
        return set(ISSUER + SUBJECT_ST, value);
    }

    /**
     * <em>Certificate Issuer L</em>.
     *
     * @param value the field
     * @return these attributes
     */
    public CosmianCertificateAttributes issuerL(String value) {
        return set(ISSUER + SUBJECT_L, value);
    }

    /**
     * <em>Certificate Issuer UID</em>.
     *
     * @param value the field
     * @return these attributes
     */
    public CosmianCertificateAttributes issuerUid(String value) {
        return set(ISSUER + SUBJECT_UID, value);
    }

    /**
     * <em>Certificate Issuer Serial Number</em>.
     *
     * @param value the field
     * @return these attributes
     */
    public CosmianCertificateAttributes issuerSerialNumber(String value) {
        return set(ISSUER + SUBJECT_SERIAL_NUMBER, value);
    }

    /**
     * <em>Certificate Issuer Title</em>.
     *
     * @param value the field
     * @return these attributes
     */
    public CosmianCertificateAttributes issuerTitle(String value) {
        return set(ISSUER + SUBJECT_TITLE, value);
    }

    /**
     * <em>Certificate Issuer DC</em>.
     *
     * @param value the field
     * @return these attributes
     */
    public CosmianCertificateAttributes issuerDc(String value) {
        return set(ISSUER + SUBJECT_DC, value);
    }

    /**
     * <em>Certificate Issuer DN Qualifier</em>.
     *
     * @param value the field
     * @return these attributes
     */
    public CosmianCertificateAttributes issuerDnQualifier(String value) {
        return set(ISSUER + SUBJECT_DN_QUALIFIER, value);
    }

    /**
     * The structure, with every field, the empty ones too: what goes in the
     * attributes of a <em>Certify</em> request ({@code Attributes.addItem}).
     *
     * @return the item
     */
    public Item item() {
        List<Item> fields = new ArrayList<>(TAGS.length);
        for (int index = 0; index < TAGS.length; index++) {
            fields.add(Item.text(TAGS[index], values[index]));
        }
        return Item.structure(Cosmian.TAG_CERTIFICATE_ATTRIBUTES, fields);
    }
}
