#nullable enable

namespace KmipKit.Vendors;

/// <summary>
/// Cosmian KMS's Certificate Attributes vendor structure (tag 0x540001)
/// used as the certificate subject/issuer in a Certify request.
/// </summary>
public sealed class CosmianCertificateAttributes
{
    public string? SubjectCn { get; set; }
    public string? SubjectO { get; set; }
    public string? SubjectOu { get; set; }
    public string? SubjectEmail { get; set; }
    public string? SubjectC { get; set; }
    public string? SubjectSt { get; set; }
    public string? SubjectL { get; set; }
    public string? SubjectUid { get; set; }
    public string? SubjectSerialNumber { get; set; }
    public string? SubjectTitle { get; set; }
    public string? SubjectDc { get; set; }
    public string? SubjectDnQualifier { get; set; }

    public string? IssuerCn { get; set; }
    public string? IssuerO { get; set; }
    public string? IssuerOu { get; set; }
    public string? IssuerEmail { get; set; }
    public string? IssuerC { get; set; }
    public string? IssuerSt { get; set; }
    public string? IssuerL { get; set; }
    public string? IssuerUid { get; set; }
    public string? IssuerSerialNumber { get; set; }
    public string? IssuerTitle { get; set; }
    public string? IssuerDc { get; set; }
    public string? IssuerDnQualifier { get; set; }

    public CosmianCertificateAttributes WithSubjectCn(string? v) { SubjectCn = v; return this; }
    public CosmianCertificateAttributes WithSubjectO(string? v) { SubjectO = v; return this; }
    public CosmianCertificateAttributes WithSubjectOu(string? v) { SubjectOu = v; return this; }
    public CosmianCertificateAttributes WithSubjectEmail(string? v) { SubjectEmail = v; return this; }
    public CosmianCertificateAttributes WithSubjectC(string? v) { SubjectC = v; return this; }
    public CosmianCertificateAttributes WithSubjectSt(string? v) { SubjectSt = v; return this; }
    public CosmianCertificateAttributes WithSubjectL(string? v) { SubjectL = v; return this; }
    public CosmianCertificateAttributes WithSubjectUid(string? v) { SubjectUid = v; return this; }
    public CosmianCertificateAttributes WithSubjectSerialNumber(string? v) { SubjectSerialNumber = v; return this; }
    public CosmianCertificateAttributes WithSubjectTitle(string? v) { SubjectTitle = v; return this; }
    public CosmianCertificateAttributes WithSubjectDc(string? v) { SubjectDc = v; return this; }
    public CosmianCertificateAttributes WithSubjectDnQualifier(string? v) { SubjectDnQualifier = v; return this; }

    public CosmianCertificateAttributes WithIssuerCn(string? v) { IssuerCn = v; return this; }
    public CosmianCertificateAttributes WithIssuerO(string? v) { IssuerO = v; return this; }
    public CosmianCertificateAttributes WithIssuerOu(string? v) { IssuerOu = v; return this; }
    public CosmianCertificateAttributes WithIssuerEmail(string? v) { IssuerEmail = v; return this; }
    public CosmianCertificateAttributes WithIssuerC(string? v) { IssuerC = v; return this; }
    public CosmianCertificateAttributes WithIssuerSt(string? v) { IssuerSt = v; return this; }
    public CosmianCertificateAttributes WithIssuerL(string? v) { IssuerL = v; return this; }
    public CosmianCertificateAttributes WithIssuerUid(string? v) { IssuerUid = v; return this; }
    public CosmianCertificateAttributes WithIssuerSerialNumber(string? v) { IssuerSerialNumber = v; return this; }
    public CosmianCertificateAttributes WithIssuerTitle(string? v) { IssuerTitle = v; return this; }
    public CosmianCertificateAttributes WithIssuerDc(string? v) { IssuerDc = v; return this; }
    public CosmianCertificateAttributes WithIssuerDnQualifier(string? v) { IssuerDnQualifier = v; return this; }

    /// <summary>Builds the vendor structure as an <see cref="Item"/>.</summary>
    public unsafe Item ToItem()
    {
        using var arena = new MarshalArena();
        var c = (KmipCosmianCertificateAttributes*)arena.Alloc((nuint)sizeof(KmipCosmianCertificateAttributes));
        c->Size = (nuint)sizeof(KmipCosmianCertificateAttributes);
        c->SubjectCn = arena.WriteText(SubjectCn, "CosmianCertificateAttributes.SubjectCn");
        c->SubjectO = arena.WriteText(SubjectO, "CosmianCertificateAttributes.SubjectO");
        c->SubjectOu = arena.WriteText(SubjectOu, "CosmianCertificateAttributes.SubjectOu");
        c->SubjectEmail = arena.WriteText(SubjectEmail, "CosmianCertificateAttributes.SubjectEmail");
        c->SubjectC = arena.WriteText(SubjectC, "CosmianCertificateAttributes.SubjectC");
        c->SubjectSt = arena.WriteText(SubjectSt, "CosmianCertificateAttributes.SubjectSt");
        c->SubjectL = arena.WriteText(SubjectL, "CosmianCertificateAttributes.SubjectL");
        c->SubjectUid = arena.WriteText(SubjectUid, "CosmianCertificateAttributes.SubjectUid");
        c->SubjectSerialNumber = arena.WriteText(SubjectSerialNumber, "CosmianCertificateAttributes.SubjectSerialNumber");
        c->SubjectTitle = arena.WriteText(SubjectTitle, "CosmianCertificateAttributes.SubjectTitle");
        c->SubjectDc = arena.WriteText(SubjectDc, "CosmianCertificateAttributes.SubjectDc");
        c->SubjectDnQualifier = arena.WriteText(SubjectDnQualifier, "CosmianCertificateAttributes.SubjectDnQualifier");
        c->IssuerCn = arena.WriteText(IssuerCn, "CosmianCertificateAttributes.IssuerCn");
        c->IssuerO = arena.WriteText(IssuerO, "CosmianCertificateAttributes.IssuerO");
        c->IssuerOu = arena.WriteText(IssuerOu, "CosmianCertificateAttributes.IssuerOu");
        c->IssuerEmail = arena.WriteText(IssuerEmail, "CosmianCertificateAttributes.IssuerEmail");
        c->IssuerC = arena.WriteText(IssuerC, "CosmianCertificateAttributes.IssuerC");
        c->IssuerSt = arena.WriteText(IssuerSt, "CosmianCertificateAttributes.IssuerSt");
        c->IssuerL = arena.WriteText(IssuerL, "CosmianCertificateAttributes.IssuerL");
        c->IssuerUid = arena.WriteText(IssuerUid, "CosmianCertificateAttributes.IssuerUid");
        c->IssuerSerialNumber = arena.WriteText(IssuerSerialNumber, "CosmianCertificateAttributes.IssuerSerialNumber");
        c->IssuerTitle = arena.WriteText(IssuerTitle, "CosmianCertificateAttributes.IssuerTitle");
        c->IssuerDc = arena.WriteText(IssuerDc, "CosmianCertificateAttributes.IssuerDc");
        c->IssuerDnQualifier = arena.WriteText(IssuerDnQualifier, "CosmianCertificateAttributes.IssuerDnQualifier");
        return Item.TakeNative(
            Native.kmip_item_cosmian_certificate_attributes((nint)c),
            "invalid CosmianCertificateAttributes");
    }
}
