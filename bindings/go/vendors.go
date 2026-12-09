package kmipkit

// The structures of vendors that are more than a tag, written by hand next
// to the tables of their names (VendorTag): the Go side of
// kmipkit::vendors::cosmian in Rust.

/*
#include "kmipkit.h"
*/
import "C"

// CosmianCertificateAttributes is Cosmian KMS's Certificate Attributes (its
// tag 0x540001): the subject and the issuer of the certificate Certify
// makes, as that server reads them. Every field is a Text String of KMIP's
// Certificate Attributes (KMIP 2.1 §4.6), named as there: SubjectCN is
// Certificate Subject CN. A field left empty is sent empty, as the server
// wants all of them.
//
// It goes in the request as an attribute of the vendor:
//
//	attributes := kmipkit.NewAttributes().Add(kmipkit.CosmianCertificateAttributes{
//		SubjectCN: "backup-signer", SubjectO: "Example", SubjectC: "ES",
//	}.Item())
//
// The standard way, one attribute per field
// (AddText(TagCertificateSubjectCN, ...)), is what KMIP says and what other
// servers read; Cosmian KMS 5.30.0 refuses it (docs/interop.md).
//
// INTEROP (2026-12-09, Cosmian KMS 5.30.0): the server reads the subject of
// Certify only from this structure of its own. Standard: KMIP 2.1 §4.6
// defines one attribute per field (Certificate Subject CN...), which is
// what the library sends unless this is given.
type CosmianCertificateAttributes struct {
	// SubjectCN is Certificate Subject CN: the common name.
	SubjectCN string
	// SubjectO is Certificate Subject O: the organization.
	SubjectO string
	// SubjectOU is Certificate Subject OU: the organizational unit.
	SubjectOU string
	// SubjectEmail is Certificate Subject Email.
	SubjectEmail string
	// SubjectC is Certificate Subject C: the country.
	SubjectC string
	// SubjectST is Certificate Subject ST: the state or province.
	SubjectST string
	// SubjectL is Certificate Subject L: the locality.
	SubjectL string
	// SubjectUID is Certificate Subject UID: the user identifier.
	SubjectUID string
	// SubjectSerialNumber is Certificate Subject Serial Number.
	SubjectSerialNumber string
	// SubjectTitle is Certificate Subject Title.
	SubjectTitle string
	// SubjectDC is Certificate Subject DC: the domain component.
	SubjectDC string
	// SubjectDNQualifier is Certificate Subject DN Qualifier.
	SubjectDNQualifier string
	// IssuerCN is Certificate Issuer CN.
	IssuerCN string
	// IssuerO is Certificate Issuer O.
	IssuerO string
	// IssuerOU is Certificate Issuer OU.
	IssuerOU string
	// IssuerEmail is Certificate Issuer Email.
	IssuerEmail string
	// IssuerC is Certificate Issuer C.
	IssuerC string
	// IssuerST is Certificate Issuer ST.
	IssuerST string
	// IssuerL is Certificate Issuer L.
	IssuerL string
	// IssuerUID is Certificate Issuer UID.
	IssuerUID string
	// IssuerSerialNumber is Certificate Issuer Serial Number.
	IssuerSerialNumber string
	// IssuerTitle is Certificate Issuer Title.
	IssuerTitle string
	// IssuerDC is Certificate Issuer DC.
	IssuerDC string
	// IssuerDNQualifier is Certificate Issuer DN Qualifier.
	IssuerDNQualifier string
}

// Item is the structure with every field, the empty ones too, as an
// attribute of the vendor for a Certify request (Attributes.Add); nil if a
// field holds a zero byte or is not UTF-8.
func (c CosmianCertificateAttributes) Item() *Item {
	a := newArena()
	defer a.free()
	s := (*C.kmip_cosmian_certificate_attributes)(a.alloc(C.sizeof_kmip_cosmian_certificate_attributes))
	s.size = C.sizeof_kmip_cosmian_certificate_attributes
	s.subject_cn = a.cText(c.SubjectCN)
	s.subject_o = a.cText(c.SubjectO)
	s.subject_ou = a.cText(c.SubjectOU)
	s.subject_email = a.cText(c.SubjectEmail)
	s.subject_c = a.cText(c.SubjectC)
	s.subject_st = a.cText(c.SubjectST)
	s.subject_l = a.cText(c.SubjectL)
	s.subject_uid = a.cText(c.SubjectUID)
	s.subject_serial_number = a.cText(c.SubjectSerialNumber)
	s.subject_title = a.cText(c.SubjectTitle)
	s.subject_dc = a.cText(c.SubjectDC)
	s.subject_dn_qualifier = a.cText(c.SubjectDNQualifier)
	s.issuer_cn = a.cText(c.IssuerCN)
	s.issuer_o = a.cText(c.IssuerO)
	s.issuer_ou = a.cText(c.IssuerOU)
	s.issuer_email = a.cText(c.IssuerEmail)
	s.issuer_c = a.cText(c.IssuerC)
	s.issuer_st = a.cText(c.IssuerST)
	s.issuer_l = a.cText(c.IssuerL)
	s.issuer_uid = a.cText(c.IssuerUID)
	s.issuer_serial_number = a.cText(c.IssuerSerialNumber)
	s.issuer_title = a.cText(c.IssuerTitle)
	s.issuer_dc = a.cText(c.IssuerDC)
	s.issuer_dn_qualifier = a.cText(c.IssuerDNQualifier)
	if a.err != nil {
		return nil
	}
	return ownedByC(C.kmip_item_cosmian_certificate_attributes(s))
}
