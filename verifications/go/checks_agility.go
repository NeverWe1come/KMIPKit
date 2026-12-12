package main

// What changing keys and algorithms over time needs of a server: where the
// Name of a key goes when it is re-keyed, whether the old key still opens
// what it encrypted, how the key in use is found again, whether a batch can
// re-encrypt without the plaintext leaving the server, and the attributes
// that say how safe a key must be. Each row measures something a later
// choice of the library depends on (docs/decisions/0036-crypto-agility.md).
//
// The counterpart of verifications/rust/src/checks/agility.rs.

import (
	"fmt"
	"time"

	kmipkit "github.com/NeverWe1come/KMIPKit/bindings/go"
)

// agilityPlaintext is the plaintext the checks encrypt.
var agilityPlaintext = []byte("kmipkit crypto-agility")

func checksAgility(s *session) {
	agilityReKey(s)
	agilityFindingTheKeyInUse(s)
	agilityReEncrypting(s)
	agilityReplacing(s)
	agilityProtection(s)
	agilityPolicyObjects(s)
	agilityEnforcing(s)
}

// ---- What the checks of this file share ------------------------------------

// sealed is what Encrypt returns that Decrypt needs back: the ciphertext,
// and the IV and the tag the server chose (the server's default mode may be
// GCM).
type sealed struct {
	data []byte
	iv   []byte
	tag  []byte
}

// sealedOf is what an Encrypt returned; fails the check if it has no data.
func (s *session) sealedOf(encrypted *kmipkit.EncryptResponse) (sealed, bool) {
	if encrypted.Data == nil {
		return sealed{}, s.failWrong("Encrypt returned no data")
	}
	return sealed{data: encrypted.Data, iv: encrypted.IVCounterNonce, tag: encrypted.AuthenticatedEncryptionTag}, true
}

// decryptRequest is a Decrypt of it with id.
func (c sealed) decryptRequest(id string) *kmipkit.DecryptRequest {
	return &kmipkit.DecryptRequest{
		UniqueIdentifier:           kmipkit.TextID(id),
		Data:                       kmipkit.DataBytes(c.data),
		IVCounterNonce:             c.iv,
		AuthenticatedEncryptionTag: c.tag,
	}
}

// agilityKeyWithCiphertext is an Active AES key and what it encrypted.
func (s *session) agilityKeyWithCiphertext(bits int32) (string, sealed, bool) {
	id, ok := s.activeAES(bits, cipherUsage)
	if !ok {
		return "", sealed{}, false
	}
	encrypted := &kmipkit.EncryptResponse{}
	if !s.send("Encrypt", kmipkit.NewEncryptRequest(kmipkit.TextID(id), agilityPlaintext), encrypted) {
		return "", sealed{}, false
	}
	ciphertext, ok := s.sealedOf(encrypted)
	return id, ciphertext, ok
}

// agilityDecrypt is Decrypt of ciphertext with id: the plaintext.
func (s *session) agilityDecrypt(step, id string, ciphertext sealed) ([]byte, bool) {
	decrypted := &kmipkit.DecryptResponse{}
	if !s.send(step, ciphertext.decryptRequest(id), decrypted) {
		return nil, false
	}
	if decrypted.Data == nil {
		return nil, s.failWrong("%s returned no data", step)
	}
	return decrypted.Data, true
}

// agilityNames is the names of an object, as text.
func (s *session) agilityNames(id string) ([]string, bool) {
	found, ok := s.attributes(id, kmipkit.TagName)
	if !ok {
		return nil, false
	}
	names := []string{}
	for _, each := range found {
		if name, ok := nameText(each); ok {
			names = append(names, name)
		}
	}
	return names, true
}

// agilityCreate is Create: an AES key with these attributes besides its
// algorithm, length and usage, and a Name if name is not "".
func (s *session) agilityCreate(bits int32, name string, extra ...*kmipkit.Item) (string, bool) {
	attributes := kmipkit.NewAttributes().
		Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES)).
		AddInteger(kmipkit.TagCryptographicLength, bits)
	if name != "" {
		attributes.AddName(name, 0)
	}
	attributes.Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask, cipherUsage))
	for _, each := range extra {
		attributes.Add(each)
	}
	created := &kmipkit.CreateResponse{}
	if !s.send("Create", &kmipkit.CreateRequest{
		ObjectType: kmipkit.ObjectTypeSymmetricKey,
		Attributes: attributes,
	}, created) {
		return "", false
	}
	s.track(created.UniqueIdentifier.Text)
	return created.UniqueIdentifier.Text, true
}

// ---- Re-key ------------------------------------------------------------------------

func reKeyMovesTheName(s *session) bool {
	old, ok := s.activeAES(256, cipherUsage)
	if !ok {
		return false
	}
	before, ok := s.agilityNames(old)
	if !ok {
		return false
	}
	if len(before) == 0 {
		return s.failWrong("the key has no Name before Re-key")
	}
	name := before[0]
	replacement, ok := s.reKey(old, nil)
	if !ok {
		return false
	}
	onNew, ok := s.agilityNames(replacement)
	if !ok {
		return false
	}
	onOld, ok := s.agilityNames(old)
	if !ok {
		return false
	}
	s.note("Names of the new key: %s; of the old key: %s", quotedList(onNew), quotedList(onOld))
	// 2.1 §6.1.46, Re-key Attribute Requirements: "Set to the name(s) of
	// the existing key; all name attributes are removed from the existing
	// key".
	hasName := false
	for _, each := range onNew {
		hasName = hasName || each == name
	}
	return s.ensure(hasName, "the new key does not have the Name %s", name) &&
		s.ensure(len(onOld) == 0, "the old key still has the Name: %s", quotedList(onOld))
}

func reKeyOldKeyDecrypts(s *session) bool {
	old, ciphertext, ok := s.agilityKeyWithCiphertext(256)
	if !ok {
		return false
	}
	if _, ok := s.reKey(old, nil); !ok {
		return false
	}
	state, ok := s.state(old)
	if !ok {
		return false
	}
	s.note("State of the old key after Re-key: %s", enumName(kmipkit.TagState, uint32(state)))
	opened, ok := s.agilityDecrypt("Decrypt with the old key", old, ciphertext)
	return ok && s.ensure(bytesEqual(opened, agilityPlaintext), "the old key decrypted to something else")
}

func reKeyNewLength(s *session) bool {
	old, ok := s.activeAES(128, cipherUsage)
	if !ok {
		return false
	}
	answer := &kmipkit.ReKeyResponse{}
	if !s.send("Re-key", &kmipkit.ReKeyRequest{
		UniqueIdentifier: kmipkit.TextID(old),
		Attributes:       kmipkit.NewAttributes().AddInteger(kmipkit.TagCryptographicLength, 256),
	}, answer) {
		return false
	}
	s.track(answer.UniqueIdentifier.Text)
	key, ok := s.getBytes(answer.UniqueIdentifier.Text)
	return ok && s.ensure(len(key) == 32, "the new key has %d bits", len(key)*8)
}

func agilityReKey(s *session) {
	s.check(areaAgility, "Re-key: the Name moves to the new key", "an Active AES key with a Name",
		"Create (with a Name); Activate; Re-key; Get Attributes (Name) of both", reKeyMovesTheName)
	s.check(areaAgility, "Re-key: the old key still decrypts", "what it encrypted before",
		"Create; Activate; Encrypt; Re-key; Get Attributes (State) of the old key; Decrypt with it",
		reKeyOldKeyDecrypts)
	s.check(areaAgility, "Re-key: a new Cryptographic Length", "AES-128 to AES-256",
		"Create (AES-128); Activate; Re-key (Attributes: Cryptographic Length 256); Get the new key",
		reKeyNewLength)
}

// ---- Finding the key in use ----------------------------------------------------------

func locateByNameAndState(s *session) bool {
	name := s.newName()
	old, ok := s.agilityCreate(256, name)
	if !ok || !s.activate(old) {
		return false
	}
	replacement, ok := s.reKey(old, nil)
	if !ok {
		return false
	}
	found, ok := s.locate(named(name).Add(kmipkit.Enumeration(kmipkit.TagState, kmipkit.StateActive)), nil, nil)
	return ok && s.ensure(onlyID(found.UniqueIdentifiers, replacement), "Locate found %s; the key in use is %s",
		idsLine(found.UniqueIdentifiers), replacement)
}

func locateByRotateNameAndLatest(s *session) bool {
	value := s.newName()
	old, ok := s.agilityCreate(256, "", rotateName(s, value))
	if !ok || !s.activate(old) {
		return false
	}
	replacement, ok := s.reKey(old, nil)
	if !ok {
		return false
	}
	found, ok := s.locate(kmipkit.NewAttributes().
		Add(rotateName(s, value)).
		Add(kmipkit.Boolean(kmipkit.TagRotateLatest, true)), nil, nil)
	return ok && s.ensure(onlyID(found.UniqueIdentifiers, replacement), "Locate found %s; the latest key is %s",
		idsLine(found.UniqueIdentifiers), replacement)
}

func agilityFindingTheKeyInUse(s *session) {
	s.check(areaAgility, "Locate by Name and State: the key in use after Re-key", "Name and State Active",
		"Create (with a Name); Activate; Re-key; Locate (Name, State Active)", locateByNameAndState)
	s.check(areaAgility, "Locate by Rotate Name and Rotate Latest", "after Re-key",
		"Create (Rotate Name); Activate; Re-key; Locate (Rotate Name, Rotate Latest true)",
		locateByRotateNameAndLatest)
}

// ---- Re-encrypting -------------------------------------------------------------------

func batchEphemeralReEncrypt(s *session) bool {
	old, ciphertext, ok := s.agilityKeyWithCiphertext(256)
	if !ok {
		return false
	}
	replacement, ok := s.activeAES(256, cipherUsage)
	if !ok {
		return false
	}
	batch := kmipkit.NewBatch()
	decrypted := &kmipkit.DecryptResponse{}
	encrypted := &kmipkit.EncryptResponse{}
	decryptReceipt := batch.Add(ciphertext.decryptRequest(old), decrypted)
	encryptReceipt := batch.Add(&kmipkit.EncryptRequest{
		UniqueIdentifier: kmipkit.TextID(replacement),
		Data:             kmipkit.DataOutputOf(kmipkit.DataDecrypt),
	}, encrypted)
	if err := batch.Ephemeral(decryptReceipt); err != nil {
		return s.failStep("Batch", err)
	}
	results, ok := s.sendBatch("Batch", batch)
	if !ok {
		return false
	}
	if answer := results.Err(decryptReceipt); answer != nil {
		return s.failStep("Decrypt (Ephemeral)", answer)
	}
	if answer := results.Err(encryptReceipt); answer != nil {
		return s.failStep("Encrypt (the output of the Decrypt)", answer)
	}
	rewrapped, ok := s.sealedOf(encrypted)
	if !ok || !s.ensure(decrypted.Data == nil, "the server returned the plaintext of the ephemeral Decrypt") {
		return false
	}
	opened, ok := s.agilityDecrypt("Decrypt with the new key", replacement, rewrapped)
	return ok && s.ensure(bytesEqual(opened, agilityPlaintext),
		"the new key decrypted to %d bytes, not the %d of the plaintext: %s",
		len(opened), len(agilityPlaintext), kitHex(opened[:min(len(opened), 32)]))
}

func agilityReEncrypting(s *session) {
	s.check(areaAgility, "Batch: Decrypt with Ephemeral, then Encrypt of its output", "from one AES key to another",
		"Encrypt with a key; one message with Decrypt (Ephemeral) and Encrypt (Data: the output of the "+
			"Decrypt) with another; Decrypt with that one",
		batchEphemeralReEncrypt)
}

// ---- Replacing -----------------------------------------------------------------------

func replacementLinksByTheClient(s *session) bool {
	old, ok := s.createAES(256, cipherUsage)
	if !ok {
		return false
	}
	replacement, ok := s.createAES(256, cipherUsage)
	if !ok {
		return false
	}
	for _, link := range []struct {
		from     string
		linkType kmipkit.LinkType
		to       string
	}{
		{old, kmipkit.LinkTypeReplacementObjectLink, replacement},
		{replacement, kmipkit.LinkTypeReplacedObjectLink, old},
	} {
		if !s.send("Add Attribute", &kmipkit.AddAttributeRequest{
			UniqueIdentifier: kmipkit.TextID(link.from),
			NewAttribute:     s.makeLinkAttribute(link.linkType, link.to),
		}, &kmipkit.AddAttributeResponse{}) {
			return false
		}
	}
	return s.expectLink(old, kmipkit.LinkTypeReplacementObjectLink, replacement) &&
		s.expectLink(replacement, kmipkit.LinkTypeReplacedObjectLink, old)
}

// agilityReplacements are the objects id links to as its replacement.
func (s *session) agilityReplacements(id string) ([]string, bool) {
	found, ok := s.attributes(id, s.linkTag(kmipkit.LinkTypeReplacementObjectLink))
	if !ok {
		return nil, false
	}
	replacements := []string{}
	for _, each := range found {
		switch each.Tag {
		case kmipkit.TagLink:
			if childEnumeration(each, kmipkit.TagLinkType) == uint32(kmipkit.LinkTypeReplacementObjectLink) {
				if linked, ok := childText(each, kmipkit.TagLinkedObjectIdentifier); ok {
					replacements = append(replacements, linked)
				}
			}
		case kmipkit.TagReplacementObjectLink:
			if linked, ok := itemText(each); ok {
				replacements = append(replacements, linked)
			}
		}
	}
	return replacements, true
}

func rotateAutomaticShortInterval(s *session) bool {
	id, ok := s.agilityCreate(256, "",
		kmipkit.Boolean(kmipkit.TagRotateAutomatic, true),
		kmipkit.Interval(kmipkit.TagRotateInterval, 1))
	if !ok || !s.activate(id) {
		return false
	}
	time.Sleep(3 * time.Second)
	// A key the server rotated links to its replacement (2.1 §4.48: Rotate
	// Automatic), which is destroyed with the rest.
	replacements, ok := s.agilityReplacements(id)
	if !ok {
		return false
	}
	for _, replacement := range replacements {
		s.track(replacement)
	}
	generation, ok := s.attribute(id, kmipkit.TagRotateGeneration)
	if !ok {
		return false
	}
	s.note("Rotate Generation of the key: %s; its replacements: %s", optionalLine(generation),
		quotedList(replacements))
	return s.ensure(len(replacements) > 0, "the key has no replacement 3 seconds later")
}

func agilityReplacing(s *session) {
	s.check(areaAgility, "Replacement links written by the client", "Replacement Object and Replaced Object",
		"Create two AES keys; Add Attribute (Link: Replacement Object) to the first and (Link: Replaced "+
			"Object) to the second; Get Attributes (Link)",
		replacementLinksByTheClient)
	s.check(areaAgility, "Rotate Automatic: a short interval rotates the key",
		"Rotate Interval of 1 second, 3 seconds later",
		"Create (Rotate Automatic true, Rotate Interval 1); Activate; wait 3 seconds; Get Attributes (Link: "+
			"Replacement Object, Rotate Generation)",
		rotateAutomaticShortInterval)
}

// ---- Protection ----------------------------------------------------------------------

// protectedAES128 is a Create of an AES-128 key that must be protected at
// level High for 13 years (409968000 seconds), with these attributes too.
func protectedAES128(extra ...*kmipkit.Item) *kmipkit.CreateRequest {
	attributes := kmipkit.NewAttributes().
		Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES)).
		AddInteger(kmipkit.TagCryptographicLength, 128).
		Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask, cipherUsage)).
		Add(kmipkit.Enumeration(kmipkit.TagProtectionLevel, kmipkit.ProtectionLevelHigh)).
		Add(kmipkit.Interval(kmipkit.TagProtectionPeriod, 409_968_000))
	for _, each := range extra {
		attributes.Add(each)
	}
	return &kmipkit.CreateRequest{ObjectType: kmipkit.ObjectTypeSymmetricKey, Attributes: attributes}
}

func quantumSafeRefused(s *session) bool {
	// The same request without Quantum Safe first: a refusal of the second
	// is then about Quantum Safe, not about how it was written.
	control := &kmipkit.CreateResponse{}
	if !s.send("Create without Quantum Safe", protectedAES128(), control) {
		return false
	}
	s.track(control.UniqueIdentifier.Text)
	client := s.connection()
	if client == nil {
		return false
	}
	created := &kmipkit.CreateResponse{}
	err := client.Send(ctx, protectedAES128(kmipkit.Boolean(kmipkit.TagQuantumSafe, true)), created)
	if err == nil {
		s.track(created.UniqueIdentifier.Text)
		return s.failWrong("the server created a 128-bit key that must stay safe for 13 years against a " +
			"quantum computer")
	}
	if refused := failure(err); refused.Kind == kmipkit.StatusServer {
		s.note("refused: %s %q", enumName(kmipkit.TagResultReason, uint32(refused.ResultReason)),
			refused.ResultMessage)
		return true
	}
	return s.settle("Create", err)
}

func agilityProtection(s *session) {
	s.check(areaAgility, "Quantum Safe: AES-128 for 13 years is refused (QS-M-2)",
		"Protection Level High, Protection Period 409968000 seconds, Quantum Safe true",
		"Create (AES-128, Protection Level High, Protection Period 13 years), which must work; the same "+
			"with Quantum Safe true: the test case QS-M-2 expects Operation Failed",
		quantumSafeRefused)
}

// ---- Policy objects ------------------------------------------------------------------

// agilityLastChange is the Last Change Date of an object, as Rust prints an
// Option of its seconds: Some(1765555555) or None.
func (s *session) agilityLastChange(id string) (int64, string, bool) {
	found, ok := s.attribute(id, kmipkit.TagLastChangeDate)
	if !ok {
		return 0, "", false
	}
	date, isDate := found.AsDateTime()
	if !isDate {
		return 0, "None", true
	}
	return date.Unix(), fmt.Sprintf("Some(%d)", date.Unix()), true
}

func opaqueLastChangeDate(s *session) bool {
	value := kitBytes(42, 64)
	id, ok := s.register(kmipkit.Structure(kmipkit.TagOpaqueObject,
		kmipkit.Enumeration(kmipkit.TagOpaqueDataType, objVendorOpaqueDataType),
		kmipkit.Bytes(kmipkit.TagOpaqueDataValue, value)), nil)
	if !ok {
		return false
	}
	got, ok := s.get(id)
	if !ok {
		return false
	}
	if got == nil || got.Tag != kmipkit.TagOpaqueObject {
		return s.failWrong("Get returned %s", describe(got))
	}
	if !s.ensure(bytesEqual(childBytes(got, kmipkit.TagOpaqueDataValue), value), "Get returned other bytes") {
		return false
	}
	digest, ok := s.attribute(id, kmipkit.TagDigest)
	if !ok {
		return false
	}
	if digest != nil {
		s.note("Digest: present")
	} else {
		s.note("Digest: absent")
	}
	before, beforeLine, ok := s.agilityLastChange(id)
	if !ok {
		return false
	}
	time.Sleep(1100 * time.Millisecond)
	if !s.send("Add Attribute", &kmipkit.AddAttributeRequest{
		UniqueIdentifier: kmipkit.TextID(id),
		NewAttribute:     makeName(s.newName()),
	}, &kmipkit.AddAttributeResponse{}) {
		return false
	}
	after, afterLine, ok := s.agilityLastChange(id)
	if !ok {
		return false
	}
	s.note("Last Change Date before: %s; after: %s", beforeLine, afterLine)
	// Present after the change, and later than before (or than nothing).
	moved := afterLine != "None" && (beforeLine == "None" || after > before)
	return s.ensure(moved, "Last Change Date did not move after the change")
}

func agilityPolicyObjects(s *session) {
	s.check(areaAgility, "Opaque Object: Last Change Date follows a change", "a Name added",
		"Register (Opaque Object); Get; Get Attributes (Digest, Last Change Date); Add Attribute (Name); "+
			"Get Attributes (Last Change Date)",
		opaqueLastChangeDate)
}

// ---- Enforcing -----------------------------------------------------------------------

// agilityRefused passes the check if the server refused; otherwise it
// records the failure.
func (s *session) agilityRefused(step string, err error) bool {
	if refused := failure(err); refused.Kind == kmipkit.StatusServer {
		s.note("refused: %s %q", enumName(kmipkit.TagResultReason, uint32(refused.ResultReason)),
			refused.ResultMessage)
		return true
	}
	return s.settle(step, err)
}

func protectStopDateRefusesEncrypt(s *session) bool {
	id, ok := s.agilityCreate(256, "",
		kmipkit.DateTime(kmipkit.TagProtectStopDate, time.Now().Add(2*time.Second)))
	if !ok || !s.activate(id) {
		return false
	}
	encrypt := kmipkit.NewEncryptRequest(kmipkit.TextID(id), agilityPlaintext)
	if !s.send("Encrypt before the date", encrypt, &kmipkit.EncryptResponse{}) {
		return false
	}
	time.Sleep(3 * time.Second)
	client := s.connection()
	if client == nil {
		return false
	}
	// 2.1 §4.41: after it the key "SHALL NOT be used for applying
	// cryptographic protection (e.g., encryption or wrapping)".
	err := client.Send(ctx, encrypt, &kmipkit.EncryptResponse{})
	if err == nil {
		return s.failWrong("the server encrypted after the Protect Stop Date")
	}
	return s.agilityRefused("Encrypt after the date", err)
}

// agilitySendCreate sends a Create of an AES key of bits as it is: the
// identifier, or the error; connected is false if there is no connection.
func (s *session) agilitySendCreate(bits int32) (id string, connected bool, err error) {
	client := s.connection()
	if client == nil {
		return "", false, nil
	}
	attributes := kmipkit.NewAttributes().
		Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES)).
		AddInteger(kmipkit.TagCryptographicLength, bits).
		Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask, cipherUsage))
	created := &kmipkit.CreateResponse{}
	err = client.Send(ctx, &kmipkit.CreateRequest{ObjectType: kmipkit.ObjectTypeSymmetricKey, Attributes: attributes},
		created)
	if err != nil {
		if isTransportFailure(failure(err).Kind) {
			s.dropClient()
		}
		return "", true, err
	}
	return created.UniqueIdentifier.Text, true, nil
}

func setConstraintsRefusesCreate(s *session) bool {
	constraints := kmipkit.Structure(kmipkit.TagConstraints, kmipkit.Structure(kmipkit.TagConstraint,
		kmipkit.Structure(kmipkit.TagObjectTypes,
			kmipkit.Enumeration(kmipkit.TagObjectType, kmipkit.ObjectTypeSymmetricKey)),
		kmipkit.Structure(kmipkit.TagAttributes, kmipkit.Integer(kmipkit.TagCryptographicLength, 256))))
	if !s.setConstraints("Set Constraints", constraints) {
		return false
	}
	outside, connected, outsideErr := s.agilitySendCreate(128)
	var inside string
	var insideErr error
	if connected {
		inside, connected, insideErr = s.agilitySendCreate(256)
	}
	// Whatever happened, the server must not keep the constraints.
	cleared := s.setConstraints("Set Constraints (none)", nil)
	for _, id := range []string{outside, inside} {
		if id != "" {
			s.track(id)
		}
	}
	if !cleared || !connected {
		return false
	}
	if insideErr != nil {
		return s.failStep("Create (AES-256)", insideErr)
	}
	if outsideErr != nil {
		return s.agilityRefused("Create (AES-128)", outsideErr)
	}
	return s.failWrong("the server created an AES-128 key under a constraint of 256 bits")
}

func agilityEnforcing(s *session) {
	s.check(areaAgility, "Protect Stop Date: past it, Encrypt is refused", "2 seconds after Create, 3 seconds later",
		"Create (Protect Stop Date: 2 seconds later); Activate; Encrypt; wait 3 seconds; Encrypt",
		protectStopDateRefusesEncrypt)
	s.check(areaAgility, "Set Constraints: a Create outside them is refused", "symmetric keys of 256 bits only",
		"Set Constraints (Object Types: Symmetric Key; Attributes: Cryptographic Length 256); Create (AES-128); "+
			"Create (AES-256); Set Constraints (none)",
		setConstraintsRefusesCreate)
}
