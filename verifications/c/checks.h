/*
 * What the files of checks share with each other: the steps one of them has
 * and another needs. Each is defined in the file named, as in the Rust
 * verifier (checks/operations.rs, checks/objects.rs).
 */

#ifndef KMIPKIT_VERIFY_CHECKS_H
#define KMIPKIT_VERIFY_CHECKS_H

#include "kit.h"
#include "local.h"

/* ---- checks_operations.c ---------------------------------------------------- */

/* An enumeration value that may be absent (0), as Rust prints an Option:
 * Some(...) or None. Kept by the session. */
const char *maybe_enum(session *s, uint32_t tag, uint32_t value);
/* The parameters of AES in GCM. */
kmip_item *gcm(session *s);

/* AES-GCM with an IV the server chooses: some servers refuse to choose the
 * parameters, or the IV, without being asked. */
kmip_item *gcm_random_iv(session *s);
/* Create: an AES key that Encrypts and Decrypts, with `name` (NULL: none)
 * and one more attribute (NULL: none), which the request becomes the owner
 * of. The attributes go in the order the Rust verifier sends them. */
bool create_aes(session *s, int32_t bits, const char *name, kmip_item *extra, const char **id);
/* Query with these functions. */
bool query(session *s, const char *step, const uint32_t *functions, size_t count,
           kmip_query_response *answer);
/* Locate the objects that have these attributes. */
bool locate(session *s, const kmip_attributes *attributes, const int32_t *maximum_items,
            const int32_t *offset_items, kmip_locate_response *found);
/* Re-key, with an Offset and attributes or without (NULL): the new key, which
 * must be another object. */
bool re_key(session *s, const char *old, const uint32_t *offset,
            const kmip_attributes *attributes, const char **new_id);
/* Set Constraints; NULL clears them. */
bool set_constraints(session *s, const char *step, const kmip_item *constraints);
/* Set Constraints with none, so that the server does not keep those of a
 * check: as the test cases TC-MD-22 to 24 do (no Constraints), and, if a
 * server refuses that, with an empty Constraints (2.1 Table 325 has the
 * field REQUIRED). A failure the attempt had before is the one that counts. */
bool clear_constraints(session *s);
/* Set Defaults; NULL returns the server to its own. */
bool set_defaults(session *s, const char *step, const kmip_item *defaults);
/* Defaults Information with a Cryptographic Length of 256 for symmetric
 * keys. Kept by the session. */
kmip_item *length_defaults(session *s);
/* Registers and activates a password as Secret Data to derive keys from. */
bool register_password(session *s, kmip_bytes password, const char **id);
/* Fails unless `from` has a Link of `link_type` to `to`. */
bool expect_link(session *s, const char *from, uint32_t link_type, const char *to);
/* Settles a verification that must not say Valid: the server may answer
 * Invalid or refuse. `answered` is whether the request succeeded, and
 * `indicator` the Validity Indicator of its response (0: none). */
bool expect_invalid(session *s, const char *what, bool answered, uint32_t indicator);
/* Certify a new RSA public key, self-signed. The subject is given as the
 * attributes KMIP defines, or, against Cosmian KMS (--vendor cosmian), the
 * way it reads it. Gives the certificate, the private and the public key. */
bool self_signed(session *s, const char *common_name, const char **certificate,
                 const char **private_id, const char **public_id);
/* A certificate the server issued, for a check that needs one and does not
 * care how it was asked for: self_signed(), and if the server refuses to
 * certify a public key from attributes, a PKCS#10 request made here, which
 * the server signs with an authority of its own. */
bool issued(session *s, const char *common_name, const char **certificate);
/* A certificate of the server, parsed and as it came; kept by the session. */
typedef struct stored_certificate {
    X509 *parsed;
    kmip_bytes der;
} stored_certificate;
/* Get of a certificate. */
bool get_certificate(session *s, const char *id, stored_certificate *certificate);

/* ---- checks_objects.c ------------------------------------------------------- */

/* The OpenSSL private key a key block holds, read as its format says, whose
 * numbers must fit together; kept by the session. NULL, with the failure
 * recorded, if it cannot be read. */
EVP_PKEY *private_of(session *s, const kmip_item *block);
/* The same for a public key. */
EVP_PKEY *public_of(session *s, const kmip_item *block);
/* A Certificate object with an X.509 certificate; kept by the session. */
const kmip_item *certificate_object(session *s, kmip_bytes der);
/* Registers and activates the RSA key pair of the run (local_rsa). */
bool register_rsa(session *s, const char **private_id, const char **public_id);
/* Registers and activates the EC key pair of the run on `curve` (an
 * OpenSSL NID, as local_ec takes). */
bool register_ec(session *s, int curve, const char **private_id, const char **public_id);

/* ---- checks_versions.c ------------------------------------------------------ */

/* What the private and the public key of an encapsulation are for. KMIP has
 * no usage of its own for it; these are those of agreeing on a key. */
#define KEM_PRIVATE_USAGE \
    (KMIP_CRYPTOGRAPHIC_USAGE_MASK_UNWRAP_KEY | KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT)
#define KEM_PUBLIC_USAGE \
    (KMIP_CRYPTOGRAPHIC_USAGE_MASK_WRAP_KEY | KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT)

/* Waits for a pending Create with Poll and tracks its key, found by its
 * name, whatever Poll says. The last answer must be that of the Create
 * (KMIP 2.1 section 6.1.38), with the same key. `pending` receives how many times Poll said it
 * was still pending. */
bool finish(session *s, const char *name, kmip_bytes correlation, unsigned *pending);

#endif /* KMIPKIT_VERIFY_CHECKS_H */
