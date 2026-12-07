//! Turns specification names into Rust identifiers.
//!
//! - Words are the runs of ASCII letters and digits; everything else separates
//!   words (`"Re-key"` → `Re`, `key`; `"GF (2^8)"` → `GF`, `2`, `8`).
//! - Types and variants are `UpperCamelCase`. A word written in capitals is
//!   treated as an acronym (`"AES"` → `Aes`); other words keep their inner
//!   capitals (`"ChaCha20"` → `ChaCha20`).
//! - Two adjacent numbers are kept apart with `_` (`"SHA3-256"` → `Sha3_256`).
//! - Constants (mask bits) are `SCREAMING_SNAKE_CASE`.
//!
//! Names that cannot become an identifier this way (one starting with a
//! digit) need an entry in [`OVERRIDES`].

/// Explicit identifiers for names the rules cannot handle:
/// `(table, specification name, identifier)`.
const OVERRIDES: &[(&str, &str, &str)] = &[("Cryptographic Algorithm", "3DES", "TripleDes")];

fn words(name: &str) -> Vec<&str> {
    name.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .collect()
}

/// `UpperCamelCase` identifier for a type or enum variant.
pub fn camel(table: &str, name: &str) -> Result<String, String> {
    if let Some((_, _, ident)) = OVERRIDES.iter().find(|(t, n, _)| *t == table && *n == name) {
        return Ok((*ident).to_string());
    }
    let mut out = String::new();
    for word in words(name) {
        if out.ends_with(|c: char| c.is_ascii_digit())
            && word.starts_with(|c: char| c.is_ascii_digit())
        {
            out.push('_');
        }
        let is_acronym = word.chars().any(|c| c.is_ascii_alphabetic())
            && !word.chars().any(|c| c.is_ascii_lowercase());
        let mut chars = word.chars();
        let first = chars.next().expect("words are non-empty");
        out.push(first.to_ascii_uppercase());
        if is_acronym {
            out.extend(chars.map(|c| c.to_ascii_lowercase()));
        } else {
            out.extend(chars);
        }
    }
    validate(table, name, out)
}

/// `SCREAMING_SNAKE_CASE` identifier for a constant.
pub fn screaming(table: &str, name: &str) -> Result<String, String> {
    let ident = words(name)
        .iter()
        .map(|w| w.to_ascii_uppercase())
        .collect::<Vec<_>>()
        .join("_");
    validate(table, name, ident)
}

fn validate(table: &str, name: &str, ident: String) -> Result<String, String> {
    const RESERVED: &[&str] = &["Self", "SELF", "Super", "Crate"];
    if ident.is_empty()
        || ident.starts_with(|c: char| c.is_ascii_digit())
        || RESERVED.contains(&ident.as_str())
    {
        return Err(format!(
            "{table}: cannot make an identifier from {name:?}; add an entry to OVERRIDES in crates/xtask/src/ident.rs"
        ));
    }
    Ok(ident)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn camel_case_rules() {
        let c = |n| camel("T", n).unwrap();
        assert_eq!(c("Object Type"), "ObjectType");
        assert_eq!(c("AES"), "Aes");
        assert_eq!(c("Re-key"), "ReKey");
        assert_eq!(c("PKCS#12 Certificate Link"), "Pkcs12CertificateLink");
        assert_eq!(c("SHA3-256"), "Sha3_256");
        assert_eq!(c("Polynomial Sharing GF (2^16)"), "PolynomialSharingGf2_16");
        assert_eq!(c("ChaCha20"), "ChaCha20");
        assert_eq!(c("Pre-Active"), "PreActive");
    }

    #[test]
    fn screaming_case_rules() {
        assert_eq!(screaming("T", "MAC Generate").unwrap(), "MAC_GENERATE");
        assert_eq!(screaming("T", "Sign").unwrap(), "SIGN");
    }

    #[test]
    fn leading_digits_need_an_override() {
        assert_eq!(
            camel("Cryptographic Algorithm", "3DES").unwrap(),
            "TripleDes"
        );
        assert!(camel("Other", "3DES").is_err());
    }
}
