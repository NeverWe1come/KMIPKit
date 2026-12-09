//! Server profiles: how a connection talks to one product at one version,
//! prepared and kept by this library.
//!
//! By default a client does what KMIP says and nothing else, which every
//! server that follows the standard understands. A real server may not
//! follow it everywhere: it may not read a form the KMIP Profiles allow, or
//! answer in one they do not. A profile is the list of settings
//! ([`client::Settings`](crate::client::Settings)) that make the client work
//! with one product at one version, each with the note that says why: what
//! the server does, what the standard says, and the test that shows it.
//!
//! A profile is chosen once, for a connection:
//!
//! ```no_run
//! use kmipkit::{Client, profiles};
//!
//! let mut client = Client::builder("kms.example.com")
//!     .profile(profiles::cosmian_kms("5.30.0")?)
//!     .connect()?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! The calls stay the same: a program that talks to two servers has one
//! client for each, each with its server's profile, and never asks which
//! server it is talking to. What the connection or a call says explicitly
//! comes before what the profile says ([`Settings`]).
//!
//! **Only the versions a profile was prepared for are known.** A version it
//! does not know is an error ([`Error::UnknownVersion`]), which names the
//! known ones: a newer server may have fixed what a profile works around,
//! or broken something else, and only the program can decide to use the
//! profile of another version.
//!
//! A profile is not about the items a vendor adds to KMIP: those are named
//! by their type where they are used ([`vendors`](crate::vendors)). A
//! profile may declare the product's tables on the connection
//! ([`Profile::product`]), so that their names are read in JSON and XML.
//!
//! The profiles are generated from the tables in `profiles/<product>/`
//! (`docs/profiles.md`); [`ALL`] lists them.

use std::fmt;

use crate::client::{
    EnumerationNames, ExtensionNames, JsonDateTimes, JsonNumbers, MaskNames, Negotiation, Settings,
    StructureTypes, TagNames, TextReading, UnreadableAttributes, XmlNamespace,
};
use crate::vendors::{Product, ProductVersion, Vendor};

mod generated;

pub use generated::*;

/// One choice a profile makes, with the value it chooses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Setting {
    /// [`Settings::tag_names`].
    TagNames(TagNames),
    /// [`Settings::enumeration_names`].
    EnumerationNames(EnumerationNames),
    /// [`Settings::mask_names`].
    MaskNames(MaskNames),
    /// [`Settings::extension_names`].
    ExtensionNames(ExtensionNames),
    /// [`Settings::json_numbers`].
    JsonNumbers(JsonNumbers),
    /// [`Settings::json_date_times`].
    JsonDateTimes(JsonDateTimes),
    /// [`Settings::structure_types`].
    StructureTypes(StructureTypes),
    /// [`Settings::xml_namespace`].
    XmlNamespace(XmlNamespace),
    /// [`Settings::text_reading`].
    TextReading(TextReading),
    /// [`Settings::unreadable_attributes`].
    UnreadableAttributes(UnreadableAttributes),
    /// [`ClientBuilder::negotiation`](crate::client::ClientBuilder::negotiation):
    /// a choice of the connection only.
    Negotiation(Negotiation),
}

impl Setting {
    /// The name of the setting, as the tables and the documentation write
    /// it (`mask_names`).
    pub fn name(self) -> &'static str {
        match self {
            Setting::TagNames(_) => "tag_names",
            Setting::EnumerationNames(_) => "enumeration_names",
            Setting::MaskNames(_) => "mask_names",
            Setting::ExtensionNames(_) => "extension_names",
            Setting::JsonNumbers(_) => "json_numbers",
            Setting::JsonDateTimes(_) => "json_date_times",
            Setting::StructureTypes(_) => "structure_types",
            Setting::XmlNamespace(_) => "xml_namespace",
            Setting::TextReading(_) => "text_reading",
            Setting::UnreadableAttributes(_) => "unreadable_attributes",
            Setting::Negotiation(_) => "negotiation",
        }
    }

    /// Puts the setting in `settings`, or in `negotiation`.
    fn apply(self, settings: &mut Settings, negotiation: &mut Option<Negotiation>) {
        match self {
            Setting::TagNames(v) => settings.tag_names = Some(v),
            Setting::EnumerationNames(v) => settings.enumeration_names = Some(v),
            Setting::MaskNames(v) => settings.mask_names = Some(v),
            Setting::ExtensionNames(v) => settings.extension_names = Some(v),
            Setting::JsonNumbers(v) => settings.json_numbers = Some(v),
            Setting::JsonDateTimes(v) => settings.json_date_times = Some(v),
            Setting::StructureTypes(v) => settings.structure_types = Some(v),
            Setting::XmlNamespace(v) => settings.xml_namespace = Some(v),
            Setting::TextReading(v) => settings.text_reading = Some(v),
            Setting::UnreadableAttributes(v) => settings.unreadable_attributes = Some(v),
            Setting::Negotiation(v) => *negotiation = Some(v),
        }
    }
}

/// Why a profile makes a choice: the fields of an `INTEROP` note
/// (`docs/interop.md`), kept with the choice instead of in the code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Note {
    /// When the behaviour of the server was observed, `YYYY-MM-DD`.
    pub date: &'static str,
    /// What the client does with the setting that it would not do without.
    pub change: &'static str,
    /// What the server does, as observed.
    pub reason: &'static str,
    /// What the specification or the Profiles say, with the section.
    pub standard: &'static str,
    /// The test that shows what the setting does without the server.
    pub tested: &'static str,
}

/// One row of a profile's table: a setting, the versions of the product
/// that need it, and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Entry {
    /// The choice.
    pub setting: Setting,
    /// The first version of the product that needs it.
    pub since: ProductVersion,
    /// The last version that needs it, if a later one does not.
    pub until: Option<ProductVersion>,
    /// Why.
    pub note: Note,
}

impl Entry {
    /// Whether the product at `version` needs the setting.
    pub fn applies_to(&self, version: ProductVersion) -> bool {
        self.since <= version && self.until.is_none_or(|until| version <= until)
    }
}

/// The table of one product's profile, as generated from
/// `profiles/<product>/`.
#[derive(Debug)]
#[non_exhaustive]
pub struct Table {
    /// The product, as people call it: `"Cosmian KMS"`.
    pub product: &'static str,
    /// The name of its function in this module, and of its directory with
    /// `-` for `_`: `"cosmian_kms"`.
    pub name: &'static str,
    /// The vendor tables the product's own items are in, if the library has
    /// them.
    pub vendor: Option<&'static Vendor>,
    /// The versions the profile was prepared for: those it knows.
    pub versions: &'static [ProductVersion],
    /// Its settings.
    pub entries: &'static [Entry],
}

impl Table {
    /// The profile of the product at `version` (`"5.30.0"`), if it is one
    /// the profile knows.
    pub fn at(&'static self, version: &str) -> Result<Profile, Error> {
        let parsed = parse_version(version).ok_or_else(|| Error::InvalidVersion {
            product: self.product,
            version: version.to_string(),
        })?;
        if !self.versions.contains(&parsed) {
            return Err(Error::UnknownVersion {
                product: self.product,
                version: parsed,
                known: self.versions,
            });
        }
        Ok(Profile {
            table: self,
            version: parsed,
        })
    }
}

/// A product at a version, and what a connection to it needs: made by the
/// function of the product in this module (`profiles::cosmian_kms("5.30.0")`)
/// or by [`find`], and given to
/// [`ClientBuilder::profile`](crate::client::ClientBuilder::profile).
#[derive(Debug, Clone, Copy)]
pub struct Profile {
    table: &'static Table,
    version: ProductVersion,
}

impl PartialEq for Profile {
    fn eq(&self, other: &Profile) -> bool {
        std::ptr::eq(self.table, other.table) && self.version == other.version
    }
}

impl Eq for Profile {}

impl Profile {
    /// The product: `"Cosmian KMS"`.
    pub fn product_name(&self) -> &'static str {
        self.table.product
    }

    /// Its version.
    pub fn version(&self) -> ProductVersion {
        self.version
    }

    /// The rows of the table that apply to this version.
    pub fn entries(&self) -> impl Iterator<Item = &'static Entry> + use<> {
        let version = self.version;
        self.table
            .entries
            .iter()
            .filter(move |entry| entry.applies_to(version))
    }

    /// What the profile sets; `None` where it says nothing, so the
    /// standard applies unless the connection or a call says otherwise.
    pub fn settings(&self) -> Settings {
        self.resolved().0
    }

    /// What the profile says of the agreement on the KMIP version, if
    /// anything.
    pub fn negotiation(&self) -> Option<Negotiation> {
        self.resolved().1
    }

    /// The product as a client is told it
    /// ([`ClientBuilder::vendor`](crate::client::ClientBuilder::vendor)),
    /// if the library has its vendor tables.
    pub fn product(&self) -> Option<Product> {
        let vendor = self.table.vendor?;
        Some(Product::at(vendor, self.version))
    }

    fn resolved(&self) -> (Settings, Option<Negotiation>) {
        let mut settings = Settings::new();
        let mut negotiation = None;
        for entry in self.entries() {
            entry.setting.apply(&mut settings, &mut negotiation);
        }
        (settings, negotiation)
    }
}

impl fmt::Display for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.table.product, self.version)
    }
}

/// Why there is no profile.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The library has no profile for the product.
    UnknownProduct {
        /// The product asked for.
        product: String,
    },
    /// The version is not `major.minor.patch`.
    InvalidVersion {
        /// The product.
        product: &'static str,
        /// What was given.
        version: String,
    },
    /// The profile was not prepared for that version of the product.
    UnknownVersion {
        /// The product.
        product: &'static str,
        /// The version asked for.
        version: ProductVersion,
        /// The versions the profile knows.
        known: &'static [ProductVersion],
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::UnknownProduct { product } => {
                let known: Vec<&str> = ALL.iter().map(|table| table.product).collect();
                write!(
                    f,
                    "this library has no profile for {product:?}; it has: {}",
                    known.join(", ")
                )
            }
            Error::InvalidVersion { product, version } => write!(
                f,
                "{version:?} is not a version of {product}: it is written major.minor.patch"
            ),
            Error::UnknownVersion {
                product,
                version,
                known,
            } => {
                let list: Vec<String> = known.iter().map(ToString::to_string).collect();
                write!(
                    f,
                    "the profile of {product} was not prepared for {version}; it knows {}",
                    list.join(", ")
                )?;
                if let Some(below) = known.iter().filter(|known| *known < version).max() {
                    write!(
                        f,
                        ". If {product} {version} behaves as {below} did, ask for the profile \
                         of {below}"
                    )?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for Error {}

/// The profile of `product` at `version`, by name: the product as people
/// call it (`"Cosmian KMS"`, in any case), or the name of its function
/// (`"cosmian_kms"`). For a program that reads which server it talks to
/// from its configuration.
///
/// ```
/// let profile = kmipkit::profiles::find("Cosmian KMS", "5.30.0")?;
/// assert_eq!(profile, kmipkit::profiles::cosmian_kms("5.30.0")?);
/// assert!(kmipkit::profiles::find("Cosmian KMS", "5.31.0").is_err());
/// # Ok::<(), kmipkit::profiles::Error>(())
/// ```
pub fn find(product: &str, version: &str) -> Result<Profile, Error> {
    let wanted = product.trim().to_lowercase();
    let table = ALL
        .iter()
        .find(|table| table.product.to_lowercase() == wanted || table.name == wanted)
        .ok_or_else(|| Error::UnknownProduct {
            product: product.to_string(),
        })?;
    table.at(version)
}

/// `major.minor.patch`.
fn parse_version(text: &str) -> Option<ProductVersion> {
    let mut parts = text.trim().split('.').map(|part| part.parse::<u16>().ok());
    let version = ProductVersion::new(parts.next()??, parts.next()??, parts.next()??);
    parts.next().is_none().then_some(version)
}
