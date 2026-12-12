//! Yandex 360 (provider ID `yandex_360`): the DNS service of API 360 for business, authenticated
//! with the OAuth token of an application.
//!
//! The metadata is present in every build. The client, `Yandex360`, with its settings
//! `Yandex360Config` and credentials `Yandex360Credentials`, is compiled with the cargo
//! feature `yandex_360`.
//!
//! This version offers `check`, `list_zones`, the record-level operations (`list_rrsets`,
//! `get_rrset`, `set_rrset`, `delete_rrset`) for A, AAAA, CAA, CNAME, MX, NS, SRV and TXT, and
//! the TXT value operations. The API's unit is the individual record: the TXT value operations
//! create and delete single records and never write a foreign value (see
//! [`ValueGuarantee::PerValue`](crate::ValueGuarantee::PerValue)); replacing an rrset is several
//! requests, creates before deletes, without a condition the provider checks (see
//! [`Preconditions::ReadThenWrite`](crate::Preconditions::ReadThenWrite)). Only domains
//! delegated to Yandex name servers can be managed.
//!
//! The behavior of the API was observed against a delegated domain on 2026-12-06, and the
//! client follows what was seen where the provider's documentation says otherwise or nothing:
//!
//! - Record names are relative to the domain, `@` for the domain itself. A record made by
//!   another writer under a relative name that ends with the domain's own name (`www.example.org`
//!   inside `example.org`) is read as the name below the domain (`www.example.org.example.org.`).
//! - A TXT value is sent as it is and may hold spaces, semicolons, quotes, backslashes and text
//!   outside ASCII. Refused with [`Error::InvalidInput`](crate::Error::InvalidInput), by the TXT
//!   value operations before any request and by `set_rrset` after its read and before any write:
//!   a value with white space at its start or end (the API removes it), a value that ends with a
//!   double quote (the API's listing does not state it back whole), an empty value, a value
//!   longer than 255 octets (the API refused 300 characters), a control character at its start
//!   or end, U+0000, U+007F and U+0080 to U+009F anywhere, and octets that are not UTF-8.
//! - CAA: the tags `issue`, `issuewild` and `iodef`; a value of printable ASCII without a space,
//!   `"` or `\`. Anything else is refused with
//!   [`Error::InvalidInput`](crate::Error::InvalidInput) after the read and before any write (the
//!   API refuses other tags and values with a space). A TTL change of an existing CAA set edits
//!   its records, their fields restated; its values are replaced by creates and deletes.
//! - A TTL is 0 to 2147483647 seconds; the API has no default of its own.
//! - The domain's name servers take minutes to serve a change, hence the default propagation
//!   timeout of 3360 seconds in the metadata.
//!
//! The record level writes the zone's own name as `@`, as the API lists it; the TXT value
//! operations refuse to add a value there.

pub(crate) mod meta;

#[cfg(feature = "yandex_360")]
mod api;
#[cfg(feature = "yandex_360")]
mod client;
#[cfg(feature = "yandex_360")]
mod config;
#[cfg(feature = "yandex_360")]
mod records;
#[cfg(feature = "yandex_360")]
mod txt;

#[cfg(feature = "yandex_360")]
pub use client::Yandex360;
#[cfg(feature = "yandex_360")]
pub(crate) use client::from_json;
#[cfg(feature = "yandex_360")]
pub use config::{Yandex360Config, Yandex360Credentials};
