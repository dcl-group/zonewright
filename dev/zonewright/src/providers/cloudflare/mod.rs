//! Cloudflare (provider ID `cloudflare`): the Cloudflare DNS API v4, authenticated with an API
//! token.
//!
//! The metadata is present in every build. The client, `Cloudflare`, with its settings
//! `CloudflareConfig` and credentials `CloudflareCredentials`, is compiled with the cargo
//! feature `cloudflare`.
//!
//! This version offers `check`, `list_zones`, the record-level operations (`list_rrsets`,
//! `get_rrset`, `set_rrset`, `delete_rrset`) for A, AAAA, CAA, CNAME, MX, NS, PTR, SRV, TLSA and
//! TXT, and the TXT value operations. A TXT value is written as quoted character-strings with
//! escapes at both levels; an empty value, one with a control character, and text outside ASCII
//! that is not UTF-8 or is longer than 255 octets are refused with
//! [`Error::InvalidInput`](crate::Error::InvalidInput), because the provider's handling of them
//! was not observed. The API's unit is the individual record, so the value operations create and
//! delete single records and never touch a foreign value (see
//! [`ValueGuarantee::PerValue`](crate::ValueGuarantee::PerValue)). A record-level replacement is
//! several requests, creates before deletes, after a read that evaluates the expectation (see
//! [`Preconditions::ReadThenWrite`](crate::Preconditions::ReadThenWrite)).

pub(crate) mod meta;

#[cfg(feature = "cloudflare")]
mod api;
#[cfg(feature = "cloudflare")]
mod client;
#[cfg(feature = "cloudflare")]
mod config;
#[cfg(feature = "cloudflare")]
mod records;
#[cfg(feature = "cloudflare")]
mod txt;

#[cfg(feature = "cloudflare")]
pub use client::Cloudflare;
#[cfg(feature = "cloudflare")]
pub(crate) use client::from_json;
#[cfg(feature = "cloudflare")]
pub use config::{CloudflareConfig, CloudflareCredentials};
