//! GoDaddy (provider ID `godaddy`): the Domains v3 DNS API with a personal access token.
//!
//! Metadata is present in every build. The `godaddy` cargo feature enables the client and its
//! settings and credentials. GoDaddy stores individual records; replacing an rrset is not atomic.

pub(crate) mod meta;

#[cfg(feature = "godaddy")]
mod api;
#[cfg(feature = "godaddy")]
mod client;
#[cfg(feature = "godaddy")]
mod config;
#[cfg(feature = "godaddy")]
mod records;

#[cfg(feature = "godaddy")]
pub use client::GoDaddy;
#[cfg(feature = "godaddy")]
pub(crate) use client::from_json;
#[cfg(feature = "godaddy")]
pub use config::{GoDaddyConfig, GoDaddyCredentials};
