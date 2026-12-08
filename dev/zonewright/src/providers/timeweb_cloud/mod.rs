//! Timeweb Cloud (provider ID `timeweb_cloud`): the Timeweb Cloud public API, authenticated with
//! an API token.
//!
//! The metadata is present in every build. The client, `TimewebCloud`, with its settings
//! `TimewebCloudConfig` and credentials `TimewebCloudCredentials`, is compiled with the cargo
//! feature `timeweb_cloud`.
//!
//! This version offers `check`, `list_zones`, the TXT value operations and the record-level
//! operations for A, AAAA, CNAME, MX, SRV (with the weight 0 only) and TXT. A TXT value is
//! printable ASCII without quotes and backslashes, with no space at either end and no two
//! spaces in a row, of any length. The API's unit is the individual record with an
//! identifier, so they create and delete single records and never write a foreign value (see
//! `ValueGuarantee::PerValue`); a record-level replacement is several requests, creates before
//! deletes.
//!
//! Records are created and deleted with the provider's `v2` calls. Every read, of one name or
//! of the whole zone, lists the zone and each of its subdomains; a record whose stated name
//! could be at either of two names is never guessed at. The client keeps no state between
//! operations.
//!
//! What an application has to know about this provider, each observed against its live API on
//! 2026-12-06 and described where the client deals with it:
//!
//! - **One kind of record stops the publication of the whole zone.** An SRV record whose
//!   service belongs to a name that begins with an underscore (an owner such as
//!   `_sip._tcp._p.example.org`) is accepted and listed by the API, and while it exists the
//!   provider's name servers take no change of the zone: the SOA serial stands still and
//!   nothing written afterwards is served. The client refuses to write such a record. One that
//!   another writer made (the panel, another tool) has the same effect on everything this
//!   client writes; deleting it, with `delete_rrset` of its name or by hand, lets the zone be
//!   published again. `list_rrsets` reports such a record in `skipped` as an SRV entry under the
//!   zone's name (`records.rs`).
//! - A record at a name below the zone needs that name to be a "subdomain" of the domain,
//!   unless the name's leftmost label begins with an underscore. The client adds the subdomain
//!   when a create asks for it and never deletes one (`subdomains.rs`).
//! - The provider puts a TXT record `v=spf1 include:_spf.timeweb.ru ~all` at every new
//!   subdomain, and the client leaves it there: it deletes no record it did not write. An
//!   application that wants only its own values in that TXT rrset removes the provider's value
//!   with `remove_txt_value`. A DNS-01 challenge name needs no subdomain and gets no such record.
//! - A CNAME at a name that needs a new subdomain is created as asked and leaves the provider's
//!   TXT record next to it. The API accepts the pair; the client refuses a later write of that
//!   CNAME set, after its read and before any write, until the TXT record is gone, which the
//!   application removes with `delete_rrset` of the TXT rrset at that name (or
//!   `remove_txt_value`). A name that begins with an underscore or already is a subdomain gets no
//!   such record (`subdomains.rs`).
//! - At the zone's own name the name servers were seen to serve that SPF text although the API
//!   listed no TXT record there; after a TXT record at the zone was created and deleted, they
//!   served none. At a name below the zone whose TXT values were removed they answered
//!   NXDOMAIN (live run of 2026-12-06; `subdomains.rs`).
//! - `list_rrsets` cannot find a record of a type other than TXT at a name that is neither the
//!   zone nor one of the domain's subdomains, such as a CNAME at `_acme-challenge.www`;
//!   `get_rrset` and every write do find it (`records.rs`).
//! - An A or AAAA record at a name that begins with an underscore is accepted by the API and
//!   never served by its name servers; the client refuses to write one. CNAME, MX and TXT
//!   records at such names are served (`records.rs`).
//! - A subdomain that is deleted takes its records with it; this client never deletes one
//!   (`subdomains.rs`).
//! - A wildcard name needs its own subdomain, like any other name (`records.rs`).
//! - The API trims spaces at the ends of a TXT value and refuses quotes, backslashes and text
//!   outside ASCII; the client refuses such a value, by the TXT value operations before any
//!   request and by `set_rrset` after its read and before any write (`txt.rs`).
//! - An SRV record has no weight: 0 is served, and only 0 can be written (`records.rs`).
//! - Every record has a TTL of its own: the provider gives 600 to one written without a TTL, so
//!   there is no "provider's default" to ask for, and the `ttl` setting defaults to 600
//!   (`records.rs`).
//! - A change took up to fifteen minutes to reach the slowest of the zone's name servers (871 s
//!   in the longest wait observed), hence the default propagation timeout of 1800 s, twice that
//!   (`meta.rs`).

pub(crate) mod meta;

#[cfg(feature = "timeweb_cloud")]
mod api;
#[cfg(feature = "timeweb_cloud")]
mod client;
#[cfg(feature = "timeweb_cloud")]
mod config;
#[cfg(feature = "timeweb_cloud")]
mod names;
#[cfg(feature = "timeweb_cloud")]
mod records;
#[cfg(feature = "timeweb_cloud")]
mod subdomains;
#[cfg(feature = "timeweb_cloud")]
mod txt;
// The explicit safe points of the client, stopped at one by one (design section 3.9).
#[cfg(test)]
#[cfg(feature = "timeweb_cloud")]
mod stop_tests;

#[cfg(feature = "timeweb_cloud")]
pub use client::TimewebCloud;
#[cfg(feature = "timeweb_cloud")]
pub(crate) use client::from_json;
#[cfg(feature = "timeweb_cloud")]
pub use config::{TimewebCloudConfig, TimewebCloudCredentials};
