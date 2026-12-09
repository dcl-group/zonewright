//! Settings and credentials of the deSEC client (design section 2.8).
//!
//! The keys are a compatibility surface: applications persist them.

use std::time::Duration;

use secrecy::SecretString;
use serde::{Deserialize, Serialize};

use crate::context::Context;
use crate::error::Error;
use crate::http::Endpoint;
use crate::providers::stored::StoredForm;
use crate::record::{RrsetTtl, Ttl};
use crate::redact::Detail;

/// Default API endpoint.
// Source: https://desec.readthedocs.io/en/latest/dns/rrsets.html ("The relevant endpoints all
// reside under `/api/v1/domains/{name}/rrsets/`", with `https://desec.io/api/v1/...` in every
// example); the Go client lego uses, github.com/nrdcg/desec `desec.go` (`defaultBaseURL =
// "https://desec.io/api/v1/"`).
pub(super) const DEFAULT_BASE_URL: &str = "https://desec.io/api/v1";

/// TTL of a new rrset when the caller gives none.
// Source: https://desec.readthedocs.io/en/latest/dns/rrsets.html, field `ttl`: "This field is
// mandatory when creating an RRset. If you have no specific TTL in mind, 3600 seconds is a
// common choice." lego providers/dns/desec/desec.go (`defaultTTL int = 3600`).
pub(super) const DEFAULT_TTL: u32 = 3600;

/// TTL range the client accepts, in seconds. The upper bound is documented; the lower bound is
/// the zone's `minimum_ttl`, set by the server per domain ("Smallest TTL that can be used in an
/// RRset. The value is set automatically by the server",
/// https://desec.readthedocs.io/en/latest/dns/domains.html), so the client takes 1 and leaves the
/// zone's floor to the API, which refuses a lower TTL with `400`.
// Source for the maximum: rrsets.html, field `ttl`: "The maximum value is 86400 (one day)."
pub(super) const TTL_MIN: u32 = 1;
pub(super) const TTL_MAX: u32 = 86_400;

/// Default minimum time between two writes of one client to one domain, in milliseconds
/// (design section 5.7; `api.rs`, `WriteGates`).
// Source: https://desec.readthedocs.io/en/latest/rate-limits.html, read 2026-12-08, section "API
// Request Throttling": `dns_api_per_domain_expensive`, "RRset creation/deletion/modification
// (per domain)", 2/s, 15/min, 100/h and 300/day, enforced "in a sliding-window fashion", "When
// several rates are given, all are enforced at the same time"; a throttled request is answered
// `429 Too Many Requests` with `Retry-After`. 15 a minute is one write every 4 s on average. The
// gate spaces the moments the client sends; the server counts the moments requests arrive, and
// a write that arrives sooner after the one before than it was sent (the earlier one delayed on
// the way) would put a sixteenth write into a window of exactly 60 s. 5 s, 12 writes a minute,
// leaves three writes of margin in every minute. No pacing keeps a client within 100 an hour
// and 300 a day: at this pace 100 writes take a little over 8 minutes.
pub(super) const DEFAULT_WRITE_INTERVAL_MS: u64 = 5000;

/// Largest `min_write_interval_ms`.
pub(super) const MAX_WRITE_INTERVAL_MS: u64 = 60_000;

/// Settings of the deSEC client: the non-secret part of its configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
#[non_exhaustive]
pub struct DesecConfig {
    /// TTL of a new rrset: 1 to 86400 seconds, default 3600. The zone's minimum TTL, which the
    /// provider sets per domain, also applies. An existing rrset keeps its own TTL.
    pub ttl: RrsetTtl,
    /// API endpoint; default `https://desec.io/api/v1`.
    pub base_url: String,
    /// Minimum time between two writes (create, change, delete of an rrset) of this client to
    /// one domain, in milliseconds: 0 to 60000, default 5000; 0 turns the pacing off. Reads are
    /// not spaced.
    ///
    /// The provider allows 2 writes a second, 15 a minute, 100 an hour and 300 a day per domain,
    /// and refuses a write beyond them with `429` and the time to wait
    /// (`Error::RateLimited`). The default keeps one client within the per-minute limit; no
    /// spacing keeps it within the hourly and daily ones. The spacing applies to the writes of
    /// this client only: two clients writing to one domain, in one process or in several, are
    /// not spaced against each other.
    pub min_write_interval_ms: u64,
}

impl Default for DesecConfig {
    fn default() -> DesecConfig {
        DesecConfig {
            ttl: RrsetTtl::Explicit(Ttl::clamped(DEFAULT_TTL)),
            base_url: DEFAULT_BASE_URL.to_owned(),
            min_write_interval_ms: DEFAULT_WRITE_INTERVAL_MS,
        }
    }
}

impl DesecConfig {
    /// Checks everything that can be checked without the network. Error texts name the key,
    /// never its value.
    pub(super) fn validate(&self, ctx: &Context) -> Result<Settings, Error> {
        let ttl = match self.ttl {
            RrsetTtl::Explicit(ttl) if (TTL_MIN..=TTL_MAX).contains(&ttl.as_secs()) => {
                ttl.as_secs()
            }
            RrsetTtl::Explicit(_) => return Err(config("ttl must be between 1 and 86400")),
            RrsetTtl::ProviderDefault => {
                return Err(config(
                    "ttl cannot be provider_default: the provider requires a TTL on every rrset",
                ));
            }
        };
        if self.min_write_interval_ms > MAX_WRITE_INTERVAL_MS {
            return Err(config("min_write_interval_ms must be between 0 and 60000"));
        }
        Ok(Settings {
            api: Endpoint::parse("base_url", &self.base_url, ctx)?,
            ttl,
            write_interval: Duration::from_millis(self.min_write_interval_ms),
        })
    }
}

/// The settings after validation, in the form the client uses.
#[derive(Debug)]
pub(super) struct Settings {
    /// The API.
    pub(super) api: Endpoint,
    /// TTL of a new rrset.
    pub(super) ttl: u32,
    /// Minimum time between two writes to one domain; zero for none.
    pub(super) write_interval: Duration,
}

/// Credentials of the deSEC client: the secret part of its configuration.
///
/// Unknown keys are ignored. Nothing prints or serializes the token.
#[derive(Debug, Deserialize)]
#[non_exhaustive]
pub struct DesecCredentials {
    /// An API token of the deSEC account. It may be scoped by token policies; it needs write
    /// permission for the rrsets the client changes.
    pub api_token: SecretString,
}

impl DesecCredentials {
    /// Credentials with the API token.
    #[must_use]
    pub fn new(api_token: SecretString) -> DesecCredentials {
        DesecCredentials { api_token }
    }
}

/// The form of the stored configuration, for `from_json`: the settings keys whose absence is
/// reported by name, and the text of the error for credentials that do not parse.
pub(super) const STORED_FORM: StoredForm = StoredForm {
    required_keys: &[],
    credentials: "the credentials must be a JSON object with the string key api_token",
};

fn config(text: &'static str) -> Error {
    Error::Config {
        detail: Detail::constant(text),
        maybe_applied: false,
    }
}
