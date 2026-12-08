//! Settings and credentials of the Porkbun client (design sections 2.8 and 11.3).
//!
//! The keys are a compatibility surface: applications persist them. The credential keys follow
//! the names lego reads (`PORKBUN_API_KEY`, `PORKBUN_SECRET_API_KEY`, lego
//! providers/dns/porkbun/porkbun.go at commit `436c8b7`, lines 24 and 25).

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
// Source: the OpenAPI description, <https://porkbun.com/api/json/v3/spec> (`servers`, version
// 3.79, read 2026-11-16): `https://api.porkbun.com/api/json/v3`; nrdcg/porkbun client.go
// (`defaultBaseURL`, commit `b8c9c69`), the client lego uses, has the same.
pub(super) const DEFAULT_BASE_URL: &str = "https://api.porkbun.com/api/json/v3";

/// TTL of a new record when the caller gives none: the documented minimum.
// Source: the OpenAPI description, `CreateDnsRequest.ttl`: "Minimum is determined by account
// settings (typically 600)"; the knowledge base,
// <https://kb.porkbun.com/article/33-how-long-will-it-take-for-changes-to-dns-to-show-up>, read
// 2026-12-07 ("Porkbun DNS allows a minimum TTL of 600 seconds, or ten minutes."). lego sends
// 300 by default (providers/dns/porkbun/porkbun.go at commit `436c8b7`, line 34,
// `const minTTL = 300`), which the documentation does not allow; the documentation is
// followed.
pub(super) const DEFAULT_TTL: u32 = 600;

/// TTL range the client accepts, in seconds.
// The documentation states the minimum "is determined by account settings (typically 600)".
// Observed against the live API of Porkbun on 2026-12-06 (creates of single TXT records with
// one TTL each, read back and deleted): a create without `ttl`, and one with 0, is listed with
// 600; 599, 300 and 60 are stored as sent; 1 is stored as 60, raised and not refused. So that
// account's minimum is 60, and the client follows what was observed: it accepts 60 and
// refuses a lower TTL, which would be raised and read back different from what was written
// (until 0.4.1 it kept the documented 600). Observed against the live API of Porkbun on
// 2026-12-08 (`live_porkbun_assumptions`): an A set written through the client with the TTL 60
// read back with 60 and was served with 60 by all four of the zone's name servers. On an account whose minimum is higher, the API
// would raise a lower TTL in the same way, and the set reads back with that minimum (the
// mock's `Control::set_account_min_ttl`; no such account was available).
// No maximum is documented (`ttl` is an integer). Observed in the same probe: 86400 is stored
// as sent, and 86401 and every larger value tried, up to 2147483647, is refused with 400 and
// the code `CREATE_ERROR_WE_WERE_UNABLE_TO_CREATE_THE_DNS_RECORD`, which names no reason. The
// client refuses such a TTL itself, so that the caller learns what is wrong.
pub(super) const TTL_MIN: u32 = 60;
pub(super) const TTL_MAX: u32 = 86_400;

/// Default minimum time between two requests of one client, in milliseconds (design section
/// 5.7, `RateGate`).
// The spec's "Rate limiting" section states no figure. Observed against the live API of Porkbun
// on 2026-12-07: eight `POST /ping` sent five at a time were accepted within about 2 seconds
// and the ninth was refused (503 with the HTML page of the provider's proxy, no stated wait;
// `api.rs`, "Rate limit"); the client without pacing, one request at a time, each `/dns/*` call
// answered in about 0.45 s (roughly two requests a second), was refused about once every three
// minutes during the live tests; three series of 60 `POST /ping` sent one after another, each
// taking about a second, so about one request a second for a minute each, were all accepted
// (that is `/ping`). On the endpoint the client reads before every write: 240 `GET
// /dns/retrieve/{domain}` sent one after another at slots of 1000 and then 500 ms were all
// accepted, at about 0.9 a second, since each answer took about a second (probe of the same
// day); the live tests with this default sent 323 requests in 433 s and 349 in 476 s, each
// without a refusal. One request a second is the only rate observed to hold on both
// endpoints; faster rates were not shown sustainable, so it is the default, without a further
// margin. 0 turns the pacing off.
pub(super) const DEFAULT_INTERVAL_MS: u64 = 1000;

/// Largest interval the setting accepts, in milliseconds.
pub(super) const MAX_INTERVAL_MS: u64 = 60_000;

/// Settings of the Porkbun client: the non-secret part of its configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
#[non_exhaustive]
pub struct PorkbunConfig {
    /// API endpoint; default `https://api.porkbun.com/api/json/v3`.
    pub base_url: String,
    /// TTL of a new record, in seconds: 60 to 86400, default 600. An account whose minimum TTL
    /// is above 60 raises a lower one to its minimum.
    pub ttl: RrsetTtl,
    /// Minimum time between two requests of this client, in milliseconds: 0 to 60000, default
    /// 1000; 0 turns the pacing off.
    ///
    /// The provider refuses requests that come faster than it allows, with an answer that
    /// states no wait (`Error::RateLimited`); one request a second is the rate observed to hold
    /// on 2026-12-07, and faster ones were refused within minutes. The spacing applies to the
    /// requests of this client only: two clients of one account, in one process or in several,
    /// are not spaced against each other.
    pub min_request_interval_ms: u64,
}

impl Default for PorkbunConfig {
    fn default() -> PorkbunConfig {
        PorkbunConfig {
            base_url: DEFAULT_BASE_URL.to_owned(),
            ttl: RrsetTtl::Explicit(Ttl::clamped(DEFAULT_TTL)),
            min_request_interval_ms: DEFAULT_INTERVAL_MS,
        }
    }
}

impl PorkbunConfig {
    /// Checks everything that can be checked without the network. Error texts name the key,
    /// never its value.
    pub(super) fn validate(&self, ctx: &Context) -> Result<Settings, Error> {
        let ttl = match self.ttl {
            RrsetTtl::Explicit(ttl) if (TTL_MIN..=TTL_MAX).contains(&ttl.as_secs()) => {
                ttl.as_secs()
            }
            RrsetTtl::Explicit(_) => return Err(config("ttl must be between 60 and 86400")),
            RrsetTtl::ProviderDefault => {
                return Err(config(
                    "ttl cannot be provider_default: every record at the provider has a TTL of \
                     its own",
                ));
            }
        };
        if self.min_request_interval_ms > MAX_INTERVAL_MS {
            return Err(config(
                "min_request_interval_ms must be between 0 and 60000",
            ));
        }
        Ok(Settings {
            api: Endpoint::parse("base_url", &self.base_url, ctx)?,
            ttl,
            interval: Duration::from_millis(self.min_request_interval_ms),
        })
    }
}

/// The settings after validation, in the form the client uses.
#[derive(Debug)]
pub(super) struct Settings {
    /// The API.
    pub(super) api: Endpoint,
    /// TTL of a new record.
    pub(super) ttl: u32,
    /// Minimum time between two requests; zero for none.
    pub(super) interval: Duration,
}

/// Credentials of the Porkbun client: the secret part of its configuration.
///
/// Both keys are held as secrets: the API key is an identifier rather than a secret, but it
/// arrives in the credentials object and travels with the secret one. Unknown keys are ignored.
/// Nothing prints or serializes either key.
#[derive(Debug, Deserialize)]
#[non_exhaustive]
pub struct PorkbunCredentials {
    /// The API key (`pk1_...`).
    pub api_key: SecretString,
    /// The secret API key (`sk1_...`).
    pub secret_api_key: SecretString,
}

impl PorkbunCredentials {
    /// Credentials with the API key and its secret API key.
    #[must_use]
    pub fn new(api_key: SecretString, secret_api_key: SecretString) -> PorkbunCredentials {
        PorkbunCredentials {
            api_key,
            secret_api_key,
        }
    }
}

/// The form of the stored configuration, for `from_json`: the settings keys whose absence is
/// reported by name, and the text of the error for credentials that do not parse.
pub(super) const STORED_FORM: StoredForm = StoredForm {
    required_keys: &[],
    credentials: "the credentials must be a JSON object with the string keys api_key and \
                  secret_api_key",
};

pub(super) fn config(text: &'static str) -> Error {
    Error::Config {
        detail: Detail::constant(text),
        maybe_applied: false,
    }
}
