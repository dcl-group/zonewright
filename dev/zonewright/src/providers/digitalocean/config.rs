//! Settings and credentials of the DigitalOcean client (design sections 2.8 and 11.3).
//!
//! The keys are those of the earlier TXT-only implementation, minus its propagation timeout (an
//! application setting now). They are a compatibility surface: applications persist them.

use secrecy::SecretString;
use serde::{Deserialize, Serialize};

use crate::context::Context;
use crate::error::Error;
use crate::http::Endpoint;
use crate::providers::stored::StoredForm;
use crate::record::{RrsetTtl, Ttl};
use crate::redact::Detail;

/// Default API endpoint.
// Source: https://docs.digitalocean.com/reference/api/reference/domain-records/ (paths start
// with `/v2/domains/...`); lego providers/dns/digitalocean/internal/client.go:40 builds
// `BaseURL/v2/domains/{zone}/records` with the base `https://api.digitalocean.com`.
pub(super) const DEFAULT_BASE_URL: &str = "https://api.digitalocean.com/v2";

/// TTL of a new record when the caller gives none.
// Source: lego providers/dns/digitalocean/digitalocean.go:49 (`DO_TTL`, default 30). The client
// sends a TTL with every create. Observed against the live API of DigitalOcean on 2026-12-06 (a
// probe of plain requests): a record created without a `ttl` member was stored with 1800, which
// is not this default and never applies to a record the client creates.
pub(super) const DEFAULT_TTL: u32 = 30;

/// TTL range the client accepts, in seconds.
// Source for the minimum: https://docs.digitalocean.com/products/networking/dns/details/limits/
// ("All DNS records require a minimum TTL value of 30 seconds"). The maximum is not documented.
// Observed against the live API of DigitalOcean on 2026-12-06 (a probe of plain requests, `POST
// /v2/domains/{zone}/records`, and the live tests): a `ttl` of 29, 1 and 0 was answered `422`
// `unprocessable_entity`, "record ttl must be greater than 30", while 30 itself was accepted in
// the live tests, so the bound is 30 inclusive whatever the message says; a `ttl` of 86401,
// 604800 and 2147483647 was answered `201` and stored and returned as sent. A probe of
// 2026-12-07 repeated the ladder (none, 0, 1, 29, 30, 86401, 2147483647) with the same answers
// and asked each of the zone's three name servers: 30, 86401 and 2147483647 were served as
// stored, and a record created without `ttl` was stored and served with 1800. 2147483647 is also
// the largest TTL the record model holds (RFC 2181 section 8), so the client sets no bound of
// its own above.
pub(super) const TTL_MIN: u32 = 30;
pub(super) const TTL_MAX: u32 = 2_147_483_647;

/// Settings of the DigitalOcean client: the non-secret part of its configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
#[non_exhaustive]
pub struct DigitalOceanConfig {
    /// API endpoint; default `https://api.digitalocean.com/v2`.
    pub base_url: String,
    /// TTL of a new record, in seconds: 30 to 2147483647, default 30.
    pub ttl: RrsetTtl,
}

impl Default for DigitalOceanConfig {
    fn default() -> DigitalOceanConfig {
        DigitalOceanConfig {
            base_url: DEFAULT_BASE_URL.to_owned(),
            ttl: RrsetTtl::Explicit(Ttl::clamped(DEFAULT_TTL)),
        }
    }
}

impl DigitalOceanConfig {
    /// Checks everything that can be checked without the network. Error texts name the key,
    /// never its value.
    pub(super) fn validate(&self, ctx: &Context) -> Result<Settings, Error> {
        let ttl = match self.ttl {
            RrsetTtl::Explicit(ttl) if (TTL_MIN..=TTL_MAX).contains(&ttl.as_secs()) => {
                ttl.as_secs()
            }
            RrsetTtl::Explicit(_) => return Err(config("ttl must be between 30 and 2147483647")),
            RrsetTtl::ProviderDefault => {
                return Err(config(
                    "ttl cannot be provider_default: the provider has no default TTL of its own",
                ));
            }
        };
        Ok(Settings {
            api: Endpoint::parse("base_url", &self.base_url, ctx)?,
            ttl,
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
}

/// Credentials of the DigitalOcean client: the secret part of its configuration.
///
/// Unknown keys are ignored. Nothing prints or serializes the token.
#[derive(Debug, Deserialize)]
#[non_exhaustive]
pub struct DigitalOceanCredentials {
    /// A personal access token. A custom-scoped token needs domain read, create, update and
    /// delete, and account read.
    pub api_token: SecretString,
}

impl DigitalOceanCredentials {
    /// Credentials with the personal access token.
    #[must_use]
    pub fn new(api_token: SecretString) -> DigitalOceanCredentials {
        DigitalOceanCredentials { api_token }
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
