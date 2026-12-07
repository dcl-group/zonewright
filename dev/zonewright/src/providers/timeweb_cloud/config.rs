//! Settings and credentials of the Timeweb Cloud client (design sections 2.8 and 11.3).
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
// Source: the public API description, https://timeweb.cloud/api-docs (OpenAPI `servers`:
// `https://api.timeweb.cloud`, every path below `/api/`); lego
// providers/dns/timewebcloud/internal/client.go:19 at commit `012a2c1e01` (`defaultBaseURL`
// with the `/api` part) and line 44 (`v2/domains/{fqdn}/dns-records` below it).
pub(super) const DEFAULT_BASE_URL: &str = "https://api.timeweb.cloud/api";

/// TTL range the client accepts for a setting or a request, in seconds: what the API takes.
// The public API description types `ttl` as a number without a range.
// Observed against the live API of Timeweb Cloud on 2026-12-07 (probe of plain requests, one A
// record each): `ttl` 0 was `400` `bad_request` "ttl must be a positive number"; 1, 59, 60,
// 86400, 86401 and 604800 were stored, listed and served by every name server as sent; 2147483648
// was stored and served as 2147483647; a `PATCH` to 30 and to 100000 was stored as sent. So the
// range is 1 to 2147483647, the largest TTL of RFC 2181 (`Ttl::MAX`). The range of the earlier
// settings form, 60 to 86400, was the client's own.
pub(super) const TTL_MIN: u32 = 1;
pub(super) const TTL_MAX: u32 = 2_147_483_647;

/// The `ttl` setting's default, in seconds: the TTL the provider gives a record written without
/// one.
// Observed against the live API of Timeweb Cloud on 2026-12-06 (plain `POST`s and `PATCH`es
// without `ttl`, `records.rs`, "TTL"): such a record is answered and listed with TTL 600.
pub(super) const DEFAULT_TTL: u32 = 600;

/// Settings of the Timeweb Cloud client: the non-secret part of its configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
#[non_exhaustive]
pub struct TimewebCloudConfig {
    /// API endpoint; default `https://api.timeweb.cloud/api`.
    pub base_url: String,
    /// TTL of a new record: 1 to 2147483647 seconds, default 600, the TTL the provider itself gives
    /// a record written without one. A missing key and `null` mean 600: they used to mean "the
    /// provider's default", which is that number. `"provider_default"` is refused
    /// (`Error::Config`): every record at the provider has a TTL of its own, and a read never
    /// reports another state. The range is what the API was observed to take, and the one a
    /// requested TTL is checked against: the documentation states none.
    #[serde(deserialize_with = "ttl_or_default")]
    pub ttl: RrsetTtl,
}

impl Default for TimewebCloudConfig {
    fn default() -> TimewebCloudConfig {
        TimewebCloudConfig {
            base_url: DEFAULT_BASE_URL.to_owned(),
            ttl: default_ttl(),
        }
    }
}

fn default_ttl() -> RrsetTtl {
    RrsetTtl::Explicit(Ttl::clamped(DEFAULT_TTL))
}

/// `ttl`, with `null` read as the default: a stored `null` meant "the provider's default",
/// which is that number.
fn ttl_or_default<'de, D: serde::Deserializer<'de>>(d: D) -> Result<RrsetTtl, D::Error> {
    Ok(Option::<RrsetTtl>::deserialize(d)?.unwrap_or_else(default_ttl))
}

impl TimewebCloudConfig {
    /// Checks everything that can be checked without the network. Error texts name the key,
    /// never its value.
    pub(super) fn validate(&self, ctx: &Context) -> Result<Settings, Error> {
        match self.ttl {
            RrsetTtl::Explicit(ttl) if (TTL_MIN..=TTL_MAX).contains(&ttl.as_secs()) => {}
            RrsetTtl::Explicit(_) => return Err(config("ttl must be between 1 and 2147483647")),
            RrsetTtl::ProviderDefault => {
                return Err(config(
                    "ttl cannot be provider_default: every record at the provider has a TTL of \
                     its own (one written without a TTL gets 600)",
                ));
            }
        }
        Ok(Settings {
            api: Endpoint::parse("base_url", &self.base_url, ctx)?,
            ttl: self.ttl,
        })
    }
}

/// The settings after validation, in the form the client uses.
#[derive(Debug)]
pub(super) struct Settings {
    /// The API.
    pub(super) api: Endpoint,
    /// TTL of a new record: always a number.
    pub(super) ttl: RrsetTtl,
}

/// Credentials of the Timeweb Cloud client: the secret part of its configuration.
///
/// Unknown keys are ignored. Nothing prints or serializes the token.
#[derive(Debug, Deserialize)]
#[non_exhaustive]
pub struct TimewebCloudCredentials {
    /// An API token from the API and Terraform section of the Timeweb Cloud panel.
    pub token: SecretString,
}

impl TimewebCloudCredentials {
    /// Credentials with the API token.
    #[must_use]
    pub fn new(token: SecretString) -> TimewebCloudCredentials {
        TimewebCloudCredentials { token }
    }
}

/// The form of the stored configuration, for `from_json`: the settings keys whose absence is
/// reported by name, and the text of the error for credentials that do not parse.
pub(super) const STORED_FORM: StoredForm = StoredForm {
    required_keys: &[],
    credentials: "the credentials must be a JSON object with the string key token",
};

fn config(text: &'static str) -> Error {
    Error::Config {
        detail: Detail::constant(text),
        maybe_applied: false,
    }
}
