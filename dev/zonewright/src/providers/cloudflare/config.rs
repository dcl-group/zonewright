//! Settings and credentials of the Cloudflare client (design sections 2.8 and 11.3).
//!
//! The keys are those of the earlier TXT-only implementation, minus its propagation timeout
//! (an application setting now). They are a compatibility surface: applications persist them.

use secrecy::SecretString;
use serde::{Deserialize, Serialize};

use crate::context::Context;
use crate::error::Error;
use crate::http::Endpoint;
use crate::providers::stored::StoredForm;
use crate::record::{RrsetTtl, Ttl};
use crate::redact::Detail;

/// Default API endpoint.
// Source: https://developers.cloudflare.com/api/ (the API's base is
// `https://api.cloudflare.com/client/v4`, as in the documentation's curl examples) and lego
// providers/dns/cloudflare/internal/client.go (`defaultBaseURL`, line 25).
pub(super) const DEFAULT_BASE_URL: &str = "https://api.cloudflare.com/client/v4";

/// TTL of a new rrset when the caller gives none: lego's minimum and default
/// (providers/dns/cloudflare/cloudflare.go, `minTTL = 120`).
pub(super) const DEFAULT_TTL: u32 = 120;

/// The TTL value the API defines as "automatic", the provider's default. The `ttl` setting
/// accepts it as a number as well, with the meaning it always had: a stored `1` is
/// `"provider_default"`.
// Source: the API schema of a record's `ttl` (https://developers.cloudflare.com/api/resources/
// dns/subresources/records/methods/create/): "Setting to 1 means 'automatic'. Value must be
// between 60 and 86400, with the minimum reduced to 30 for Enterprise zones."
pub(super) const TTL_AUTOMATIC: u32 = 1;

/// Range of an explicit TTL, in seconds. The Enterprise minimum of 30 is not offered: the
/// client cannot tell the plan of a zone.
// Observed against the live API of Cloudflare on 2026-12-07 (a probe of plain requests on a
// Free-plan zone, an A record per step, asked at both of the zone's name servers): 60 and 86400
// were stored and served as sent; 59 and 86401 were refused (`400`, code 9021, "TTL must be
// between 60 and 86400 seconds, or 1 for Automatic."); 1, 0 and a create without `ttl` were
// stored as 1 and served with 300, the automatic TTL.
pub(super) const TTL_MIN: u32 = 60;
pub(super) const TTL_MAX: u32 = 86_400;

/// Settings of the Cloudflare client: the non-secret part of its configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
#[non_exhaustive]
pub struct CloudflareConfig {
    /// API endpoint; default `https://api.cloudflare.com/client/v4`.
    pub base_url: String,
    /// TTL of a new rrset: 60 to 86400 seconds, or the provider's default (automatic), spelled
    /// `"provider_default"` or, as the API spells it, `1`. Default 120.
    pub ttl: RrsetTtl,
}

impl Default for CloudflareConfig {
    fn default() -> CloudflareConfig {
        CloudflareConfig {
            base_url: DEFAULT_BASE_URL.to_owned(),
            ttl: RrsetTtl::Explicit(Ttl::clamped(DEFAULT_TTL)),
        }
    }
}

impl CloudflareConfig {
    /// Checks everything that can be checked without the network. Error texts name the key,
    /// never its value.
    pub(super) fn validate(&self, ctx: &Context) -> Result<Settings, Error> {
        let ttl = match self.ttl {
            RrsetTtl::Explicit(ttl) if ttl.as_secs() == TTL_AUTOMATIC => RrsetTtl::ProviderDefault,
            RrsetTtl::Explicit(ttl) if (TTL_MIN..=TTL_MAX).contains(&ttl.as_secs()) => self.ttl,
            RrsetTtl::ProviderDefault => self.ttl,
            _ => {
                return Err(config(
                    "ttl must be between 60 and 86400, or provider_default (also spelled 1)",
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
    /// TTL of a new rrset; a configured `1` is the provider's default.
    pub(super) ttl: RrsetTtl,
}

/// Credentials of the Cloudflare client: the secret part of its configuration.
///
/// Unknown keys are ignored. Nothing prints or serializes the token.
#[derive(Debug, Deserialize)]
#[non_exhaustive]
pub struct CloudflareCredentials {
    /// An API token (not the Global API Key).
    pub api_token: SecretString,
}

impl CloudflareCredentials {
    /// Credentials with an API token.
    #[must_use]
    pub fn new(api_token: SecretString) -> CloudflareCredentials {
        CloudflareCredentials { api_token }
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
