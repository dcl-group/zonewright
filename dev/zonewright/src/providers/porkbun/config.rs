//! Settings and credentials of the Porkbun client (design sections 2.8 and 11.3).
//!
//! The keys are a compatibility surface: applications persist them. The credential keys follow
//! the names lego reads (`PORKBUN_API_KEY`, `PORKBUN_SECRET_API_KEY`, lego
//! providers/dns/porkbun/porkbun.go lines 24 and 25).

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
// settings (typically 600)"; the knowledge base, <https://kb.porkbun.com/article/33> ("Porkbun
// DNS allows a minimum TTL of 600 seconds"). lego sends 300 by default (porkbun.go line 33,
// `minTTL = 300`), which the documentation does not allow; the documentation is followed.
pub(super) const DEFAULT_TTL: u32 = 600;

/// TTL range the client accepts, in seconds.
// Source for the minimum: as for `DEFAULT_TTL`. An account whose minimum is lower than the
// documented "typical" 600 cannot use the lower values through this client.
// Observed against the live API of Porkbun on 2026-12-06 (creates of single TXT records with
// one TTL each, read back and deleted): a create without `ttl`, and one with 0, is listed with
// 600; 599, 300 and 60 are stored as sent; 1 is stored as 60, raised and not refused. So that
// account's minimum is 60, below the documented 600, and a TTL below an account's minimum
// would read back different from what was written: the client keeps the documented 600.
// No maximum is documented (`ttl` is an integer). Observed in the same probe: 86400 is stored
// as sent, and 86401 and every larger value tried, up to 2147483647, is refused with 400 and
// the code `CREATE_ERROR_WE_WERE_UNABLE_TO_CREATE_THE_DNS_RECORD`, which names no reason. The
// client refuses such a TTL itself, so that the caller learns what is wrong.
pub(super) const TTL_MIN: u32 = 600;
pub(super) const TTL_MAX: u32 = 86_400;

/// Settings of the Porkbun client: the non-secret part of its configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
#[non_exhaustive]
pub struct PorkbunConfig {
    /// API endpoint; default `https://api.porkbun.com/api/json/v3`.
    pub base_url: String,
    /// TTL of a new record, in seconds: 600 to 86400, default 600.
    pub ttl: RrsetTtl,
}

impl Default for PorkbunConfig {
    fn default() -> PorkbunConfig {
        PorkbunConfig {
            base_url: DEFAULT_BASE_URL.to_owned(),
            ttl: RrsetTtl::Explicit(Ttl::clamped(DEFAULT_TTL)),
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
            RrsetTtl::Explicit(_) => return Err(config("ttl must be between 600 and 86400")),
            RrsetTtl::ProviderDefault => {
                return Err(config(
                    "ttl cannot be provider_default: every record at the provider has a TTL of \
                     its own",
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
