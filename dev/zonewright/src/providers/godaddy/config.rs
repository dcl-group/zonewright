//! Settings and credentials for the GoDaddy Domains v3 client.

use secrecy::SecretString;
use serde::{Deserialize, Serialize};

use crate::context::Context;
use crate::error::Error;
use crate::http::Endpoint;
use crate::providers::stored::StoredForm;
use crate::record::{RrsetTtl, Ttl};
use crate::redact::Detail;

use super::meta::{DEFAULT_BASE_URL, TTL_MAX, TTL_MIN};

/// The non-secret settings of a GoDaddy client.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct GoDaddyConfig {
    /// Domains v3 API endpoint; defaults to `https://api.godaddy.com/v3/domains`.
    pub base_url: String,
    /// TTL of new records, in seconds: 600 to 86400, default 600.
    pub ttl: RrsetTtl,
}

impl Default for GoDaddyConfig {
    fn default() -> Self {
        Self {
            base_url: DEFAULT_BASE_URL.to_owned(),
            ttl: RrsetTtl::Explicit(Ttl::clamped(TTL_MIN)),
        }
    }
}

impl GoDaddyConfig {
    pub(super) fn validate(&self, ctx: &Context) -> Result<(Endpoint, Ttl), Error> {
        let ttl = match self.ttl {
            RrsetTtl::Explicit(ttl) if (TTL_MIN..=TTL_MAX).contains(&ttl.as_secs()) => ttl,
            RrsetTtl::Explicit(_) => return Err(config_error("ttl must be between 600 and 86400")),
            RrsetTtl::ProviderDefault => {
                return Err(config_error("ttl must be an explicit number of seconds"));
            }
        };
        Ok((Endpoint::parse("base_url", &self.base_url, ctx)?, ttl))
    }
}

/// GoDaddy credentials. Unknown keys are ignored; the PAT is never printed or serialized.
#[derive(Debug, Deserialize)]
#[non_exhaustive]
pub struct GoDaddyCredentials {
    /// A personal access token with `domains.domain:read` and, for writes, `domains.dns:update`.
    pub api_token: SecretString,
}

impl GoDaddyCredentials {
    /// Credentials with the supplied personal access token.
    #[must_use]
    pub fn new(api_token: SecretString) -> Self {
        Self { api_token }
    }
}

pub(super) const STORED_FORM: StoredForm = StoredForm {
    required_keys: &[],
    credentials: "the credentials must be a JSON object with the string key api_token",
};

pub(super) fn config_error(text: &'static str) -> Error {
    Error::Config {
        detail: Detail::constant(text),
        maybe_applied: false,
    }
}
