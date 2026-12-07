//! Settings and credentials of the Yandex 360 client (design sections 2.8 and 11.3).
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
// Source: https://yandex.ru/dev/api360/doc/ru/ref/DomainDNSService/DomainDNSService_Create (the
// URL `https://api360.yandex.net/directory/v1/org/{orgId}/domains/{domain}/dns`); lego
// providers/dns/yandex360/internal/client.go line 18 (`defaultBaseURL`).
pub(super) const DEFAULT_BASE_URL: &str = "https://api360.yandex.net";

/// TTL of a new record when the caller gives none.
// The client's own choice: 300. The create page requires `ttl` and states no default, and the
// live API refuses a create without one (`400` "invalid ttl", observed on 2026-12-06), so there
// is no provider default to take; lego uses 21600 (providers/dns/yandex360/yandex360.go line
// 49), which is also the TTL of the records the provider's console made in the observed domain.
// A short TTL helps an ACME challenge.
pub(super) const DEFAULT_TTL: u32 = 300;

/// TTL range the client accepts, in seconds: 0 to 2147483647, every TTL the record model
/// holds.
// Source: the create page says only "TTL in seconds" and states no range.
// Observed against the live API of Yandex 360 on 2026-12-06 (creates of A records with the
// `ttl` 0, 1, 59, 60, 299, 86400, 604800 and 2147483647): each was answered `200` and listed
// with the TTL that was sent. A TTL between two observed ones is taken to be accepted as they
// were. Observed against the live API of Yandex 360 on 2026-12-07 (the `ttl` probe of plain
// requests): 2147483648 and 4294967295 were answered `500`, code 13, "http error 500", with
// nothing created; -1 was `400` "invalid ttl"; the record model holds none of them (RFC 2181
// section 8). The name servers served A records with the TTL 0, 1, 59 and 60 as stored.
pub(super) const TTL_MIN: u32 = 0;
pub(super) const TTL_MAX: u32 = 2_147_483_647;

/// Most digits of the organization ID. The API states an integer (`orgId`, `integer`); lego holds
/// it as an `int64`, which has at most 19 digits.
const ORG_ID_MAX_DIGITS: usize = 19;

/// Settings of the Yandex 360 client: the non-secret part of its configuration.
///
/// `org_id` is required, so the type has no `Default` and no container-level serde default: a
/// settings object without `org_id` is an error naming the key (design section 2.8,
/// `docs/design/02-public-api.md` in the repository).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct Yandex360Config {
    /// API endpoint; default `https://api360.yandex.net`.
    #[serde(default = "default_base_url")]
    pub base_url: String,
    /// The numeric ID of the Yandex 360 organization. Required.
    pub org_id: String,
    /// TTL of a new record, in seconds: 0 to 2147483647, default 300. The provider's API was
    /// seen to accept both ends of the range and has no default TTL of its own.
    #[serde(default = "default_ttl")]
    pub ttl: RrsetTtl,
}

fn default_base_url() -> String {
    DEFAULT_BASE_URL.to_owned()
}

fn default_ttl() -> RrsetTtl {
    RrsetTtl::Explicit(Ttl::clamped(DEFAULT_TTL))
}

impl Yandex360Config {
    /// Settings for the organization `org_id`, with the defaults of everything else.
    #[must_use]
    pub fn new(org_id: impl Into<String>) -> Yandex360Config {
        Yandex360Config {
            base_url: default_base_url(),
            org_id: org_id.into(),
            ttl: default_ttl(),
        }
    }

    /// Checks everything that can be checked without the network. Error texts name the key,
    /// never its value.
    pub(super) fn validate(&self, ctx: &Context) -> Result<Settings, Error> {
        let digits = self.org_id.len();
        if digits == 0
            || digits > ORG_ID_MAX_DIGITS
            || !self.org_id.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(config("org_id must be a decimal number"));
        }
        let ttl = match self.ttl {
            RrsetTtl::Explicit(ttl) if (TTL_MIN..=TTL_MAX).contains(&ttl.as_secs()) => {
                ttl.as_secs()
            }
            RrsetTtl::Explicit(_) => return Err(config("ttl must be between 0 and 2147483647")),
            RrsetTtl::ProviderDefault => {
                return Err(config(
                    "ttl cannot be provider_default: the provider has no default TTL of its own",
                ));
            }
        };
        Ok(Settings {
            api: Endpoint::parse("base_url", &self.base_url, ctx)?,
            org_id: self.org_id.clone(),
            ttl,
        })
    }
}

/// The settings after validation, in the form the client uses.
#[derive(Debug)]
pub(super) struct Settings {
    /// The API.
    pub(super) api: Endpoint,
    /// The organization, decimal digits only.
    pub(super) org_id: String,
    /// TTL of a new record.
    pub(super) ttl: u32,
}

/// Credentials of the Yandex 360 client: the secret part of its configuration.
///
/// Unknown keys are ignored. Nothing prints or serializes the token.
#[derive(Debug, Deserialize)]
#[non_exhaustive]
pub struct Yandex360Credentials {
    /// The OAuth token of an application, sent as `Authorization: OAuth <token>`. The
    /// application needs the scopes `directory:read_domains` and `directory:manage_dns`.
    pub oauth_token: SecretString,
}

impl Yandex360Credentials {
    /// Credentials with the OAuth token.
    #[must_use]
    pub fn new(oauth_token: SecretString) -> Yandex360Credentials {
        Yandex360Credentials { oauth_token }
    }
}

/// The form of the stored configuration, for `from_json`: the settings keys whose absence is
/// reported by name, and the text of the error for credentials that do not parse.
pub(super) const STORED_FORM: StoredForm = StoredForm {
    required_keys: &["org_id"],
    credentials: "the credentials must be a JSON object with the string key oauth_token",
};

fn config(text: &'static str) -> Error {
    Error::Config {
        detail: Detail::constant(text),
        maybe_applied: false,
    }
}
