//! The Yandex Cloud DNS, IAM and Operation APIs as this client uses them: the JWT exchange, one
//! function per endpoint, the wire types, paging, operation polling and the classification of
//! answers. Nothing here knows the value layer or the zone cache; `client.rs` and `txt.rs` build
//! on these calls.
//!
//! Sources (hard rule 3):
//!
//! - [IAM token for a service account]: the JWT (`typ`, `alg` PS256 only, `kid`; `iss`, `aud`,
//!   `iat`, `exp` with `exp - iat <= 3600`), the exchange `POST /iam/v1/tokens` with
//!   `{"jwt": ...}`, and the token lifetime of at most 12 hours.
//! - [IamToken.create]: the answer `200` with `iamToken` and `expiresAt` (RFC 3339).
//! - [DnsZone.list], [DnsZone.get], [DnsZone.getRecordSet], [DnsZone.listRecordSets],
//!   [DnsZone.updateRecordSets]: paths, parameters, the `RecordSet` and `Operation` shapes and
//!   their limits.
//! - [Operation]: `GET /operations/{id}`; `done`, and `error` or `response`.
//! - [Errors]: the error body `{code, message, details}` and the mapping of gRPC codes to HTTP
//!   statuses (`NOT_FOUND` 404, `ALREADY_EXISTS` 409, `INVALID_ARGUMENT` and
//!   `FAILED_PRECONDITION` 400, ...).
//! - [Proto3 JSON]: fields with default values (an empty list, a zero) may be omitted.
//! - lego `providers/dns/yandexcloud/yandexcloud.go`.
//!
//! Observed against the live API of Yandex Cloud on 2026-12-06 (plain requests with a service
//! account's IAM token; each observation is repeated at the function it concerns):
//!
//! - Error bodies are `{"code": <gRPC code number>, "message": "...", "details": [...]}`, as
//!   [Errors] says. The statuses differ from its mapping in one place: a failed condition of
//!   `updateRecordSets` is `400` with code 9 whichever condition failed, where the mapping gives
//!   `ALREADY_EXISTS` 409 and `NOT_FOUND` 404 (`rrset.rs` has the three messages). Invalid input
//!   is `400` with code 3 (a bad address: "Incorrect format: Invalid address: ..."); a missing
//!   record set and an unknown zone identifier are `404` with code 5; a bad IAM token is `401`
//!   with code 16, "UNAUTHENTICATED: The token is invalid"; a folder identifier that does not
//!   exist is `400` with code 9, "Folder with id ... not found".
//! - Every `updateRecordSets` was answered with an operation that was `done` in that answer.
//! - `POST /iam/v1/tokens` accepted JWTs whose `iat` lay up to 900 seconds ahead of and up to
//!   3000 seconds behind the host's clock, and refused only a lifetime over an hour.
//!
//! Endpoints used:
//!
//! | Call               | Request                                                        | Success         |
//! | ------------------ | -------------------------------------------------------------- | --------------- |
//! | IAM token          | `POST {iam_url}` `{"jwt"}`                                     | 200, token      |
//! | list zones         | `GET {dns_url}/zones?folderId&pageSize&pageToken`              | 200, page       |
//! | get zone           | `GET {dns_url}/zones/{zone}`                                   | 200, zone       |
//! | get record set     | `GET {dns_url}/zones/{zone}:getRecordSet?name&type`            | 200, record set |
//! | list record sets   | `GET {dns_url}/zones/{zone}:listRecordSets?pageSize&pageToken` | 200, page       |
//! | update record sets | `POST {dns_url}/zones/{zone}:updateRecordSets`                 | 200, operation  |
//! | get operation      | `GET {operation_url}/{operation}`                              | 200, operation  |
//!
//! The TXT value operations and the record-level operations share every call; only the listing
//! of a whole zone is the record level's alone.
//!
//! [IAM token for a service account]: https://yandex.cloud/en/docs/iam/operations/iam-token/create-for-sa
//! [IamToken.create]: https://yandex.cloud/en/docs/iam/api-ref/IamToken/create
//! [DnsZone.list]: https://yandex.cloud/en/docs/dns/api-ref/DnsZone/list
//! [DnsZone.get]: https://yandex.cloud/en/docs/dns/api-ref/DnsZone/get
//! [DnsZone.getRecordSet]: https://yandex.cloud/en/docs/dns/api-ref/DnsZone/getRecordSet
//! [DnsZone.listRecordSets]: https://yandex.cloud/en/docs/dns/api-ref/DnsZone/listRecordSets
//! [DnsZone.updateRecordSets]: https://yandex.cloud/en/docs/dns/api-ref/DnsZone/updateRecordSets
//! [Operation]: https://yandex.cloud/en/docs/api-design-guide/concepts/operation
//! [Errors]: https://yandex.cloud/en/docs/api-design-guide/concepts/errors
//! [Proto3 JSON]: https://protobuf.dev/programming-guides/json/

use std::fmt;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use reqwest::{Method, Url};
use secrecy::{ExposeSecret as _, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::crypto::Ps256Key;
use crate::error::Error;
use crate::http::pager::{self, Page};
use crate::http::{
    Endpoint, Http, PollStep, Poller, Request, Response, Token, TokenAuth, TokenSource,
    lifetime_until, path_id,
};
use crate::name::DomainName;
use crate::redact::{Detail, SecretSlot};

/// Page size of the zone and record set listings: the documented maximum.
// Source: DnsZone.list and DnsZone.listRecordSets, `pageSize` ("The maximum value is 1000").
const PAGE_SIZE: &str = "1000";

/// Lifetime of a signed JWT: 55 minutes, five minutes inside the documented maximum of an hour.
/// A JWT is signed for every exchange, so the shorter lifetime costs nothing. `iat` is the
/// host's clock, as it is, with no allowance (design section 13.4, item 41).
///
/// Observed against the live API of Yandex Cloud on 2026-12-06 (plain `POST /iam/v1/tokens`
/// requests, each with a JWT signed for the purpose): a JWT was accepted with `iat` 5, 30, 60,
/// 300 and 900 seconds ahead of the host's clock and 60, 300 and 3000 seconds behind it, each
/// with `exp = iat + 3300`; with `iat` at the host's clock, `exp = iat + 3600` was accepted and
/// `exp = iat + 3660` refused with `401`, code 16, "JWT should not be valid for longer than
/// PT1H". How far the host's clock was from the service's was not measured. So the service
/// checks `exp - iat` and, within those distances, not `iat` against its own clock: a host
/// whose clock is minutes off still gets a token, and setting `iat` back would buy nothing.
// Source: IAM token for a service account ("exp - iat ≤ 3600").
const JWT_LIFETIME_S: i64 = 3300;

/// Longest the client uses one IAM token. A token lives at most 12 hours and the documentation
/// recommends requesting one more often (design section 5.7: 50 minutes).
// Source: IAM token for a service account ("does not exceed 12 hours; however, we recommend
// requesting a token more often").
const TOKEN_MAX_AGE: Duration = Duration::from_secs(50 * 60);

/// Most polls of one provider-side operation (design section 3.7).
const MAX_POLLS: u32 = 60;

/// A zone as `DnsZone.list` and `DnsZone.get` return it; other fields are ignored.
// Source: DnsZone.list and DnsZone.get, `DnsZone`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Zone {
    /// The zone's identifier.
    pub(super) id: String,
    /// The DNS zone suffix, absolute (`example.org.`).
    #[serde(default)]
    pub(super) zone: String,
    /// Present for a publicly visible zone. A folder can hold a private zone of the same name.
    #[serde(default)]
    pub(super) public_visibility: Option<Value>,
}

impl Zone {
    /// True for a publicly visible zone.
    pub(super) fn is_public(&self) -> bool {
        self.public_visibility
            .as_ref()
            .is_some_and(Value::is_object)
    }

    /// The DNS suffix as a name, or `None` when it is not a valid one.
    pub(super) fn zone_name(&self) -> Option<DomainName> {
        DomainName::parse(&self.zone).ok()
    }
}

/// One page of `DnsZone.list`.
// Source: DnsZone.list, `ListDnsZonesResponse`: `dnsZones` and `nextPageToken`. Proto3 JSON may
// omit an empty list and an empty token, so both are optional here; a page with neither is the
// last, empty page.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ZonePage {
    #[serde(default)]
    dns_zones: Vec<Zone>,
    #[serde(default)]
    next_page_token: Option<String>,
}

/// One page of `DnsZone.listRecordSets`. The record sets are kept as JSON objects; the record
/// layer interprets them.
// Source: DnsZone.listRecordSets, `ListRecordSetsResponse`: `recordSets` and `nextPageToken`.
// Proto3 JSON may omit an empty list and an empty token, so both are optional here.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RecordSetPage {
    #[serde(default)]
    record_sets: Vec<Value>,
    #[serde(default)]
    next_page_token: Option<String>,
}

/// An operation as the Operation API and `updateRecordSets` return it; other fields ignored.
// Source: Operation (`id`, `done`, `error` or `response`) and Errors (`Status`: `code`,
// `message`, `details`).
#[derive(Debug, Deserialize)]
struct Operation {
    #[serde(default)]
    id: String,
    #[serde(default)]
    done: bool,
    #[serde(default)]
    error: Option<Status>,
}

#[derive(Debug, Deserialize)]
struct Status {
    /// The gRPC code (Errors: `code`, an integer).
    #[serde(default)]
    code: Option<i64>,
    #[serde(default)]
    message: Option<String>,
}

/// The body of `updateRecordSets`.
// Source: DnsZone.updateRecordSets: `deletions[]` and `additions[]` (record sets, at most 1000
// each).
#[derive(Serialize)]
struct Update<'a> {
    deletions: &'a [Value],
    additions: &'a [Value],
}

/// What a read of one record set found.
#[derive(Debug)]
pub(super) enum Found {
    /// The record set as the API returned it, the whole JSON object.
    Set(Value),
    /// `404`: no such record set, or no such zone.
    NotFound,
}

/// The answer to a write.
#[derive(Debug)]
pub(super) enum Written {
    /// The provider applied the change: the operation finished without an error.
    Done,
    /// The provider refused the change, synchronously or through the operation's error, and
    /// nothing was written. `not_found` is true for a `404`, which can also mean that the zone
    /// identifier went stale. The caller reads again before it concludes anything, whatever
    /// status or operation error reported the failed condition (`rrset.rs` has what was
    /// observed).
    Refused {
        /// The refusal as the error it maps to.
        error: Error,
        /// The refusal was a `404`.
        not_found: bool,
    },
}

/// Signs the JWTs that are exchanged for IAM tokens.
struct Signer {
    key: Ps256Key,
    /// `kid`: the authorized key's ID.
    key_id: SecretString,
    /// `iss`: the service account's ID.
    service_account_id: SecretString,
    /// `aud`: the token endpoint the JWT is sent to.
    audience: String,
    /// The scrubber slot of the signed JWTs.
    slot: SecretSlot,
}

#[derive(Serialize)]
struct JwtHeader<'a> {
    typ: &'static str,
    alg: &'static str,
    kid: &'a str,
}

#[derive(Serialize)]
struct JwtClaims<'a> {
    iss: &'a str,
    aud: &'a str,
    iat: i64,
    exp: i64,
}

impl Signer {
    /// A signed JWT for `now` (Unix seconds), in a zeroizing buffer: `iat` is `now` itself and
    /// `exp` is [`JWT_LIFETIME_S`] later. No clock allowance is applied to `iat`: the token
    /// endpoint was observed on 2026-12-06 to accept an `iat` up to 900 seconds ahead of the
    /// host's clock and up to 3000 seconds behind it ([`JWT_LIFETIME_S`] has the observation).
    fn jwt(&self, now: i64) -> Result<Zeroizing<String>, Error> {
        let header = JwtHeader {
            typ: "JWT",
            alg: "PS256",
            kid: self.key_id.expose_secret(),
        };
        let claims = JwtClaims {
            iss: self.service_account_id.expose_secret(),
            aud: &self.audience,
            iat: now,
            exp: now.saturating_add(JWT_LIFETIME_S),
        };
        let fail = || Error::InvalidInput {
            detail: Detail::constant("the JWT could not be encoded"),
            code: None,
            maybe_applied: false,
        };
        let header = Zeroizing::new(serde_json::to_vec(&header).map_err(|_| fail())?);
        let claims = Zeroizing::new(serde_json::to_vec(&claims).map_err(|_| fail())?);
        let mut jwt = Zeroizing::new(String::new());
        URL_SAFE_NO_PAD.encode_string(&*header, &mut jwt);
        jwt.push('.');
        URL_SAFE_NO_PAD.encode_string(&*claims, &mut jwt);
        let signature = self.key.sign(jwt.as_bytes()).map_err(|_| Error::Config {
            detail: Detail::constant("the JWT could not be signed with the authorized key"),
            maybe_applied: false,
        })?;
        jwt.push('.');
        URL_SAFE_NO_PAD.encode_string(&signature, &mut jwt);
        Ok(jwt)
    }
}

/// The client's handle on the APIs: the transport, the endpoints, the signer and the token.
pub(super) struct Api {
    http: Http,
    dns: Endpoint,
    iam: Url,
    operation: Endpoint,
    signer: Signer,
    tokens: TokenSource,
    poller: Poller,
}

impl fmt::Debug for Api {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Api")
            .field("dns", &self.dns)
            .field("operation", &self.operation)
            .field("poller", &self.poller)
            .finish_non_exhaustive()
    }
}

/// The endpoints of the client.
pub(super) struct Endpoints {
    /// The DNS API.
    pub(super) dns: Endpoint,
    /// The IAM token endpoint.
    pub(super) iam: Endpoint,
    /// The Operation API.
    pub(super) operation: Endpoint,
}

impl Api {
    /// The APIs at `endpoints`, authenticated with JWTs signed by `key` for the key `key_id` of
    /// service account `service_account_id`; operations polled every `poll_interval`.
    pub(super) fn new(
        http: Http,
        endpoints: Endpoints,
        key: Ps256Key,
        key_id: SecretString,
        service_account_id: SecretString,
        poll_interval: Duration,
    ) -> Api {
        let iam = endpoints.iam.as_url().clone();
        Api {
            http,
            dns: endpoints.dns,
            operation: endpoints.operation,
            signer: Signer {
                key,
                key_id,
                service_account_id,
                // The documentation names the token URL as the audience; the configured token
                // endpoint is that URL unless the client is pointed at a test server.
                audience: iam.as_str().to_owned(),
                slot: SecretSlot::new(),
            },
            iam,
            tokens: TokenSource::new(Some(TOKEN_MAX_AGE)),
            poller: Poller::new(poll_interval, MAX_POLLS),
        }
    }

    /// The token exchange: signs a JWT, registers it with the scrubber before it is sent, and
    /// exchanges it for an IAM token. The token request is idempotent (design section 5.3).
    ///
    /// Answers: 2xx with `iamToken` is the token, its lifetime from `expiresAt`; 400 and 401 are
    /// `Error::Auth`; 403, 429 and 5xx follow the shared mapping; anything else is a refusal.
    // Source: IamToken.create (200, `iamToken`, `expiresAt`). Observed against the live API of
    // Yandex Cloud on 2026-12-06 (a `POST /iam/v1/tokens` with `exp = iat + 3660`): a JWT valid
    // for longer than an hour is answered `401` with code 16. Observed on 2026-12-07 (standard
    // probe `jwt`, one property wrong at a time): an altered signature ("JWT signature validation
    // fails"), an unknown `kid` ("Key '...' was not found"), an unknown `iss` ("Subject '...' was
    // not found"), another `aud` ("JWT audience is invalid") and an `exp` an hour in the past
    // ("JWT already expired") are each `401` with code 16, so `Error::Auth`; and a DNS request
    // with an IAM token the service does not know is `401`, code 16, "UNAUTHENTICATED: The token
    // is invalid", which the transport answers by renewing the token once.
    async fn fetch(&self) -> Result<Token, Error> {
        #[derive(Serialize)]
        struct Exchange<'a> {
            jwt: &'a str,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Issued {
            #[serde(default)]
            iam_token: Option<String>,
            #[serde(default)]
            expires_at: Option<String>,
        }
        let jwt = self.signer.jwt(jiff::Timestamp::now().as_second())?;
        self.http.remember(&self.signer.slot, jwt.as_str());
        let request = Request::new(Method::POST, self.iam.clone())
            .idempotent()
            .reads()
            .anonymous()
            .json(&Exchange { jwt: &jwt })?
            .keep_status(400);
        drop(jwt);
        let response = self.http.send(&request).await?;
        if response.status() == 400 {
            return Err(Error::Auth {
                detail: self.http.body_detail(&response),
                maybe_applied: false,
            });
        }
        if !response.is_success() {
            return Err(self.http.reject(&response));
        }
        let issued: Issued =
            response.json("the IAM service's token answer is not in the expected form")?;
        let token = issued
            .iam_token
            .filter(|t| !t.is_empty())
            .ok_or(Error::Protocol {
                detail: Detail::constant("the IAM service answered without an iamToken"),
                maybe_applied: false,
            })?;
        let lifetime = issued.expires_at.as_deref().and_then(lifetime_until);
        Ok(Token::new(SecretString::from(token), lifetime))
    }

    /// Exchanges a new JWT for a new token, even when a valid one is cached: proves that the key
    /// is accepted now. The new token replaces the cached one.
    pub(super) async fn authenticate(&self) -> Result<(), Error> {
        self.tokens.renew(|| self.fetch()).await?;
        Ok(())
    }

    /// Sends `request` with the IAM token as a bearer token.
    // Source: IamToken.create ("Pass it in the Authorization header"); lego and the provider's
    // examples send `Authorization: Bearer <token>`.
    //
    // A rate-limit answer is mapped by the shared transport (`crate::http`). Observed against the live API of Yandex Cloud on
    // 2026-12-07 (standard probe `rate`, plain requests): 1600 `listRecordSets` reads with
    // `pageSize=1`, 16 at a time, in 22 seconds, were all answered `200`; no rate refusal was
    // seen, so its status, headers and wait are not known.
    async fn send(&self, request: &Request) -> Result<Response, Error> {
        self.http
            .send_with_token(request, &self.tokens, &TokenAuth::BEARER, || self.fetch())
            .await
    }

    /// Every zone of folder `folder`, all pages. A listing is complete or it fails.
    // Source: DnsZone.list (`folderId`, `pageSize`, `pageToken`; `nextPageToken` while more
    // results exist). The `filter` parameter matches the zone's resource name, not its DNS
    // suffix, so it is not used.
    // Observed against the live API of Yandex Cloud on 2026-12-06 (the client's `check` with a
    // folder identifier that does not exist): `400` with code 9, "Folder with id ... not found".
    // It is reported as `Rejected` with that message and code, like every other `400`: only the
    // message's wording tells it from another failed precondition, and the client does not
    // classify by wording.
    pub(super) async fn zones(&self, folder: &str) -> Result<Vec<Zone>, Error> {
        pager::collect(None::<String>, |token| async move {
            let mut url = self
                .dns
                .url()
                .path("/zones")
                .query("folderId", folder)
                .query("pageSize", PAGE_SIZE);
            if let Some(token) = &token {
                url = url.query("pageToken", token);
            }
            let response = self.send(&Request::get(url.build()?)).await?;
            if !response.is_success() {
                return Err(self.refusal(&response));
            }
            let page: ZonePage =
                response.json("the provider's zone listing is not in the expected form")?;
            Ok(Page {
                items: page.dns_zones,
                next: pager::next_token(page.next_page_token).map(Some),
            })
        })
        .await
    }

    /// The zone with identifier `id`, or `None` for a `404`.
    // Source: DnsZone.get; Errors (`NOT_FOUND` is 404).
    // Observed against the live API of Yandex Cloud on 2026-12-07 (standard probe `zone`, plain
    // requests): an identifier that never existed and the identifier of a zone the probe had
    // created and deleted are both `404` with code 5, "Zone not found: <id>", from
    // `DnsZone.get`, `getRecordSet`, `listRecordSets` and `updateRecordSets` alike; the deleted
    // zone is gone from the folder's listing at once.
    pub(super) async fn zone(&self, id: &str) -> Result<Option<Zone>, Error> {
        let url = self.dns.url().path("/zones").id(id).build()?;
        let response = self.send(&Request::get(url)).await?;
        if response.status() == 404 {
            return Ok(None);
        }
        if !response.is_success() {
            return Err(self.refusal(&response));
        }
        response
            .json("the provider's zone is not in the expected form")
            .map(Some)
    }

    /// The record set `name` of type `rtype` in zone `zone_id`. `name` is absolute, with the
    /// trailing dot (`rrset::absolute`).
    // Source: DnsZone.getRecordSet (`name`, `type`); Errors (the gRPC code `NOT_FOUND` maps to
    // 404); lego yandexcloud.go:211-222 sends the name relative to the zone and reads an error
    // whose text is "RecordSet not found" as an absent record set.
    // Observed against the live API of Yandex Cloud on 2026-12-06 (plain `getRecordSet`
    // requests with the absolute name): an existing set is `200` with the `RecordSet`, its name
    // absolute with the trailing dot; a missing one is `404` with code 5 and "RecordSet not
    // found: RecordSet.Id(dnsZoneId=..., name=..., rrType=...)". An unknown zone identifier is
    // `404` with code 5 too ("Zone not found: <id>", seen on `getRecordSet` itself on
    // 2026-12-07, for a deleted zone and an invented identifier), so the status
    // alone does not say which is missing: a cached zone ID is confirmed with `DnsZone.get`
    // first (`rrset.rs`), and a write after a wrong "no set" carries no deletion and is refused
    // by the strict call when a set exists, so no foreign value is overwritten.
    pub(super) async fn record_set(
        &self,
        zone_id: &str,
        name: &str,
        rtype: &str,
    ) -> Result<Found, Error> {
        let url = self
            .dns
            .url()
            .path("/zones")
            .id(zone_id)
            .path(":getRecordSet")
            .query("name", name)
            .query("type", rtype)
            .build()?;
        let response = self.send(&Request::get(url)).await?;
        if response.status() == 404 {
            return Ok(Found::NotFound);
        }
        if !response.is_success() {
            return Err(self.refusal(&response));
        }
        let set: Value = response.json("the provider's record set is not in the expected form")?;
        if !set.is_object() {
            return Err(Error::Protocol {
                detail: Detail::constant("the provider's record set is not in the expected form"),
                maybe_applied: false,
            });
        }
        Ok(Found::Set(set))
    }

    /// Every record set of zone `zone_id`, all pages, as the JSON objects the API returned; `None`
    /// for a `404` (the zone is not known under this identifier). A listing is complete or it
    /// fails.
    // Observed against the live API of Yandex Cloud on 2026-12-06 (plain `listRecordSets`
    // requests): `pageSize=2` gives two record sets and a `nextPageToken`; `pageSize=1001` is
    // `400` (code 3, "Validation failed: ... page_size: Value must be less than or equal to
    // 1000"); `pageSize=0` gives the whole (small) zone without a token; a token that is not
    // one the API issued is `400` (code 3, "Invalid page token"). The token is opaque and is
    // sent back as received. `DnsZone.list` with `pageSize=1` gives one zone and a token.
    // Source: DnsZone.listRecordSets (`pageSize`, at most 1000; `pageToken`; `nextPageToken` while
    // more results exist). The `filter` parameter is not used: the whole zone is listed. A `404`
    // for a zone that does not exist follows the error mapping (`NOT_FOUND`); the caller treats
    // it as a possibly stale zone identifier and resolves the zone again (design section 3.8).
    // Observed against the live API of Yandex Cloud on 2026-12-06 (a plain `listRecordSets` with
    // an invented zone identifier): `404` with code 5, "Zone not found: <id>".
    pub(super) async fn record_sets(&self, zone_id: &str) -> Result<Option<Vec<Value>>, Error> {
        let missing = std::sync::atomic::AtomicBool::new(false);
        let sets = pager::collect(None::<String>, |token| {
            let missing = &missing;
            async move {
                let mut url = self
                    .dns
                    .url()
                    .path("/zones")
                    .id(zone_id)
                    .path(":listRecordSets")
                    .query("pageSize", PAGE_SIZE);
                if let Some(token) = &token {
                    url = url.query("pageToken", token);
                }
                let response = self.send(&Request::get(url.build()?)).await?;
                if response.status() == 404 {
                    missing.store(true, std::sync::atomic::Ordering::Relaxed);
                    return Ok(Page {
                        items: Vec::new(),
                        next: None,
                    });
                }
                if !response.is_success() {
                    return Err(self.refusal(&response));
                }
                let page: RecordSetPage = response
                    .json("the provider's record set listing is not in the expected form")?;
                Ok(Page {
                    items: page.record_sets,
                    next: pager::next_token(page.next_page_token).map(Some),
                })
            }
        })
        .await?;
        if missing.load(std::sync::atomic::Ordering::Relaxed) {
            return Ok(None);
        }
        Ok(Some(sets))
    }

    /// The strict change: deletes `deletions`, each of which must match the record set at the
    /// provider exactly, then adds `additions`, each of which must not exist; and waits for the
    /// operation. Sent once: a repeat after an unknown outcome would be refused by the strict
    /// check or, worse, apply against a state read before another writer's change (design
    /// section 5.3). The caller's repeat of the operation starts with a read.
    // Source: DnsZone.updateRecordSets ("Method with strict control ... Returns error when:
    // Deleted record is not found; Found record with matched type and name but different TTL,
    // value, or description; Attempted to add record with existing name and type"; 200 with an
    // Operation). Upsert (`upsertRecordSets`) is not used: it carries no condition.
    // Observed against the live API of Yandex Cloud on 2026-12-06 (plain requests): each of the
    // three conditions, when it fails, is refused in the answer to this request with `400` and
    // code 9 (`rrset.rs` has the messages), and nothing is written; invalid data are `400` with
    // code 3. An accepted change is `200` with an operation that is already `done` and carries
    // the applied diff in `response`. On 2026-12-07 (standard probe `page`): 1001 additions in
    // one request are `400`, code 3, "Validation failed: additions: Number of elements must be
    // less than or equal to 1000"; the client sends at most one deletion and one addition, the
    // record set it changes. An addition over the account's quota of record sets is `429`
    // (`quota_exceeded`).
    pub(super) async fn update_record_sets(
        &self,
        zone_id: &str,
        deletions: &[Value],
        additions: &[Value],
    ) -> Result<Written, Error> {
        let url = self
            .dns
            .url()
            .path("/zones")
            .id(zone_id)
            .path(":updateRecordSets")
            .build()?;
        let request = Request::new(Method::POST, url).json(&Update {
            deletions,
            additions,
        })?;
        let response = self.send(&request).await?;
        if !response.is_success() {
            return Ok(Written::Refused {
                error: self.refusal(&response),
                not_found: response.status() == 404,
            });
        }
        // Accepted: from here on an answer that cannot be read leaves the outcome unknown, and
        // the write may have happened (design section 3.7).
        let operation: Operation = response
            .json("the provider's operation is not in the expected form")
            .map_err(|_| accepted_unreadable())?;
        self.finish(operation).await
    }

    /// Waits until `operation` is done (design section 3.7). An operation that the answer to
    /// the write already states as done is the outcome, and the Operation API is not asked. An
    /// operation still running after the last poll is `Error::Transient`, and so is a poll that
    /// fails, unless the failure is one the poller follows with another poll.
    ///
    /// Observed against the live API of Yandex Cloud on 2026-12-06 (plain requests: an
    /// `updateRecordSets` that removed one of two values and one that removed a whole record
    /// set, each followed at once by six `getRecordSet` and six Operation API requests without a
    /// pause): the operation was `"done": true` in the answer to the `POST` itself, as in every
    /// other write of that day; each read showed the new state (one value left; `404` for the
    /// removed set); and the Operation API stated the same operation done each time. No pending
    /// state was observable, so at this provider the wait costs no request. The polling below
    /// stays for the unfinished operation the API documents.
    async fn finish(&self, operation: Operation) -> Result<Written, Error> {
        if operation.done {
            return Ok(self.outcome(operation));
        }
        let id = path_id(&operation.id)
            .map_err(|_| accepted_unreadable())?
            .to_owned();
        self.poller
            .run(|| {
                let id = id.clone();
                async move {
                    let operation = self.operation(&id).await?;
                    Ok(if operation.done {
                        PollStep::Done(self.outcome(operation))
                    } else {
                        PollStep::Pending
                    })
                }
            })
            .await
    }

    /// One look at operation `id`.
    // Source: Operation ("GET https://operation.api.cloud.yandex.net/operations/{operationId}").
    async fn operation(&self, id: &str) -> Result<Operation, Error> {
        let url = self.operation.url().id(id).build()?;
        // One look is one request: the poller decides when to look again.
        let response = self.send(&Request::look(url)).await?;
        if !response.is_success() {
            return Err(self.refusal(&response));
        }
        response.json("the provider's operation is not in the expected form")
    }

    /// A finished operation: an `error` is a refusal with the provider's message.
    // Source: Operation ("an operation with an error still counts as completed"; `response` and
    // `error` are mutually exclusive).
    fn outcome(&self, operation: Operation) -> Written {
        match operation.error {
            None => Written::Done,
            Some(status) => Written::Refused {
                error: Error::Rejected {
                    reason: None,
                    status: None,
                    detail: match status.message.filter(|m| !m.is_empty()) {
                        Some(message) => self.http.detail(&message),
                        None => Detail::constant("the provider's operation failed"),
                    },
                    code: status
                        .code
                        .and_then(|code| self.http.scrubber().code(&code.to_string())),
                    maybe_applied: false,
                },
                not_found: false,
            },
        }
    }

    /// An answer the client does not expect. 401, 403, a rate-limit 429 and 5xx were mapped by
    /// the transport already. The refusals of the documented error mapping are `Rejected`; anything else is an
    /// answer the client cannot interpret.
    // Source: Errors (400 `INVALID_ARGUMENT`, `FAILED_PRECONDITION`, `OUT_OF_RANGE`; 404
    // `NOT_FOUND`; 409 `ALREADY_EXISTS`, `ABORTED`).
    fn refusal(&self, response: &Response) -> Error {
        match response.status() {
            // 429: an exhausted quota (`quota_exceeded`); a rate limit never reaches here.
            400 | 404 | 409 | 429 => self.http.reject(response),
            status => Error::Protocol {
                detail: self.http.detail(&format!(
                    "status {status}: {}",
                    self.http.body_detail(response)
                )),
                maybe_applied: false,
            },
        }
    }
}

/// A write the provider accepted whose operation cannot be read: its outcome is unknown, so the
/// error is `Transient`, never `Protocol` (design section 3.7).
fn accepted_unreadable() -> Error {
    Error::Transient {
        detail: Detail::constant(
            "the provider accepted the change, but its operation could not be read; the change \
             may have been applied",
        ),
        maybe_applied: true,
    }
}

/// A `429` that reports an exhausted resource quota: a permanent refusal (`Error::Rejected`,
/// code 8), not a rate limit to wait out. The transport hands it to the client like any other
/// `4xx` ([`refusal`](Api::refusal)), and a write refused so wrote nothing (`maybe_applied:
/// false`).
///
/// Observed against the live API of Yandex Cloud on 2026-12-07 (standard probe `page`, plain
/// requests): an `updateRecordSets` of 500 additions that would have brought the record sets of
/// the account over 1000 was answered `429`, without `Retry-After`, with the gRPC code 8
/// (`RESOURCE_EXHAUSTED`), "Quota limit dns.recordSets.count exceeded" and a
/// `type.googleapis.com/yandex.cloud.quota.QuotaFailure` detail naming the metric, its limit
/// (1000), the usage and the count required; the listing afterwards held none of the 500 sets,
/// and an addition of one set right after it was accepted. A `429` without that detail (a rate
/// of requests, never seen: 1600 reads in 22 seconds were all answered) stays a rate limit.
// Source: the observation above; the gRPC code 8 is `RESOURCE_EXHAUSTED` in the table of codes
// the Errors page uses.
pub(super) fn quota_exceeded(response: &Response) -> bool {
    response.status() == 429
        && serde_json::from_str::<Value>(&response.text())
            .ok()
            .and_then(|body| body.get("details").and_then(Value::as_array).cloned())
            .is_some_and(|details| {
                details.iter().any(|detail| {
                    detail.get("@type").and_then(Value::as_str)
                        == Some("type.googleapis.com/yandex.cloud.quota.QuotaFailure")
                })
            })
}

/// The provider's error message: `message` of the error body.
// Source: Errors (`Status`: `code`, `message`, `details`).
pub(super) fn error_message(body: &str) -> Option<String> {
    #[derive(Deserialize)]
    struct ErrorBody {
        #[serde(default)]
        message: Option<String>,
    }
    serde_json::from_str::<ErrorBody>(body)
        .ok()?
        .message
        .filter(|m| !m.is_empty())
}

/// The provider's error code: the gRPC `code` of the error body, in decimal (`3` is
/// `INVALID_ARGUMENT`).
// Source: Errors (`Status`: `code`, `message`, `details`; the table of gRPC codes).
pub(super) fn error_code(body: &str) -> Option<String> {
    let status: Status = serde_json::from_str(body).ok()?;
    status.code.map(|code| code.to_string())
}

#[cfg(test)]
mod tests {
    use super::{error_code, error_message};

    #[test]
    fn error_codes_are_the_grpc_code() {
        assert_eq!(
            error_code(r#"{"code":3,"message":"m","details":[]}"#).as_deref(),
            Some("3")
        );
        assert_eq!(error_code(r#"{"message":"m"}"#), None);
        assert_eq!(error_code("<html>oops</html>"), None);
    }

    #[test]
    fn error_messages_are_read_from_message() {
        for (body, expected) in [
            (
                r#"{"code":5,"message":"RecordSet not found","details":[]}"#,
                Some("RecordSet not found"),
            ),
            (r#"{"code":3,"message":""}"#, None),
            (r#"{"code":3}"#, None),
            ("<html>oops</html>", None),
        ] {
            assert_eq!(error_message(body).as_deref(), expected, "{body}");
        }
    }

    /// The number of looks at a running operation is bounded: an operation that never finishes
    /// ends the write with `Transient` after the last look, and the write is not repeated. The
    /// bound of the client is `MAX_POLLS`, at the configured interval: the test checks that the
    /// client was built with both, then lowers them so that it does not wait 60 looks.
    #[tokio::test]
    async fn an_operation_that_keeps_running_is_transient_after_the_last_look() {
        use std::time::Duration;

        use crate::context::{Context, ContextOptions};
        use crate::error::ErrorKind;
        use crate::http::Poller;
        use crate::name::DomainName;
        use crate::provider::Provider as _;
        use crate::record::Txt;

        let ctx = Context::new(ContextOptions {
            loopback_only: true,
            ..ContextOptions::default()
        })
        .unwrap();
        let mock = zonewright_mock::yandex_cloud::YandexCloudMock::start(
            zonewright_mock::yandex_cloud::Seed::standard(),
        )
        .await;
        mock.control().set_operation_polls(u32::MAX);
        let mut config =
            crate::providers::yandex_cloud::YandexCloudConfig::new("b1gtestfolder000001".into());
        config.dns_url = mock.dns_url();
        config.iam_url = mock.iam_url();
        config.operation_url = mock.operation_url();
        // Neither the default nor the floor, so that the interval can only come from here.
        config.operation_poll_ms = 700;
        let key = zonewright_mock::yandex_cloud::Seed::standard()
            .authorized_key(&zonewright_mock::yandex_cloud::test_key().private_pem);
        let credentials: crate::providers::yandex_cloud::YandexCloudCredentials =
            serde_json::from_value(serde_json::json!({ "authorized_key": key })).unwrap();
        let mut client =
            crate::providers::yandex_cloud::YandexCloud::new(config, credentials, &ctx).unwrap();
        assert_eq!(super::MAX_POLLS, 60);
        assert_eq!(
            client.api.poller.bounds(),
            (Duration::from_millis(700), super::MAX_POLLS)
        );
        client.api.poller = Poller::new(Duration::from_millis(250), 3);
        let zone = DomainName::parse("example.org").unwrap();
        let name = DomainName::parse("_acme-challenge.example.org").unwrap();
        let value = Txt::new("v1").unwrap();
        let e = client
            .add_txt_value(&zone, &name, &value, None)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
        assert_eq!(mock.log().count(Some("GET"), "/operations/*"), 3);
        assert_eq!(
            mock.log()
                .count(Some("POST"), "/dns/v1/zones/*:updateRecordSets"),
            1
        );

        // A status request that is throttled or fails is not repeated by the transport: one look
        // is one request, so the number of status requests and the wait between them are the
        // poller's, as the documented bound on the wait says.
        for (value, fault) in [
            (
                "t503",
                zonewright_mock::Fault::on("GET", "/operations/*")
                    .always()
                    .status(503),
            ),
            (
                "t429",
                zonewright_mock::Fault::on("GET", "/operations/*")
                    .always()
                    .rate_limited("1"),
            ),
        ] {
            mock.log().clear();
            mock.faults().push(fault);
            let e = client
                .add_txt_value(&zone, &name, &Txt::new(value).unwrap(), None)
                .await
                .unwrap_err();
            mock.faults().clear();
            assert_eq!(e.kind(), ErrorKind::Transient, "{value}: {e:?}");
            assert!(e.maybe_applied(), "{value}: {e:?}");
            assert_eq!(mock.log().count(Some("GET"), "/operations/*"), 3, "{value}");
        }
    }
}
