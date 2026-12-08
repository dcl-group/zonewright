//! The Yandex 360 API as this client uses it: one function per endpoint, the wire types, paging
//! and the classification of answers. Nothing here knows the value layer or the record layer;
//! `client.rs`, `txt.rs` and `records.rs` build on these calls.
//!
//! Sources (hard rule 3):
//!
//! - [Create]: <https://yandex.ru/dev/api360/doc/ru/ref/DomainDNSService/DomainDNSService_Create>:
//!   `POST /directory/v1/org/{orgId}/domains/{domain}/dns`; `orgId` an integer, `domain` the full
//!   domain name (Punycode for Cyrillic names); the body fields `type` (enum `A`, `AAAA`,
//!   `CNAME`, `MX`, `TXT`, `SRV`, `NS`, `CAA`), `name` ("record name", example `example`), `ttl`
//!   (all three required) and the optional fields of the types: `address`, `target`,
//!   `exchange`, `preference`, `text`, `port`, `priority`, `weight`, `flag`, `tag`, `value`;
//!   `200` with the record and its `recordId`; `400`, `401`, `403`, `404`, `500` with the error
//!   body `{code, message, details}`. The page states no range for `ttl`.
//! - [List]: <https://yandex.ru/dev/api360/doc/ru/ref/DomainDNSService/DomainDNSService_List>:
//!   `GET` on the same path with `page` (default 1) and `perPage` (default 50, no maximum
//!   stated); `200` with `records`, `page`, `pages`, `perPage`, `total`; a record (`v1Record`)
//!   has `recordId`, `type`, `name`, `ttl` and the fields of the types listed above; the same
//!   error statuses.
//! - [Edit]: <https://yandex.ru/dev/api360/doc/ru/ref/DomainDNSService/DomainDNSService_Edit.md>:
//!   `POST /directory/v1/org/{orgId}/domains/{domain}/dns/{recordId}`; the body has `type`,
//!   `name`, `ttl` (required) and `address`, `target`, `exchange`, `preference`, `text`, `port`,
//!   `priority`, `weight` (the CAA fields `flag`, `tag`, `value` are not part of the request);
//!   `200` with the record; the same error statuses.
//! - [Delete]: <https://yandex.ru/dev/api360/doc/ru/ref/DomainDNSService/DomainDNSService_Delete>:
//!   `DELETE /directory/v1/org/{orgId}/domains/{domain}/dns/{recordId}`; `200` with `{}`; the
//!   same error statuses.
//! - [Domains]: <https://yandex.ru/dev/api360/doc/ru/ref/DomainService/DomainService_List>:
//!   `GET /directory/v1/org/{orgId}/domains` with `page` (default 1) and `perPage` (maximum 10);
//!   `200` with `domains`, `page`, `pages`, `perPage`, `total`; a domain has `name`, `delegated`
//!   ("whether the domain is delegated to Yandex name servers"), `master`, `verified` and more.
//! - [Access]: <https://yandex.ru/dev/api360/doc/ru/access.md>: the header is
//!   `Authorization: OAuth <token>`; the scopes `directory:read_domains` and
//!   `directory:manage_dns`. lego `providers/dns/yandex360/internal/client.go` line 83 sends
//!   the same header; lines 47 to 80 use the create and delete endpoints above.
//!
//! # Observed
//!
//! Observed against the live API of Yandex 360 on 2026-12-06 (the client's live tests against a
//! delegated domain, and plain requests whose bodies and answers were kept, followed by
//! questions to the domain's two name servers). Where the pages above and the observation
//! disagree, the code follows the observation:
//!
//! - Names. The listing states the owner name of a record relative to the domain, without a
//!   trailing dot, and `@` for the domain itself (`_xmpp-client._tcp`, `mail._domainkey`, `@`),
//!   where the List page calls the field the "full domain name". A create answers with the name
//!   as it is stored. A name sent with upper-case letters is stored in lower case. A name sent
//!   with a trailing dot is refused (`400`). A name sent as the full name without the dot
//!   (`full.label.example.org` in the domain `example.org`) is accepted and listed exactly as
//!   sent. A wildcard (`*.w.label`) and a label that starts with an underscore are accepted and
//!   served. See [`owner`] for what this leaves open.
//! - Paging. Fourteen records listed with `perPage=2` came as seven pages, each stating `page`,
//!   `pages` 7, `perPage` 2 and `total` 14, with every `recordId` exactly once. Without
//!   `perPage` the record listing used 10, where the List page states a default of 50.
//!   `perPage` 50, 51, 100 and 1000 were accepted and stated back (no maximum was met; the
//!   listing had fewer records than any of them). `perPage=0` and `page=0` are `400`; a page
//!   past the end is `200` with no records and the same `pages` and `total`. The domain listing
//!   refuses `perPage=11` with `400`, as its page says.
//! - Errors. Every error body is `{"code": <number>, "details": [{"requestId": "..."}],
//!   "message": "..."}`. `400` carries code 3, for anything the API finds invalid: the generic
//!   message "Некорректный запрос." for an address that is none, for a record that exists
//!   already, for a name with a trailing dot and for a TXT text of 300 characters, and a
//!   specific one in other cases ("target missing", "invalid type", "invalid ttl", and for a
//!   query parameter ``Ошибка проверки поля "perPage": Ошибка проверки поля "": invalid_value``).
//!   `404` carries code 5 ("Ресурс не найден."), for the delete of a record identifier that
//!   does not exist and for the record listing of a domain the organization does not hold.
//!   `403` carries code 7 ("Доступ запрещён. Возможно, у приложения недостаточно прав для
//!   данного действия."), for another organization's identifier in the path. `401` carries code
//!   16 ("Не авторизован."), for a token the API does not accept.
//! - Writes. A create without `ttl` is `400` "invalid ttl"; a `ttl` of 0, 1, 59, 60, 299, 86400,
//!   604800 and 2147483647 was accepted and listed as sent. A second record with the type, name
//!   and value of an existing one is `400` with the generic message; a record with another
//!   value at the same name is accepted. An edit (`POST …/dns/{recordId}`) of an A record with
//!   a new `ttl` is `200`. A delete is `200` with `{}`. The values of each type are in
//!   `records.rs`.
//!
//! Observed against the live API of Yandex 360 on 2026-12-07 (probes of plain requests):
//!
//! - The domain in a path. With a trailing dot it is `400` "domain is not valid"; in upper case
//!   `404`, as a domain the organization does not hold; `GET` on the domain's own path is `405`.
//!   The client sends the name without the dot, in the lower case of its canonical form.
//! - Rate. 1600 reads of the record listing, eight at a time, took 213 s and were all answered
//!   `200`: no limit was met at that rate, so the client does not pace its requests; a `429`
//!   would be `Error::RateLimited` (the transport's mapping).
//! - Edits of every type the client writes (A, AAAA, CAA, CNAME, MX, NS, SRV, TXT) with the
//!   record's fields restated and another `ttl` were `200`, and each record read back and was
//!   served with its value and the new TTL (`live_yandex_360_assumptions`).
//!
//! Endpoints used, all below the `base_url`:
//!
//! | Call          | Request                                                 | Success |
//! | ------------- | ------------------------------------------------------- | ------- |
//! | list domains  | `GET /directory/v1/org/{org}/domains?page&perPage`      | 200     |
//! | list records  | `GET /directory/v1/org/{org}/domains/{domain}/dns?page&perPage` | 200 |
//! | create record | `POST /directory/v1/org/{org}/domains/{domain}/dns`     | 200     |
//! | edit record   | `POST /directory/v1/org/{org}/domains/{domain}/dns/{id}` | 200    |
//! | delete record | `DELETE /directory/v1/org/{org}/domains/{domain}/dns/{id}` | 200  |
//!
//! [Create]: https://yandex.ru/dev/api360/doc/ru/ref/DomainDNSService/DomainDNSService_Create
//! [Edit]: https://yandex.ru/dev/api360/doc/ru/ref/DomainDNSService/DomainDNSService_Edit.md
//! [List]: https://yandex.ru/dev/api360/doc/ru/ref/DomainDNSService/DomainDNSService_List
//! [Delete]: https://yandex.ru/dev/api360/doc/ru/ref/DomainDNSService/DomainDNSService_Delete
//! [Domains]: https://yandex.ru/dev/api360/doc/ru/ref/DomainService/DomainService_List
//! [Access]: https://yandex.ru/dev/api360/doc/ru/access.md

use std::collections::HashSet;
use std::fmt;
use std::sync::{Mutex, PoisonError};

use reqwest::{Method, Url};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::Error;
use crate::http::pager::{self, Page};
use crate::http::url::UrlBuilder;
use crate::http::{Endpoint, Http, Request, Response};
use crate::name::DomainName;
use crate::redact::Detail;

/// Page size of the record listing: the largest `perPage` the API was seen to accept, so that
/// the listing of a domain is one answer wherever the API gives that many.
// Source: List, query parameter `perPage` (no maximum stated).
// Observed against the live API of Yandex 360 on 2026-12-06 (the record listing of a domain of
// 14 records asked with `perPage` 50, 51, 100 and 1000): each was answered `200` with all 14
// records and the `perPage` that was sent; no maximum was met. Observed against the live API of
// Yandex 360 on 2026-12-07 (the `tails-page` probe: 1001 records under one label in a domain of
// 1009): `perPage=1000` gave 1000 records on page 1 with `pages` 2 and `total` 1009, and the 9
// others on page 2; the client's listing (`live_yandex_360_read_only`) read all 1009 in two
// requests.
const RECORDS_PER_PAGE: u32 = 1000;

/// Page size of the domain listing: the documented maximum of `perPage`.
// Source: Domains, query parameter `perPage` ("maximum 10").
// Observed against the live API of Yandex 360 on 2026-12-06 (the domain listing asked with
// `perPage=11`): `400`, code 3.
const DOMAINS_PER_PAGE: u32 = 10;

/// How often a listing is read before the client gives up on pages that do not agree with each
/// other (see [`Api::list`]).
const LISTING_ATTEMPTS: u32 = 3;

/// The identifier of an item of a listing, by which a repeat is seen.
#[derive(Debug, PartialEq, Eq, Hash)]
pub(super) enum ItemId<'a> {
    /// A record: its `recordId`.
    Record(u64),
    /// A domain: its name.
    Domain(&'a str),
}

/// An item of a listing, with the identifier the API gives it.
pub(super) trait Identified {
    /// The item's identifier.
    fn id(&self) -> ItemId<'_>;
}

/// The record type name as the API spells it.
pub(super) const TXT: &str = "TXT";

/// The type-specific fields of a record, as the API names them, in a create, an edit and a
/// listing. Each is kept as the JSON value the API stated, so that a field of an unexpected
/// shape makes one value unreadable (non-canonical data) instead of the whole listing, and so
/// that a record can be written back exactly as it was read.
// Source: Create, request body; List, `v1Record`; Edit, request body. The fields per type, as the
// pages describe them: `address` for A and AAAA, `target` for CNAME and SRV, `exchange` and
// `preference` for MX, `text` for TXT, `port`, `priority` and `weight` for SRV, `flag`, `tag` and
// `value` for CAA. lego providers/dns/yandex360/internal/types.go lines 5 to 21 name the same
// fields.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub(crate) struct Fields {
    /// A, AAAA: the address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) address: Option<Value>,
    /// CNAME, SRV: the target name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) target: Option<Value>,
    /// MX: the exchange.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) exchange: Option<Value>,
    /// MX: the preference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) preference: Option<Value>,
    /// TXT: the value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) text: Option<Value>,
    /// SRV: the port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) port: Option<Value>,
    /// SRV: the priority.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) priority: Option<Value>,
    /// SRV: the weight.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) weight: Option<Value>,
    /// CAA: the flag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) flag: Option<Value>,
    /// CAA: the tag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) tag: Option<Value>,
    /// CAA: the value, "enclosed in double quotes".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) value: Option<Value>,
}

impl Fields {
    /// A string field as text; `None` when absent or not a string.
    pub(super) fn text_of(field: Option<&Value>) -> Option<&str> {
        field.and_then(Value::as_str)
    }

    /// A non-negative integer field; `None` when absent or not such a number.
    pub(super) fn number_of(field: Option<&Value>) -> Option<u64> {
        field.and_then(Value::as_u64)
    }

    /// The fields an edit carries: all of them, the CAA fields included.
    // Source: Edit, request body (no `flag`, `tag` or `value`).
    // Observed against the live API of Yandex 360 on 2026-12-07 (the `caa` probe of plain
    // requests): an edit of a CAA record takes `flag`, `tag` and `value`, and is refused without
    // them (`records.rs`, module documentation, note 3).
    pub(super) fn for_edit(&self) -> Fields {
        self.clone()
    }
}

/// A record as the listing returns it; other fields are ignored.
// Source: List, record fields (`recordId`, `type`, `name`, `ttl` and the type's fields).
#[derive(Clone, Debug, Deserialize)]
pub(crate) struct Record {
    /// The record's identifier.
    #[serde(rename = "recordId")]
    pub(super) record_id: u64,
    /// The record type.
    #[serde(default, rename = "type")]
    pub(super) rtype: String,
    /// The owner name as the API states it: relative to the domain, `@` for the domain itself
    /// (see [`owner`]).
    #[serde(default)]
    pub(super) name: String,
    /// TTL in seconds.
    #[serde(default)]
    pub(super) ttl: Option<u32>,
    /// The type's fields.
    #[serde(flatten)]
    pub(super) fields: Fields,
}

impl Record {
    /// The value of a TXT record, when `text` is a string.
    pub(super) fn text(&self) -> Option<&str> {
        Fields::text_of(self.fields.text.as_ref())
    }
}

impl Identified for Record {
    fn id(&self) -> ItemId<'_> {
        ItemId::Record(self.record_id)
    }
}

/// A domain of the organization as the domain listing returns it; other fields are ignored.
// Source: Domains, domain fields `name` and `delegated`.
#[derive(Debug, Deserialize)]
pub(super) struct Domain {
    /// The domain name, in Punycode.
    pub(super) name: String,
    /// Whether the domain is delegated to Yandex name servers. Absent counts as not delegated.
    #[serde(default)]
    pub(super) delegated: bool,
}

impl Identified for Domain {
    fn id(&self) -> ItemId<'_> {
        ItemId::Domain(&self.name)
    }
}

/// The body of the create and the edit request.
// Source: Create and Edit, request body: `type`, `name`, `ttl` required, plus the type's fields;
// lego internal/client.go sends a `Record` with `type`, `name`, `ttl` and `text` for a TXT record.
#[derive(Serialize)]
pub(super) struct NewRecord<'a> {
    /// The record type.
    #[serde(rename = "type")]
    pub(super) rtype: &'a str,
    /// The owner name relative to the domain, the form lego sends (yandex360.go lines 120 and
    /// 128 pass `ExtractSubDomain`) and the form the listing states; see [`write_name`] for the
    /// apex.
    pub(super) name: &'a str,
    /// TTL in seconds; required by the API.
    // Observed against the live API of Yandex 360 on 2026-12-06 (a create of an A record
    // without `ttl`): `400`, code 3, "invalid ttl". The API has no TTL of its own for a create.
    pub(super) ttl: u32,
    /// The type's fields.
    #[serde(flatten)]
    pub(super) fields: Fields,
}

/// The answer to a write.
#[derive(Debug)]
pub(super) enum Written {
    /// The provider accepted the write.
    Done,
    /// `404`: the domain, or for a delete the record, does not exist (any more).
    NotFound,
}

/// The answer to a create.
#[derive(Debug)]
pub(super) enum Created {
    /// The provider created the record.
    Done,
    /// `404`: the domain does not exist (any more).
    NotFound,
    /// `400`: the provider refused the record, with the refusal as the error to return. The
    /// answer does not say why: a record that exists already is refused with the same status,
    /// code and message as an invalid one, so the caller reads the name again to tell them
    /// apart.
    // Observed against the live API of Yandex 360 on 2026-12-06 (the same TXT record created
    // twice, the same A record created twice, an A record with an address that is none): each
    // refusal was `400` with `{"code":3,"details":[...],"message":"Некорректный запрос."}`.
    Refused(Error),
}

/// The client's handle on the API: the transport, the endpoint and the organization.
pub(super) struct Api {
    http: Http,
    base: Endpoint,
    org_id: String,
}

impl fmt::Debug for Api {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Api")
            .field("base", &self.base)
            .field("org_id", &self.org_id)
            .finish_non_exhaustive()
    }
}

impl Api {
    /// The API at `base` for the organization `org_id` (decimal digits, checked by the
    /// settings), with the token already part of `http`.
    pub(super) fn new(http: Http, base: Endpoint, org_id: String) -> Api {
        Api { http, base, org_id }
    }

    /// `/directory/v1/org/{orgId}`. The organization is the application's own setting, checked
    /// to be digits; `.id` re-checks it before it goes into the path.
    fn org_url(&self) -> UrlBuilder {
        self.base.url().path("/directory/v1/org").id(&self.org_id)
    }

    /// `…/domains/{domain}/dns` with the zone name without its trailing dot.
    // Source: Create, path parameter `domain`: "the full domain name".
    fn dns_url(&self, zone: &DomainName) -> UrlBuilder {
        self.org_url()
            .path("/domains")
            .segment(zone.without_dot())
            .path("/dns")
    }

    /// Every domain of the organization, all pages, delegated or not.
    pub(super) async fn domains(&self) -> Result<Vec<Domain>, Error> {
        let url =
            |page: u32| page_query(self.org_url().path("/domains"), page, DOMAINS_PER_PAGE).build();
        self.list(url, "domains", None).await
    }

    /// Every record of the zone, all pages. A `404` is `Error::ZoneNotFound` for `zone`.
    // Source: List: the listing has no filter by name or type, so the client filters.
    pub(super) async fn records(&self, zone: &DomainName) -> Result<Vec<Record>, Error> {
        let url = |page: u32| page_query(self.dns_url(zone), page, RECORDS_PER_PAGE).build();
        self.list(url, "records", Some(zone)).await
    }

    /// Reads the first record of the zone, to show that the token may read the zone's records:
    /// `false` for `404`.
    // Source: List: `200` with `records`, `404` "not found".
    pub(super) async fn probe(&self, zone: &DomainName) -> Result<bool, Error> {
        let url = page_query(self.dns_url(zone), 1, 1).build()?;
        let response = self.http.send(&Request::get(url)).await?;
        if response.status() == 404 {
            return Ok(false);
        }
        if !response.is_success() {
            return Err(self.refusal(&response));
        }
        let body: Value = response.json("the provider's listing is not in the expected form")?;
        if !body.get("records").is_some_and(Value::is_array) {
            return Err(protocol("the provider's listing lacks its list of items"));
        }
        Ok(true)
    }

    /// Creates a record. Sent once: a create is not idempotent, and its outcome after a lost
    /// answer is not known (design section 5.3). A `404` is [`Created::NotFound`], a `400`
    /// [`Created::Refused`].
    // Source: Create: `200` with the record, `recordId` among its fields; `404` among the
    // documented answers.
    // Observed against the live API of Yandex 360 on 2026-12-06 (creates of every type the
    // client writes): `200` with the record as stored, `recordId` first.
    pub(super) async fn create_record(
        &self,
        zone: &DomainName,
        record: &NewRecord<'_>,
    ) -> Result<Created, Error> {
        #[derive(Deserialize)]
        struct Answer {
            // Only the presence of the identifier is checked.
            #[serde(rename = "recordId")]
            _record_id: u64,
        }
        let url = self.dns_url(zone).build()?;
        let response = self
            .http
            .send(&Request::new(Method::POST, url).json(record)?)
            .await?;
        if response.status() == 404 {
            return Ok(Created::NotFound);
        }
        if response.status() == 400 {
            return Ok(Created::Refused(self.refusal(&response)));
        }
        if !response.is_success() {
            return Err(self.refusal(&response));
        }
        let _: Answer =
            response.json("the provider's answer to a create is not in the expected form")?;
        Ok(Created::Done)
    }

    /// Edits one record by its identifier: the body replaces its type, name, TTL and the type's
    /// fields. Sent once, as every write but a delete by identifier (design section 5.3). A
    /// `404` is [`Written::NotFound`].
    // Source: Edit: `POST …/dns/{recordId}` with `type`, `name`, `ttl` required; `200` with the
    // record; `404` among the documented answers.
    // Observed against the live API of Yandex 360 on 2026-12-06 (the record-level live test: a
    // TTL change of two A records): each edit was `200`, and the records read back with the
    // new TTL and their addresses. Observed again on 2026-12-07 for every type the client
    // writes (module documentation). Observed against the live API of Yandex 360 on 2026-12-07
    // (the `tails-api` probe of plain requests): an edit of the record identifier 1 and an edit
    // of a record deleted before were each `404`, code 5, "Ресурс не найден.".
    pub(super) async fn edit_record(
        &self,
        zone: &DomainName,
        record_id: u64,
        record: &NewRecord<'_>,
    ) -> Result<Written, Error> {
        let url = self.dns_url(zone).id(&record_id.to_string()).build()?;
        let response = self
            .http
            .send(&Request::new(Method::POST, url).json(record)?)
            .await?;
        if response.status() == 404 {
            return Ok(Written::NotFound);
        }
        if !response.is_success() {
            return Err(self.refusal(&response));
        }
        Ok(Written::Done)
    }

    /// Deletes one record by its identifier. Idempotent: repeating it leaves the same state, so
    /// the transport may retry it.
    // Source: Delete: `200` with `{}`; `404` among the documented answers.
    // Observed against the live API of Yandex 360 on 2026-12-06 (deletes of records the tests
    // created, and a delete of the record identifier 1, which did not exist): `200` with `{}`,
    // and `404` with code 5 for the unknown identifier.
    pub(super) async fn delete_record(
        &self,
        zone: &DomainName,
        record_id: u64,
    ) -> Result<Written, Error> {
        let url = self.dns_url(zone).id(&record_id.to_string()).build()?;
        let response = self
            .http
            .send(&Request::new(Method::DELETE, url).idempotent())
            .await?;
        if response.status() == 404 {
            return Ok(Written::NotFound);
        }
        if !response.is_success() {
            return Err(self.refusal(&response));
        }
        Ok(Written::Done)
    }

    /// Reads every page of a listing; `url` builds the URL of a page number, `key` is the
    /// field that holds the items. A `404` is `Error::ZoneNotFound` for `zone` when one is
    /// given, else a refusal.
    ///
    /// Complete or an error. The pages of one listing are separate requests, numbered and not
    /// tied to a snapshot, so an item that moves between two of them can come twice while
    /// another does not come at all. A listing is returned only when its pages agree
    /// ([`pages_agree`]): no identifier twice, every page stating the same `total`, and as many
    /// items as that. Otherwise the whole listing is read again, [`LISTING_ATTEMPTS`] times in
    /// all, and then it is `Error::Protocol`: the client never returns a listing it can see is
    /// short. The check cannot see an item replaced by another item of the same listing on
    /// every attempt; it sees every repeat, and with the repeat the item that went missing for
    /// it.
    // Source: List and Domains, answer fields `pages` and `total`.
    // Observed against the live API of Yandex 360 on 2026-12-06 (14 records listed with
    // `perPage=2`, pages 1 to 7): every page stated `pages` 7 and `total` 14, and the seven
    // pages held 14 distinct `recordId`s, in the order of the listing read as one page. One
    // run without a repeat does not show that the order is kept between requests (another
    // provider's numbered pages repeated one item and passed over another on the same day),
    // hence the check; the page size ([`RECORDS_PER_PAGE`]) makes a listing of several pages
    // rare.
    async fn list<T, U>(
        &self,
        url: U,
        key: &'static str,
        zone: Option<&DomainName>,
    ) -> Result<Vec<T>, Error>
    where
        T: DeserializeOwned + Identified,
        U: Fn(u32) -> Result<Url, Error>,
    {
        for _ in 0..LISTING_ATTEMPTS {
            // The `total` each page stated, in the order read.
            let totals = Mutex::new(Vec::new());
            let items: Vec<T> = pager::collect(1u32, |page| {
                let url = url(page);
                let totals = &totals;
                async move {
                    let (page, total) = self.page(url?, page, key, zone).await?;
                    // Every state of the list is valid; a panic elsewhere cannot corrupt it.
                    totals
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push(total);
                    Ok(page)
                }
            })
            .await?;
            let totals = totals.into_inner().unwrap_or_else(PoisonError::into_inner);
            if pages_agree(&items, &totals) {
                return Ok(items);
            }
        }
        Err(protocol(
            "the pages of the provider's listing repeated or missed items, or stated another \
             number of items than they held, on every attempt",
        ))
    }

    /// The page `number` of a listing and the `total` it stated.
    ///
    /// Another page follows while `page < pages`. An absent `pages` or `total`, an absent list
    /// field and an empty page before the last are `Error::Protocol` at once: the answer is
    /// not a page of a listing, and reading it again is not what would help.
    // Observed against the live API of Yandex 360 on 2026-12-06 (page 999 of a listing of 7
    // pages): `200` with no records and the listing's `pages` and `total`. A page before the
    // last with no records was not observed.
    async fn page<T: DeserializeOwned>(
        &self,
        url: Url,
        number: u32,
        key: &'static str,
        zone: Option<&DomainName>,
    ) -> Result<(Page<T, u32>, u64), Error> {
        let response = self.http.send(&Request::get(url)).await?;
        if response.status() == 404
            && let Some(zone) = zone
        {
            return Err(Error::zone_not_found(zone.clone()));
        }
        if !response.is_success() {
            return Err(self.refusal(&response));
        }
        let mut body: Value =
            response.json("the provider's listing is not in the expected form")?;
        // The list is taken out of the parsed answer, not copied; the fields read below are
        // other members of it.
        let items: Vec<T> = body
            .get_mut(key)
            .map(Value::take)
            .and_then(|list| serde_json::from_value(list).ok())
            .ok_or_else(|| protocol("the provider's listing lacks its list of items"))?;
        let stated = |field: &str| body.get(field).and_then(Value::as_u64);
        let (Some(pages), Some(total)) = (stated("pages"), stated("total")) else {
            return Err(protocol(
                "the provider's listing states no page or item count",
            ));
        };
        let next = if u64::from(number) < pages {
            if items.is_empty() {
                return Err(protocol(
                    "the provider's listing has an empty page before its end",
                ));
            }
            Some(number.saturating_add(1))
        } else {
            None
        };
        Ok((Page { items, next }, total))
    }

    /// An answer the client does not expect. 401, 403, 429 and 5xx were mapped by the transport
    /// already. A 4xx is the provider refusing the request, with the documented error body;
    /// anything else is an answer the client cannot interpret.
    // Source: Create, List, Delete and Domains: the statuses named are 200, 400, 401, 403, 404
    // and 500, with the body `{code, message, details}` for every error.
    // Observed against the live API of Yandex 360 on 2026-12-06 (refused requests, module
    // documentation): `400` with code 3 and `404` with code 5 are the refusals that reach this
    // function; `401` (code 16) and `403` (code 7) are mapped by the transport.
    fn refusal(&self, response: &Response) -> Error {
        match response.status() {
            400..=499 => self.http.reject(response),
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

fn protocol(text: &'static str) -> Error {
    Error::Protocol {
        detail: Detail::constant(text),
        maybe_applied: false,
    }
}

/// Appends `page` and `perPage`.
fn page_query(url: UrlBuilder, page: u32, per_page: u32) -> UrlBuilder {
    url.query("page", &page.to_string())
        .query("perPage", &per_page.to_string())
}

/// The pages of one listing agree with each other: no identifier occurs twice, every page
/// stated the same `total`, and the items received are as many.
fn pages_agree<T: Identified>(items: &[T], totals: &[u64]) -> bool {
    let received = u64::try_from(items.len()).unwrap_or(u64::MAX);
    let ids: HashSet<ItemId<'_>> = items.iter().map(Identified::id).collect();
    ids.len() == items.len() && totals.iter().all(|&total| total == received)
}

/// The owner name a listed record states, as an absolute name: `@` (or an empty name) is the
/// zone, a name without a trailing dot is relative to the zone, and a name with one is the
/// absolute name it spells. `None` for text that is no name, or whose name below the zone is
/// longer than a name can be.
///
/// A name without a trailing dot is relative whatever it looks like: `www.example.org` in the
/// zone `example.org` is `www.example.org.example.org.`, not `www.example.org.`.
// Source: Create, request field `name`: "Имя записи." ("record name", example `example`); lego
// sends the name relative to the domain. List, record field `name`: "Полное доменное имя. ..."
// ("full domain name", the description of the `domain` path parameter word for word), page
// re-read on 2026-11-15: the observation below contradicts it, and the code follows the
// observation.
// Observed against the live API of Yandex 360 on 2026-12-06 (the record listing of a delegated
// domain with records made in the provider's console and by the tests, and creates with five
// spellings of a name): every listed name was relative to the domain and without a trailing
// dot (`_xmpp-client._tcp`, `mail._domainkey`, `mail`), and the records at the domain itself
// were listed as `@`. A create with the full name and a trailing dot was refused (`400`). A
// create with the full name and no dot (`full.label.example.org` in `example.org`) was accepted
// and listed exactly as sent, so by the listing's relative form it is the name below the zone,
// `full.label.example.org.example.org.`. That reading was not confirmed at the name servers:
// they were asked for `full.label.example.org.` (one answered "no such name" while it served
// the probe's other records, the other `SERVFAIL`), and the name below the zone was not asked
// correctly. What stays open is therefore one case: a record made by another writer whose
// stated name ends with the zone's name. The client places it below the zone, as the API's own
// listing does with every other name; if the API meant the full name there, operations on
// `www.example.org.` would not see that record, and operations on
// `www.example.org.example.org.` would. The client never writes such a name itself unless it
// is asked for that deeper name.
// A name with a trailing dot was never listed and is refused in a create; a listing that
// stated one is read as the absolute name, the only thing it can mean. An empty name was not
// observed either.
pub(super) fn owner(stated: &str, zone: &DomainName) -> Option<DomainName> {
    let stated = stated.trim();
    if stated.is_empty() || stated == "@" {
        return Some(zone.clone());
    }
    if stated.ends_with('.') {
        return DomainName::parse(stated).ok();
    }
    DomainName::from_relative(stated, zone).ok()
}

/// Whether the owner name a listed record states is `name`.
pub(super) fn is_owner(stated: &str, zone: &DomainName, name: &DomainName) -> bool {
    owner(stated, zone).as_ref() == Some(name)
}

/// `name` as a create or an edit states it: relative to `zone`, `@` for the zone itself.
///
/// Relative names: lego sends the name relative to the zone (providers/dns/yandex360/yandex360.go
/// lines 120 and 128), as the API's example `example` shows.
// Source for `@`: the help page of the DNS editor of Yandex 360 for domains delegated to Yandex,
// <https://yandex.ru/support/yandex-360/business/admin/ru/domains/dns/a.md> ("to point the main
// domain, for example `example.org`, at the site's address, enter `@`"; a subdomain is entered as
// its part left of the domain). The API reference itself does not say how the apex is written.
// Observed against the live API of Yandex 360 on 2026-12-06 (creates below a generated label,
// and the record listing): a create stores and lists the relative name it was sent, in lower
// case, and the listing states the TXT and MX records at the domain itself as `@`. Observed
// against the live API of Yandex 360 on 2026-12-08 (the `apex` probe of plain requests): a TXT
// create with the name `@` was `200`, listed as `@`, served at the domain by both name servers,
// next to the domain's own TXT and MX records, which stayed as they were, and gone after its
// delete.
pub(super) fn write_name<'a>(name: &'a DomainName, zone: &DomainName) -> Option<&'a str> {
    match name.relative_to(zone)? {
        "" => Some("@"),
        relative => Some(relative),
    }
}

/// The provider's error message: the `message` of the documented error body.
// Source: Create, error body `{code, message, details}`.
// Observed against the live API of Yandex 360 on 2026-12-06 (refused requests, module
// documentation): `message` is a sentence in Russian ("Некорректный запрос.", "Ресурс не
// найден.") or a short English text ("target missing", "invalid type", "invalid ttl"), and
// `details` holds the request's identifier, which the client does not read.
pub(super) fn error_message(body: &str) -> Option<String> {
    #[derive(Deserialize)]
    struct ErrorBody {
        #[serde(default)]
        message: Option<String>,
    }
    let body: ErrorBody = serde_json::from_str(body).ok()?;
    body.message.filter(|text| !text.is_empty())
}

/// The provider's error code: the `code` of the documented error body, an integer, in decimal.
// Source: Create, List, Delete: error body `{code, message, details}`, `code` an integer.
// Observed against the live API of Yandex 360 on 2026-12-06 (refused requests, module
// documentation): 3 with `400`, 5 with `404`, 7 with `403`, 16 with `401`.
pub(super) fn error_code(body: &str) -> Option<String> {
    #[derive(Deserialize)]
    struct ErrorBody {
        #[serde(default)]
        code: Option<i64>,
    }
    let body: ErrorBody = serde_json::from_str(body).ok()?;
    body.code.map(|code| code.to_string())
}

#[cfg(test)]
mod tests {
    use super::{
        Identified, ItemId, error_code, error_message, is_owner, owner, pages_agree, write_name,
    };
    use crate::name::DomainName;

    struct Item(u64);

    impl Identified for Item {
        fn id(&self) -> ItemId<'_> {
            ItemId::Record(self.0)
        }
    }

    #[test]
    fn pages_agree_without_repeats_and_with_the_stated_total() {
        let items = |ids: &[u64]| ids.iter().map(|&id| Item(id)).collect::<Vec<_>>();
        assert!(pages_agree(&items(&[]), &[0]));
        assert!(pages_agree(&items(&[1, 2, 3]), &[3]));
        assert!(pages_agree(&items(&[1, 2, 3]), &[3, 3]));
        // An item twice and another missing, the total as stated.
        assert!(!pages_agree(&items(&[1, 2, 2, 4]), &[4, 4]));
        assert!(!pages_agree(&items(&[1, 1]), &[2]));
        // Fewer or more items than a page stated, or pages that state different totals.
        assert!(!pages_agree(&items(&[1, 2, 3]), &[4, 4]));
        assert!(!pages_agree(&items(&[1, 2, 3]), &[2]));
        assert!(!pages_agree(&items(&[1, 2, 3]), &[3, 3, 4]));
    }

    #[test]
    fn error_codes_are_the_code_field() {
        assert_eq!(
            error_code(r#"{"code":16,"message":"not authorized","details":[]}"#).as_deref(),
            Some("16")
        );
        assert_eq!(error_code(r#"{"message":"m"}"#), None);
        assert_eq!(error_code("<html>oops</html>"), None);
    }

    /// The error bodies observed at the live API on 2026-12-06, with invented request
    /// identifiers.
    #[test]
    fn observed_error_bodies_are_read() {
        for (body, code, message) in [
            (
                r#"{"code":3,"details":[{"requestId":"rest-0000-test-1"}],"message":"Некорректный запрос."}"#,
                "3",
                "Некорректный запрос.",
            ),
            (
                r#"{"code":3,"details":[{"requestId":"rest-0000-test-2"}],"message":"target missing"}"#,
                "3",
                "target missing",
            ),
            (
                r#"{"code":3,"details":[{"requestId":"rest-0000-test-3"}],"message":"Ошибка проверки поля \"perPage\": Ошибка проверки поля \"\": invalid_value"}"#,
                "3",
                "Ошибка проверки поля \"perPage\": Ошибка проверки поля \"\": invalid_value",
            ),
            (
                r#"{"code":5,"details":[{"requestId":"rest-0000-test-4"}],"message":"Ресурс не найден."}"#,
                "5",
                "Ресурс не найден.",
            ),
            (
                r#"{"code":7,"details":[{"requestId":"rest-0000-test-5"}],"message":"Доступ запрещён. Возможно, у приложения недостаточно прав для данного действия."}"#,
                "7",
                "Доступ запрещён. Возможно, у приложения недостаточно прав для данного действия.",
            ),
            (
                r#"{"code":16,"details":[{"requestId":"rest-0000-test-6"}],"message":"Не авторизован."}"#,
                "16",
                "Не авторизован.",
            ),
        ] {
            assert_eq!(error_code(body).as_deref(), Some(code), "{body}");
            assert_eq!(error_message(body).as_deref(), Some(message), "{body}");
        }
    }

    #[test]
    fn owner_names_are_read_relative_to_the_zone() {
        let zone = DomainName::parse("example.org").unwrap();
        let read = |stated: &str| owner(stated, &zone).map(|n| n.as_str().to_owned());
        for (stated, expected) in [
            ("@", Some("example.org.")),
            ("", Some("example.org.")),
            ("www", Some("www.example.org.")),
            ("WWW", Some("www.example.org.")),
            ("_sip._tcp", Some("_sip._tcp.example.org.")),
            ("mail._domainkey", Some("mail._domainkey.example.org.")),
            ("*", Some("*.example.org.")),
            ("*.w.label", Some("*.w.label.example.org.")),
            // A name that repeats the zone is the name below it, as the listing states it.
            ("example.org", Some("example.org.example.org.")),
            ("www.example.org", Some("www.example.org.example.org.")),
            ("example.org.sub", Some("example.org.sub.example.org.")),
            // A trailing dot, which the API was not seen to state, is the absolute name.
            ("example.org.", Some("example.org.")),
            ("www.example.org.", Some("www.example.org.")),
            ("other.net.", Some("other.net.")),
            ("bad name", None),
        ] {
            assert_eq!(read(stated).as_deref(), expected, "{stated:?}");
        }
        // A relative name too long to stand below the zone is no name of it.
        let long = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(50),
        ]
        .join(".");
        assert_eq!(read(&long), None);
    }

    #[test]
    fn names_are_written_relative_with_the_apex_as_at() {
        let zone = DomainName::parse("example.org").unwrap();
        let write = |name: &str| {
            let name = DomainName::parse(name).unwrap();
            write_name(&name, &zone).map(str::to_owned)
        };
        assert_eq!(write("example.org").as_deref(), Some("@"));
        assert_eq!(write("www.example.org").as_deref(), Some("www"));
        assert_eq!(write("a.b.example.org").as_deref(), Some("a.b"));
        assert_eq!(
            write("www.example.org.example.org").as_deref(),
            Some("www.example.org")
        );
        assert_eq!(write("example.net"), None);
    }

    #[test]
    fn error_messages_are_the_message_field() {
        for (body, expected) in [
            (
                r#"{"code":16,"message":"not authorized","details":[]}"#,
                Some("not authorized"),
            ),
            (r#"{"code":3}"#, None),
            (r#"{"message":""}"#, None),
            ("<html>oops</html>", None),
        ] {
            assert_eq!(error_message(body).as_deref(), expected, "{body}");
        }
    }

    #[test]
    fn stated_names_are_compared_as_relative_names() {
        let zone = DomainName::parse("example.org").unwrap();
        let name = DomainName::parse("_acme-challenge.example.org").unwrap();
        let lookalike = DomainName::parse("_acme-challenge.example.org.example.org").unwrap();
        let is = |stated: &str, name: &DomainName| is_owner(stated, &zone, name);
        assert!(is("_acme-challenge", &name));
        assert!(is("_ACME-challenge", &name));
        assert!(is("_acme-challenge.example.org.", &name));
        assert!(!is("_acme-challenge.www", &name));
        assert!(!is("other", &name));
        assert!(!is("@", &name));
        assert!(is("@", &zone));
        assert!(is("", &zone));
        assert!(!is("_acme-challenge", &zone));
        assert!(!is("www.example.org", &name));
        // A name that repeats the zone is the name below it.
        assert!(!is("_acme-challenge.example.org", &name));
        assert!(is("_acme-challenge.example.org", &lookalike));
        assert!(!is("example.org", &zone));
        assert!(!is("bad name", &name));
    }
}
