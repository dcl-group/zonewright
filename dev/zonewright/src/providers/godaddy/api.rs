//! Wire protocol from the [DNS guide](https://developer.godaddy.com/docs/api-users/domains/manage/dns)
//! and [Domains v3 OpenAPI](https://developer.godaddy.com/openapi/domains-v3.json).

use std::borrow::Cow;
use std::collections::HashSet;

use reqwest::Method;
use serde::{Deserialize, Serialize};

use crate::error::Error;
use crate::http::url::UrlBuilder;
use crate::http::{Endpoint, Http, Request, Response, path_id};
use crate::name::DomainName;
use crate::record::RecordType;
use crate::redact::Detail;

const PAGE_SIZE: usize = 100;
// A malformed server must not keep an operation reading indefinitely.
const MAX_PAGES: usize = 10_000;

pub(super) struct Api {
    pub(super) http: Http,
    pub(super) base: Endpoint,
}

/// The writable part of a record. PUT requires the same full body as POST.
#[derive(Deserialize, Serialize)]
pub(super) struct RecordFields<'a> {
    pub(super) name: Cow<'a, str>,
    #[serde(rename = "type")]
    pub(super) rtype: Cow<'a, str>,
    pub(super) data: Cow<'a, str>,
    pub(super) ttl: u32,
    #[serde(flatten)]
    pub(super) extras: Extras<'a>,
}

#[derive(Default, Deserialize, Serialize)]
pub(super) struct Extras<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) priority: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) weight: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) service: Option<Cow<'a, str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) protocol: Option<Cow<'a, str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) flag: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) tag: Option<Cow<'a, str>>,
}

impl Extras<'_> {
    pub(super) fn borrowed(&self) -> Extras<'_> {
        Extras {
            priority: self.priority,
            weight: self.weight,
            port: self.port,
            service: self.service.as_deref().map(Cow::Borrowed),
            protocol: self.protocol.as_deref().map(Cow::Borrowed),
            flag: self.flag,
            tag: self.tag.as_deref().map(Cow::Borrowed),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Record {
    pub(super) record_id: String,
    #[serde(flatten)]
    pub(super) fields: RecordFields<'static>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Page {
    items: Vec<Record>,
    links: Vec<Link>,
    total_pages: Option<usize>,
}

#[derive(Deserialize)]
struct Link {
    rel: String,
}

pub(super) fn error_code(body: &str) -> Option<String> {
    #[derive(Deserialize)]
    struct Envelope {
        name: String,
    }
    Some(serde_json::from_str::<Envelope>(body).ok()?.name)
}

pub(super) fn protocol(message: &'static str) -> Error {
    Error::Protocol {
        detail: Detail::constant(message),
        maybe_applied: false,
    }
}

impl Api {
    fn collection(&self, zone: &DomainName) -> UrlBuilder {
        self.base
            .url()
            .path("/zones")
            .segment(zone.without_dot())
            .path("/dns-records")
    }

    fn record_url(&self, zone: &DomainName, id: &str) -> Result<reqwest::Url, Error> {
        // The transport logs its path. Reject a provider identifier that echoes a secret.
        if self.http.detail(id).as_str() != id {
            return Err(protocol(
                "the provider returned an identifier of an unexpected form",
            ));
        }
        self.collection(zone).id(id).build()
    }

    async fn page(
        &self,
        zone: &DomainName,
        name: Option<&str>,
        rtype: Option<RecordType>,
        page: usize,
        page_size: usize,
    ) -> Result<Page, Error> {
        let mut url = self
            .collection(zone)
            .query("page", &page.to_string())
            .query("pageSize", &page_size.to_string());
        if let Some(name) = name {
            url = url.query("name", name);
        }
        if let Some(rtype) = rtype {
            url = url.query("type", &rtype.to_string());
        }
        let response = self.http.send(&Request::get(url.build()?)).await?;
        match response.status() {
            200 => response.json("the DNS record page is not in the expected form"),
            404 => Err(Error::zone_not_found(zone.clone())),
            _ => Err(self.unexpected(&response, false)),
        }
    }

    pub(super) async fn probe(&self, zone: &DomainName) -> Result<(), Error> {
        self.page(zone, None, None, 1, 1).await.map(drop)
    }

    pub(super) async fn records(
        &self,
        zone: &DomainName,
        name: Option<&str>,
        rtype: Option<RecordType>,
    ) -> Result<Vec<Record>, Error> {
        let mut records = Vec::new();
        for number in 1..=MAX_PAGES {
            let page = self.page(zone, name, rtype, number, PAGE_SIZE).await?;
            // Rebuild every page at the configured origin. Never send the PAT to a link URL.
            let next = page.links.iter().any(|link| link.rel == "next")
                || page.total_pages.is_some_and(|last| number < last);
            if page.items.len() > PAGE_SIZE || next && page.items.is_empty() {
                return Err(protocol(
                    "the provider returned an inconsistent DNS record page",
                ));
            }
            records.extend(page.items);
            if !next {
                let mut ids = HashSet::with_capacity(records.len());
                for record in &records {
                    if !ids.insert(path_id(&record.record_id)?) {
                        return Err(protocol(
                            "the DNS record listing repeated a record identifier",
                        ));
                    }
                }
                return Ok(records);
            }
        }
        Err(protocol(
            "the DNS record listing exceeded the client's page limit",
        ))
    }

    pub(super) async fn create(
        &self,
        zone: &DomainName,
        fields: &RecordFields<'_>,
    ) -> Result<(), Error> {
        let request = Request::new(Method::POST, self.collection(zone).build()?).json(fields)?;
        // POST does not take an idempotency key and may already have applied on a broken answer.
        // Neither replay it nor turn a later read of an identical value into proof of success.
        let response = self.http.send(&request).await?;
        match response.status() {
            201 => self.written(&response, None),
            404 => Err(Error::zone_not_found(zone.clone())),
            _ => Err(self.unexpected(&response, true)),
        }
    }

    /// `Some` is a 404 refusal, to settle against a fresh listing of the name.
    pub(super) async fn update(
        &self,
        zone: &DomainName,
        id: &str,
        fields: &RecordFields<'_>,
    ) -> Result<Option<Error>, Error> {
        let request = Request::new(Method::PUT, self.record_url(zone, id)?).json(fields)?;
        let response = self.http.send(&request).await?;
        match response.status() {
            200 => self.written(&response, Some(id)).map(|()| None),
            404 => Ok(Some(self.http.reject(&response))),
            _ => Err(self.unexpected(&response, true)),
        }
    }

    /// `Some` is a 404 refusal, to settle against a fresh listing of the name.
    pub(super) async fn delete(&self, zone: &DomainName, id: &str) -> Result<Option<Error>, Error> {
        let request = Request::new(Method::DELETE, self.record_url(zone, id)?);
        let response = self.http.send(&request).await?;
        match response.status() {
            204 => Ok(None),
            404 => Ok(Some(self.http.reject(&response))),
            _ => Err(self.unexpected(&response, true)),
        }
    }

    fn written(&self, response: &Response, expected_id: Option<&str>) -> Result<(), Error> {
        let record: Record = response
            .json("the written DNS record is not in the expected form")
            .map_err(|error| error.with_maybe_applied(true))?;
        let id = path_id(&record.record_id).map_err(|error| error.with_maybe_applied(true))?;
        if expected_id.is_some_and(|expected| id != expected) {
            return Err(
                protocol("the replacement did not return the same DNS record identifier")
                    .with_maybe_applied(true),
            );
        }
        Ok(())
    }

    fn unexpected(&self, response: &Response, write: bool) -> Error {
        if response.is_success() {
            protocol("unexpected success status from the DNS record endpoint")
                .with_maybe_applied(write)
        } else {
            self.http.reject(response)
        }
    }
}
