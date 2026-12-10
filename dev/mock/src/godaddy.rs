//! GoDaddy Domains v3 DNS mock: Bearer PAT authentication, filtered page-based reads, and
//! synchronous writes of individual records addressed by stable IDs.
//!
//! The wire format follows the [DNS guide](https://developer.godaddy.com/docs/api-users/domains/manage/dns)
//! and [Domains v3 OpenAPI schema](https://developer.godaddy.com/openapi/domains-v3.json).
//! The [SRV guide](https://www.godaddy.com/help/add-an-srv-record-19216) explains the separate
//! service, protocol, and name components.
//! This mock models the records API, not registered-domain discovery or nameserver replacement.
//! Unobserved errors use synthetic text; tests can inject failures with [`crate::Fault`].

#![allow(clippy::result_large_err)]

use std::net::{Ipv4Addr, SocketAddr};
use std::ops::Deref;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::changes::{ChangeSource, Changes, Origin, Published};
use crate::{Faults, MockServer, RequestLog};

/// Path of the v3 domains API below the server's base URL.
pub const API_PATH: &str = "/v3/domains";

const WRITE_TYPES: &[&str] = &[
    "A", "AAAA", "CAA", "CNAME", "HTTPS", "MX", "SRV", "SVCB", "TLSA", "TXT",
];

/// The initial PAT and hosted zones.
#[derive(Clone, Debug)]
pub struct Seed {
    /// Personal access token accepted as a Bearer credential; use only synthetic values.
    pub api_token: String,
    /// Hosted zones, without trailing dots.
    pub zones: Vec<String>,
}

impl Seed {
    /// The PAT `test-only-token` and the zone `example.org`.
    pub fn standard() -> Self {
        Self {
            api_token: "test-only-token".into(),
            zones: vec!["example.org".into()],
        }
    }
}

/// Type-specific fields of a DNS record.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fields {
    /// MX or SRV priority.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub priority: Option<u16>,
    /// SRV weight.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub weight: Option<u16>,
    /// SRV port.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// SRV service label, including its leading underscore.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    /// SRV protocol label, including its leading underscore.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    /// CAA flag byte.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flag: Option<u8>,
    /// CAA property tag.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
}

/// A stored record in the API's form, together with its hosted zone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// The server-assigned stable identifier.
    #[serde(rename = "recordId", skip_deserializing)]
    pub id: String,
    /// The zone, without a trailing dot (not part of the record JSON).
    #[serde(skip)]
    pub zone: String,
    /// Relative record name, or `@` for the zone apex.
    pub name: String,
    /// DNS record type.
    #[serde(rename = "type")]
    pub rtype: String,
    /// Record data as returned by the API.
    pub data: String,
    /// TTL in seconds.
    pub ttl: u32,
    /// Fields that apply to particular record types.
    #[serde(flatten)]
    pub fields: Fields,
}

impl Record {
    fn protected(&self) -> bool {
        matches!(self.rtype.as_str(), "SOA" | "NS")
    }

    fn published_value(&self) -> Option<String> {
        let fields = &self.fields;
        let data = &self.data;
        let host = || {
            if data == "@" {
                format!("{}.", self.zone)
            } else {
                format!("{}.", data.trim_end_matches('.'))
            }
        };
        Some(match self.rtype.as_str() {
            "SOA" => return None,
            // P1: the API keeps the input, but DNS removes an outer pair of quotes
            // before splitting into 255-octet strings. It does not parse quoted fields.
            "TXT" => quote(
                data.strip_prefix('"')
                    .and_then(|inner| inner.strip_suffix('"'))
                    .unwrap_or(data),
                255,
            ),
            "CNAME" | "NS" => host(),
            "MX" => format!("{} {}", fields.priority?, host()),
            "SRV" => format!(
                "{} {} {} {}",
                fields.priority?,
                fields.weight?,
                fields.port?,
                host()
            ),
            "CAA" => format!(
                "{} {} {}",
                fields.flag?,
                fields.tag.as_deref()?,
                quote(data, usize::MAX)
            ),
            _ => data.clone(),
        })
    }

    fn published_owner(&self) -> Option<String> {
        let host = (self.name != "@").then_some(self.name.as_str());
        Some(if self.rtype == "SRV" {
            let service = self.fields.service.as_deref()?;
            let protocol = self.fields.protocol.as_deref()?;
            if let Some(host) = host {
                format!("{service}.{protocol}.{host}.{}", self.zone)
            } else {
                format!("{service}.{protocol}.{}", self.zone)
            }
        } else if let Some(host) = host {
            format!("{host}.{}", self.zone)
        } else {
            self.zone.clone()
        })
    }
}

fn quote(value: &str, chunk_size: usize) -> String {
    let mut out = String::new();
    for (i, chunk) in value.as_bytes().chunks(chunk_size).enumerate() {
        if i > 0 {
            out.push(' ');
        }
        out.push('"');
        for &byte in chunk {
            match byte {
                b'"' | b'\\' => {
                    out.push('\\');
                    out.push(char::from(byte));
                }
                0x20..=0x7e => out.push(char::from(byte)),
                _ => {
                    use std::fmt::Write as _;
                    let _ = write!(out, "\\{byte:03}");
                }
            }
        }
        out.push('"');
    }
    if out.is_empty() {
        out.push_str("\"\"");
    }
    out
}

#[derive(Debug)]
struct Inner {
    seed: Seed,
    changes: Changes,
    records: Vec<Record>,
    next_id: u64,
    page_cap: usize,
}

impl Inner {
    fn new(seed: Seed, changes: Changes) -> Self {
        Self {
            seed,
            changes,
            records: Vec::new(),
            next_id: 0,
            page_cap: 100,
        }
    }

    fn change<T>(&mut self, origin: Origin, change: impl FnOnce(&mut Self) -> T) -> T {
        let before = self.published();
        let result = change(self);
        self.changes.emit_diff(&before, &self.published(), origin);
        result
    }

    fn allocate_id(&mut self) -> String {
        self.next_id += 1;
        format!("rec_{}-dns", self.next_id)
    }

    fn published(&self) -> Published {
        let mut published = Published::new();
        for zone in &self.seed.zones {
            published.zone(zone);
        }
        for r in &self.records {
            if !self.seed.zones.contains(&r.zone) {
                continue;
            }
            let Some(value) = r.published_value() else {
                continue;
            };
            let Some(name) = r.published_owner() else {
                continue;
            };
            published.record(&r.zone, &name, &r.rtype, Some(r.ttl), value);
        }
        published
    }

    fn authorize(&self, headers: &HeaderMap, zone: &str) -> Result<(), Response> {
        let token = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "));
        if token != Some(self.seed.api_token.as_str()) {
            return Err(error(StatusCode::UNAUTHORIZED, "unauthorized"));
        }
        if !self.seed.zones.iter().any(|z| z == zone) {
            return Err(error_with_message(
                StatusCode::NOT_FOUND,
                "ZONE_NOT_FOUND",
                "zone not found",
                None,
            ));
        }
        Ok(())
    }
}

type Shared = Arc<Mutex<Inner>>;

fn lock(state: &Shared) -> MutexGuard<'_, Inner> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A running GoDaddy mock with a [`MockServer`] request log and fault queue.
#[derive(Debug)]
pub struct GoDaddyMock {
    server: MockServer,
    control: Control,
}

/// Access to the mock's stored records. Cheap to clone into a fault hook.
#[derive(Clone, Debug)]
pub struct Control {
    state: Shared,
    changes: Changes,
    log: RequestLog,
    faults: Faults,
}

impl Deref for GoDaddyMock {
    type Target = MockServer;

    fn deref(&self) -> &MockServer {
        &self.server
    }
}

impl GoDaddyMock {
    /// Starts a mock on an ephemeral IPv4 loopback port.
    pub async fn start(seed: Seed) -> Self {
        Self::start_on(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), seed).await
    }

    /// Starts a mock on the given address (use an isolated network for non-loopback binds).
    pub async fn start_on(addr: SocketAddr, seed: Seed) -> Self {
        let changes = Changes::new();
        let state = Arc::new(Mutex::new(Inner::new(seed, changes.clone())));
        let router = Router::new()
            .route(
                "/v3/domains/zones/{zone}/dns-records",
                get(list).post(create),
            )
            .route(
                "/v3/domains/zones/{zone}/dns-records/{id}",
                put(replace).delete(delete),
            )
            .with_state(state.clone());
        let server = MockServer::start_on(addr, router).await;
        let control = Control {
            state,
            changes,
            log: server.log().clone(),
            faults: server.faults().clone(),
        };
        Self { server, control }
    }

    /// The API endpoint including [`API_PATH`], for the client's `base_url` setting.
    pub fn base_url(&self) -> String {
        self.server.url(API_PATH)
    }

    /// Access to the mock's stored records.
    pub fn control(&self) -> &Control {
        &self.control
    }
}

impl ChangeSource for GoDaddyMock {
    fn changes(&self) -> &Changes {
        &self.control.changes
    }

    fn published(&self) -> Published {
        lock(&self.control.state).published()
    }
}

impl Control {
    /// Stored records, in creation order.
    pub fn records(&self) -> Vec<Record> {
        lock(&self.state).records.clone()
    }

    /// Seeds the apex SOA item observed in the live API (2026-12-10): a TTL and empty RDATA.
    pub fn insert_soa_placeholder(&self, zone: &str, ttl: u32) -> String {
        self.insert_record(zone, "@", "SOA", "", ttl)
    }

    /// Caps the number of records per page (clamped to the supported range `1..=100`).
    pub fn set_page_cap(&self, cap: usize) {
        lock(&self.state).page_cap = cap.clamp(1, 100);
    }

    /// Inserts a record directly, without validation or a request; returns its assigned ID.
    /// `name` is relative to `zone`, with `@` for the apex.
    pub fn insert_record(
        &self,
        zone: &str,
        name: &str,
        rtype: &str,
        data: &str,
        ttl: u32,
    ) -> String {
        self.insert_record_with(zone, name, rtype, data, ttl, Fields::default())
    }

    /// Like [`Self::insert_record`], with type-specific fields.
    pub fn insert_record_with(
        &self,
        zone: &str,
        name: &str,
        rtype: &str,
        data: &str,
        ttl: u32,
        fields: Fields,
    ) -> String {
        lock(&self.state).change(Origin::Control, |inner| {
            let id = inner.allocate_id();
            inner.records.push(Record {
                id: id.clone(),
                zone: zone.to_owned(),
                name: name.to_owned(),
                rtype: rtype.to_owned(),
                data: data.to_owned(),
                ttl,
                fields,
            });
            id
        })
    }

    /// Clears records, restores the page size cap, and clears the request log and pending faults.
    pub fn reset(&self) {
        lock(&self.state).change(Origin::Control, |inner| {
            inner.records.clear();
            inner.next_id = 0;
            inner.page_cap = 100;
        });
        self.log.clear();
        self.faults.clear();
    }
}

fn error(status: StatusCode, code: &str) -> Response {
    error_with_message(status, code, code, Some(json!([])))
}

fn error_with_message(
    status: StatusCode,
    code: &str,
    message: &str,
    details: Option<Value>,
) -> Response {
    let mut body = json!({"name": code, "correlationId": "mock-request", "message": message});
    if let Some(details) = details {
        body["details"] = details;
    }
    (status, Json(body)).into_response()
}

fn invalid_body(field: &str, issue: &str, description: &str) -> Response {
    error_with_message(
        StatusCode::BAD_REQUEST,
        "INVALID_BODY",
        "Request body doesn't fulfill schema",
        Some(json!([{ "field": field, "issue": issue, "description": description }])),
    )
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Filters {
    #[serde(rename = "type")]
    rtype: Option<String>,
    name: Option<String>,
    page: Option<usize>,
    page_size: Option<usize>,
    total_required: Option<bool>,
    fields: Option<String>,
}

async fn list(
    State(state): State<Shared>,
    headers: HeaderMap,
    Path(zone): Path<String>,
    Query(filters): Query<Filters>,
    uri: Uri,
) -> Response {
    let inner = lock(&state);
    if let Err(response) = inner.authorize(&headers, &zone) {
        return response;
    }
    let page = filters.page.unwrap_or(1);
    let size = filters.page_size.unwrap_or(25);
    if page == 0
        || !(1..=100).contains(&size)
        || filters
            .rtype
            .as_deref()
            .is_some_and(|t| !WRITE_TYPES.contains(&t) && !matches!(t, "NS" | "SOA"))
    {
        return error(StatusCode::BAD_REQUEST, "invalid_query");
    }
    let size = size.min(inner.page_cap);
    let matches = inner.records.iter().filter(|r| {
        r.zone == zone
            && filters.rtype.as_deref().is_none_or(|t| t == r.rtype)
            && filters
                .name
                .as_deref()
                .is_none_or(|n| n.eq_ignore_ascii_case(&r.name))
    });
    let total = (filters.total_required == Some(true)).then(|| matches.clone().count());
    let mut window = matches.skip((page - 1).saturating_mul(size));
    let mut items: Vec<Value> = window.by_ref().take(size).map(|r| json!(r)).collect();
    if let Some(fields) = filters.fields.as_deref() {
        for item in &mut items {
            if let Some(item) = item.as_object_mut() {
                item.retain(|field, _| fields.split(',').any(|f| f == field));
            }
        }
    }
    let path = uri.path();
    let query = uri.query().unwrap_or_default();
    let link = |rel, page| {
        let mut href = format!("{path}?page={page}&pageSize={size}");
        for pair in query
            .split('&')
            .filter(|p| !p.is_empty() && !p.starts_with("page=") && !p.starts_with("pageSize="))
        {
            href.push('&');
            href.push_str(pair);
        }
        json!({"rel": rel, "href": href})
    };
    let mut links = vec![link("self", page)];
    if window.next().is_some() {
        links.push(link("next", page + 1));
    }
    if page > 1 {
        links.push(link("prev", page - 1));
    }
    let mut result = json!({"items": items, "links": links});
    if let Some(total) = total.filter(|&total| total > 0) {
        result["totalItems"] = json!(total);
        result["totalPages"] = json!(total.div_ceil(size));
    }
    Json(result).into_response()
}

fn write_body(body: Value, zone: String) -> Result<Record, Response> {
    if body.get("ttl").is_none() {
        return Err(invalid_body(
            "/ttl",
            "MISSING_VALUE",
            "property \"ttl\" is missing",
        ));
    }
    let record = serde_json::from_value(body)
        .map_err(|_| error(StatusCode::UNPROCESSABLE_ENTITY, "invalid_dns_record"))?;
    writable(record, zone)
}

fn writable(mut record: Record, zone: String) -> Result<Record, Response> {
    if !WRITE_TYPES.contains(&record.rtype.as_str()) {
        return Err(invalid_body(
            "/type",
            "INVALID_ENUM_VALUE",
            &format!(
                "value is not one of the allowed values {}",
                json!(WRITE_TYPES)
            ),
        ));
    }
    if record.ttl < 600 {
        return Err(invalid_body(
            "/ttl",
            "VALUE_UNDER",
            "number must be at least 600",
        ));
    }
    if record.ttl > 86_400 {
        return Err(invalid_body(
            "/ttl",
            "VALUE_OVER",
            "number must be at most 86400",
        ));
    }
    let fields = &record.fields;
    let valid_fields = match record.rtype.as_str() {
        "MX" => fields.priority.is_some(),
        "SRV" => {
            fields.priority.is_some()
                && fields.port.is_some()
                && fields.weight.is_some()
                && fields
                    .service
                    .as_deref()
                    .is_some_and(|s| s.starts_with('_'))
                && fields
                    .protocol
                    .as_deref()
                    .is_some_and(|s| s.starts_with('_'))
        }
        "CAA" => {
            matches!(fields.flag, Some(0 | 128))
                && matches!(fields.tag.as_deref(), Some("issue" | "issuewild" | "iodef"))
        }
        "CNAME" => record.name != "@",
        _ => true,
    };
    // P1: empty and non-ASCII TXT data are bad requests, even when the TTL is valid.
    if record.rtype == "TXT" && (record.data.is_empty() || !record.data.is_ascii()) {
        return Err(error(StatusCode::BAD_REQUEST, "invalid_dns_record"));
    }
    if !valid_fields
        || !(1..=255).contains(&record.name.chars().count())
        || record.name.ends_with('.')
        || !(1..=512).contains(&record.data.chars().count())
    {
        return Err(error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_dns_record",
        ));
    }
    record.zone = zone;
    Ok(record)
}

async fn create(
    State(state): State<Shared>,
    headers: HeaderMap,
    Path(zone): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let mut inner = lock(&state);
    if let Err(response) = inner.authorize(&headers, &zone) {
        return response;
    }
    let mut record = match write_body(body, zone) {
        Ok(record) => record,
        Err(response) => return response,
    };
    // The replace probe found that GoDaddy rejects a second MX/SRV row with the
    // same DNS owner and target, even when the priority or port is different.
    if matches!(record.rtype.as_str(), "MX" | "SRV")
        && inner.records.iter().any(|old| {
            old.zone == record.zone
                && old.rtype == record.rtype
                && old.name.eq_ignore_ascii_case(&record.name)
                && old.data.eq_ignore_ascii_case(&record.data)
                && (record.rtype == "MX"
                    || (old.fields.service == record.fields.service
                        && old.fields.protocol == record.fields.protocol))
        })
    {
        return error_with_message(
            StatusCode::UNPROCESSABLE_ENTITY,
            "VALIDATION_ERROR",
            "Request failed validation",
            Some(json!([{"issue": "DUPLICATE_RECORD", "description": "Duplicate DNS record"}])),
        );
    }
    inner.change(Origin::Api, |inner| {
        record.id = inner.allocate_id();
        inner.records.push(record.clone());
    });
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("localhost");
    let location = format!(
        "http://{host}{API_PATH}/zones/{}/dns-records/{}",
        record.zone, record.id
    );
    (
        StatusCode::CREATED,
        [(header::LOCATION, location)],
        Json(record),
    )
        .into_response()
}

fn record_position(inner: &Inner, zone: &str, id: &str) -> Result<usize, Response> {
    let Some((pos, record)) = inner
        .records
        .iter()
        .enumerate()
        .find(|(_, r)| r.zone == zone && r.id == id)
    else {
        return Err(error(StatusCode::NOT_FOUND, "dns_record_not_found"));
    };
    if record.protected() {
        return Err(error(StatusCode::CONFLICT, "dns_record_not_mutable"));
    }
    Ok(pos)
}

async fn replace(
    State(state): State<Shared>,
    headers: HeaderMap,
    Path((zone, id)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> Response {
    let mut inner = lock(&state);
    let pos = match inner
        .authorize(&headers, &zone)
        .and_then(|()| record_position(&inner, &zone, &id))
    {
        Ok(pos) => pos,
        Err(response) => return response,
    };
    let mut replacement = match write_body(body, zone) {
        Ok(replacement) => replacement,
        Err(response) => return response,
    };
    replacement.id = id;
    inner.change(Origin::Api, |inner| {
        inner.records[pos] = replacement.clone()
    });
    Json(replacement).into_response()
}

async fn delete(
    State(state): State<Shared>,
    headers: HeaderMap,
    Path((zone, id)): Path<(String, String)>,
) -> Response {
    let mut inner = lock(&state);
    let pos = match inner
        .authorize(&headers, &zone)
        .and_then(|()| record_position(&inner, &zone, &id))
    {
        Ok(pos) => pos,
        Err(response) => return response,
    };
    inner.change(Origin::Api, |inner| inner.records.remove(pos));
    StatusCode::NO_CONTENT.into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn godaddy_txt_empty_and_non_ascii_post_returns_bad_request() {
        for data in ["", "café"] {
            let record = Record {
                id: String::new(),
                zone: String::new(),
                name: "txt".into(),
                rtype: "TXT".into(),
                data: data.into(),
                ttl: 600,
                fields: Fields::default(),
            };
            let Err(response) = writable(record, "example.org".into()) else {
                panic!("unexpected acceptance of TXT data {data:?}");
            };
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }
    }

    #[tokio::test]
    async fn godaddy_post_refuses_ns_and_missing_or_out_of_range_ttl() {
        let record = json!({"name": "probe", "type": "A", "data": "192.0.2.10"});
        let ns = json!({"name": "probe", "type": "NS", "data": "ns.example.net.", "ttl": 600});
        let mut cases = vec![
            (ns, "/type", "INVALID_ENUM_VALUE"),
            (record.clone(), "/ttl", "MISSING_VALUE"),
        ];
        for (ttl, issue) in [
            (0, "VALUE_UNDER"),
            (1, "VALUE_UNDER"),
            (599, "VALUE_UNDER"),
            (86_401, "VALUE_OVER"),
        ] {
            let mut input = record.clone();
            input["ttl"] = json!(ttl);
            cases.push((input, "/ttl", issue));
        }
        for (input, field, issue) in cases {
            let Err(response) = write_body(input, "example.org".into()) else {
                panic!("unexpected acceptance of {field}: {issue}");
            };
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            let body = axum::body::to_bytes(response.into_body(), 2048)
                .await
                .unwrap();
            let body: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(body["name"], "INVALID_BODY");
            assert_eq!(body["details"][0]["field"], field);
            assert_eq!(body["details"][0]["issue"], issue);
        }
    }
}
