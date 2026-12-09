//! The core of the Gcore and EdgeCenter mocks: the DNS API v2 that Gcore serves and EdgeCenter
//! serves in a fork of its own. Each public mock (`crate::gcore`, `crate::edgecenter`) starts
//! this core with the answers of its provider's specification ([`Flavor`]) and re-exports its
//! types.
//!
//! Shapes follow the sources the clients cite:
//!
//! - Gcore: <https://docs.gcore.com/api-reference/dns> and the Swagger document
//!   <https://api.gcore.com/dns/docs/swagger.yaml>;
//! - EdgeCenter: the Swagger document <https://api.edgecenter.ru/dns/docs/swagger-en.yaml> and the
//!   provider's Go SDK `github.com/Edge-Center/edgecenter-dns-sdk-go`;
//! - both: lego `providers/dns/internal/gcore` and its fixtures.
//!
//! What both specifications document and the mock does: the paths below `/dns/v2`; the header
//! `Authorization: APIKey <token>`; zones and rrsets listed in `{…, "total_amount"}` pages with
//! `offset` and `limit`; an rrset addressed by zone name, owner name and type, each a fully
//! qualified name without the trailing dot; `content` as an array with one element per field of
//! the record; `enabled` defaulting to true; `ttl` defaulting to the provider's default
//! ([`Flavor::default_ttl`]); `PUT` replacing the whole
//! rrset, its selection (`pickers` at Gcore, `filters` at EdgeCenter) and its `meta` included;
//! error bodies `{"error": "…"}` (lego and the SDK read that shape).
//!
//! Answers the documentation leaves open, as the live API of Gcore was observed to give them
//! (`crate::gcore` gives the dates) and as EdgeCenter's spec lists them:
//!
//! - a missing zone and a missing rrset are both `404` (documented by EdgeCenter; observed at
//!   Gcore on 2026-12-05 and 2026-12-07);
//! - a create of an rrset that exists is the flavor's `create_exists`: `409` at Gcore (observed on
//!   2026-12-06) and at EdgeCenter (listed by its spec for a create without a meaning);
//! - a request without the right authorization is `401` (documented by EdgeCenter; observed at
//!   Gcore on 2026-12-06 for `Bearer` in place of `APIKey`).
//!
//! Answers observed at Gcore on 2026-12-07 (the probe `invented`) and, at EdgeCenter, still the
//! mock's own: empty `resource_records` is `400` ("rrset must contain at least one record"), and
//! so is content that does not have the form of its type (`MX [10]`, an A record that is no
//! address), except content the rrset already holds: the provider's own data written back
//! unchanged is accepted as it is. Gcore's further answers of that probe are those of
//! [`Flavor::gcore_observed`].
//!
//! Answers the mock invents because neither the documentation nor an observation says them, each
//! chosen so that a client cannot rely on a lenient reading:
//!
//! - at EdgeCenter: a `PUT` of an rrset that does not exist is `404`; an owner name in the path
//!   with a trailing dot, outside the zone or in upper case is `400`; a body with a member the
//!   input form does not have (an rrset `id`, a record `id`) is `400`;
//! - at both: a write whose path name has a trailing dot, is in upper case or is outside the zone
//!   is `400` (Gcore was seen answering only reads of such names);
//! - a TTL below the plan's minimum (`min_ttl` of the limits, 1 unless set with
//!   [`Control::set_min_ttl`]) is `400` (at Gcore observed as 120 on the Free plan, with its own
//!   text);
//! - a write to the SOA rrset is `400`, and so is any write to the NS rrset at the apex but, at
//!   Gcore, its replacement by `PUT`, which is taken with any set (observed on 2026-12-09 in a
//!   throwaway zone); a create and a delete of the apex NS rrset stay unobserved;
//! - the default page size is [`Seed::page_size`] (100 unless set), and `limit` is capped there
//!   (Gcore answered pages of 10 without `limit`, a `limit` of 1000 with every rrset of a small
//!   zone, and an `offset` past the end with no rrsets and `total_amount` null);
//!   `total_amount` is the total of the listing unless [`Control::set_paging`] says otherwise
//!   ([`Paging`]: the count of the page, or a server that ignores `offset`): fault models;
//! - `filter_set_id` is answered only when a test sets it ([`Rrset::filter_set_id`]) or, at
//!   Gcore, when the rrset has pickers.
//!
//! Content per type, as dns-update and the EdgeCenter SDK write it: A and AAAA one address;
//! CNAME and NS one name (DNAME and PTR alike, where a provider accepts the type); MX a priority
//! (a number, 0 to 65535) and a name; HTTPS and SVCB a priority, a target and parameter arrays,
//! and DS four elements (observed at Gcore on 2026-12-07, the probe `types`); SRV priority,
//! weight and port (numbers) and a name; CAA flags (0 to 255), a tag and a value (strings); TXT
//! one string (two strings in one array are refused with `400`, observed against the live API of
//! Gcore on 2026-12-07). How a TXT string is stored and published differs per provider
//! ([`Flavor::txt_escapes`]). A name has non-empty labels and may end with a dot. Any other type
//! is checked only for being a non-empty array.
//!
//! The zone's settings (`GET` and `PUT /v2/zones/{name}`, `OutputZone` and `InputZone` in both
//! specs) carry the zone's SOA (`crate::soa::ZoneSoa`): `primary_server`, `contact`, `serial`,
//! `refresh`, `retry`, `expiry` and `nx_ttl`. A `PUT` sets each of them it carries and `enabled`
//! and `meta`, and answers `200` with `{}` (both specs list `200`; the body is Gcore's, observed
//! on 2026-12-09, and invented at EdgeCenter). Invented at both, because neither spec says it: a
//! member outside the flavor's `InputZone` is `400`, as is a body without `name` (and, at
//! EdgeCenter, `idn_name`, which an earlier copy of its spec marked required and the current one
//! does not; the client always sends it) or with another zone's name; `enabled`
//! and `meta` left out keep their values. The SOA is published at the zone's name, so a `link`
//! serves it.
//!
//! At EdgeCenter, all invented: `contact` is answered in the name form of EdgeCenter's example
//! (`support.edgecenter.online.`); a member the request leaves out keeps its value; the serial
//! changes only when a request names it ([`SerialPolicy::SetByRequest`]); a new zone's timers are
//! the EdgeCenter spec's examples; a changed `primary_server` on a plan that does not allow it
//! ([`Control::set_can_edit_primary_ns`]) is answered `200` and the server kept, an assumption
//! from the warning "Your primary server has been set to default.", which Gcore's Terraform guide
//! quotes as an answer of the API; the SOA's TTL is the mock's own.
//!
//! At Gcore, as observed against the live API on 2026-12-09 in a throwaway zone on the Free plan
//! (`crate::gcore` lists the answers): a new zone's SOA is `nx_ttl` 300, `refresh` 5400, `retry`
//! 3600, `expiry` 1209600, the provider's `contact` and primary server; `contact` is an e-mail
//! address, served as RNAME with its `@` as a dot; `nx_ttl` is served as MINIMUM and as the TTL of
//! the SOA rrset; a member a `PUT` leaves out is reset to the new zone's value; `nx_ttl` outside
//! 1 to 3600 is `400`; a `refresh` of 0 is taken as 5400; a changed `contact` or
//! `primary_server` is `400` (the Free plan's refusal), a `contact` ending with a dot fails
//! validation, and both resent unchanged are taken; every `PUT` of the zone and every change of
//! its records sets the serial to the current Unix time, whatever the request says. Not observed,
//! and so not modelled: a plan that lets `contact` or `primary_server` be changed. A new Gcore
//! zone holds an NS rrset at its apex (observed); the mock holds one only where a test inserts
//! it.
//!
//! Error texts are invented, except those of Gcore's observed answers.

// Handlers return finished HTTP answers as their error values and hand them straight to axum;
// boxing them would only add noise.
#![allow(clippy::result_large_err)]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde_json::{Map, Value, json};

use crate::changes::{Changes, Origin, Published};
use crate::soa::{SerialPolicy, ZoneSoa};
use crate::{Faults, MockServer, RequestLog};

/// Path of the DNS API below the server's base URL.
pub const API_PATH: &str = "/dns";

/// What differs between the providers that serve this API.
#[derive(Debug)]
pub(crate) struct Flavor {
    /// The member of an rrset that selects answers per query.
    pub(crate) selection: &'static str,
    /// The answer to a create of an rrset that exists.
    pub(crate) create_exists: StatusCode,
    /// The answer to a delete: `200` with `{}` (Gcore) or `204` (EdgeCenter).
    pub(crate) delete_status: StatusCode,
    /// The zone's answer is wrapped in `{"zone": …}` (EdgeCenter) rather than flat (Gcore).
    pub(crate) zone_wrapped: bool,
    /// The record types the API accepts.
    pub(crate) types: &'static [&'static str],
    /// TXT strings carry backslash escapes and lose a surrounding pair of double quotes when
    /// written, as observed at Gcore (module documentation); otherwise a string is served as its
    /// bytes.
    pub(crate) txt_escapes: bool,
    /// The TTL of an rrset written without one.
    pub(crate) default_ttl: u32,
    /// A `ttl` of 0 is taken as no `ttl` (observed at Gcore) rather than refused as below the
    /// plan's minimum.
    pub(crate) zero_ttl_is_default: bool,
    /// The largest `ttl` the API takes.
    pub(crate) max_ttl: u32,
    /// Gcore's answers as observed on 2026-12-07 (the probes `invented`, `foreign`, `txt2`,
    /// `types` and `auth`; `crate::gcore` lists them): a `PUT` of a missing rrset creates it; a
    /// read of a name with a trailing dot, in upper case or outside the zone is `404` "record is
    /// not found"; an `id` member and `filter_set_id` in a write body are ignored; an rrset written
    /// with pickers is answered with the same list as `filters` and a filter set; a TXT string of
    /// more than 4000 characters is refused; an SVCB target is stored with the trailing dot; the
    /// texts of `401` are Gcore's. Otherwise the mock's own answers (EdgeCenter's).
    pub(crate) gcore_observed: bool,
    /// The members of `InputZone`, the body of a zone's `PUT`: anything else is `400`.
    pub(crate) zone_input: &'static [&'static str],
    /// `InputZone` members a `PUT` must carry.
    pub(crate) zone_required: &'static [&'static str],
    /// The zone's answer carries `idn_name` (EdgeCenter's `OutputZone`).
    pub(crate) idn_name: bool,
    /// The primary name server of a new zone's SOA.
    pub(crate) primary_server: &'static str,
}

/// The state the mock starts from.
#[derive(Clone, Debug)]
pub struct Seed {
    /// Permanent API tokens the API accepts.
    pub tokens: Vec<String>,
    /// Zones, in listing order.
    pub zones: Vec<String>,
    /// The default and largest page of a listing.
    pub page_size: usize,
}

impl Seed {
    /// The token `test-only-token` and the zone `example.org`, pages of 100.
    pub fn standard() -> Self {
        Self {
            tokens: vec!["test-only-token".into()],
            zones: vec!["example.org".into()],
            page_size: 100,
        }
    }
}

/// One record of an rrset, in the API's form.
#[derive(Clone, Debug, PartialEq)]
pub struct Record {
    /// The record's identifier.
    pub id: u64,
    /// One element per field of the record.
    pub content: Vec<Value>,
    /// A disabled record is kept but not published.
    pub enabled: bool,
    /// Per-record metadata, if any.
    pub meta: Option<Map<String, Value>>,
}

/// An rrset as the mock holds it.
#[derive(Clone, Debug, PartialEq)]
pub struct Rrset {
    /// The rrset's identifier.
    pub id: u64,
    /// The zone, without the trailing dot.
    pub zone: String,
    /// The owner name, fully qualified, without the trailing dot.
    pub name: String,
    /// The record type.
    pub rtype: String,
    /// TTL in seconds.
    pub ttl: u32,
    /// The records.
    pub records: Vec<Record>,
    /// Rrset metadata (failover checks, a GeoDNS link); empty for a plain rrset.
    pub meta: Map<String, Value>,
    /// The selection of answers per query (`pickers` or `filters`); empty for a plain rrset.
    pub selection: Vec<Value>,
    /// `filter_set_id`, answered only when set: the specs list it without a meaning ("For
    /// internal use", the EdgeCenter spec).
    pub filter_set_id: Option<u64>,
}

/// A zone as the mock holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Zone {
    /// The zone name, lowercase, without the trailing dot.
    pub name: String,
    /// A disabled zone is listed with `"enabled": false`.
    pub enabled: bool,
}

#[derive(Debug)]
struct Inner {
    original: Seed,
    seed: Seed,
    zones: Vec<Zone>,
    rrsets: Vec<Rrset>,
    min_ttl: u32,
    paging: Paging,
    next_id: u64,
    changes: Changes,
    flavor: &'static Flavor,
    /// The SOA of each zone, by zone name, kept as the zone's settings.
    soas: BTreeMap<String, ZoneSoa>,
    /// The `meta` member of each zone that a `PUT` set.
    metas: BTreeMap<String, Value>,
    /// The plan lets the primary name server be edited (`can_edit_primary_ns`).
    can_edit_primary_ns: bool,
}

impl Inner {
    fn new(seed: Seed, changes: Changes, flavor: &'static Flavor) -> Inner {
        Inner {
            soas: seed
                .zones
                .iter()
                .map(|name| (plain(name), new_soa(flavor, &plain(name))))
                .collect(),
            metas: BTreeMap::new(),
            can_edit_primary_ns: true,
            original: seed.clone(),
            zones: seed
                .zones
                .iter()
                .map(|name| Zone {
                    name: plain(name),
                    enabled: true,
                })
                .collect(),
            seed,
            rrsets: Vec::new(),
            min_ttl: 1,
            paging: Paging::Total,
            next_id: 0,
            changes,
            flavor,
        }
    }

    fn new_id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    /// What a DNS server for the mock's zones would answer: the enabled records, of every zone.
    fn published(&self) -> Published {
        let mut out = Published::new();
        for zone in &self.zones {
            out.zone(&zone.name);
            if let Some(soa) = self.soas.get(&zone.name) {
                if self.flavor.gcore_observed {
                    // `nx_ttl` is served as the SOA's TTL too (observed on 2026-12-09).
                    let mut served = soa.clone();
                    served.ttl = served.minimum;
                    served.publish(&mut out, &zone.name);
                } else {
                    soa.publish(&mut out, &zone.name);
                }
            }
        }
        for rrset in &self.rrsets {
            let values = rrset
                .records
                .iter()
                .filter(|r| r.enabled)
                .filter_map(|r| zone_file_text(&rrset.rtype, &r.content, self.flavor.txt_escapes))
                .collect();
            out.rrset(
                &rrset.zone,
                &format!("{}.", rrset.name),
                &rrset.rtype,
                Some(rrset.ttl),
                values,
            );
        }
        out
    }

    /// Reports what changed since `before`. A zone whose records changed is a changed zone to
    /// its SOA's serial policy ([`ZoneSoa::zone_changed`]).
    fn report(&mut self, before: &Published, origin: Origin) {
        let after = self.published();
        let records = |published: &Published, zone: &str| -> Vec<String> {
            published
                .rrsets
                .iter()
                .filter(|change| change.zone == zone && change.rtype != "SOA")
                .map(|change| format!("{} {} {:?}", change.name, change.rtype, change.rrset))
                .collect()
        };
        let gcore = self.flavor.gcore_observed;
        for (zone, soa) in &mut self.soas {
            if records(before, zone) != records(&after, zone) {
                if gcore {
                    // Every rrset write sets the serial to the Unix time (observed on
                    // 2026-12-09).
                    soa.serial = unix_now();
                } else {
                    soa.zone_changed();
                }
            }
        }
        self.changes.emit_diff(before, &self.published(), origin);
    }

    fn zone(&self, name: &str) -> Option<&Zone> {
        self.zones.iter().find(|z| z.name == name)
    }

    fn rrset_mut(&mut self, zone: &str, name: &str, rtype: &str) -> Option<&mut Rrset> {
        self.rrsets
            .iter_mut()
            .find(|r| r.zone == zone && r.name == name && r.rtype == rtype)
    }
}

type Shared = Arc<Mutex<Inner>>;

fn lock(state: &Shared) -> MutexGuard<'_, Inner> {
    // Every state of the mock is usable; a test that panicked elsewhere must not poison it.
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Clone)]
struct App {
    state: Shared,
    flavor: &'static Flavor,
}

/// Reads and changes the state of a mock. Cheap to clone, so that a fault hook
/// ([`Fault::run`](crate::Fault::run)) can change the state between two requests of a client.
#[derive(Clone, Debug)]
pub struct Control {
    state: Shared,
    pub(crate) changes: Changes,
    log: RequestLog,
    faults: Faults,
}

/// Starts the core with `flavor` on `addr`.
pub(crate) async fn start(
    addr: SocketAddr,
    seed: Seed,
    flavor: &'static Flavor,
) -> (MockServer, Control) {
    let changes = Changes::new();
    let state = Arc::new(Mutex::new(Inner::new(seed, changes.clone(), flavor)));
    let app = App {
        state: state.clone(),
        flavor,
    };
    let router = Router::new()
        .route("/dns/v2/zones", get(zones_list))
        .route("/dns/v2/zones/{zone}", get(zone_get).put(zone_update))
        .route("/dns/v2/zones/{zone}/rrsets", get(rrsets_list))
        .route(
            "/dns/v2/zones/{zone}/{name}/{rtype}",
            get(rrset_get)
                .post(rrset_create)
                .put(rrset_replace)
                .delete(rrset_delete),
        )
        .with_state(app);
    let server = MockServer::start_on(addr, router).await;
    let control = Control {
        state,
        changes,
        log: server.log().clone(),
        faults: server.faults().clone(),
    };
    (server, control)
}

/// The published state of the mock behind `control`.
pub(crate) fn published(control: &Control) -> Published {
    lock(&control.state).published()
}

impl Control {
    /// Runs `f` on the locked state and reports what it changed, with [`Origin::Control`].
    fn change<R>(&self, f: impl FnOnce(&mut Inner) -> R) -> R {
        let mut inner = lock(&self.state);
        let before = inner.published();
        let out = f(&mut inner);
        inner.report(&before, Origin::Control);
        out
    }

    /// Returns the mock to the seed it was started with: its zones, no rrsets, a plan minimum
    /// TTL of 1, an empty request log and no pending faults. Reports the removal of every rrset
    /// that was published.
    pub fn reset(&self) {
        self.faults.clear();
        self.change(|inner| {
            let seed = inner.original.clone();
            *inner = Inner::new(seed, inner.changes.clone(), inner.flavor);
        });
        self.log.clear();
    }

    /// Every zone.
    pub fn zones(&self) -> Vec<Zone> {
        lock(&self.state).zones.clone()
    }

    /// Adds an empty zone.
    pub fn insert_zone(&self, name: &str) {
        self.change(|inner| {
            let name = plain(name);
            let soa = new_soa(inner.flavor, &name);
            inner.soas.insert(name.clone(), soa);
            inner.zones.push(Zone {
                name,
                enabled: true,
            });
        });
    }

    /// Removes zone `name` and its rrsets.
    pub fn remove_zone(&self, name: &str) {
        let name = plain(name);
        self.change(|inner| {
            inner.zones.retain(|z| z.name != name);
            inner.rrsets.retain(|r| r.zone != name);
            inner.soas.remove(&name);
            inner.metas.remove(&name);
        });
    }

    /// Marks zone `name` disabled or enabled.
    pub fn set_zone_enabled(&self, name: &str, enabled: bool) {
        let name = plain(name);
        for zone in lock(&self.state)
            .zones
            .iter_mut()
            .filter(|z| z.name == name)
        {
            zone.enabled = enabled;
        }
    }

    /// The smallest TTL the API accepts from now on (the plan's `min_ttl`).
    pub fn set_min_ttl(&self, seconds: u32) {
        lock(&self.state).min_ttl = seconds;
    }

    /// How listings page from now on ([`Paging`]).
    pub fn set_paging(&self, paging: Paging) {
        lock(&self.state).paging = paging;
    }

    /// The default and largest page of a listing from now on.
    pub fn set_page_size(&self, size: usize) {
        lock(&self.state).seed.page_size = size;
    }

    /// The SOA of zone `name`, kept as the zone's settings.
    pub fn soa(&self, name: &str) -> Option<ZoneSoa> {
        lock(&self.state).soas.get(&plain(name)).cloned()
    }

    /// Changes the SOA of zone `name` with `f`, as the provider or another writer would; the
    /// change is published.
    ///
    /// # Panics
    ///
    /// If there is no such zone.
    pub fn edit_soa(&self, name: &str, f: impl FnOnce(&mut ZoneSoa)) {
        let name = plain(name);
        self.change(|inner| {
            let soa = inner
                .soas
                .get_mut(&name)
                .unwrap_or_else(|| panic!("no zone {name}"));
            f(soa);
        });
    }

    /// Whether the plan lets the primary name server be edited from now on
    /// (`can_edit_primary_ns`, true unless set). When it does not, a zone's `PUT` that changes
    /// `primary_server` is answered `200` and the server is kept (module documentation).
    pub fn set_can_edit_primary_ns(&self, allowed: bool) {
        lock(&self.state).can_edit_primary_ns = allowed;
    }

    /// Every rrset.
    pub fn rrsets(&self) -> Vec<Rrset> {
        lock(&self.state).rrsets.clone()
    }

    /// The rrset of `name` and `rtype`, if any.
    pub fn rrset(&self, name: &str, rtype: &str) -> Option<Rrset> {
        let name = plain(name);
        lock(&self.state)
            .rrsets
            .iter()
            .find(|r| r.name == name && r.rtype == rtype)
            .cloned()
    }

    /// Creates an rrset in zone `zone` directly, as another writer would: each element of
    /// `contents` is the `content` array of one enabled record.
    ///
    /// # Panics
    ///
    /// If there is no such zone, or an element of `contents` is not an array.
    pub fn insert_rrset(&self, zone: &str, name: &str, rtype: &str, ttl: u32, contents: &[Value]) {
        let zone = plain(zone);
        let name = plain(name);
        self.change(|inner| {
            assert!(inner.zone(&zone).is_some(), "no zone {zone}");
            let records = contents
                .iter()
                .map(|content| {
                    let Value::Array(content) = content else {
                        panic!("content must be an array: {content}");
                    };
                    Record {
                        id: inner.new_id(),
                        content: content.clone(),
                        enabled: true,
                        meta: None,
                    }
                })
                .collect();
            let id = inner.new_id();
            inner.rrsets.push(Rrset {
                id,
                zone,
                name,
                rtype: rtype.to_owned(),
                ttl,
                records,
                meta: Map::new(),
                selection: Vec::new(),
                filter_set_id: None,
            });
        });
    }

    /// Deletes the rrset of `name` and `rtype` directly, as another writer would.
    pub fn delete_rrset(&self, name: &str, rtype: &str) {
        let name = plain(name);
        self.change(|inner| {
            inner
                .rrsets
                .retain(|r| !(r.name == name && r.rtype == rtype));
        });
    }

    /// Changes the rrset of `name` and `rtype` with `f`, as another writer would.
    ///
    /// # Panics
    ///
    /// If there is no such rrset.
    pub fn edit_rrset(&self, name: &str, rtype: &str, f: impl FnOnce(&mut Rrset)) {
        let name = plain(name);
        self.change(|inner| {
            let rrset = inner
                .rrsets
                .iter_mut()
                .find(|r| r.name == name && r.rtype == rtype)
                .unwrap_or_else(|| panic!("no rrset {name} {rtype}"));
            f(rrset);
        });
    }

    /// Disables or enables the records of `name` and `rtype` whose content is `content`.
    pub fn set_enabled(&self, name: &str, rtype: &str, content: &Value, enabled: bool) {
        let name = plain(name);
        self.change(|inner| {
            for rrset in inner
                .rrsets
                .iter_mut()
                .filter(|r| r.name == name && r.rtype == rtype)
            {
                for record in rrset
                    .records
                    .iter_mut()
                    .filter(|r| Value::Array(r.content.clone()) == *content)
                {
                    record.enabled = enabled;
                }
            }
        });
    }

    /// The `content` of each record of `name` and `rtype`, in rrset order, with its `enabled`
    /// flag; empty when there is no such rrset.
    pub fn contents(&self, name: &str, rtype: &str) -> Vec<(Value, bool)> {
        self.rrset(name, rtype)
            .map(|r| {
                r.records
                    .into_iter()
                    .map(|record| (Value::Array(record.content), record.enabled))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The TXT strings of `name`, in rrset order, disabled records included: the one string of
    /// each record's content, or its JSON text when the content is in another form.
    pub fn txt_values(&self, name: &str) -> Vec<String> {
        self.rrset(name, "TXT")
            .map(|r| {
                r.records
                    .iter()
                    .map(|record| match record.content.as_slice() {
                        [Value::String(text)] => text.clone(),
                        other => Value::Array(other.to_vec()).to_string(),
                    })
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// `name` lowercase without a trailing dot.
fn plain(name: &str) -> String {
    let name = name.trim().to_lowercase();
    name.strip_suffix('.').map(str::to_owned).unwrap_or(name)
}

/// An error answer in the shape lego and the SDK read.
fn error(status: StatusCode, text: &str) -> Response {
    (status, axum::Json(json!({ "error": text }))).into_response()
}

fn bad_request(text: &str) -> Response {
    error(StatusCode::BAD_REQUEST, text)
}

fn not_found(text: &str) -> Response {
    error(StatusCode::NOT_FOUND, text)
}

/// Checks `Authorization: APIKey <token>`.
fn authorize(app: &App, headers: &HeaderMap) -> Result<(), Response> {
    let refused = || {
        let text = if app.flavor.gcore_observed {
            "invalid or expired permanent token"
        } else {
            "invalid or missing API token"
        };
        error(StatusCode::UNAUTHORIZED, text)
    };
    let header = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(refused)?;
    let token = header.strip_prefix("APIKey ").ok_or_else(refused)?;
    if lock(&app.state).seed.tokens.iter().any(|t| t == token) {
        Ok(())
    } else {
        Err(refused())
    }
}

fn query<'a>(pairs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    pairs
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

/// How a listing pages: the documented reading and two readings the documentation does not
/// exclude, for tests of a client's end rule.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Paging {
    /// `offset` is honored and `total_amount` is the number of items of the whole listing.
    #[default]
    Total,
    /// `offset` is honored and `total_amount` is the number of items of the page answered.
    PageCount,
    /// `offset` is ignored: every request answers the first page, with the whole total.
    IgnoreOffset,
}

/// The answer of a listing: one page of `all` under `key`, with `total_amount` as `paging`
/// says.
fn listing(
    key: &str,
    all: Vec<Value>,
    pairs: &[(String, String)],
    page_size: usize,
    paging: Paging,
) -> Response {
    let total = all.len();
    let pairs: Vec<(String, String)> = match paging {
        Paging::IgnoreOffset => pairs
            .iter()
            .filter(|(k, _)| k != "offset")
            .cloned()
            .collect(),
        _ => pairs.to_vec(),
    };
    match page(all, &pairs, page_size) {
        Ok(items) => {
            let total = match paging {
                Paging::PageCount => items.len(),
                _ => total,
            };
            let mut body = serde_json::Map::new();
            body.insert(key.to_owned(), Value::Array(items));
            body.insert("total_amount".to_owned(), json!(total));
            axum::Json(Value::Object(body)).into_response()
        }
        Err(response) => response,
    }
}

/// The items of one page by `offset` and `limit`, the limit capped at the page size.
fn page<T>(
    items: Vec<T>,
    pairs: &[(String, String)],
    page_size: usize,
) -> Result<Vec<T>, Response> {
    let number = |key: &str| match query(pairs, key).map(str::parse::<usize>) {
        None => Ok(None),
        Some(Ok(n)) => Ok(Some(n)),
        Some(Err(_)) => Err(bad_request(
            "offset and limit must be non-negative integers",
        )),
    };
    let offset = number("offset")?.unwrap_or(0);
    let limit = match number("limit")? {
        Some(0) | None => page_size,
        Some(limit) => limit.min(page_size),
    };
    Ok(items.into_iter().skip(offset).take(limit).collect())
}

/// The SOA of a new zone: the flavor's primary name server, `hostmaster` at the zone, the timers
/// of the EdgeCenter spec's examples (`refresh` 5400, `retry` 3600, `expiry` 1209600, `nx_ttl`
/// 600; `OutputZone`), and a serial set only by a request that names it (invented: neither spec
/// says who moves it).
///
/// At Gcore, the observed answer to a zone's create (2026-12-09): `contact` the provider's
/// [`GCORE_CONTACT`], `nx_ttl` 300, the other timers as above, a serial that is the Unix time
/// (set by every change, [`unix_now`]).
fn new_soa(flavor: &Flavor, zone: &str) -> ZoneSoa {
    if flavor.gcore_observed {
        let mut soa = ZoneSoa::new(
            flavor.primary_server,
            &rname_of_contact(GCORE_CONTACT),
            SerialPolicy::Stays,
        );
        soa.refresh = GCORE_REFRESH;
        soa.retry = GCORE_RETRY;
        soa.expire = GCORE_EXPIRY;
        soa.minimum = GCORE_NX_TTL;
        soa.ttl = GCORE_NX_TTL;
        soa.serial = unix_now();
        return soa;
    }
    let mut soa = ZoneSoa::new(
        flavor.primary_server,
        &format!("hostmaster.{zone}."),
        SerialPolicy::SetByRequest,
    );
    soa.refresh = 5400;
    soa.retry = 3600;
    soa.expire = 1_209_600;
    soa.minimum = 600;
    soa
}

/// The `contact` of a new zone: an e-mail address of the provider's, observed on 2026-12-09, here
/// replaced by a synthetic one of the same form.
const GCORE_CONTACT: &str = "hostmaster@example.net";
/// Gcore's `refresh` of a new zone, and what a `refresh` of 0 or none becomes (observed on
/// 2026-12-09).
const GCORE_REFRESH: u32 = 5400;
/// Gcore's `retry` of a new zone (observed on 2026-12-09).
const GCORE_RETRY: u32 = 3600;
/// Gcore's `expiry` of a new zone (observed on 2026-12-09).
const GCORE_EXPIRY: u32 = 1_209_600;
/// Gcore's `nx_ttl` of a new zone (observed on 2026-12-09).
const GCORE_NX_TTL: u32 = 300;

/// The current Unix time, as Gcore sets the serial (observed on 2026-12-09); whether two changes
/// within one second give two serials was not observed.
fn unix_now() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| u32::try_from(d.as_secs()).ok())
        .unwrap_or(u32::MAX)
}

/// RNAME as Gcore serves `contact` `local@domain`: `local.domain.` (observed on 2026-12-09).
fn rname_of_contact(contact: &str) -> String {
    match contact.split_once('@') {
        Some((local, domain)) => format!("{local}.{}.", domain.trim_end_matches('.')),
        None => format!("{}.", contact.trim_end_matches('.')),
    }
}

/// `contact` as Gcore answers it for RNAME `rname`: the first label, `@`, the rest without the
/// final dot (the inverse of [`rname_of_contact`]).
fn contact_of_rname(rname: &str) -> String {
    let rname = rname.trim_end_matches('.');
    match rname.split_once('.') {
        Some((local, domain)) => format!("{local}@{domain}"),
        None => rname.to_owned(),
    }
}

fn zone_json(inner: &Inner, zone: &Zone) -> Value {
    let mut out = json!({
        "name": zone.name,
        "enabled": zone.enabled,
        "meta": inner.metas.get(&zone.name).cloned().unwrap_or_else(|| json!({})),
    });
    if inner.flavor.idn_name {
        out["idn_name"] = json!(zone.name);
    }
    if let Some(soa) = inner.soas.get(&zone.name) {
        // `contact` in the form of EdgeCenter's example (`support.edgecenter.online.`), and at
        // Gcore as the e-mail address it was observed to be; `primary_server` at Gcore without
        // the final dot, as observed.
        if inner.flavor.gcore_observed {
            out["primary_server"] = json!(soa.mname.trim_end_matches('.'));
            out["contact"] = json!(contact_of_rname(&soa.rname));
        } else {
            out["primary_server"] = json!(soa.mname);
            out["contact"] = json!(soa.rname);
        }
        out["serial"] = json!(soa.serial);
        out["refresh"] = json!(soa.refresh);
        out["retry"] = json!(soa.retry);
        out["expiry"] = json!(soa.expire);
        out["nx_ttl"] = json!(soa.minimum);
    }
    out
}

fn rrset_json(rrset: &Rrset, flavor: &Flavor) -> Value {
    let records: Vec<Value> = rrset
        .records
        .iter()
        .map(|r| {
            json!({
                "id": r.id,
                "content": r.content,
                "enabled": r.enabled,
                "meta": r.meta.clone().unwrap_or_default(),
            })
        })
        .collect();
    let mut out = json!({
        "id": rrset.id,
        "name": rrset.name,
        "type": rrset.rtype,
        "ttl": rrset.ttl,
        "resource_records": records,
        "meta": rrset.meta,
        "updated_at": 1_767_225_600,
    });
    out[flavor.selection] = Value::Array(rrset.selection.clone());
    if flavor.gcore_observed && !rrset.selection.is_empty() {
        out["filters"] = Value::Array(rrset.selection.clone());
        out["filter_set_id"] = json!(rrset.filter_set_id.unwrap_or(rrset.id));
    } else if let Some(id) = rrset.filter_set_id {
        out["filter_set_id"] = json!(id);
    }
    out
}

async fn zones_list(
    State(app): State<App>,
    headers: HeaderMap,
    Query(pairs): Query<Vec<(String, String)>>,
) -> Response {
    if let Err(response) = authorize(&app, &headers) {
        return response;
    }
    let inner = lock(&app.state);
    let all: Vec<Value> = inner.zones.iter().map(|z| zone_json(&inner, z)).collect();
    let (page_size, paging) = (inner.seed.page_size, inner.paging);
    drop(inner);
    listing("zones", all, &pairs, page_size, paging)
}

async fn zone_get(
    State(app): State<App>,
    headers: HeaderMap,
    Path(zone): Path<String>,
) -> Response {
    if let Err(response) = authorize(&app, &headers) {
        return response;
    }
    let inner = lock(&app.state);
    let Some(zone) = inner.zone(&zone) else {
        return not_found("zone not found");
    };
    let answer = zone_json(&inner, zone);
    if app.flavor.zone_wrapped {
        axum::Json(json!({ "zone": answer })).into_response()
    } else {
        axum::Json(answer).into_response()
    }
}

/// The members of a zone's `PUT` that the mock keeps.
struct ZoneUpdate {
    enabled: Option<bool>,
    primary_server: Option<String>,
    contact: Option<String>,
    serial: Option<u32>,
    refresh: Option<u32>,
    retry: Option<u32>,
    expiry: Option<u32>,
    nx_ttl: Option<u32>,
}

impl ZoneUpdate {
    /// The members of `request`, checked: numbers that an SOA field holds, names as non-empty
    /// strings, `enabled` a boolean.
    fn parse(request: &Map<String, Value>) -> Result<ZoneUpdate, Response> {
        let number = |key: &str| -> Result<Option<u32>, Response> {
            match request.get(key) {
                None | Some(Value::Null) => Ok(None),
                Some(value) => value
                    .as_u64()
                    .and_then(|n| u32::try_from(n).ok())
                    .map(Some)
                    .ok_or_else(|| bad_request("an SOA field must be an unsigned integer")),
            }
        };
        let text = |key: &str| -> Result<Option<String>, Response> {
            match request.get(key) {
                None | Some(Value::Null) => Ok(None),
                Some(Value::String(text)) if !text.is_empty() => Ok(Some(text.clone())),
                Some(_) => Err(bad_request("a name field of the zone must be a string")),
            }
        };
        Ok(ZoneUpdate {
            enabled: match request.get("enabled") {
                None => None,
                Some(Value::Bool(flag)) => Some(*flag),
                Some(_) => return Err(bad_request("enabled must be a boolean")),
            },
            primary_server: text("primary_server")?,
            contact: text("contact")?,
            serial: number("serial")?,
            refresh: number("refresh")?,
            retry: number("retry")?,
            expiry: number("expiry")?,
            nx_ttl: number("nx_ttl")?,
        })
    }
}

/// Gcore's answer to the SOA members of a zone's `PUT`, as observed against the live API on
/// 2026-12-09 in a throwaway zone on the Free plan (module documentation): checks first, nothing
/// changed on a refusal; then every SOA member set from the request or, left out, reset to the
/// new zone's value, and the serial set to the Unix time whatever the request names.
fn gcore_zone_update(
    soa: &mut ZoneSoa,
    flavor: &Flavor,
    update: &ZoneUpdate,
) -> Result<(), Response> {
    /// The observed form of a validation refusal (`400`).
    fn validation(field: &str, text: &str) -> Response {
        (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({
                "exception": "validation_error",
                "message": "validation error",
                "error": text,
                "validation": [{"field": field, "message": text}],
            })),
        )
            .into_response()
    }
    if let Some(nx_ttl) = update.nx_ttl
        && !(1..=3600).contains(&nx_ttl)
    {
        return Err(validation(
            "nx_ttl",
            "ttl of zone must be in range 1 to 3600 seconds",
        ));
    }
    if let Some(contact) = &update.contact {
        if contact.ends_with('.') {
            return Err(validation(
                "contact",
                &format!("contact must be either fqdn or valid email address, got: \"{contact}\""),
            ));
        }
        if *contact != contact_of_rname(&soa.rname) {
            return Err(validation(
                "contact",
                "contact editing is prohibited by the tariff",
            ));
        }
    }
    if let Some(primary) = &update.primary_server
        && !primary
            .trim_end_matches('.')
            .eq_ignore_ascii_case(soa.mname.trim_end_matches('.'))
    {
        // The observed answer names `contact` as the field.
        return Err(validation(
            "contact",
            "primary NS editing is prohibited by the tariff",
        ));
    }
    // A member left out is reset (observed for `retry` and `expiry`; `contact` and
    // `primary_server` were at their defaults, which a Free plan cannot change).
    if update.primary_server.is_none() {
        soa.mname = format!("{}.", flavor.primary_server.trim_end_matches('.'));
    }
    soa.rname = rname_of_contact(update.contact.as_deref().unwrap_or(GCORE_CONTACT));
    soa.refresh = match update.refresh {
        None | Some(0) => GCORE_REFRESH,
        Some(n) => n,
    };
    soa.retry = update.retry.unwrap_or(GCORE_RETRY);
    soa.expire = update.expiry.unwrap_or(GCORE_EXPIRY);
    soa.minimum = update.nx_ttl.unwrap_or(GCORE_NX_TTL);
    soa.ttl = soa.minimum;
    soa.serial = unix_now();
    Ok(())
}

/// `PUT /v2/zones/{name}`: the zone's settings, the SOA among them (module documentation).
async fn zone_update(
    State(app): State<App>,
    headers: HeaderMap,
    Path(zone): Path<String>,
    bytes: Bytes,
) -> Response {
    if let Err(response) = authorize(&app, &headers) {
        return response;
    }
    let mut inner = lock(&app.state);
    if inner.zone(&zone).is_none() {
        return not_found("zone not found");
    }
    let Ok(Value::Object(request)) = serde_json::from_slice::<Value>(&bytes) else {
        return bad_request("malformed request body");
    };
    if request
        .keys()
        .any(|k| !app.flavor.zone_input.contains(&k.as_str()))
    {
        return bad_request("unexpected field in the zone");
    }
    if app
        .flavor
        .zone_required
        .iter()
        .any(|k| !request.contains_key(*k))
    {
        return bad_request("a required field of the zone is missing");
    }
    if request.get("name").and_then(Value::as_str).map(plain) != Some(zone.clone()) {
        return bad_request("the zone name does not match the path");
    }
    let update = match ZoneUpdate::parse(&request) {
        Ok(update) => update,
        Err(response) => return response,
    };
    let before = inner.published();
    if app.flavor.gcore_observed {
        let Some(soa) = inner.soas.get_mut(&zone) else {
            return not_found("zone not found");
        };
        if let Err(response) = gcore_zone_update(soa, app.flavor, &update) {
            return response;
        }
    }
    let can_edit_primary_ns = inner.can_edit_primary_ns;
    if let Some(soa) = inner
        .soas
        .get_mut(&zone)
        .filter(|_| !app.flavor.gcore_observed)
    {
        if let Some(primary) = update.primary_server
            && can_edit_primary_ns
        {
            soa.mname = if primary.ends_with('.') {
                primary
            } else {
                format!("{primary}.")
            };
        }
        if let Some(contact) = update.contact {
            soa.rname = contact;
        }
        soa.refresh = update.refresh.unwrap_or(soa.refresh);
        soa.retry = update.retry.unwrap_or(soa.retry);
        soa.expire = update.expiry.unwrap_or(soa.expire);
        soa.minimum = update.nx_ttl.unwrap_or(soa.minimum);
        soa.updated(update.serial);
    }
    if let Some(meta) = request.get("meta") {
        inner.metas.insert(zone.clone(), meta.clone());
    }
    if let Some(enabled) = update.enabled {
        for z in inner.zones.iter_mut().filter(|z| z.name == zone) {
            z.enabled = enabled;
        }
    }
    inner.report(&before, Origin::Api);
    (StatusCode::OK, axum::Json(json!({}))).into_response()
}

async fn rrsets_list(
    State(app): State<App>,
    headers: HeaderMap,
    Path(zone): Path<String>,
    Query(pairs): Query<Vec<(String, String)>>,
) -> Response {
    if let Err(response) = authorize(&app, &headers) {
        return response;
    }
    let inner = lock(&app.state);
    if inner.zone(&zone).is_none() {
        return not_found("zone not found");
    }
    let mut all: Vec<&Rrset> = inner.rrsets.iter().filter(|r| r.zone == zone).collect();
    all.sort_by(|a, b| a.name.cmp(&b.name).then(a.rtype.cmp(&b.rtype)));
    let all: Vec<Value> = all.iter().map(|r| rrset_json(r, app.flavor)).collect();
    let (page_size, paging) = (inner.seed.page_size, inner.paging);
    drop(inner);
    listing("rrsets", all, &pairs, page_size, paging)
}

/// The zone and owner name of a path, checked: the zone exists, the name is lowercase, has no
/// trailing dot and is inside the zone.
fn address(inner: &Inner, zone: &str, name: &str) -> Result<(), Response> {
    if inner.zone(zone).is_none() {
        return Err(not_found("zone not found"));
    }
    if name.ends_with('.') || name.to_lowercase() != name {
        return Err(bad_request(
            "the rrset name must be the full name without the trailing dot",
        ));
    }
    if name != zone && !name.ends_with(&format!(".{zone}")) {
        return Err(bad_request("the rrset name is outside the zone"));
    }
    Ok(())
}

async fn rrset_get(
    State(app): State<App>,
    headers: HeaderMap,
    Path((zone, name, rtype)): Path<(String, String, String)>,
) -> Response {
    if let Err(response) = authorize(&app, &headers) {
        return response;
    }
    let inner = lock(&app.state);
    if let Err(response) = address(&inner, &zone, &name) {
        if app.flavor.gcore_observed && inner.zone(&zone).is_some() {
            return not_found("record is not found");
        }
        return response;
    }
    match inner
        .rrsets
        .iter()
        .find(|r| r.zone == zone && r.name == name && r.rtype == rtype)
    {
        Some(rrset) => axum::Json(rrset_json(rrset, app.flavor)).into_response(),
        None => not_found("rrset not found"),
    }
}

/// The rrset is the provider's: SOA, and NS at the apex.
fn protected(zone: &str, name: &str, rtype: &str) -> bool {
    rtype == "SOA" || (rtype == "NS" && name == zone)
}

/// A replacement of the rrset is refused: a protected rrset, but the apex NS rrset at Gcore,
/// whose `PUT` was observed taken with any set on 2026-12-09 (module documentation).
fn replacement_refused(flavor: &Flavor, zone: &str, name: &str, rtype: &str) -> bool {
    protected(zone, name, rtype) && !(flavor.gcore_observed && rtype == "NS" && name == zone)
}

/// One record of a write body: its content, `enabled` and `meta`.
type BodyRecord = (Vec<Value>, bool, Option<Map<String, Value>>);

/// A write body, checked: `ttl`, the records and the rrset's `meta` and selection.
struct Body {
    ttl: u32,
    records: Vec<BodyRecord>,
    meta: Map<String, Value>,
    selection: Vec<Value>,
}

/// The TTL of a write body's `ttl` member, or the error text of its refusal.
fn ttl_of(flavor: &Flavor, value: Option<&Value>, min_ttl: u32) -> Result<u32, &'static str> {
    let ttl = match value {
        None => return Ok(flavor.default_ttl),
        Some(value) => value
            .as_u64()
            .and_then(|ttl| u32::try_from(ttl).ok())
            .ok_or("ttl must be an unsigned 32-bit integer")?,
    };
    if ttl == 0 && flavor.zero_ttl_is_default {
        return Ok(flavor.default_ttl);
    }
    if ttl > flavor.max_ttl {
        return Err(
            "TTL value must be a number, with a minimum value of 1, and a maximum value of \
             2147483647",
        );
    }
    if ttl < min_ttl {
        return Err("ttl is below the minimum of the plan");
    }
    Ok(ttl)
}

/// Parses and checks a create or replacement body. `held` are the contents the rrset holds now
/// (none for a create): a record with one of them is the provider's own data written back and is
/// not checked against the content rules.
fn body(
    app: &App,
    min_ttl: u32,
    rtype: &str,
    bytes: &[u8],
    held: &[Vec<Value>],
) -> Result<Body, Response> {
    let Ok(Value::Object(request)) = serde_json::from_slice::<Value>(bytes) else {
        return Err(bad_request("malformed request body"));
    };
    let ignored: &[&str] = if app.flavor.gcore_observed {
        &["id", "filter_set_id"]
    } else {
        &[]
    };
    let allowed = ["ttl", "resource_records", "meta", app.flavor.selection];
    let request: Map<String, Value> = request
        .into_iter()
        .filter(|(k, _)| !ignored.contains(&k.as_str()))
        .collect();
    if request.keys().any(|k| !allowed.contains(&k.as_str())) {
        return Err(bad_request("unexpected field in the rrset"));
    }
    let ttl = ttl_of(app.flavor, request.get("ttl"), min_ttl).map_err(bad_request)?;
    let Some(Value::Array(items)) = request.get("resource_records") else {
        return Err(bad_request("resource_records is required"));
    };
    if items.is_empty() {
        return Err(bad_request("resource_records must not be empty"));
    }
    let mut records = Vec::new();
    for item in items {
        let Value::Object(item) = item else {
            return Err(bad_request("a resource record must be an object"));
        };
        if item.keys().any(|k| {
            !matches!(k.as_str(), "content" | "enabled" | "meta") && !ignored.contains(&k.as_str())
        }) {
            return Err(bad_request("unexpected field in a resource record"));
        }
        let Some(Value::Array(content)) = item.get("content") else {
            return Err(bad_request("content is required and must be an array"));
        };
        if !held.contains(content) && !content_valid(rtype, content) {
            return Err(bad_request("content does not match the record type"));
        }
        if app.flavor.gcore_observed
            && rtype == "TXT"
            && matches!(content.as_slice(), [Value::String(text)] if text.chars().count() > 4000)
        {
            return Err(bad_request(
                "TXT-record value must not contain more than 4,000 characters",
            ));
        }
        let content = match content.as_slice() {
            [priority, Value::String(target), rest @ ..]
                if app.flavor.gcore_observed
                    && rtype == "SVCB"
                    && target != "."
                    && !target.ends_with('.') =>
            {
                let mut stored = vec![priority.clone(), Value::String(format!("{target}."))];
                stored.extend(rest.iter().cloned());
                stored
            }
            _ => content.clone(),
        };
        let content = &content;
        let content = match content.as_slice() {
            [Value::String(text)]
                if app.flavor.txt_escapes && rtype == "TXT" && !held.contains(content) =>
            {
                vec![Value::String(unquoted(text))]
            }
            _ => content.clone(),
        };
        let enabled = match item.get("enabled") {
            None => true,
            Some(Value::Bool(flag)) => *flag,
            Some(_) => return Err(bad_request("enabled must be a boolean")),
        };
        let meta = match item.get("meta") {
            None | Some(Value::Null) => None,
            Some(Value::Object(meta)) => Some(meta.clone()),
            Some(_) => return Err(bad_request("meta must be an object")),
        };
        records.push((content, enabled, meta));
    }
    let meta = match request.get("meta") {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(meta)) => meta.clone(),
        Some(_) => return Err(bad_request("meta must be an object")),
    };
    let selection = match request.get(app.flavor.selection) {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(list)) => list.clone(),
        Some(_) => return Err(bad_request("the selection must be an array")),
    };
    Ok(Body {
        ttl,
        records,
        meta,
        selection,
    })
}

async fn rrset_create(
    State(app): State<App>,
    headers: HeaderMap,
    Path((zone, name, rtype)): Path<(String, String, String)>,
    bytes: Bytes,
) -> Response {
    if let Err(response) = authorize(&app, &headers) {
        return response;
    }
    let mut inner = lock(&app.state);
    if let Err(response) = address(&inner, &zone, &name) {
        return response;
    }
    if !app.flavor.types.contains(&rtype.as_str()) {
        return bad_request("unsupported record type");
    }
    if protected(&zone, &name, &rtype) {
        return bad_request("this record set cannot be created");
    }
    let body = match body(&app, inner.min_ttl, &rtype, &bytes, &[]) {
        Ok(body) => body,
        Err(response) => return response,
    };
    if inner.rrset_mut(&zone, &name, &rtype).is_some() {
        return error(app.flavor.create_exists, "rrset is already exists");
    }
    let before = inner.published();
    let records = body
        .records
        .into_iter()
        .map(|(content, enabled, meta)| Record {
            id: inner.new_id(),
            content,
            enabled,
            meta,
        })
        .collect();
    let rrset = Rrset {
        id: inner.new_id(),
        zone,
        name,
        rtype,
        ttl: body.ttl,
        records,
        meta: body.meta,
        selection: body.selection,
        filter_set_id: None,
    };
    let answer = rrset_json(&rrset, app.flavor);
    inner.rrsets.push(rrset);
    inner.report(&before, Origin::Api);
    axum::Json(answer).into_response()
}

async fn rrset_replace(
    State(app): State<App>,
    headers: HeaderMap,
    Path((zone, name, rtype)): Path<(String, String, String)>,
    bytes: Bytes,
) -> Response {
    if let Err(response) = authorize(&app, &headers) {
        return response;
    }
    // At Gcore a `PUT` of a missing rrset creates it (observed on 2026-12-07, the probe
    // `invented`).
    let missing = {
        let inner = lock(&app.state);
        inner.zone(&zone).is_some()
            && !inner
                .rrsets
                .iter()
                .any(|r| r.zone == zone && r.name == name && r.rtype == rtype)
    };
    if missing && app.flavor.gcore_observed {
        return Box::pin(rrset_create(
            State(app),
            headers,
            Path((zone, name, rtype)),
            bytes,
        ))
        .await;
    }
    let mut inner = lock(&app.state);
    if let Err(response) = address(&inner, &zone, &name) {
        return response;
    }
    if replacement_refused(app.flavor, &zone, &name, &rtype) {
        return bad_request("this record set cannot be edited");
    }
    let min_ttl = inner.min_ttl;
    let Some(held) = inner.rrset_mut(&zone, &name, &rtype).map(|r| {
        r.records
            .iter()
            .map(|rec| rec.content.clone())
            .collect::<Vec<_>>()
    }) else {
        return not_found("rrset not found");
    };
    let body = match body(&app, min_ttl, &rtype, &bytes, &held) {
        Ok(body) => body,
        Err(response) => return response,
    };
    let before = inner.published();
    let records: Vec<Record> = body
        .records
        .into_iter()
        .map(|(content, enabled, meta)| Record {
            id: inner.new_id(),
            content,
            enabled,
            meta,
        })
        .collect();
    let answer = {
        let Some(rrset) = inner.rrset_mut(&zone, &name, &rtype) else {
            return not_found("rrset not found");
        };
        rrset.ttl = body.ttl;
        rrset.records = records;
        rrset.meta = body.meta;
        rrset.selection = body.selection;
        rrset_json(rrset, app.flavor)
    };
    inner.report(&before, Origin::Api);
    axum::Json(answer).into_response()
}

async fn rrset_delete(
    State(app): State<App>,
    headers: HeaderMap,
    Path((zone, name, rtype)): Path<(String, String, String)>,
) -> Response {
    if let Err(response) = authorize(&app, &headers) {
        return response;
    }
    let mut inner = lock(&app.state);
    if let Err(response) = address(&inner, &zone, &name) {
        return response;
    }
    if protected(&zone, &name, &rtype) {
        return bad_request("this record set cannot be deleted");
    }
    let before = inner.published();
    let count = inner.rrsets.len();
    inner
        .rrsets
        .retain(|r| !(r.zone == zone && r.name == name && r.rtype == rtype));
    if inner.rrsets.len() == count {
        return not_found("rrset not found");
    }
    inner.report(&before, Origin::Api);
    if app.flavor.delete_status == StatusCode::NO_CONTENT {
        StatusCode::NO_CONTENT.into_response()
    } else {
        (app.flavor.delete_status, axum::Json(json!({}))).into_response()
    }
}

/// A name inside content: non-empty labels, an optional trailing dot, no whitespace.
fn is_name(value: &Value) -> bool {
    let Some(text) = value.as_str() else {
        return false;
    };
    let text = text.strip_suffix('.').unwrap_or(text);
    // A backslash: observed against the live API of Gcore on 2026-12-07 (the probe `caa`),
    // `we\.ird.example.net` and `we\046ird.example.net` as a CNAME target were refused.
    !text.is_empty()
        && !text.chars().any(|c| c.is_whitespace() || c == '\\')
        && text.split('.').all(|label| !label.is_empty())
}

/// A parameter of HTTPS or SVCB content: an array of a key and one or more values, numbers for
/// `port`, strings otherwise. Observed against the live API of Gcore on 2026-12-07 (the probe
/// `types`): `["alpn", "h2"]` taken; `"alpn=h2"` and `["port", "8443"]` refused.
fn is_svc_param(value: &Value) -> bool {
    let Some([Value::String(key), values @ ..]) = value.as_array().map(Vec::as_slice) else {
        return false;
    };
    !key.is_empty()
        && !values.is_empty()
        && values.iter().all(|v| {
            if key == "port" {
                is_number(v, 65_535)
            } else {
                v.as_str().is_some_and(|s| !s.is_empty())
            }
        })
}

fn is_number(value: &Value, max: u64) -> bool {
    value.as_u64().is_some_and(|n| n <= max)
}

/// The content has the form of `rtype` (module documentation).
fn content_valid(rtype: &str, content: &[Value]) -> bool {
    match (rtype, content) {
        ("A", [address]) => address
            .as_str()
            .is_some_and(|a| a.parse::<std::net::Ipv4Addr>().is_ok()),
        ("AAAA", [address]) => address
            .as_str()
            .is_some_and(|a| a.parse::<std::net::Ipv6Addr>().is_ok()),
        ("CNAME" | "NS" | "DNAME" | "PTR", [target]) => is_name(target),
        ("MX", [priority, host]) => is_number(priority, 65_535) && is_name(host),
        ("SRV", [priority, weight, port, target]) => {
            is_number(priority, 65_535)
                && is_number(weight, 65_535)
                && is_number(port, 65_535)
                && is_name(target)
        }
        ("CAA", [flags, Value::String(tag), Value::String(_)]) => {
            is_number(flags, 255) && !tag.is_empty()
        }
        ("TXT", [Value::String(_)]) => true,
        // Observed against the live API of Gcore on 2026-12-07 (the probe `types`): HTTPS and
        // SVCB as a priority, a target and parameter arrays; DS as four elements; either as one
        // string refused.
        ("HTTPS" | "SVCB", [priority, target, params @ ..]) => {
            is_number(priority, 65_535)
                && (target.as_str() == Some(".") || is_name(target))
                && params.iter().all(is_svc_param)
        }
        ("DS", [tag, algorithm, digest_type, Value::String(digest)]) => {
            is_number(tag, 65_535)
                && is_number(algorithm, 255)
                && is_number(digest_type, 255)
                && !digest.is_empty()
                && digest.len() % 2 == 0
                && digest.bytes().all(|b| b.is_ascii_hexdigit())
        }
        (
            "A" | "AAAA" | "CNAME" | "NS" | "DNAME" | "PTR" | "MX" | "SRV" | "CAA" | "TXT"
            | "HTTPS" | "SVCB" | "DS",
            _,
        ) => false,
        _ => !content.is_empty(),
    }
}

/// A TXT or CAA string as a quoted character-string of zone-file text.
fn quoted(text: &[u8]) -> String {
    let mut out = String::from("\"");
    for &byte in text {
        match byte {
            b'"' | b'\\' => {
                out.push('\\');
                out.push(char::from(byte));
            }
            0x20..=0x7e => out.push(char::from(byte)),
            _ => out.push_str(&format!("\\{byte:03}")),
        }
    }
    out.push('"');
    out
}

/// A name of content, fully qualified with the trailing dot.
fn fqdn(value: &Value) -> Option<String> {
    let text = value.as_str()?;
    Some(if text.ends_with('.') {
        text.to_owned()
    } else {
        format!("{text}.")
    })
}

/// A TXT string as Gcore stores it: a content that begins and ends with a double quote loses that
/// pair (a lone `"` becomes the empty string). Observed against the live API of Gcore on
/// 2026-12-07 for a create (`"quoted words"` listed as `quoted words`, `"part one" "part two"` as
/// `part one" "part two`); the mock does the same to new content on a replacement, which was not
/// observed, and keeps content the rrset holds as it is.
fn unquoted(text: &str) -> String {
    if text == "\"" {
        return String::new();
    }
    text.strip_prefix('"')
        .and_then(|inner| inner.strip_suffix('"'))
        .unwrap_or(text)
        .to_owned()
}

/// The octets Gcore serves for a stored TXT string. Observed against the live API of Gcore on
/// 2026-12-07: `\DDD` is that octet (`\065BC` served as `ABC`, `tab\009end` with a tab),
/// `\` before any other character is that character (`a\b` served as `ab`, `a\\b` as `a\b`,
/// `x\;y` as `x;y`, `a\é` as `a` and the octets of `é`), `\` before one or two digits not
/// followed by a third is those digits (`a\12` served as `a12`), a `\` at the end is nothing (`a\`
/// served as `a`), and everything else is served as it is, raw UTF-8 and a raw tab as their
/// octets (the probes `txt` and `txt2`). Invented, as nothing was observed: `\` followed by three
/// digits above 255 stands for the first digit.
fn served(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&byte) = bytes.get(i) {
        i += 1;
        if byte != b'\\' {
            out.push(byte);
            continue;
        }
        // A `\` at the end is nothing (observed on 2026-12-07, `a\` served as `a`).
        let Some(&next) = bytes.get(i) else {
            break;
        };
        let octet = bytes
            .get(i..i + 3)
            .filter(|digits| digits.iter().all(u8::is_ascii_digit))
            .and_then(|digits| std::str::from_utf8(digits).ok())
            .and_then(|digits| digits.parse::<u8>().ok());
        match octet {
            Some(octet) => {
                out.push(octet);
                i += 3;
            }
            None => {
                out.push(next);
                i += 1;
            }
        }
    }
    out
}

/// A record's content as zone-file text (RFC 1035 section 5.1), names fully qualified; `None`
/// for content the mock cannot render. `txt_escapes`: a TXT string is served as Gcore serves it
/// ([`served`]) rather than as its bytes.
fn zone_file_text(rtype: &str, content: &[Value], txt_escapes: bool) -> Option<String> {
    let number = |value: &Value| value.as_u64().map(|n| n.to_string());
    match (rtype, content) {
        ("TXT", [Value::String(text)]) => {
            let octets = if txt_escapes {
                served(text)
            } else {
                text.as_bytes().to_vec()
            };
            let chunks: Vec<String> = octets.chunks(255).map(quoted).collect();
            Some(if chunks.is_empty() {
                "\"\"".to_owned()
            } else {
                chunks.join(" ")
            })
        }
        // At Gcore the CAA value is served by the TXT rules (observed on 2026-12-07, the probe
        // `caa`: `ca\\example.net` served as `caexample.net`).
        ("CAA", [flags, Value::String(tag), Value::String(value)]) => {
            let octets = if txt_escapes {
                served(value)
            } else {
                value.as_bytes().to_vec()
            };
            Some(format!("{} {tag} {}", number(flags)?, quoted(&octets)))
        }
        ("CNAME" | "NS" | "DNAME" | "PTR", [target]) => fqdn(target),
        ("MX", [priority, host]) => Some(format!("{} {}", number(priority)?, fqdn(host)?)),
        ("SRV", [priority, weight, port, target]) => Some(format!(
            "{} {} {} {}",
            number(priority)?,
            number(weight)?,
            number(port)?,
            fqdn(target)?
        )),
        ("A" | "AAAA", [Value::String(address)]) => Some(address.clone()),
        ("HTTPS" | "SVCB", [priority, Value::String(target), params @ ..]) => {
            let target = if target == "." {
                ".".to_owned()
            } else {
                fqdn(&Value::String(target.clone()))?
            };
            let mut text = format!("{} {target}", number(priority)?);
            for param in params {
                let items = param.as_array()?;
                let (key, values) = items.split_first()?;
                let values: Vec<String> = values
                    .iter()
                    .map(|v| v.as_str().map(str::to_owned).or_else(|| number(v)))
                    .collect::<Option<_>>()?;
                text.push_str(&format!(" {}={}", key.as_str()?, values.join(",")));
            }
            Some(text)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::{content_valid, served, unquoted, zone_file_text};

    fn items(value: Value) -> Vec<Value> {
        match value {
            Value::Array(items) => items,
            other => panic!("not an array: {other}"),
        }
    }

    #[test]
    fn content_is_checked_per_type() {
        for (rtype, content) in [
            ("A", json!(["192.0.2.1"])),
            ("AAAA", json!(["2001:db8::1"])),
            ("CNAME", json!(["target.example.org"])),
            ("CNAME", json!(["target.example.org."])),
            ("MX", json!([10, "mail.example.org"])),
            ("SRV", json!([10, 20, 5060, "sip.example.org"])),
            ("CAA", json!([0, "issue", "ca.example.net"])),
            ("TXT", json!(["anything at all"])),
            ("HTTPS", json!([1, ".", ["alpn", "h2"]])),
            ("SVCB", json!([0, "svc.example.net"])),
            ("HTTPS", json!([1, ".", ["port", 8443]])),
            ("DS", json!([12345, 13, 2, "00ff"])),
            ("PTR", json!(["host.example.org"])),
        ] {
            assert!(
                content_valid(rtype, &items(content.clone())),
                "{rtype} {content}"
            );
        }
        for (rtype, content) in [
            ("A", json!(["192.0.2"])),
            ("A", json!(["192.0.2.1", "192.0.2.2"])),
            ("MX", json!(["mail.example.org"])),
            ("MX", json!(["10", "mail.example.org"])),
            ("SRV", json!([10, 20, "sip.example.org"])),
            ("CAA", json!([256, "issue", "ca"])),
            ("TXT", json!(["a", "b"])),
            ("CNAME", json!(["a..b"])),
            ("HTTPS", json!([])),
            ("HTTPS", json!(["1 . alpn=h2"])),
            ("HTTPS", json!([1, ".", "alpn=h2"])),
            ("HTTPS", json!([1, ".", ["port", "8443"]])),
            ("DS", json!(["12345 13 2 00ff"])),
            ("CNAME", json!(["we\\.ird.example.net"])),
        ] {
            assert!(
                !content_valid(rtype, &items(content.clone())),
                "{rtype} {content}"
            );
        }
    }

    #[test]
    fn zone_file_text_is_fully_qualified() {
        for (rtype, content, text) in [
            (
                "MX",
                json!([10, "mail.example.org"]),
                "10 mail.example.org.",
            ),
            ("TXT", json!(["say \"hi\""]), "\"say \\\"hi\\\"\""),
            (
                "CAA",
                json!([0, "issue", "ca.example.net"]),
                "0 issue \"ca.example.net\"",
            ),
            ("A", json!(["192.0.2.1"]), "192.0.2.1"),
        ] {
            for escapes in [false, true] {
                assert_eq!(
                    zone_file_text(rtype, &items(content.clone()), escapes).as_deref(),
                    Some(text),
                    "{rtype}"
                );
            }
        }
        assert_eq!(zone_file_text("MX", &items(json!(["x"])), false), None);
    }

    /// The TTL rules: Gcore's as observed on 2026-12-07 (no `ttl` and 0 are 600, above
    /// 2147483647 refused, below the plan's minimum refused), EdgeCenter's as its spec says.
    #[cfg(all(feature = "gcore", feature = "edgecenter"))]
    #[test]
    fn ttl_rules_per_provider() {
        use super::ttl_of;
        let gcore = &crate::gcore::FLAVOR;
        let edgecenter = &crate::edgecenter::FLAVOR;
        assert_eq!(ttl_of(gcore, None, 120), Ok(600));
        assert_eq!(ttl_of(gcore, Some(&json!(0)), 120), Ok(600));
        assert!(ttl_of(gcore, Some(&json!(119)), 120).is_err());
        assert_eq!(ttl_of(gcore, Some(&json!(120)), 120), Ok(120));
        assert_eq!(
            ttl_of(gcore, Some(&json!(2_147_483_647_u32)), 120),
            Ok(2_147_483_647)
        );
        assert!(ttl_of(gcore, Some(&json!(2_147_483_648_u32)), 120).is_err());
        assert!(ttl_of(gcore, Some(&json!(4_294_967_296_u64)), 120).is_err());
        assert_eq!(ttl_of(edgecenter, None, 1), Ok(300));
        assert!(ttl_of(edgecenter, Some(&json!(0)), 1).is_err());
        assert_eq!(
            ttl_of(edgecenter, Some(&json!(4_294_967_295_u32)), 1),
            Ok(4_294_967_295)
        );
    }

    /// A zone's `PUT` at Gcore, as observed on 2026-12-09: a member left out is reset, a
    /// `refresh` of 0 becomes the default, the serial is the Unix time whatever is named, and
    /// `nx_ttl` out of range, a changed `contact` or `primary_server` and a `contact` with the
    /// final dot are refused without a change.
    #[cfg(feature = "gcore")]
    #[test]
    fn gcore_zone_put_is_answered_as_observed() {
        use super::{GCORE_CONTACT, ZoneUpdate, contact_of_rname, gcore_zone_update, new_soa};
        let flavor = &crate::gcore::FLAVOR;
        let fresh = new_soa(flavor, "example.org");
        assert_eq!(
            (
                fresh.refresh,
                fresh.retry,
                fresh.expire,
                fresh.minimum,
                fresh.ttl
            ),
            (5400, 3600, 1_209_600, 300, 300)
        );
        assert_eq!(contact_of_rname(&fresh.rname), GCORE_CONTACT);
        let update = |f: &dyn Fn(&mut ZoneUpdate)| {
            let mut update = ZoneUpdate {
                enabled: None,
                primary_server: Some(flavor.primary_server.trim_end_matches('.').to_owned()),
                contact: Some(GCORE_CONTACT.to_owned()),
                serial: None,
                refresh: Some(9000),
                retry: Some(4200),
                expiry: Some(1_296_000),
                nx_ttl: Some(600),
            };
            f(&mut update);
            update
        };
        let mut soa = fresh.clone();
        soa.serial = 1;
        gcore_zone_update(&mut soa, flavor, &update(&|_| {})).unwrap();
        assert_eq!(
            (soa.refresh, soa.retry, soa.expire, soa.minimum, soa.ttl),
            (9000, 4200, 1_296_000, 600, 600)
        );
        assert!(soa.serial > 1_700_000_000, "{}", soa.serial);
        // A named serial is replaced by the Unix time.
        gcore_zone_update(&mut soa, flavor, &update(&|u| u.serial = Some(7))).unwrap();
        assert_ne!(soa.serial, 7);
        // Left out: reset; `refresh` 0: the default.
        gcore_zone_update(
            &mut soa,
            flavor,
            &update(&|u| {
                u.retry = None;
                u.expiry = None;
                u.nx_ttl = None;
                u.refresh = Some(0);
            }),
        )
        .unwrap();
        assert_eq!(
            (soa.refresh, soa.retry, soa.expire, soa.minimum),
            (5400, 3600, 1_209_600, 300)
        );
        let before = soa.clone();
        for refused in [
            update(&|u| u.nx_ttl = Some(0)),
            update(&|u| u.nx_ttl = Some(3601)),
            update(&|u| u.contact = Some("zw-admin@example.net".into())),
            update(&|u| u.contact = Some("zw-admin.example.net".into())),
            update(&|u| u.contact = Some("zw-admin.example.net.".into())),
            update(&|u| u.primary_server = Some("ns1.example.net".into())),
        ] {
            assert!(gcore_zone_update(&mut soa, flavor, &refused).is_err());
            assert_eq!(soa, before);
        }
        // `nx_ttl` 1 and 3600 are taken.
        for n in [1, 3600] {
            gcore_zone_update(&mut soa, flavor, &update(&|u| u.nx_ttl = Some(n))).unwrap();
            assert_eq!((soa.minimum, soa.ttl), (n, n));
        }
    }

    /// The forms observed at Gcore on 2026-12-07.
    #[test]
    fn gcore_txt_strings_are_stored_and_served_as_observed() {
        assert_eq!(unquoted("\"quoted words\""), "quoted words");
        assert_eq!(
            unquoted("\"part one\" \"part two\""),
            "part one\" \"part two"
        );
        assert_eq!(unquoted("\""), "");
        assert_eq!(unquoted("\\\"quoted words\\\""), "\\\"quoted words\\\"");
        assert_eq!(unquoted("a\"b"), "a\"b");
        for (stored, octets) in [
            ("a\\b", &b"ab"[..]),
            ("a\\\\b", b"a\\b"),
            ("a\\\"b", b"a\"b"),
            ("x\\;y", b"x;y"),
            ("\\065BC", b"ABC"),
            ("caf\\195\\169", "caf\u{e9}".as_bytes()),
            ("caf\u{e9}", "caf\u{e9}".as_bytes()),
            ("tab\\009end", b"tab\tend"),
            // The probe `txt2`.
            ("a\\", b"a"),
            ("a\\12", b"a12"),
            ("a\\1234", b"a{4"),
            ("a\\000b", b"a\0b"),
            ("a\"b", b"a\"b"),
        ] {
            assert_eq!(served(stored), octets, "{stored:?}");
        }
        let long = "x".repeat(300);
        assert_eq!(
            zone_file_text("TXT", &items(json!([long])), true),
            Some(format!("\"{}\" \"{}\"", "x".repeat(255), "x".repeat(45)))
        );
        assert_eq!(
            zone_file_text("TXT", &items(json!(["a\\b"])), false).as_deref(),
            Some("\"a\\\\b\"")
        );
    }
}
