//! Mock of the Selectel DNS v2 API and of the Keystone identity service in front of it.
//!
//! Shapes follow the provider's documentation, the same sources the client cites:
//!
//! - DNS v2: <https://docs.selectel.ru/api/docs/cloud-services/dns_api/dns_api_actual/> and the
//!   OpenAPI document behind it, <https://docs.selectel.ru/api/dns-actual.json>: zones and
//!   rrsets in `{count, next_offset, result}` pages with `limit` (minimum 1, default 1000) and
//!   `offset`; create answers `200` with the new rrset; `PATCH` (`ttl` and `records` required,
//!   `comment` at most 255 characters, `X-Managed-By` header) and `DELETE` (`X-Managed-By`
//!   header, no request body) answer `204`; a
//!   missing zone or rrset is `404`; validation errors are `422`; error bodies are
//!   `{"error", "description"}`; `ttl` 60 to 604800; `records` 1 to 100; the types of
//!   `AllowedRecordTypes`.
//! - Keystone: <https://docs.selectel.ru/en/api/authorization/> and the OpenStack Identity v3
//!   API: `POST /identity/v3/auth/tokens` answers `201` with the token in `X-Subject-Token`
//!   and `token.expires_at` and `token.project` in the body; wrong credentials answer `401`.
//!
//! # Observed answers
//!
//! Observed against the live API of Selectel on 2026-12-06 (two probes of plain requests:
//! creates, updates, deletes and listings of rrsets under a label of the probe's own, with the
//! listing read afterwards). The mock gives these answers, status and body, by default:
//!
//! - Errors are `{"error": <code>, "description": <text>}`; a value outside the range of its
//!   field is `400` with `"location"` as well.
//! - TXT content that does not start with a quote is refused with `422` `bad_request`: one bare
//!   word with `Not in expected format (parsed as '"<word>"')`, text with a space or outside
//!   ASCII with `Data field in DNS should start with quote (") at position 0 of '<content>'`.
//!   Quoted content is stored and listed back byte for byte: `""`, one string, several strings
//!   separated by a space, the escapes `\"`, `\\` and `\DDD`, raw UTF-8, and one string longer
//!   than 255 octets (300 were sent). Strings with nothing between them (`"a""b"`) are refused
//!   with `Not in expected format (parsed as '"a" "b"')`.
//! - Two records with equal content in one `records` list are refused with `422` `bad_request`,
//!   `Duplicate record in RRset <name> IN <type> with content "<content>"`, by a create and by
//!   an update (seen for TXT and A), and nothing is written. The contents are compared as text:
//!   `"ab"` next to `"a" "b"` is accepted.
//! - A name without the trailing dot inside a CNAME, MX, NS, SRV or DNAME value is refused with
//!   `422` `bad_request`, `Not in expected format (parsed as '<the same with the dot>')`.
//! - DNAME and ALIAS take an absolute name, SSHFP its three fields, CAA a quoted value that may
//!   hold `;` and `\"`.
//! - SVCB and HTTPS take `<priority> <target>` and parameters in the API's own spelling:
//!   ascending key order, `mandatory`, `alpn`, `port`, `ipv4hint` and `ipv6hint` with unquoted
//!   values (lists separated by commas). Content that reads but is spelled otherwise is refused
//!   with `422` `bad_request`, `Not in expected format (parsed as '<the API's spelling>')`: a
//!   quoted `alpn` value, parameters out of key order, and unquoted `ech` and `keyNNNNN`
//!   values, for which the API states the quoted spelling.
//! - An A value that is not an address is refused with `422` `bad_request`, `while parsing IP
//!   address, expected digits at position 0 in '<content>'`.
//! - A type outside the API's list (TLSA was sent) is refused with `400` `bad_request`, `Input
//!   should be 'A', 'AAAA', 'ALIAS', 'CAA', 'CNAME', 'DNAME', 'HTTPS', 'MX', 'NS', 'SOA', 'SRV',
//!   'SVCB', 'SSHFP' or 'TXT'`, and `"location": "body.type"`.
//! - A `ttl` above 604800 is `400`, `Input should be less than or equal to 604800`, one below 5
//!   is `400`, `Input should be greater than or equal to 5`, and a create without `ttl` is
//!   `400`, `Field required`, each with `"location": "body.ttl"`; 59, 60 and 604800 are
//!   accepted by a create and by an update, and so are 5, 6, 30 and 58 (2026-12-08). An empty
//!   `records`
//!   list is `400`, `List should have at least 1 item after validation, not 0`, `"location":
//!   "body.records"`. An update with a `disabled` record answers `204`.
//! - An owner name sent with upper-case letters is stored and listed in lower case.
//! - A create of a name and type that exists answers `409` `this_rrset_is_already_exists`,
//!   `this rrset is already exists`.
//! - An update or delete of an rrset ID that does not exist answers `404` `rrset_not_found`,
//!   `rrset not found`; a listing of a zone ID that does not exist answers `404`
//!   `zone_not_found`, `zone not found`.
//! - A request with an invalid `X-Auth-Token` answers `401` with the HTML page of the front
//!   server ([`UNAUTHORIZED_PAGE`]).
//! - Listings: `limit` 0 and `limit` 1001 are `400` (`Input should be greater than or equal to
//!   1`, `Input should be less than or equal to 1000`, `"location": "query.limit"`); every page
//!   states the `count` of all items; `next_offset` is `0` on the last page; an offset past the
//!   end is `200` with an empty `result` and `next_offset` `0`. A request with the `name` of an
//!   rrset and its type in `rrset_types` returned that rrset, with another type nothing, and
//!   with a name no rrset has nothing.
//! - Observed on 2026-12-08 (a probe of plain requests): the zone `filter` and the rrset `name`
//!   filter match substrings (a prefix, a suffix, a name without the dot); `alpn=h3-29`,
//!   `keyNNNNN` values with `-` and a space, and `mandatory=key65000` are accepted; parameters
//!   in alias mode are refused with the text after the target (`' port=443'`); an unknown key
//!   with `SvcParam '<key>' is not recognized or in keyNNNN format`; a key twice with "parsed
//!   as" its first value; the trailing dot missing in an ALIAS, SVCB or HTTPS target with
//!   "parsed as"; equal CAA contents with the duplicate text; `"a"  "b"` with "parsed as";
//!   `"abc` with `Data field in DNS should end on a quote (") in '<content>'`, `"a"x"b"` with
//!   `... should start with quote (") at position 3 ...`; `"\256"` is accepted (served as the
//!   octet 0); an invalid AAAA with `Invalid IPv6 address`; SSHFP with a non-hex character with
//!   `Unknown hexadecimal character '<its code>'`; an unquoted or unterminated CAA value with
//!   the TXT texts; an owner name with an escaped label with `400` `contains_space`, `Spaces are
//!   not allowed in DNS names`, `"location": "name"`, while a CNAME target `a\.b.example.net.`
//!   is accepted. A request without the token header and one with a revoked token answer `401`
//!   with the same page as an invalid token; a `GET` of an unknown rrset ID or zone ID `404`. An
//!   update without `comment` keeps the comment; an `X-Managed-By` UUID on an update does not set
//!   `managed_by`; a `DELETE` with an `X-Managed-By` that is not a UUID is `400` with
//!   `"location": "header.X-Managed-By"`, one with a body `{}` deletes. Of an rrset with an
//!   enabled and a disabled record, the answer to the create, a listing filtered by `name` and a
//!   `GET` by ID state only the enabled one; the listing without filters states both.
//! - Observed on 2026-12-09 (a probe of plain requests, the four name servers of the zone asked
//!   after each create): the TXT contents `"a" "" "b"`, `"" "x"`, one string of 255 octets,
//!   `"<255>" "<255>" "x"` and `"a " "b"` are each created (`200`), read by ID and listed byte
//!   for byte as sent, and served string for string, which is the mock's stored and published
//!   form of quoted content.
//! - Pages are not stable: with a zone of 12 rrsets listed in pages of 2, the last rrset of the
//!   first page came again as the first of the second, and another rrset of the same name came
//!   on no page, while every page stated `count` 12. The mock lists in a stable order by
//!   default, which was not observed to hold at page boundaries;
//!   [`Control::repeat_at_page_boundaries`] reproduces the repeat and the gap.
//!
//! # Invented answers
//!
//! Answers this mock invents because neither the documentation nor an observation gives them,
//! each chosen so that a client cannot rely on a lenient reading. A test that depends on one of
//! them proves only how the client handles that answer, not that the provider gives it:
//!
//! - a zone of another project is either hidden from `GET /zones` or listed
//!   ([`Seed::list_foreign_zones`]); requests into it answer `403` on every path (documented
//!   for `PATCH` and `DELETE` only);
//! - the refusals of the observed kinds are extended to what was not sent: the duplicate check
//!   to types other than A, TXT and CAA; the "parsed as" refusal to more than two spaces
//!   between TXT strings; the `404` to paths with an ID other than those asked; the listing
//!   rules to the zone listing;
//! - content no observation covers is refused with `422` `bad_request` and a text of the mock's
//!   own: an `alpn` identifier with a character other than a letter, a digit, `/`, `.` and `-`;
//!   a `keyNNNNN` value of anything else than letters, digits, `-` and spaces; a known HTTPS or
//!   SVCB key with a value outside its form; SSHFP and CAA content outside the documented form
//!   (below) other than the observed refusals; A content that is not an address gets the
//!   observed text whatever it is;
//! - a record in an update whose content the rrset already holds is not checked against the
//!   content rules: the provider's own data written back unchanged are accepted as they are
//!   (the duplicate check still applies);
//! - a create of an SOA rrset, and an update or delete of the SOA rrset or of the NS rrset at the
//!   apex, is refused with `422` (the documentation says these "cannot be edited or deleted",
//!   not with which status);
//! - a `ttl` that is not a whole number, a `records` list of more than 100 items, a name outside the zone, a comment that
//!   is too long and a malformed body are refused with `422` or `400` and a text of the mock's
//!   own;
//! - a delete removes an rrset whether or not it is managed, with or without an `X-Managed-By`
//!   header, and whatever UUID the header names: a managed rrset cannot be made through the API
//!   (an `X-Managed-By` on an update did not set `managed_by`, 2026-12-08), so how the API
//!   treats one is not known; [`Control::set_managed_by`] makes one for the client's tests;
//! - an `X-Managed-By` header that is not a UUID on a `PATCH` is refused as on a `DELETE`
//!   (observed for `DELETE` only).
//!
//! Content per type where no observation was made, as the provider's Terraform documentation for
//! `selectel_domains_rrset_v2` describes it (`docs/resources/domains_rrset_v2.md` in
//! `github.com/selectel/terraform-provider-selectel`): AAAA an IPv6 address; SSHFP
//! `<algorithm> <fingerprint_type> <fingerprint>` with algorithm 1 to 4, type 1 or 2 and a hex
//! fingerprint; CAA `<flag> <tag> <value>` with flag 0 to 128, tag one of `issue`, `issuewild`,
//! `iodef`, `auth`, `path`, `policy`, and the value wrapped in quotes. The mock accepts nothing
//! looser; a name's labels are checked only for being non-empty.
//!
//! A test holds a [`SelectelV2Mock`]. It dereferences to the [`MockServer`], so the request log
//! and the fault queue of the shared harness work as usual:
//!
//! ```text
//! let mock = SelectelV2Mock::start(Seed::standard()).await;
//! mock.faults().push(Fault::on("POST", "/domains/v2/zones/*/rrset").status(500));
//! // ... drive the client against mock.base_url() and mock.auth_url() ...
//! assert_eq!(mock.control().txt_values("_acme-challenge.example.org"), ["v1"]);
//! // Requests the API received, and tokens the identity service issued:
//! assert_eq!(mock.log().count(Some("POST"), "/domains/v2/zones/*/rrset"), 2);
//! assert_eq!(mock.control().tokens_issued(), 1);
//! ```
//!
//! The mock is a [`ChangeSource`]: it reports every change of its published records (records
//! that are not disabled, in every zone of every project) through [`SelectelV2Mock::changes`],
//! and a `link::link` serves them over DNS. The `disabled` flag of a zone does not
//! change what is published. A TXT string longer than 255 octets is published as its cuts of 255
//! octets: observed against the live API of Selectel on 2026-12-06, one quoted string of 300
//! octets was listed as one string and served as strings of 255 and 45 octets.
//! [`Control::reset`] returns the mock to its seed.

// Handlers return finished HTTP answers as their error values and hand them straight to axum;
// boxing them would only add noise.
#![allow(clippy::result_large_err)]

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::ops::Deref;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::changes::{ChangeSource, Changes, Origin, Published};
use crate::{Faults, MockServer, RequestLog};

/// Path of the DNS API below the server's base URL.
pub const API_PATH: &str = "/domains/v2";

/// Path of the identity service below the server's base URL.
pub const IDENTITY_PATH: &str = "/identity/v3";

/// Record types the DNS API accepts (the OpenAPI, `AllowedRecordTypes`).
const TYPES: [&str; 14] = [
    "A", "AAAA", "ALIAS", "CAA", "CNAME", "DNAME", "HTTPS", "MX", "NS", "SOA", "SRV", "SVCB",
    "SSHFP", "TXT",
];

/// Default page size and largest rrset the API accepts.
const DEFAULT_LIMIT: usize = 1000;
const MAX_RECORDS: usize = 100;

/// Longest comment of an rrset.
const MAX_COMMENT: usize = 255;

/// The state the mock starts from.
#[derive(Clone, Debug)]
pub struct Seed {
    /// Service users that can obtain a token.
    pub users: Vec<User>,
    /// Zones, in listing order.
    pub zones: Vec<SeedZone>,
    /// List zones of other projects in `GET /zones` (requests into them answer `403`). The live
    /// API's behavior is not established, so the client is tested against both.
    pub list_foreign_zones: bool,
    /// Lifetime of an issued token, as stated in `token.expires_at`.
    pub token_ttl_s: u64,
}

/// A service user.
#[derive(Clone, Debug)]
pub struct User {
    /// The account number, which is also the user's Keystone domain.
    pub account_id: String,
    /// The user's name.
    pub username: String,
    /// The user's password.
    pub password: String,
    /// The project a token is scoped to.
    pub project_id: String,
    /// The project's name, for scope by name.
    pub project_name: String,
}

/// A zone of the seed.
#[derive(Clone, Debug)]
pub struct SeedZone {
    /// The zone name, with or without the trailing dot.
    pub name: String,
    /// The project that owns it.
    pub project_id: String,
}

impl Seed {
    /// Account `123456`, user `zw-test-user` with password `test-only-password` in project
    /// `project-a` (named `dns-project`), and the zone `example.org.` in that project. Tokens
    /// state a lifetime of 24 hours, as the provider's do.
    pub fn standard() -> Self {
        Self {
            users: vec![User {
                account_id: "123456".into(),
                username: "zw-test-user".into(),
                password: "test-only-password".into(),
                project_id: "project-a".into(),
                project_name: "dns-project".into(),
            }],
            zones: vec![SeedZone {
                name: "example.org.".into(),
                project_id: "project-a".into(),
            }],
            list_foreign_zones: false,
            token_ttl_s: 24 * 60 * 60,
        }
    }
}

/// One record of an rrset, as the API carries it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// The record's value in the API's text form; TXT content is quoted.
    pub content: String,
    /// A disabled record is kept but not published.
    #[serde(default)]
    pub disabled: bool,
}

/// An rrset as the API returns it.
#[derive(Clone, Debug, Serialize)]
pub struct Rrset {
    /// The rrset's identifier.
    pub id: String,
    /// The zone's identifier.
    pub zone_id: String,
    /// The owner name, absolute, with the trailing dot.
    pub name: String,
    /// The record type.
    #[serde(rename = "type")]
    pub rtype: String,
    /// TTL in seconds.
    pub ttl: u32,
    /// Free text; `null` when unset.
    pub comment: Option<String>,
    /// Free text; `null` when unset.
    pub managed_by: Option<String>,
    /// The records.
    pub records: Vec<Record>,
}

/// A zone as the mock holds it.
#[derive(Clone, Debug)]
pub struct Zone {
    /// The zone's identifier.
    pub id: String,
    /// The zone name, lowercase, with the trailing dot.
    pub name: String,
    /// The project that owns it.
    pub project_id: String,
    /// A disabled zone is listed with `"disabled": true`.
    pub disabled: bool,
}

#[derive(Debug)]
struct IssuedToken {
    project_id: String,
    revoked: bool,
}

#[derive(Debug)]
struct Inner {
    /// The seed the mock was started with, for [`Control::reset`].
    original: Seed,
    /// The seed in force; [`Control::set_token_ttl`] changes it.
    seed: Seed,
    zones: Vec<Zone>,
    rrsets: Vec<Rrset>,
    tokens: HashMap<String, IssuedToken>,
    issued: Vec<String>,
    next_id: u64,
    /// Page requests left that repeat an item ([`Control::repeat_at_page_boundaries`]).
    unstable_pages: u32,
    changes: Changes,
}

impl Inner {
    /// The state of a mock started with `seed`.
    fn new(seed: Seed, changes: Changes) -> Inner {
        let mut inner = Inner {
            original: seed.clone(),
            seed: seed.clone(),
            zones: Vec::new(),
            rrsets: Vec::new(),
            tokens: HashMap::new(),
            issued: Vec::new(),
            next_id: 0,
            unstable_pages: 0,
            changes,
        };
        for zone in &seed.zones {
            let id = inner.new_id();
            inner.zones.push(Zone {
                id,
                name: fqdn(&zone.name),
                project_id: zone.project_id.clone(),
                disabled: false,
            });
        }
        inner
    }

    /// What a DNS server for the mock's zones would answer: the records that are not disabled.
    fn published(&self) -> Published {
        let mut out = Published::new();
        for zone in &self.zones {
            out.zone(&zone.name);
        }
        for rrset in &self.rrsets {
            let Some(zone) = self.zone(&rrset.zone_id) else {
                continue;
            };
            let values = rrset
                .records
                .iter()
                .filter(|r| !r.disabled)
                .map(|r| {
                    if rrset.rtype == "TXT" {
                        served_txt(&r.content)
                    } else {
                        r.content.clone()
                    }
                })
                .collect();
            out.rrset(
                &zone.name,
                &rrset.name,
                &rrset.rtype,
                Some(rrset.ttl),
                values,
            );
        }
        out
    }

    /// Reports every published rrset that differs from `before`. Called with the state locked,
    /// after a change.
    fn report(&self, before: &Published, origin: Origin) {
        self.changes.emit_diff(before, &self.published(), origin);
    }

    /// A new identifier in the UUID form the provider uses.
    fn new_id(&mut self) -> String {
        self.next_id += 1;
        format!("00000000-0000-4000-8000-{:012x}", self.next_id)
    }

    fn zone(&self, id: &str) -> Option<&Zone> {
        self.zones.iter().find(|z| z.id == id)
    }
}

type Shared = Arc<Mutex<Inner>>;

fn lock(state: &Shared) -> MutexGuard<'_, Inner> {
    // Every state of the mock is usable; a test that panicked elsewhere must not poison it.
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A running Selectel v2 mock. Dereferences to its [`MockServer`] for the request log and the
/// fault queue; [`SelectelV2Mock::control`] reads and changes the state.
#[derive(Debug)]
pub struct SelectelV2Mock {
    server: MockServer,
    control: Control,
}

/// Reads and changes the state of a [`SelectelV2Mock`]. Cheap to clone, so that a fault hook
/// ([`Fault::run`](crate::Fault::run)) can change the state between two requests of a client.
#[derive(Clone, Debug)]
pub struct Control {
    state: Shared,
    changes: Changes,
    log: RequestLog,
    faults: Faults,
}

impl Deref for SelectelV2Mock {
    type Target = MockServer;

    fn deref(&self) -> &MockServer {
        &self.server
    }
}

impl SelectelV2Mock {
    /// Starts the mock with `seed` on `127.0.0.1` with an ephemeral port.
    pub async fn start(seed: Seed) -> Self {
        Self::start_on(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), seed).await
    }

    /// Starts the mock with `seed` on `addr` ([`MockServer::start_on`]). On an address other than
    /// loopback, for an isolated test network only.
    pub async fn start_on(addr: SocketAddr, seed: Seed) -> Self {
        let changes = Changes::new();
        let state = Arc::new(Mutex::new(Inner::new(seed, changes.clone())));
        let router = Router::new()
            .route("/identity/v3/auth/tokens", post(keystone))
            .route("/domains/v2/zones", get(zones_list))
            .route("/domains/v2/zones/{zone}", get(zone_get))
            .route(
                "/domains/v2/zones/{zone}/rrset",
                get(rrset_list).post(rrset_create),
            )
            .route(
                "/domains/v2/zones/{zone}/rrset/{rrset}",
                get(rrset_get).patch(rrset_update).delete(rrset_delete),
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

    /// The DNS API endpoint, for the client's `base_url`.
    pub fn base_url(&self) -> String {
        self.server.url(API_PATH)
    }

    /// The identity endpoint, for the client's `auth_url`.
    pub fn auth_url(&self) -> String {
        self.server.url(IDENTITY_PATH)
    }

    /// The state control.
    pub fn control(&self) -> &Control {
        &self.control
    }
}

impl ChangeSource for SelectelV2Mock {
    fn changes(&self) -> &Changes {
        &self.control.changes
    }

    fn published(&self) -> Published {
        lock(&self.control.state).published()
    }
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

    /// Returns the mock to the seed it was started with: its zones under their first
    /// identifiers, no rrsets, no issued tokens, the token lifetime of the seed, an empty request
    /// log and no pending faults. Reports the removal of every rrset that was published.
    pub fn reset(&self) {
        self.faults.clear();
        self.change(|inner| {
            let seed = inner.original.clone();
            *inner = Inner::new(seed, inner.changes.clone());
        });
        self.log.clear();
    }

    /// Every zone.
    pub fn zones(&self) -> Vec<Zone> {
        lock(&self.state).zones.clone()
    }

    /// The identifier of zone `name`.
    ///
    /// # Panics
    ///
    /// If there is no such zone.
    pub fn zone_id(&self, name: &str) -> String {
        let name = fqdn(name);
        lock(&self.state)
            .zones
            .iter()
            .find(|z| z.name == name)
            .map(|z| z.id.clone())
            .unwrap_or_else(|| panic!("no zone {name}"))
    }

    /// Adds a zone of `project_id`.
    pub fn insert_zone(&self, name: &str, project_id: &str) -> String {
        let mut inner = lock(&self.state);
        let id = inner.new_id();
        inner.zones.push(Zone {
            id: id.clone(),
            name: fqdn(name),
            project_id: project_id.to_owned(),
            disabled: false,
        });
        id
    }

    /// Marks zone `name` disabled or enabled.
    pub fn set_zone_disabled(&self, name: &str, disabled: bool) {
        let name = fqdn(name);
        for zone in lock(&self.state)
            .zones
            .iter_mut()
            .filter(|z| z.name == name)
        {
            zone.disabled = disabled;
        }
    }

    /// Deletes zone `name` and creates it again under a new identifier, with the same rrsets
    /// (under new rrset identifiers). Returns the new zone identifier.
    pub fn recreate_zone(&self, name: &str) -> String {
        let name = fqdn(name);
        let mut inner = lock(&self.state);
        let new_id = inner.new_id();
        let old_id = inner
            .zones
            .iter()
            .find(|z| z.name == name)
            .map(|z| z.id.clone())
            .unwrap_or_else(|| panic!("no zone {name}"));
        for zone in inner.zones.iter_mut().filter(|z| z.id == old_id) {
            zone.id = new_id.clone();
        }
        let moved: Vec<usize> = (0..inner.rrsets.len())
            .filter(|&i| inner.rrsets[i].zone_id == old_id)
            .collect();
        for i in moved {
            let rrset_id = inner.new_id();
            let rrset = &mut inner.rrsets[i];
            rrset.zone_id = new_id.clone();
            rrset.id = rrset_id;
        }
        new_id
    }

    /// Every rrset.
    pub fn rrsets(&self) -> Vec<Rrset> {
        lock(&self.state).rrsets.clone()
    }

    /// The rrset of `name` and `rtype`, if any.
    pub fn rrset(&self, name: &str, rtype: &str) -> Option<Rrset> {
        let name = fqdn(name);
        lock(&self.state)
            .rrsets
            .iter()
            .find(|r| r.name == name && r.rtype == rtype)
            .cloned()
    }

    /// Creates an rrset in zone `zone` directly, as another writer would: `contents` are the
    /// API's text, each record enabled. Returns the rrset's identifier.
    ///
    /// # Panics
    ///
    /// If there is no such zone.
    pub fn insert_rrset(
        &self,
        zone: &str,
        name: &str,
        rtype: &str,
        ttl: u32,
        contents: &[&str],
    ) -> String {
        let zone_id = self.zone_id(zone);
        self.change(|inner| {
            let id = inner.new_id();
            inner.rrsets.push(Rrset {
                id: id.clone(),
                zone_id,
                name: fqdn(name),
                rtype: rtype.to_owned(),
                ttl,
                comment: None,
                managed_by: None,
                records: contents
                    .iter()
                    .map(|content| Record {
                        content: (*content).to_owned(),
                        disabled: false,
                    })
                    .collect(),
            });
            id
        })
    }

    /// Sets the comment of the rrset of `name` and `rtype`.
    pub fn set_comment(&self, name: &str, rtype: &str, comment: Option<&str>) {
        let name = fqdn(name);
        for rrset in lock(&self.state)
            .rrsets
            .iter_mut()
            .filter(|r| r.name == name && r.rtype == rtype)
        {
            rrset.comment = comment.map(str::to_owned);
        }
    }

    /// Sets the managing resource of the rrset of `name` and `rtype`.
    pub fn set_managed_by(&self, name: &str, rtype: &str, managed_by: Option<&str>) {
        let name = fqdn(name);
        for rrset in lock(&self.state)
            .rrsets
            .iter_mut()
            .filter(|r| r.name == name && r.rtype == rtype)
        {
            rrset.managed_by = managed_by.map(str::to_owned);
        }
    }

    /// Deletes the rrset of `name` and `rtype` directly, as another writer would.
    pub fn delete_rrset(&self, name: &str, rtype: &str) {
        let name = fqdn(name);
        self.change(|inner| {
            inner
                .rrsets
                .retain(|r| !(r.name == name && r.rtype == rtype));
        });
    }

    /// Disables or enables the TXT records of `name` whose unquoted content is `value`.
    pub fn set_txt_disabled(&self, name: &str, value: &str, disabled: bool) {
        let name = fqdn(name);
        self.change(|inner| {
            for rrset in inner
                .rrsets
                .iter_mut()
                .filter(|r| r.name == name && r.rtype == "TXT")
            {
                for record in rrset
                    .records
                    .iter_mut()
                    .filter(|r| unquoted(&r.content) == value)
                {
                    record.disabled = disabled;
                }
            }
        });
    }

    /// Disables or enables the records of `name` and `rtype` whose content is `content`.
    pub fn set_disabled(&self, name: &str, rtype: &str, content: &str, disabled: bool) {
        let name = fqdn(name);
        self.change(|inner| {
            for rrset in inner
                .rrsets
                .iter_mut()
                .filter(|r| r.name == name && r.rtype == rtype)
            {
                for record in rrset.records.iter_mut().filter(|r| r.content == content) {
                    record.disabled = disabled;
                }
            }
        });
    }

    /// The contents of the records of `name` and `rtype`, in rrset order, each with its
    /// `disabled` flag; empty when there is no such rrset.
    pub fn contents(&self, name: &str, rtype: &str) -> Vec<(String, bool)> {
        self.rrset(name, rtype)
            .map(|r| {
                r.records
                    .into_iter()
                    .map(|record| (record.content, record.disabled))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The TXT contents of `name` with the outer quotes removed, in rrset order, disabled
    /// records included.
    pub fn txt_values(&self, name: &str) -> Vec<String> {
        self.txt_records(name)
            .into_iter()
            .map(|r| unquoted(&r.content).to_owned())
            .collect()
    }

    /// The unquoted TXT contents of the disabled records of `name`.
    pub fn txt_disabled(&self, name: &str) -> Vec<String> {
        self.txt_records(name)
            .into_iter()
            .filter(|r| r.disabled)
            .map(|r| unquoted(&r.content).to_owned())
            .collect()
    }

    fn txt_records(&self, name: &str) -> Vec<Record> {
        self.rrset(name, "TXT")
            .map(|r| r.records)
            .unwrap_or_default()
    }

    /// Makes the next `pages` answers to a listing request at an offset above 0 (zones or
    /// rrsets) begin with the last item of the page before in place of their own first item, as
    /// the live API was observed to do at a page boundary on 2026-12-06: over the pages of one
    /// listing an item then comes twice and another not at all, while `count` states the true
    /// number. `u32::MAX` keeps it up. Without this the mock lists in a stable order, which the
    /// live API was not observed to keep at page boundaries.
    pub fn repeat_at_page_boundaries(&self, pages: u32) {
        lock(&self.state).unstable_pages = pages;
    }

    /// Revokes every token issued so far: requests with them answer `401`.
    pub fn revoke_tokens(&self) {
        for token in lock(&self.state).tokens.values_mut() {
            token.revoked = true;
        }
    }

    /// Lifetime stated for tokens issued from now on. The mock does not enforce it; revoke
    /// tokens to make the API refuse them.
    pub fn set_token_ttl(&self, seconds: u64) {
        lock(&self.state).seed.token_ttl_s = seconds;
    }

    /// Every token issued so far, in order.
    pub fn issued_tokens(&self) -> Vec<String> {
        lock(&self.state).issued.clone()
    }

    /// Number of tokens issued so far.
    pub fn tokens_issued(&self) -> usize {
        lock(&self.state).issued.len()
    }
}

/// `name` lowercase with exactly one trailing dot.
fn fqdn(name: &str) -> String {
    let name = name.trim().to_lowercase();
    if name.ends_with('.') {
        name
    } else {
        format!("{name}.")
    }
}

/// The content without its outer quotes.
fn unquoted(content: &str) -> &str {
    content.trim_matches('"')
}

/// The body of the `401` the front server gives a request whose `X-Auth-Token` it does not
/// accept.
// Observed against the live API of Selectel on 2026-12-06 (`GET /zones` with an invalid token).
pub const UNAUTHORIZED_PAGE: &str = "<html>\r\n<head><title>401 Authorization Required</title></head>\r\n<body>\r\n<center><h1>401 Authorization Required</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n";

/// An error answer in the documented shape.
fn error(status: StatusCode, error: &str, description: Option<&str>) -> Response {
    let mut body = json!({ "error": error });
    if let Some(description) = description {
        body["description"] = json!(description);
    }
    (status, axum::Json(body)).into_response()
}

/// `422` `bad_request`: the answer observed for content in the wrong format and for equal
/// contents, and the mock's answer to every other request it does not accept.
fn validation(description: &str) -> Response {
    error(
        StatusCode::UNPROCESSABLE_ENTITY,
        "bad_request",
        Some(description),
    )
}

/// `400` `bad_request` with a `location`, the answer observed for a value outside the range
/// of its field (`query.limit`, `body.ttl`, `body.records`, `body.type`).
fn out_of_range(description: &str, location: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        axum::Json(json!({
            "error": "bad_request",
            "description": description,
            "location": location,
        })),
    )
        .into_response()
}

/// `404` `zone_not_found`, as observed for a listing of a zone ID that does not exist.
fn zone_not_found() -> Response {
    error(
        StatusCode::NOT_FOUND,
        "zone_not_found",
        Some("zone not found"),
    )
}

/// `404` `rrset_not_found`, as observed for an update and a delete of an rrset ID that does not
/// exist.
fn rrset_not_found() -> Response {
    error(
        StatusCode::NOT_FOUND,
        "rrset_not_found",
        Some("rrset not found"),
    )
}

/// `400` `bad_request` with `location` `body.type`, as observed for a create of a TLSA rrset.
fn unknown_type() -> Response {
    let list = match TYPES.split_last() {
        Some((last, rest)) => format!(
            "{} or '{last}'",
            rest.iter()
                .map(|t| format!("'{t}'"))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        None => String::new(),
    };
    out_of_range(&format!("Input should be {list}"), "body.type")
}

/// `seconds` since the Unix epoch as an RFC 3339 timestamp in UTC.
fn rfc3339(seconds: u64) -> String {
    let days = seconds / 86_400;
    let rest = seconds % 86_400;
    // Civil date from days since 1970-01-01 (H. Hinnant, "chrono-Compatible Low-Level Date
    // Algorithms").
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.000000Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

async fn keystone(State(state): State<Shared>, body: Bytes) -> Response {
    let unauthorized = || {
        (
            StatusCode::UNAUTHORIZED,
            axum::Json(json!({"error": {
                "code": 401,
                "message": "The request you have made requires authentication.",
                "title": "Unauthorized"
            }})),
        )
            .into_response()
    };
    let Ok(request) = serde_json::from_slice::<Value>(&body) else {
        return error(StatusCode::BAD_REQUEST, "malformed request body", None);
    };
    let auth = &request["auth"];
    let user = &auth["identity"]["password"]["user"];
    let project = &auth["scope"]["project"];
    let mut inner = lock(&state);
    let found = inner
        .seed
        .users
        .iter()
        .find(|u| {
            auth["identity"]["methods"] == json!(["password"])
                && user["name"].as_str() == Some(u.username.as_str())
                && user["domain"]["name"].as_str() == Some(u.account_id.as_str())
                && user["password"].as_str() == Some(u.password.as_str())
                && (project["id"].as_str() == Some(u.project_id.as_str())
                    || (project["name"].as_str() == Some(u.project_name.as_str())
                        && project["domain"]["name"].as_str() == Some(u.account_id.as_str())))
        })
        .cloned();
    let Some(user) = found else {
        return unauthorized();
    };
    let n = inner.issued.len() + 1;
    let token = format!("gAAAA-mock-token-{n:04}-zz");
    inner.tokens.insert(
        token.clone(),
        IssuedToken {
            project_id: user.project_id.clone(),
            revoked: false,
        },
    );
    inner.issued.push(token.clone());
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let expires_at = rfc3339(now + inner.seed.token_ttl_s);
    drop(inner);
    let mut response = (
        StatusCode::CREATED,
        axum::Json(json!({"token": {
            "expires_at": expires_at,
            "methods": ["password"],
            "project": {"id": user.project_id, "name": user.project_name}
        }})),
    )
        .into_response();
    if let Ok(value) = token.parse() {
        response.headers_mut().insert("x-subject-token", value);
    }
    response
}

/// The project of the request's `X-Auth-Token`, or the `401` answer.
fn authorize(state: &Shared, headers: &HeaderMap) -> Result<String, Response> {
    let refused = || {
        (
            StatusCode::UNAUTHORIZED,
            [("content-type", "text/html")],
            UNAUTHORIZED_PAGE,
        )
            .into_response()
    };
    let token = headers
        .get("x-auth-token")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(refused)?;
    match lock(state).tokens.get(token) {
        Some(t) if !t.revoked => Ok(t.project_id.clone()),
        _ => Err(refused()),
    }
}

/// The zone `zone_id` as `project` may use it: `404` when there is none, `403` when it belongs
/// to another project.
fn own_zone(state: &Shared, zone_id: &str, project: &str) -> Result<Zone, Response> {
    match lock(state).zone(zone_id) {
        None => Err(zone_not_found()),
        Some(zone) if zone.project_id != project => Err(error(
            StatusCode::FORBIDDEN,
            "forbidden",
            Some("the zone belongs to another project"),
        )),
        Some(zone) => Ok(zone.clone()),
    }
}

fn query<'a>(pairs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    pairs
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

/// One page of `items` by `limit` and `offset`: `next_offset` is the offset of the next page,
/// `0` on the last page and past the end.
// Observed against the live API of Selectel on 2026-12-06 (listings of a zone's rrsets with
// `limit` 0, 2, 1000 and 1001 and offsets up to 100000): `limit` outside 1 to 1000 is 400 with
// the texts below and `"location": "query.limit"`; every page states the `count` of all items;
// `next_offset` is the offset of the next page and 0 on the last; an offset past the end is 200
// with an empty `result` and `next_offset` 0. The repeat at a page boundary
// (`Control::repeat_at_page_boundaries`) was observed there too.
fn paginate<T: Serialize + Clone>(
    state: &Shared,
    items: Vec<T>,
    pairs: &[(String, String)],
) -> Response {
    let limit = match query(pairs, "limit").map(str::parse::<usize>) {
        None => DEFAULT_LIMIT,
        Some(Ok(0)) => {
            return out_of_range("Input should be greater than or equal to 1", "query.limit");
        }
        Some(Ok(limit)) if limit <= DEFAULT_LIMIT => limit,
        Some(Ok(_)) => {
            return out_of_range("Input should be less than or equal to 1000", "query.limit");
        }
        Some(Err(_)) => return validation("limit must be an integer"),
    };
    let offset = match query(pairs, "offset").map(str::parse::<usize>) {
        None => 0,
        Some(Ok(offset)) => offset,
        Some(Err(_)) => return validation("offset must be a non-negative integer"),
    };
    let count = items.len();
    let mut page: Vec<T> = items.iter().skip(offset).take(limit).cloned().collect();
    if offset > 0
        && let Some(first) = page.first_mut()
        && let Some(before) = items.get(offset - 1)
    {
        let mut inner = lock(state);
        if inner.unstable_pages > 0 {
            inner.unstable_pages -= 1;
            *first = before.clone();
        }
    }
    let next = if offset.saturating_add(limit) < count {
        offset + limit
    } else {
        0
    };
    axum::Json(json!({ "count": count, "next_offset": next, "result": page })).into_response()
}

fn zone_json(zone: &Zone) -> Value {
    json!({
        "id": zone.id,
        "name": zone.name,
        "project_id": zone.project_id,
        "comment": null,
        "disabled": zone.disabled,
        "protected": false,
        "created_at": "2026-01-10T12:00:00Z",
        "updated_at": "2026-01-10T12:00:00Z",
        "delegation_checked_at": "2026-11-09T08:00:00Z",
        "last_delegated_at": "2026-01-11T00:00:00Z",
        "last_check_status": true
    })
}

async fn zones_list(
    State(state): State<Shared>,
    headers: HeaderMap,
    Query(pairs): Query<Vec<(String, String)>>,
) -> Response {
    let project = match authorize(&state, &headers) {
        Ok(project) => project,
        Err(response) => return response,
    };
    let filter = query(&pairs, "filter").unwrap_or("").to_lowercase();
    let inner = lock(&state);
    let zones: Vec<Value> = inner
        .zones
        .iter()
        .filter(|z| z.project_id == project || inner.seed.list_foreign_zones)
        .filter(|z| z.name.contains(&filter))
        .map(zone_json)
        .collect();
    drop(inner);
    paginate(&state, zones, &pairs)
}

async fn zone_get(
    State(state): State<Shared>,
    headers: HeaderMap,
    Path(zone_id): Path<String>,
) -> Response {
    let project = match authorize(&state, &headers) {
        Ok(project) => project,
        Err(response) => return response,
    };
    match own_zone(&state, &zone_id, &project) {
        Ok(zone) => axum::Json(zone_json(&zone)).into_response(),
        Err(response) => response,
    }
}

async fn rrset_list(
    State(state): State<Shared>,
    headers: HeaderMap,
    Path(zone_id): Path<String>,
    Query(pairs): Query<Vec<(String, String)>>,
) -> Response {
    let project = match authorize(&state, &headers) {
        Ok(project) => project,
        Err(response) => return response,
    };
    if let Err(response) = own_zone(&state, &zone_id, &project) {
        return response;
    }
    let name = query(&pairs, "name").unwrap_or("").to_lowercase();
    // `rrset_types` may repeat, and one value may list several types separated by commas.
    let types: Vec<&str> = pairs
        .iter()
        .filter(|(k, _)| k == "rrset_types")
        .flat_map(|(_, v)| v.split(','))
        .collect();
    let items: Vec<Rrset> = lock(&state)
        .rrsets
        .iter()
        .filter(|r| r.zone_id == zone_id && r.name.contains(&name))
        .filter(|r| types.is_empty() || types.contains(&r.rtype.as_str()))
        .map(|r| {
            if name.is_empty() {
                r.clone()
            } else {
                as_read_alone(r)
            }
        })
        .collect();
    paginate(&state, items, &pairs)
}

/// An rrset as a read of it alone states it: without its disabled records when it also holds an
/// enabled one.
// Observed against the live API of Selectel on 2026-12-08 (a probe of plain requests, reads
// over 126 s): of an rrset with an enabled and a disabled record, the answer to the create, a
// listing filtered by `name` (and `rrset_types`) and a `GET` by ID state only the enabled
// record; the listing without filters states both, the disabled one with `disabled: true`. An
// rrset whose records are all disabled is stated with them by every read.
fn as_read_alone(rrset: &Rrset) -> Rrset {
    let mut shown = rrset.clone();
    if shown.records.iter().any(|r| !r.disabled) {
        shown.records.retain(|r| !r.disabled);
    }
    shown
}

async fn rrset_get(
    State(state): State<Shared>,
    headers: HeaderMap,
    Path((zone_id, rrset_id)): Path<(String, String)>,
) -> Response {
    let project = match authorize(&state, &headers) {
        Ok(project) => project,
        Err(response) => return response,
    };
    if let Err(response) = own_zone(&state, &zone_id, &project) {
        return response;
    }
    let found = lock(&state)
        .rrsets
        .iter()
        .find(|r| r.id == rrset_id && r.zone_id == zone_id)
        .cloned();
    match found {
        Some(rrset) => axum::Json(as_read_alone(&rrset)).into_response(),
        None => rrset_not_found(),
    }
}

/// The lowest TTL the mock accepts: the lowest one the live API states it takes.
const TTL_MIN: u64 = 5;

/// The `ttl` of a create or update.
// Observed against the live API of Selectel on 2026-12-06 (creates with TTL 60 and 604800,
// updates with 59 and 604801) and on 2026-12-07 (a probe of plain requests: creates with no
// `ttl`, 0, 1, 59, 60, 604800 and 604801): a create without `ttl` is 400, `Field required`; 0
// and 1 are 400, `Input should be greater than or equal to 5`; 604801 is 400, `Input should be
// less than or equal to 604800`, each with `"location": "body.ttl"`; 59, 60 and 604800 are
// accepted, stored and served as sent. Values from 5 to 58 were not sent: the mock takes them
// on the strength of the bound the API stated. The answer to a `ttl` that is not a number is
// the mock's own, and so is the same `Field required` for an update without `ttl`.
fn validate_ttl(ttl: Option<&Value>) -> Result<u32, Response> {
    let Some(ttl) = ttl else {
        return Err(out_of_range("Field required", "body.ttl"));
    };
    match ttl.as_u64() {
        Some(ttl) if ttl > 604_800 => Err(out_of_range(
            "Input should be less than or equal to 604800",
            "body.ttl",
        )),
        Some(ttl) if ttl >= TTL_MIN => {
            u32::try_from(ttl).map_err(|_| validation("ttl is out of range"))
        }
        Some(_) => Err(out_of_range(
            "Input should be greater than or equal to 5",
            "body.ttl",
        )),
        None => Err(validation("ttl is not a whole number")),
    }
}

/// The records of a create or update of the rrset `name` (absolute) of type `rtype`. `held`
/// are the contents the rrset holds now (none for a create): a record with one of them is the
/// provider's own data written back unchanged and is not checked against the content rules
/// (invented, see the module documentation).
// Observed against the live API of Selectel on 2026-12-06 (creates and updates of TXT rrsets):
// two records with equal content in one list are refused with 422 and the text below, on a
// create and on an update, and the rrset an update addressed keeps what it held (the same for
// two equal A records in a create); the contents are compared as text, so `"ab"` next to
// `"a" "b"` is accepted; a single quoted string of 300 octets is accepted by both and listed
// back as one string; an update with an empty list is 400, `"location": "body.records"`. The
// content rules are in `content_check`.
fn validate_records(
    name: &str,
    rtype: &str,
    records: &Value,
    held: &[String],
) -> Result<Vec<Record>, Response> {
    let records: Vec<Record> =
        serde_json::from_value(records.clone()).map_err(|_| validation("records are invalid"))?;
    if records.is_empty() {
        return Err(out_of_range(
            "List should have at least 1 item after validation, not 0",
            "body.records",
        ));
    }
    if records.len() > MAX_RECORDS {
        return Err(validation("records must hold at most 100 items"));
    }
    for record in records.iter().filter(|r| !held.contains(&r.content)) {
        content_check(rtype, &record.content).map_err(|text| validation(&text))?;
    }
    for (index, record) in records.iter().enumerate() {
        if records
            .iter()
            .take(index)
            .any(|earlier| earlier.content == record.content)
        {
            return Err(validation(&format!(
                "Duplicate record in RRset {name} IN {rtype} with content \"{}\"",
                record.content
            )));
        }
    }
    Ok(records)
}

/// The refusal the API was observed to give content that is not in its own spelling: it names
/// the spelling it parsed.
fn parsed_as(parsed: &str) -> String {
    format!("Not in expected format (parsed as '{parsed}')")
}

/// The mock's own text for content no observation covers.
fn not_accepted(rtype: &str) -> String {
    format!("the mock does not accept this {rtype} content")
}

/// `text` is an absolute name: `.`, or non-empty labels with a dot at the end.
fn absolute(text: &str) -> bool {
    text == "."
        || (text.len() > 1
            && text.ends_with('.')
            && text
                .trim_end_matches('.')
                .split('.')
                .all(|label| !label.is_empty()))
}

/// A name inside a value: accepted when absolute; without the trailing dot, the observed
/// refusal for `content` with `fixed` as the spelling the API parsed; otherwise the mock's own.
fn name_check(rtype: &str, target: &str, fixed: impl FnOnce() -> String) -> Result<(), String> {
    if absolute(target) {
        Ok(())
    } else if !target.is_empty() && absolute(&format!("{target}.")) {
        Err(parsed_as(&fixed()))
    } else {
        Err(not_accepted(rtype))
    }
}

/// Reads quoted strings from the start of `text`: inside a string a backslash escapes the next
/// character, or three decimal digits of at most 255; every other character, raw UTF-8
/// included, stands for itself, and a string may be empty or of any length. Strings may follow
/// each other with or without spaces between them. Returns the strings with their quotes, or
/// `None` when the text is not made of such strings alone.
fn quoted_strings(text: &str) -> Option<Vec<&str>> {
    let mut strings = Vec::new();
    let mut rest = text;
    loop {
        let mut chars = rest.char_indices();
        if chars.next()?.1 != '"' {
            return None;
        }
        let end = loop {
            match chars.next()? {
                (index, '"') => break index + 1,
                (_, '\\') => {
                    let (_, escaped) = chars.next()?;
                    if let Some(first) = escaped.to_digit(10) {
                        let mut value = first;
                        for _ in 0..2 {
                            value = value * 10 + chars.next()?.1.to_digit(10)?;
                        }
                        // Observed against the live API of Selectel on 2026-12-08 (a probe of
                        // plain requests): `"\256"` is accepted, listed as sent and served as
                        // the octet 0, so a value above 255 is not refused here.
                        let _ = value;
                    }
                }
                _ => {}
            }
        };
        strings.push(rest.get(..end)?);
        rest = rest.get(end..)?;
        let next = rest.trim_start_matches(' ');
        if next.is_empty() {
            // Spaces after the last string are not strings.
            return rest.is_empty().then_some(strings);
        }
        rest = next;
    }
}

/// TXT content as the name servers serve it (module documentation): each quoted string longer
/// than 255 octets cut into strings of 255 octets, the others as stored. Content that is not
/// quoted strings is returned as it is.
fn served_txt(content: &str) -> String {
    let Some(strings) = quoted_strings(content) else {
        return content.to_owned();
    };
    let mut out: Vec<String> = Vec::new();
    for string in strings {
        let octets = txt_octets(string);
        if octets.len() <= 255 {
            out.push(string.to_owned());
            continue;
        }
        for chunk in octets.chunks(255) {
            let mut quoted = String::from("\"");
            for &byte in chunk {
                match byte {
                    b'"' => quoted.push_str("\\\""),
                    b'\\' => quoted.push_str("\\\\"),
                    0x20..=0x7e => quoted.push(char::from(byte)),
                    _ => quoted.push_str(&format!("\\{byte:03}")),
                }
            }
            quoted.push('"');
            out.push(quoted);
        }
    }
    out.join(" ")
}

/// The octets of one quoted string of TXT content: `\DDD` is the octet of its value modulo
/// 256 (`"\256"` was served as the octet 0, observed on 2026-12-08), `\X` is `X`, raw UTF-8 its
/// octets.
fn txt_octets(quoted: &str) -> Vec<u8> {
    let inner = quoted
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(quoted)
        .as_bytes();
    let mut out = Vec::with_capacity(inner.len());
    let mut at = 0;
    while let Some(&byte) = inner.get(at) {
        if byte != b'\\' {
            out.push(byte);
            at += 1;
            continue;
        }
        match inner.get(at + 1..at + 4) {
            Some(digits) if digits.iter().all(u8::is_ascii_digit) => {
                let value = digits
                    .iter()
                    .fold(0u32, |value, digit| value * 10 + u32::from(digit - b'0'));
                out.push(u8::try_from(value % 256).unwrap_or(0));
                at += 4;
            }
            _ => {
                if let Some(&next) = inner.get(at + 1) {
                    out.push(next);
                }
                at += 2;
            }
        }
    }
    out
}

/// The refusal of TXT content that starts with a quote but is not quoted strings.
// Observed against the live API of Selectel on 2026-12-08 (a probe of plain requests): `"abc`
// is refused with "Data field in DNS should end on a quote (\") in '\"abc'", and `"a"x"b"` with
// "Data field in DNS should start with quote (\") at position 3 of '\"a\"x\"b\"'": the position
// is that of the first character after a closed string that is neither a space nor a quote.
fn txt_refusal(content: &str) -> String {
    let mut in_string = false;
    let mut escaped = false;
    for (index, c) in content.char_indices() {
        if in_string {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
        } else if c == '"' {
            in_string = true;
        } else if c != ' ' {
            return format!(
                "Data field in DNS should start with quote (\") at position {index} of '{content}'"
            );
        }
    }
    format!("Data field in DNS should end on a quote (\") in '{content}'")
}

/// TXT content: quoted strings separated by one space.
// Observed against the live API of Selectel on 2026-12-06: the two refusals of unquoted
// content; `""`, one string, two strings separated by a space, escapes, raw UTF-8 and a string
// of 300 octets accepted; `"a""b"` refused with "parsed as '"a" "b"'". More than one space
// between strings gets the same refusal here, which was not sent to the API.
fn txt_check(content: &str) -> Result<(), String> {
    if !content.starts_with('"') {
        return Err(
            if content.is_empty() || !content.bytes().all(|b| b.is_ascii_graphic()) {
                format!(
                    "Data field in DNS should start with quote (\") at position 0 of '{content}'"
                )
            } else {
                parsed_as(&format!("\"{content}\""))
            },
        );
    }
    let strings = quoted_strings(content).ok_or_else(|| txt_refusal(content))?;
    let spelled = strings.join(" ");
    if spelled == content {
        Ok(())
    } else {
        Err(parsed_as(&spelled))
    }
}

/// One parameter of HTTPS or SVCB content: its key number and the API's spelling of it, or
/// `None` for a parameter the mock does not accept in any spelling.
fn svc_param(param: &str) -> Option<(u32, String)> {
    let (name, value) = match param.split_once('=') {
        Some((name, value)) => (name, Some(value)),
        None => (param, None),
    };
    // The value without the quotes it may have been sent in.
    let bare = value.map(|value| {
        value
            .strip_prefix('"')
            .and_then(|value| value.strip_suffix('"'))
            .unwrap_or(value)
    });
    let list = |valid: &dyn Fn(&str) -> bool| {
        bare.is_some_and(|value| !value.is_empty() && value.split(',').all(valid))
    };
    let named = [
        "alpn",
        "no-default-alpn",
        "port",
        "ipv4hint",
        "ech",
        "ipv6hint",
    ];
    let (key, quoted, valid) = match name {
        "mandatory" => (
            0,
            false,
            list(&|key| {
                named.contains(&key)
                    || key
                        .strip_prefix("key")
                        .and_then(|n| n.parse::<u16>().ok())
                        .is_some_and(|n| n > 6)
            }),
        ),
        "alpn" => (
            1,
            false,
            list(&|id| {
                !id.is_empty()
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'-'))
            }),
        ),
        "no-default-alpn" => (2, false, value.is_none()),
        "port" => (
            3,
            false,
            bare.is_some_and(|port| port.parse::<u16>().is_ok()),
        ),
        "ipv4hint" => (
            4,
            false,
            list(&|address| address.parse::<std::net::Ipv4Addr>().is_ok()),
        ),
        "ech" => (
            5,
            true,
            bare.is_some_and(|value| {
                !value.is_empty()
                    && value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
            }),
        ),
        "ipv6hint" => (
            6,
            false,
            list(&|address| address.parse::<std::net::Ipv6Addr>().is_ok()),
        ),
        _ => {
            let key = name.strip_prefix("key")?.parse::<u16>().ok()?;
            let valid = key > 6
                && bare.is_some_and(|value| {
                    !value.is_empty()
                        && value
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b' '))
                });
            (u32::from(key), true, valid)
        }
    };
    if !valid {
        return None;
    }
    Some((
        key,
        match bare {
            None => name.to_owned(),
            Some(value) if quoted => format!("{name}=\"{value}\""),
            Some(value) => format!("{name}={value}"),
        },
    ))
}

/// The names of the parameters RFC 9460 defines, `mandatory` included.
const SVC_NAMES: [&str; 7] = [
    "mandatory",
    "alpn",
    "no-default-alpn",
    "port",
    "ipv4hint",
    "ech",
    "ipv6hint",
];

/// HTTPS or SVCB content split at the spaces outside quotes.
fn svcb_fields(content: &str) -> Vec<&str> {
    let mut fields = Vec::new();
    let mut start = 0;
    let mut quoted = false;
    for (index, c) in content.char_indices() {
        match c {
            '"' => quoted = !quoted,
            ' ' if !quoted => {
                fields.push(content.get(start..index).unwrap_or(""));
                start = index + 1;
            }
            _ => {}
        }
    }
    fields.push(content.get(start..).unwrap_or(""));
    fields
}

/// HTTPS and SVCB content: `<priority> <target>` and, in service mode, parameters. The content
/// must be in the API's own spelling: the parameters in ascending key order, the values of
/// `ech` and `keyNNNNN` quoted and every other value not. Content that reads but is spelled
/// otherwise gets the observed refusal, which names the API's spelling.
// Observed against the live API of Selectel on 2026-12-06 (creates of HTTPS and SVCB rrsets):
// accepted `1 svc.example.net. alpn=h2,h3 port=8443 ipv4hint=192.0.2.1`,
// `1 svc.example.net. port=443`, `1 svc.example.net.`, `0 alias.example.net.`, `1 . alpn=h2`,
// `1 . ipv6hint=2001:db8::1`, `1 . ipv4hint=192.0.2.1,192.0.2.2`, `1 . mandatory=alpn alpn=h2`
// and `1 . alpn=http/1.1,h2`; refused with "parsed as": `1 . alpn="h2"` (`1 . alpn=h2`),
// `1 . port=443 alpn=h2` (`1 . alpn=h2 port=443`), `1 . no-default-alpn alpn=h2`
// (`1 . alpn=h2 no-default-alpn`), `1 . ech=<base64>` (`1 . ech="<base64>"`) and
// `1 . key65000=abc` (`1 . key65000="abc"`). The spellings the API stated for
// `no-default-alpn`, `ech` and `keyNNNNN` were accepted when the client sent them
// (`live_selectel_v2_assumptions`, 2026-12-06). The refusal of anything else is the mock's own.
fn svcb_check(rtype: &str, content: &str) -> Result<(), String> {
    let refused = || not_accepted(rtype);
    let fields = svcb_fields(content);
    let [priority, target, params @ ..] = fields.as_slice() else {
        return Err(refused());
    };
    let priority = priority.parse::<u16>().map_err(|_| refused())?;
    let target = if absolute(target) {
        (*target).to_owned()
    } else if !target.is_empty() && absolute(&format!("{target}.")) {
        format!("{target}.")
    } else {
        return Err(refused());
    };
    // Observed against the live API of Selectel on 2026-12-08 (a probe of plain requests):
    // parameters in alias mode are refused with the text after the target, quoted
    // (`0 alias.example.net. port=443` with "' port=443'").
    if priority == 0 && !params.is_empty() {
        let rest = content.get(content.find(' ').unwrap_or(0)..).unwrap_or("");
        let rest = rest
            .trim_start()
            .split_once(' ')
            .map_or("", |(_, rest)| rest);
        return Err(format!("' {rest}'"));
    }
    let mut parsed = Vec::new();
    for param in params {
        match svc_param(param) {
            Some(param) => parsed.push(param),
            None => {
                let name = param.split_once('=').map_or(*param, |(name, _)| name);
                // Observed on 2026-12-08: an unknown key is refused with this text.
                if !name.starts_with("key") && !SVC_NAMES.contains(&name) {
                    return Err(format!(
                        "SvcParam '{name}' is not recognized or in keyNNNN format"
                    ));
                }
                return Err(refused());
            }
        }
    }
    parsed.sort_by_key(|(key, _)| *key);
    // Observed on 2026-12-08: `1 . port=1 port=2` is refused with "parsed as '1 . port=1'":
    // a repeated key keeps its first value.
    parsed.dedup_by_key(|(key, _)| *key);
    let mut spelled = format!("{priority} {target}");
    for (_, param) in &parsed {
        spelled.push(' ');
        spelled.push_str(param);
    }
    if spelled == content {
        Ok(())
    } else {
        Err(parsed_as(&spelled))
    }
}

/// Checks `content` against the form of `rtype`; the error is the `description` of the `422`.
// Observed against the live API of Selectel on 2026-12-06 (creates under a label of the test's
// own; module documentation): the texts built by `parsed_as`, the "should start with quote"
// text and the "while parsing IP address" text, and which content was accepted, among it CAA
// values with `;` and with `\"` inside the quotes, and SSHFP and ALIAS values. The remaining
// checks follow the provider's Terraform documentation, with texts of the mock's own.
fn content_check(rtype: &str, content: &str) -> Result<(), String> {
    let fields: Vec<&str> = content.split(' ').collect();
    let number = |text: &str, max: u32| text.parse::<u32>().is_ok_and(|n| n <= max);
    let refused = || not_accepted(rtype);
    let accept = |valid: bool| if valid { Ok(()) } else { Err(refused()) };
    match (rtype, fields.as_slice()) {
        ("A", _) => {
            if content.parse::<std::net::Ipv4Addr>().is_ok() {
                Ok(())
            } else {
                Err(format!(
                    "while parsing IP address, expected digits at position 0 in '{content}'"
                ))
            }
        }
        // Observed on 2026-12-08: `2001:db8::zz` is refused with "Invalid IPv6 address".
        ("AAAA", _) => {
            if content.parse::<std::net::Ipv6Addr>().is_ok() {
                Ok(())
            } else {
                Err("Invalid IPv6 address".to_owned())
            }
        }
        ("TXT", _) => txt_check(content),
        ("CNAME" | "ALIAS" | "NS" | "DNAME", [target]) => {
            name_check(rtype, target, || format!("{target}."))
        }
        ("MX", [priority, host]) if number(priority, 65_535) => {
            name_check(rtype, host, || format!("{priority} {host}."))
        }
        ("SRV", [priority, weight, port, target])
            if number(priority, 65_535) && number(weight, 65_535) && number(port, 65_535) =>
        {
            name_check(rtype, target, || {
                format!("{priority} {weight} {port} {target}.")
            })
        }
        // Observed on 2026-12-08: `4 2 xyz` is refused with "Unknown hexadecimal character
        // '120'", the code of the first character that is not a hexadecimal digit.
        ("SSHFP", [_, _, fingerprint]) if fingerprint.bytes().any(|b| !b.is_ascii_hexdigit()) => {
            let bad = fingerprint
                .bytes()
                .find(|b| !b.is_ascii_hexdigit())
                .unwrap_or_default();
            Err(format!("Unknown hexadecimal character '{bad}'"))
        }
        ("SSHFP", [algorithm, fp_type, fingerprint]) => accept(
            matches!(*algorithm, "1" | "2" | "3" | "4")
                && matches!(*fp_type, "1" | "2")
                && !fingerprint.is_empty()
                && fingerprint.len() % 2 == 0
                && fingerprint.bytes().all(|b| b.is_ascii_hexdigit()),
        ),
        // Observed on 2026-12-08: an unquoted value and an unterminated one are refused with the
        // TXT texts, the position counted in the whole content.
        ("CAA", [flag, tag, value @ ..])
            if !value.is_empty()
                && quoted_strings(&value.join(" ")).is_none()
                && number(flag, 128) =>
        {
            let start = flag.len() + tag.len() + 2;
            let joined = value.join(" ");
            if joined.starts_with('"') {
                Err(format!(
                    "Data field in DNS should end on a quote (\") in '{content}'"
                ))
            } else {
                Err(format!(
                    "Data field in DNS should start with quote (\") at position {start} of '{content}'"
                ))
            }
        }
        ("CAA", [flag, tag, value @ ..]) => accept(
            number(flag, 128)
                && matches!(
                    *tag,
                    "issue" | "issuewild" | "iodef" | "auth" | "path" | "policy"
                )
                && quoted_strings(&value.join(" ")).is_some_and(|strings| strings.len() == 1),
        ),
        ("HTTPS" | "SVCB", _) => svcb_check(rtype, content),
        ("SOA", _) => accept(!content.trim().is_empty()),
        _ => Err(refused()),
    }
}

/// The content has the form the mock accepts for `rtype`.
#[cfg(test)]
fn content_valid(rtype: &str, content: &str) -> bool {
    content_check(rtype, content).is_ok()
}

/// The rrset is one the documentation says cannot be edited or deleted: SOA, and NS at the apex.
fn protected(zone: &Zone, name: &str, rtype: &str) -> bool {
    rtype == "SOA" || (rtype == "NS" && name == zone.name)
}

fn validate_comment(comment: Option<&Value>) -> Result<Option<String>, Response> {
    match comment {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) if text.chars().count() <= MAX_COMMENT => Ok(Some(text.clone())),
        Some(_) => Err(validation(
            "comment must be a string of at most 255 characters",
        )),
    }
}

async fn rrset_create(
    State(state): State<Shared>,
    headers: HeaderMap,
    Path(zone_id): Path<String>,
    body: Bytes,
) -> Response {
    let project = match authorize(&state, &headers) {
        Ok(project) => project,
        Err(response) => return response,
    };
    let zone = match own_zone(&state, &zone_id, &project) {
        Ok(zone) => zone,
        Err(response) => return response,
    };
    let Ok(request) = serde_json::from_slice::<Value>(&body) else {
        return error(StatusCode::BAD_REQUEST, "malformed request body", None);
    };
    // Lenient: unlike the update form below, no list of the create form's members is cited, so a
    // key outside the ones read here is ignored rather than refused.
    let Some(name) = request["name"].as_str() else {
        return validation("name is required");
    };
    if !name.ends_with('.') {
        return validation("name must be absolute");
    }
    // Observed against the live API of Selectel on 2026-12-08 (a probe of plain requests): an
    // owner name with an escaped label (`a\.b.<label>.<zone>.`) is refused with this answer.
    if name.contains('\\') {
        return (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({
                "error": "contains_space",
                "description": "Spaces are not allowed in DNS names",
                "location": "name",
            })),
        )
            .into_response();
    }
    let name = name.to_lowercase();
    if name != zone.name && !name.ends_with(&format!(".{}", zone.name)) {
        return validation("name is outside the zone");
    }
    let rtype = request["type"].as_str().unwrap_or("");
    if !TYPES.contains(&rtype) {
        return unknown_type();
    }
    if protected(&zone, &name, rtype) {
        return validation("this record set cannot be created");
    }
    let ttl = match validate_ttl(request.get("ttl")) {
        Ok(ttl) => ttl,
        Err(response) => return response,
    };
    let records = match validate_records(&name, rtype, &request["records"], &[]) {
        Ok(records) => records,
        Err(response) => return response,
    };
    let comment = match validate_comment(request.get("comment")) {
        Ok(comment) => comment,
        Err(response) => return response,
    };
    let mut inner = lock(&state);
    if inner
        .rrsets
        .iter()
        .any(|r| r.zone_id == zone_id && r.name == name && r.rtype == rtype)
    {
        return error(
            StatusCode::CONFLICT,
            "this_rrset_is_already_exists",
            Some("this rrset is already exists"),
        );
    }
    let rrset = Rrset {
        id: inner.new_id(),
        zone_id,
        name,
        rtype: rtype.to_owned(),
        ttl,
        comment,
        managed_by: None,
        records,
    };
    let before = inner.published();
    inner.rrsets.push(rrset.clone());
    inner.report(&before, Origin::Api);
    axum::Json(as_read_alone(&rrset)).into_response()
}

async fn rrset_update(
    State(state): State<Shared>,
    headers: HeaderMap,
    Path((zone_id, rrset_id)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let project = match authorize(&state, &headers) {
        Ok(project) => project,
        Err(response) => return response,
    };
    let zone = match own_zone(&state, &zone_id, &project) {
        Ok(zone) => zone,
        Err(response) => return response,
    };
    let Ok(Value::Object(request)) = serde_json::from_slice::<Value>(&body) else {
        return error(StatusCode::BAD_REQUEST, "malformed request body", None);
    };
    // The update form has `ttl`, `records` and `comment` only (`RRSetUpdateForm`).
    if request
        .keys()
        .any(|k| !matches!(k.as_str(), "ttl" | "records" | "comment"))
    {
        return validation("unexpected field");
    }
    let managed_by = match managed_by(&headers) {
        Ok(managed_by) => managed_by,
        Err(response) => return response,
    };
    // One guard from the lookup to the write: the records are checked against the rrset as it
    // is when it is replaced, and an rrset removed by another request is "not found", never an
    // update that is acknowledged and not applied.
    let mut inner = lock(&state);
    let Some((name, rtype, held)) = inner
        .rrsets
        .iter()
        .find(|r| r.id == rrset_id && r.zone_id == zone_id)
        .map(|r| {
            let held: Vec<String> = r.records.iter().map(|rec| rec.content.clone()).collect();
            (r.name.clone(), r.rtype.clone(), held)
        })
    else {
        return rrset_not_found();
    };
    if protected(&zone, &name, &rtype) {
        return validation("this record set cannot be edited");
    }
    let ttl = match validate_ttl(request.get("ttl")) {
        Ok(ttl) => ttl,
        Err(response) => return response,
    };
    let Some(records) = request.get("records") else {
        return validation("records are required");
    };
    let records = match validate_records(&name, &rtype, records, &held) {
        Ok(records) => records,
        Err(response) => return response,
    };
    let comment = match validate_comment(request.get("comment")) {
        Ok(comment) => comment,
        Err(response) => return response,
    };
    let before = inner.published();
    let Some(rrset) = inner
        .rrsets
        .iter_mut()
        .find(|r| r.id == rrset_id && r.zone_id == zone_id)
    else {
        return rrset_not_found();
    };
    rrset.ttl = ttl;
    rrset.records = records;
    // Observed against the live API of Selectel on 2026-12-08 (a probe of plain requests): an
    // update without `comment` keeps the comment, one with a comment replaces it; an update with
    // an `X-Managed-By` UUID leaves `managed_by` as it was (it stayed `null`).
    if request.contains_key("comment") {
        rrset.comment = comment;
    }
    let _ = managed_by;
    inner.report(&before, Origin::Api);
    StatusCode::NO_CONTENT.into_response()
}

/// The `X-Managed-By` header of `PATCH` and `DELETE`: absent, or a UUID.
// Source: the OpenAPI, header parameter `X-Managed-By` (not required; `anyOf` a string of
// format `uuid` or null).
fn managed_by(headers: &HeaderMap) -> Result<Option<String>, Response> {
    let Some(value) = headers.get("x-managed-by") else {
        return Ok(None);
    };
    // Observed against the live API of Selectel on 2026-12-08 (a probe of plain requests): a
    // delete with `X-Managed-By: not-a-uuid` is refused with 400 and a text that begins as
    // below, with `"location": "header.X-Managed-By"`; the rest of the text is the mock's own.
    match value.to_str() {
        Ok(text) if is_uuid(text) => Ok(Some(text.to_owned())),
        _ => Err(out_of_range(
            "Input should be a valid UUID, invalid character",
            "header.X-Managed-By",
        )),
    }
}

/// `text` is a UUID in its hyphenated hexadecimal form.
fn is_uuid(text: &str) -> bool {
    let groups: Vec<&str> = text.split('-').collect();
    groups.iter().map(|g| g.len()).eq([8, 4, 4, 4, 12])
        && groups
            .iter()
            .all(|g| g.bytes().all(|b| b.is_ascii_hexdigit()))
}

async fn rrset_delete(
    State(state): State<Shared>,
    headers: HeaderMap,
    Path((zone_id, rrset_id)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let project = match authorize(&state, &headers) {
        Ok(project) => project,
        Err(response) => return response,
    };
    let zone = match own_zone(&state, &zone_id, &project) {
        Ok(zone) => zone,
        Err(response) => return response,
    };
    // Observed against the live API of Selectel on 2026-12-08 (a probe of plain requests): a
    // delete with a JSON body `{}` is accepted and deletes the rrset; the body is ignored.
    let _ = body;
    if let Err(response) = managed_by(&headers) {
        return response;
    }
    let mut inner = lock(&state);
    if inner
        .rrsets
        .iter()
        .any(|r| r.id == rrset_id && r.zone_id == zone_id && protected(&zone, &r.name, &r.rtype))
    {
        return validation("this record set cannot be deleted");
    }
    let published = inner.published();
    let before = inner.rrsets.len();
    inner
        .rrsets
        .retain(|r| !(r.id == rrset_id && r.zone_id == zone_id));
    if inner.rrsets.len() == before {
        return rrset_not_found();
    }
    inner.report(&published, Origin::Api);
    StatusCode::NO_CONTENT.into_response()
}

#[cfg(test)]
mod tests {
    use super::{content_check, content_valid, is_uuid, rfc3339, served_txt};

    /// A string over 255 octets is served as its cuts of 255 octets; every other string as
    /// stored.
    #[test]
    fn long_txt_strings_are_served_in_cuts() {
        let long = "x".repeat(300);
        assert_eq!(
            served_txt(&format!("\"{long}\" \"b\"")),
            format!("\"{}\" \"{}\" \"b\"", "x".repeat(255), "x".repeat(45))
        );
        let escaped = format!("\"{}\\\"\\195\"", "y".repeat(254));
        assert_eq!(
            served_txt(&escaped),
            format!("\"{}\\\"\" \"\\195\"", "y".repeat(254))
        );
        for stored in ["\"a\" \"b\"", "\"\"", "\"in\\\"ner\"", "unquoted"] {
            assert_eq!(served_txt(stored), stored);
        }
    }

    #[test]
    fn content_is_checked_per_type() {
        for (rtype, content) in [
            ("A", "192.0.2.1"),
            ("AAAA", "2001:db8::1"),
            ("TXT", "\"hello, world!\""),
            ("CNAME", "origin.example."),
            ("ALIAS", "origin.example."),
            ("NS", "a.ns.example."),
            ("MX", "10 mail.example.org."),
            ("SRV", "10 20 30 example.org."),
            ("SRV", "0 0 0 ."),
            ("SSHFP", "1 1 7491973e5f8b39d5327cd4e08bc81b05f7710b49"),
            ("CAA", "128 issue \"ca.example.net\""),
            ("CAA", "0 iodef \"mailto:a b@example.org\""),
            // Accepted by the live API on 2026-12-06.
            ("TXT", "\"a\" \"b\""),
            ("TXT", "\"in\\\"ner\""),
            ("TXT", "\"back\\\\slash\""),
            ("TXT", "\"caf\\195\\169\""),
            ("TXT", "\"юникод\""),
            ("TXT", "\"v=DKIM1; k=rsa; p=abc\""),
            ("DNAME", "target.example.net."),
            ("SVCB", "1 svc.example.net. port=443"),
            ("SVCB", "0 alias.example.net."),
            (
                "HTTPS",
                "1 svc.example.net. alpn=h2,h3 port=8443 ipv4hint=192.0.2.1",
            ),
            ("CAA", "0 issue \"letsencrypt.org\""),
            ("CAA", "0 issue \"ca.example.net; account=\\\"x\\\"\""),
            ("CAA", "0 issue \"ca.example.net; policy=ev\""),
            ("CAA", "128 issuewild \";\""),
            ("TXT", "\"\""),
            ("HTTPS", "1 svc.example.net."),
            ("HTTPS", "1 . alpn=h2"),
            ("HTTPS", "1 . ipv6hint=2001:db8::1"),
            ("HTTPS", "1 . ipv4hint=192.0.2.1,192.0.2.2"),
            ("HTTPS", "1 . mandatory=alpn alpn=h2"),
            ("HTTPS", "1 . alpn=http/1.1,h2"),
            ("HTTPS", "0 alias.example.net."),
            (
                "SSHFP",
                "4 2 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            ),
            // The spelling the API stated in a refusal, then accepted from the client.
            ("HTTPS", "1 . alpn=h2 no-default-alpn"),
            ("HTTPS", "1 . ech=\"AEX+DQBBtgAgACAAAQABAAEAA3d3dwAA\""),
            ("HTTPS", "1 . key65000=\"abc\""),
            // Accepted by the live API on 2026-12-08.
            ("TXT", "\"\\256\""),
            ("HTTPS", "1 . alpn=h3-29"),
            ("HTTPS", "1 . alpn=h3-29,h2"),
            ("HTTPS", "1 . key65000=\"a-b\""),
            ("HTTPS", "1 . key65000=\"a b\""),
            ("HTTPS", "1 . mandatory=key65000 key65000=\"x\""),
            ("CNAME", "a\\.b.example.net."),
        ] {
            assert!(content_valid(rtype, content), "{rtype} {content}");
        }
        for (rtype, content) in [
            ("A", "192.0.2"),
            ("A", "192.0.2.1 "),
            ("AAAA", "192.0.2.1"),
            ("TXT", "unquoted"),
            ("CNAME", "origin.example"),
            ("MX", "mail.example.org."),
            ("MX", "70000 mail.example.org."),
            ("SRV", "10 20 example.org."),
            ("SSHFP", "5 1 abcd"),
            ("SSHFP", "1 3 abcd"),
            ("SSHFP", "1 1 abc"),
            ("CAA", "129 issue \"ca\""),
            ("CAA", "0 other \"ca\""),
            ("CAA", "0 issue ca"),
            ("TLSA", "3 1 1 abcd"),
            ("DNAME", ""),
            // Invented refusals of what was not observed.
            ("TXT", "\"unterminated"),
            ("TXT", "\"a\"  \"b\""),
            ("TXT", "\"a\" b"),
            ("TXT", "\"a\" "),
            ("TXT", "\"\\12\""),
            ("HTTPS", "1 . ech=AAAA"),
            ("HTTPS", "1 . alpn=h2 alpn=h3"),
            ("HTTPS", "1 . unknown=1"),
            ("TXT", "\"a\" \"b"),
            ("CAA", "0 issue \"a\" \"b\""),
            ("CAA", "0 issue \"open"),
            ("SVCB", "0 alias.example.net. port=443"),
            ("SVCB", "1"),
        ] {
            assert!(!content_valid(rtype, content), "{rtype} {content}");
        }
        assert!(content_valid("TXT", &format!("\"{}\"", "a".repeat(300))));
    }

    /// The refusals observed at the live API on 2026-12-08, with their texts.
    #[test]
    fn refusals_observed_on_2026_12_08_carry_their_text() {
        for (rtype, content, text) in [
            ("SVCB", "0 alias.example.net. port=443", "' port=443'"),
            ("HTTPS", "0 alias.example.net. alpn=h2", "' alpn=h2'"),
            (
                "HTTPS",
                "1 . foo=1",
                "SvcParam 'foo' is not recognized or in keyNNNN format",
            ),
            (
                "HTTPS",
                "1 . port=1 port=2",
                "Not in expected format (parsed as '1 . port=1')",
            ),
            (
                "HTTPS",
                "1 . alpn=\"h3-29\"",
                "Not in expected format (parsed as '1 . alpn=h3-29')",
            ),
            (
                "HTTPS",
                "1 . key65000=\"x\" mandatory=key65000",
                "Not in expected format (parsed as '1 . mandatory=key65000 key65000=\"x\"')",
            ),
            (
                "ALIAS",
                "target.example.net",
                "Not in expected format (parsed as 'target.example.net.')",
            ),
            (
                "SVCB",
                "0 alias.example.net",
                "Not in expected format (parsed as '0 alias.example.net.')",
            ),
            (
                "HTTPS",
                "1 svc.example.net alpn=h2",
                "Not in expected format (parsed as '1 svc.example.net. alpn=h2')",
            ),
            (
                "TXT",
                "\"a\"  \"b\"",
                "Not in expected format (parsed as '\"a\" \"b\"')",
            ),
            (
                "TXT",
                "\"abc",
                "Data field in DNS should end on a quote (\") in '\"abc'",
            ),
            (
                "TXT",
                "\"a\"x\"b\"",
                "Data field in DNS should start with quote (\") at position 3 of '\"a\"x\"b\"'",
            ),
            ("AAAA", "2001:db8::zz", "Invalid IPv6 address"),
            ("SSHFP", "4 2 xyz", "Unknown hexadecimal character '120'"),
            (
                "CAA",
                "0 issue ca.example.net",
                "Data field in DNS should start with quote (\") at position 8 of '0 issue ca.example.net'",
            ),
            (
                "CAA",
                "0 issue \"ca.example.net",
                "Data field in DNS should end on a quote (\") in '0 issue \"ca.example.net'",
            ),
        ] {
            assert_eq!(
                content_check(rtype, content),
                Err(text.to_owned()),
                "{rtype} {content}"
            );
        }
    }

    /// The refusals observed at the live API on 2026-12-06, with their texts.
    #[test]
    fn observed_refusals_carry_the_observed_text() {
        for (rtype, content, text) in [
            (
                "TXT",
                "hello",
                "Not in expected format (parsed as '\"hello\"')",
            ),
            (
                "TXT",
                "two words",
                "Data field in DNS should start with quote (\") at position 0 of 'two words'",
            ),
            (
                "TXT",
                "юникод",
                "Data field in DNS should start with quote (\") at position 0 of 'юникод'",
            ),
            (
                "CNAME",
                "target.example.net",
                "Not in expected format (parsed as 'target.example.net.')",
            ),
            ("CNAME", "www", "Not in expected format (parsed as 'www.')"),
            (
                "MX",
                "10 mx.example.net",
                "Not in expected format (parsed as '10 mx.example.net.')",
            ),
            (
                "HTTPS",
                "1 . alpn=\"h2\"",
                "Not in expected format (parsed as '1 . alpn=h2')",
            ),
            (
                "TXT",
                "\"a\"\"b\"",
                "Not in expected format (parsed as '\"a\" \"b\"')",
            ),
            (
                "HTTPS",
                "1 . no-default-alpn alpn=h2",
                "Not in expected format (parsed as '1 . alpn=h2 no-default-alpn')",
            ),
            (
                "HTTPS",
                "1 . port=443 alpn=h2",
                "Not in expected format (parsed as '1 . alpn=h2 port=443')",
            ),
            (
                "HTTPS",
                "1 . ech=AEX+DQBBtgAgACAAAQABAAEAA3d3dwAA",
                "Not in expected format (parsed as '1 . ech=\"AEX+DQBBtgAgACAAAQABAAEAA3d3dwAA\"')",
            ),
            (
                "HTTPS",
                "1 . key65000=abc",
                "Not in expected format (parsed as '1 . key65000=\"abc\"')",
            ),
            (
                "NS",
                "ns.example.net",
                "Not in expected format (parsed as 'ns.example.net.')",
            ),
            (
                "SRV",
                "10 20 5060 sip.example.net",
                "Not in expected format (parsed as '10 20 5060 sip.example.net.')",
            ),
            (
                "DNAME",
                "target.example.net",
                "Not in expected format (parsed as 'target.example.net.')",
            ),
            (
                "A",
                "not-an-address",
                "while parsing IP address, expected digits at position 0 in 'not-an-address'",
            ),
        ] {
            assert_eq!(
                content_check(rtype, content).unwrap_err(),
                text,
                "{rtype} {content}"
            );
        }
    }

    #[test]
    fn timestamps_are_rfc3339() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00.000000Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00.000000Z");
        assert_eq!(rfc3339(4_102_444_799), "2099-12-31T23:59:59.000000Z");
    }

    #[test]
    fn managed_by_is_a_uuid() {
        assert!(is_uuid("00000000-0000-4000-8000-0000000000aa"));
        assert!(is_uuid("0A1B2C3D-4E5F-6789-ABCD-EF0123456789"));
        for text in [
            "",
            "terraform",
            "00000000000040008000000000000000",
            "00000000-0000-4000-8000-0000000000a",
            "00000000-0000-4000-8000-0000000000aaa",
            "0000000g-0000-4000-8000-0000000000aa",
            "00000000-0000-4000-8000-0000000000aa-",
        ] {
            assert!(!is_uuid(text), "{text}");
        }
    }
}
