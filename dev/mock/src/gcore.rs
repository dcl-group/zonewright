//! Mock of the Gcore Managed DNS API (DNS API v2).
//!
//! The API, its sources and the answers this mock invents where the documentation is silent are
//! described in the shared core, which the EdgeCenter mock (`crate::edgecenter`) runs too, with
//! EdgeCenter's answers. Gcore's own:
//!
//! - the zone is answered as itself (`ItemZoneResponse`, the Gcore spec; lego decodes
//!   `{"name": …}`), not wrapped;
//! - an rrset's per-query selection is `pickers` (`InputRRSet.pickers`, the Gcore spec);
//! - a delete answers `200` with `{}` (`DeleteRRSetResponse`);
//! - a create of an rrset that exists answers `409` with `{"error":"rrset is already exists"}`:
//!   observed against the live API of Gcore on 2026-12-06 (plain requests), where the spec
//!   documents only `400` for the create;
//! - an rrset written without `ttl`, or with `ttl` 0, gets 600; a `ttl` above 2147483647 is `400`
//!   ("TTL value must be a number, with a minimum value of 1, and a maximum value of
//!   2147483647"). Observed against the live API of Gcore on 2026-12-07 (probe of plain
//!   requests: no `ttl` and 0 stored and served as 600, 2147483647 stored and served,
//!   2147483648 refused with that text); the spec says the default is 300;
//! - the API lists no SOA rrset and answers a read of the apex SOA with `404` (observed on
//!   2026-12-07): the mock holds none unless a test inserts one;
//! - a zone the account does not hold is `404` for the zone, its rrsets and its listing (observed
//!   on 2026-12-07, `{"error":"get zone by name: zone is not found"}`; the mock's texts differ);
//! - the record types are those of `OutputRRSet.type`: A, AAAA, NS, CNAME, MX, TXT, SRV, SOA, PTR,
//!   SVCB, HTTPS, CAA, DS;
//! - the answers listed at the shared core's `Flavor::gcore_observed` (2026-12-07): a `PUT` of a
//!   missing rrset creates it (`200`); a read of a name with a trailing dot, in upper case or
//!   outside the zone is `404` ("record is not found"); `id` and `filter_set_id` members of a
//!   write are ignored; pickers are answered as `filters` too, with a non-zero `filter_set_id`;
//!   a TXT string of more than 4000 characters is `400`; an SVCB target is stored with the
//!   trailing dot; `401` says "invalid or expired permanent token";
//! - a TXT string carries backslash escapes and loses a surrounding pair of double quotes when
//!   written, as observed against the live API of Gcore on 2026-12-07: the listing states the
//!   string as stored, and what is published is the string with `\DDD` read as an octet and `\`
//!   before any other character as that character, a `\` at the end as nothing (the shared core's
//!   `served`); a CAA value is published by the same rules.
//!
//! Sources: <https://docs.gcore.com/api-reference/dns>, <https://api.gcore.com/dns/docs/swagger.yaml>,
//! lego `providers/dns/internal/gcore` and dns-update `src/providers/gcore.rs`.
//!
//! What is shared with the EdgeCenter mock (paths, auth, paging, content checks, invented
//! answers):
//!
//! - every path is below `/dns/v2`; the client's `base_url` is [`GcoreMock::base_url`];
//! - the token is sent as `Authorization: APIKey <token>`; anything else is `401`;
//! - zones and rrsets are listed in pages of [`Seed::page_size`] (`offset`, `limit`), with
//!   `total_amount`;
//! - an rrset is addressed by zone, owner name (fully qualified, without the trailing dot) and
//!   type; a missing zone or rrset is `404`; a `PUT` of a missing rrset is `404`;
//! - `content` is checked per type as dns-update writes it; SOA and the apex NS cannot be
//!   written;
//! - error bodies are `{"error": "…"}`.
//!
//! A test holds a [`GcoreMock`]. It dereferences to the [`MockServer`], so the request log and
//! the fault queue of the shared harness work as usual:
//!
//! ```text
//! let mock = GcoreMock::start(Seed::standard()).await;
//! mock.faults().push(Fault::on("PUT", "/dns/v2/zones/*/*/TXT").status(500));
//! // ... drive the client against mock.base_url() ...
//! assert_eq!(mock.control().txt_values("_acme-challenge.example.org"), ["v1"]);
//! ```
//!
//! The mock is a [`ChangeSource`]: it reports every change of its published records (enabled
//! records, in every zone) through [`GcoreMock::changes`], and a `link::link`
//! serves them over DNS. The `enabled` flag of a zone does not change what is published.
//! [`Control::reset`] returns the mock to its seed.

use std::net::{Ipv4Addr, SocketAddr};
use std::ops::Deref;

use axum::http::StatusCode;

use crate::MockServer;
use crate::changes::{ChangeSource, Changes, Published};
use crate::gcore_shared::{self, Flavor};

pub use crate::gcore_shared::{API_PATH, Control, Paging, Record, Rrset, Seed, Zone};

/// Gcore's answers where the two forks of the API differ.
pub(crate) static FLAVOR: Flavor = Flavor {
    selection: "pickers",
    create_exists: StatusCode::CONFLICT,
    delete_status: StatusCode::OK,
    zone_wrapped: false,
    types: &[
        "A", "AAAA", "NS", "CNAME", "MX", "TXT", "SRV", "SOA", "PTR", "SVCB", "HTTPS", "CAA", "DS",
    ],
    txt_escapes: true,
    default_ttl: 600,
    zero_ttl_is_default: true,
    max_ttl: 2_147_483_647,
    gcore_observed: true,
    // `InputZone` of the Gcore spec; `name` is its one required member.
    zone_input: &[
        "contact",
        "enabled",
        "expiry",
        "meta",
        "name",
        "nx_ttl",
        "primary_server",
        "refresh",
        "retry",
        "serial",
    ],
    zone_required: &["name"],
    idn_name: false,
    // The default NS of a new zone: "Gcore automatically adds the default NS records for
    // `ns1.gcorelabs.net` and `ns2.gcdn.services`"
    // (<https://docs.gcore.com/dns/manage-a-dns-zone>); its SOA's primary server is not
    // documented, and the first is taken.
    primary_server: "ns1.gcorelabs.net.",
};

/// A running Gcore mock. Dereferences to its [`MockServer`] for the request log and the fault
/// queue; [`GcoreMock::control`] reads and changes the state.
#[derive(Debug)]
pub struct GcoreMock {
    server: MockServer,
    control: Control,
}

impl Deref for GcoreMock {
    type Target = MockServer;

    fn deref(&self) -> &MockServer {
        &self.server
    }
}

impl GcoreMock {
    /// Starts the mock with `seed` on `127.0.0.1` with an ephemeral port.
    pub async fn start(seed: Seed) -> Self {
        Self::start_on(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), seed).await
    }

    /// Starts the mock with `seed` on `addr` ([`MockServer::start_on`]). On an address other than
    /// loopback, for an isolated test network only.
    pub async fn start_on(addr: SocketAddr, seed: Seed) -> Self {
        let (server, control) = gcore_shared::start(addr, seed, &FLAVOR).await;
        Self { server, control }
    }

    /// The API endpoint, for the client's `base_url`.
    pub fn base_url(&self) -> String {
        self.server.url(API_PATH)
    }

    /// The state control.
    pub fn control(&self) -> &Control {
        &self.control
    }
}

impl ChangeSource for GcoreMock {
    fn changes(&self) -> &Changes {
        &self.control.changes
    }

    fn published(&self) -> Published {
        gcore_shared::published(&self.control)
    }
}
