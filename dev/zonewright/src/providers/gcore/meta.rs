//! Metadata of the Gcore provider: configuration fields, capabilities and defaults.
//!
//! Present in every build. The client and the shared code of `providers::gcore_shared` carry the
//! references to the provider's documentation (hard rule 3).
//!
//! Capabilities describe what this version of the crate implements: `check`, `list_zones`, the
//! record-level operations for the types whose content form a source establishes (the shared
//! `content.rs` gives the sources and the observations; SOA is in the API's type list, but the
//! API serves none), and the TXT value operations on any value
//! the client can escape (the shared `content.rs`).

use std::time::Duration;

use crate::id::ProviderId;
use crate::meta::{
    ApexNs, Capabilities, ConfigField, FieldKind, Preconditions, ProviderDefaultTtl, ProviderMeta,
    SoaSerial, TtlSupport, TxtBoundarySupport, TypeSet, ValueGuarantee,
};
use crate::record::RecordType;

/// The metadata of Gcore.
pub(crate) static META: ProviderMeta = ProviderMeta {
    id: ProviderId::Gcore,
    name: "Gcore",
    verified: true,
    // Source: lego providers/dns/internal/gcore/provider.go:19 (`DefaultPropagationTimeout =
    // 360 * time.Second`), which lego's Gcore provider uses (providers/dns/gcore/gcore.go).
    // Gcore's documentation states no time for a change to reach its name servers (its record
    // guide, <https://docs.gcore.com/dns/dns-records/manage-dns-records-non-advanced-interface-mode>,
    // speaks only of the TTL resolvers cache for). Observed against the live API of Gcore on
    // 2026-12-07 (the live series and probes): every write was served by every name server within
    // 4.5 s, far within half of the default, which stays.
    default_propagation_timeout: Some(Duration::from_secs(360)),
    fields: FIELDS,
    constraints: &[],
    capabilities: CAPABILITIES,
};

/// Settings keys (non-secret) and credentials keys (secret).
const FIELDS: &[ConfigField] = &[
    ConfigField {
        key: "api_token",
        secret: true,
        required: true,
        kind: FieldKind::Text,
        default: None,
        label: "Permanent API token",
        help: "A permanent API token of the Gcore account with a Managed DNS role that may change records.",
        advanced: false,
    },
    ConfigField {
        key: "ttl",
        secret: false,
        required: false,
        kind: FieldKind::Ttl {
            min: 1,
            max: 2_147_483_647,
            provider_default: false,
        },
        default: Some("300"),
        label: "Record TTL, s",
        help: "TTL of a new rrset, in seconds; the account's plan may set a higher minimum.",
        advanced: true,
    },
    ConfigField {
        key: "base_url",
        secret: false,
        required: false,
        kind: FieldKind::Url,
        default: Some("https://api.gcore.com/dns"),
        label: "DNS API URL",
        help: "Endpoint of the provider's API; change it only to point the client at a test server.",
        advanced: true,
    },
];

/// What this version of the crate implements for Gcore.
const CAPABILITIES: Capabilities = Capabilities {
    list_zones: true,
    list_rrsets: true,
    get_rrset: true,
    set_rrset: true,
    delete_rrset: true,
    add_txt_value: true,
    remove_txt_value: true,
    // PTR, HTTPS, SVCB and DS: observed against the live API of Gcore on 2026-12-07 (the probe
    // `types`; the shared `content.rs` gives the forms).
    record_types: TypeSet::Listed(&[
        RecordType::A,
        RecordType::AAAA,
        RecordType::CAA,
        RecordType::CNAME,
        RecordType::DS,
        RecordType::HTTPS,
        RecordType::MX,
        RecordType::NS,
        RecordType::PTR,
        RecordType::SRV,
        RecordType::SVCB,
        RecordType::TXT,
    ]),
    // SOA is not among the types: the API's type list names it, but the API holds none.
    // Observed against the live API of Gcore on 2026-12-07 (`live_gcore_assumptions` and
    // `live_gcore_read_only`): a read of the apex SOA rrset was answered `404`, and the record
    // listing of the zone held its NS rrset alone. The zone's name servers serve an SOA of their
    // own making.
    read_only_types: &[],
    // Any value at both levels, written with backslash escapes as observed against the live API
    // of Gcore on 2026-12-07 (the shared `content.rs` gives the observations), the empty value
    // and control octets included. Refused, by the TXT value operations before any request and
    // by `set_rrset` after its read and before any write: a value that is not UTF-8 (it cannot
    // be a JSON string) and one whose string has more than 4000 characters (the API refuses it).
    txt_plain_only: false,
    // The rrset is replaced whole by PUT, which carries no condition (design section 3.5).
    txt_values: ValueGuarantee::ReadThenWrite,
    preconditions: Preconditions::ReadThenWrite,
    // One POST or PUT carries the whole rrset with its TTL.
    atomic_rrset_write: true,
    // One TTL per rrset (`InputRRSet.ttl`, `uint32`). The spec documents no range; the API
    // states one when it refuses a TTL above it. Observed against the live API of Gcore on
    // 2026-12-05 (`live_gcore_probes`, a zone on the Free plan) and on 2026-12-07 (probe of plain
    // requests on the same plan): TTL 1 and 119 are refused with `400` ("You can not use ttl
    // values less than 120s on the Free plan."), which the client reports as `Rejected`; 120,
    // 121 and 2147483647 are stored and served as written; 2147483648 is refused with `400`
    // ("TTL value must be a number, with a minimum value of 1, and a maximum value of
    // 2147483647"), and 4294967296 too; TTL 0 is taken as no TTL and stored as 600. So the
    // client's range is the one the API states, 1 to 2147483647, and the plan's minimum above 1
    // is left to the API (the client cannot know the plan). Gcore's DNS overview
    // (<https://docs.gcore.com/dns>) states the minimum TTL per plan: 120 s on Free, 30 s on Pro,
    // 1 s on Enterprise; the client's minimum is the Enterprise plan's.
    ttl: TtlSupport::PerRrset {
        min: 1,
        max: 2_147_483_647,
    },
    // The client always sends a TTL. An rrset written without `ttl` gets 600, which a read shows
    // as a number: there is no TTL of the provider's own to read or ask for. Observed against the
    // live API of Gcore on 2026-12-07 (probe of plain requests: a create without `ttl` and one
    // with `ttl` 0 were stored and served with 600); the spec says `default: 300`.
    provider_default_ttl: ProviderDefaultTtl::Absent,
    asynchronous: false,
    list_is_transfer: false,
    cancel_safe: true,
    check_and_list_zones_cancel_safe: true,
    staged_changes: false,
    provider_added_records: &[],
    // Not offered by this version of the client (design sections 2.6 and 3.6 decide per
    // provider): TXT records in the kept reading (two strings in one `content` were refused with
    // `400` and quotes are text, observed against the live API of Gcore on 2026-12-07); the SOA,
    // which the shared code reads and writes as the zone's settings (`PUT /v2/zones/{name}`,
    // "Update DNS zone and SOA record.", the Gcore spec) but which waits for a probe in a
    // throwaway zone; writes of the apex NS rrset, which wait for the same probe.
    txt_boundaries: TxtBoundarySupport::NotKept,
    get_soa: false,
    update_soa: false,
    soa_fields: &[],
    soa_fields_by_plan: &[],
    soa_serial: SoaSerial::Unknown,
    apex_ns: ApexNs::NotWritable,
};
