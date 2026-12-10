//! Metadata of the Timeweb Cloud provider: configuration fields, capabilities and defaults.
//!
//! Present in every build. Field keys, defaults and ranges are those of the earlier TXT-only
//! implementation, with the changes listed in design section 11.3; the client carries the
//! references to the provider's documentation (hard rule 3).
//!
//! Capabilities describe what this version of the crate implements: `check`, `list_zones`, the
//! TXT value operations and the record-level operations for the types whose write fields and
//! listing fields the API description or an observed answer of the live API establishes (see
//! `records.rs`).

use std::time::Duration;

use crate::id::ProviderId;
use crate::meta::{
    AddedWhen, ApexNs, Capabilities, ConfigField, FieldKind, Preconditions, ProviderAddedRecord,
    ProviderDefaultTtl, ProviderMeta, SoaSerial, TtlSupport, TxtBoundarySupport, TypeSet,
    ValueGuarantee,
};
use crate::record::RecordType;

/// The metadata of Timeweb Cloud.
pub(crate) static META: ProviderMeta = ProviderMeta {
    id: ProviderId::TimewebCloud,
    name: "Timeweb Cloud",
    verified: true,
    // Observed against the live API of Timeweb Cloud on 2026-12-06
    // (`live_timeweb_cloud_add_and_remove`, `live_timeweb_cloud_record_round_trip`, four waits
    // at the zone's four name servers): a change was served by `ns4.timeweb.org` after 81 to
    // 250 s, by `ns1.timeweb.ru` and `ns2.timeweb.ru` after 255 to 305 s and by
    // `ns3.timeweb.org` after 354 to 583 s. The general default of 300 s was too short in every
    // wait.
    // In a probe of the same day the name servers were asked 6, 11 and 16 minutes after the
    // last write: `ns1.timeweb.ru`, `ns2.timeweb.ru` and `ns4.timeweb.org` served everything at
    // the first look, `ns3.timeweb.org` (still at the old SOA serial at 6 minutes) at the second.
    // The later runs of `live_timeweb_cloud_assumptions` that day waited for every name server
    // eight times: 286 to 585 s in five of them, and 757, 760 and 869 s in the other three. A wait
    // of 869 s leaves too little margin below 900 s, hence 1200 s.
    // Observed against the live API of Timeweb Cloud on 2026-12-07 (the five live tests and the
    // probes of that night): waits of 636 to 818 s for every name server, and 871 s for the
    // experiment of `live_timeweb_cloud_assumptions` (a name asked for before it existed). The
    // largest wait seen, 871 s, is above half of 1200 s, so the default is at least twice it, in
    // whole minutes (`TESTING_PROVIDERS.md`, step 13), giving the previous default of 1800 s.
    // Observed against the live API of Timeweb Cloud on 2026-12-09 (live_timeweb_cloud_assumptions).
    // Every authoritative server agreed after 928.1 s in the longest completed wait. The default
    // is twice that wait rounded up to whole minutes (step 13 of `TESTING_PROVIDERS.md`).
    default_propagation_timeout: Some(Duration::from_secs(1860)),
    fields: FIELDS,
    constraints: &[],
    capabilities: CAPABILITIES,
};

/// Settings keys (non-secret) and credentials keys (secret).
const FIELDS: &[ConfigField] = &[
    ConfigField {
        key: "token",
        secret: true,
        required: true,
        kind: FieldKind::Text,
        default: None,
        label: "API token",
        help: "An API token from the API and Terraform section of the Timeweb Cloud panel.",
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
        default: Some("600"),
        label: "Record TTL, s",
        help: "TTL of new records, in seconds; 600 is what the provider gives a record written without one.",
        advanced: true,
    },
    ConfigField {
        key: "min_request_interval_ms",
        secret: false,
        required: false,
        kind: FieldKind::Integer { min: 0, max: 60000 },
        default: Some("60"),
        label: "Minimum request interval, ms",
        help: "Minimum time between two requests to the provider, in milliseconds; 0 turns the spacing off.",
        advanced: true,
    },
    ConfigField {
        key: "base_url",
        secret: false,
        required: false,
        kind: FieldKind::Url,
        default: Some("https://api.timeweb.cloud/api"),
        label: "API URL",
        help: "Endpoint of the provider's API; change it only to point the client at a test server.",
        advanced: true,
    },
];

/// What this version of the crate implements for Timeweb Cloud.
const CAPABILITIES: Capabilities = Capabilities {
    list_zones: true,
    list_rrsets: true,
    get_rrset: true,
    set_rrset: true,
    delete_rrset: true,
    add_txt_value: true,
    remove_txt_value: true,
    // The types whose create object (`create-dns-v2`) and listing fields the API description or
    // an observed answer gives. The description's listing schema (`dns-record`) has no fields
    // for the port and the target of an SRV record.
    // Observed against the live API of Timeweb Cloud on 2026-12-06 (a plain `POST` of an SRV
    // record, `GET`s of two listings and queries of the zone's name servers; `records.rs`,
    // "SRV"): the listing states `data.host`, `data.port`, `data.priority`, `data.service` and
    // `data.protocol`; the create has no weight and the record is served with the weight 0. So
    // SRV is a record-level type, written with the weight 0 only. The API documents no other
    // type.
    record_types: TypeSet::Listed(&[
        RecordType::A,
        RecordType::AAAA,
        RecordType::CNAME,
        RecordType::MX,
        RecordType::SRV,
        RecordType::TXT,
    ]),
    read_only_types: &[],
    // Observed against the live API of Timeweb Cloud on 2026-12-06 (plain `POST`s of TXT
    // records and queries of the name servers; `txt.rs`): a value with a space inside and one
    // of 300 characters were accepted, listed and served as sent (the long one as two strings);
    // a value with `"`, with `\` or outside ASCII is refused, and spaces at the ends are
    // trimmed. So the value operations take more than plain values; the client's own check
    // (`TxtBase::check_value`) refuses, before any request, what the API refuses or changes.
    txt_plain_only: false,
    // Every value is a record of its own, created and deleted by identifier (design section
    // 3.5); the client deletes no record it did not write (`subdomains.rs`).
    txt_values: ValueGuarantee::PerValue,
    // No request carries a condition on the rrset as read.
    preconditions: Preconditions::ReadThenWrite,
    // Individual records with IDs: a replacement is several requests (creates, then deletes).
    atomic_rrset_write: false,
    // Every record has its own `ttl` (a number of seconds); no range is documented.
    // Observed against the live API of Timeweb Cloud on 2026-12-07 (probe of plain requests,
    // `config.rs`): 0 is refused, 1 to 2147483647 is stored and served as sent, and a larger
    // number is stored as 2147483647.
    ttl: TtlSupport::PerRecord {
        min: 1,
        max: 2_147_483_647,
    },
    // Observed against the live API of Timeweb Cloud on 2026-12-06 (`live_timeweb_cloud_probes`,
    // `live_timeweb_cloud_add_and_remove`, and plain requests of a probe): an AAAA, a TXT and
    // an A record created without `ttl` were answered, listed and served with TTL 600; a
    // `PATCH` without `ttl` set the TTL of a record to 600, from 3600 and again from 120. So
    // what the provider does for a write without a TTL is fill in the number 600, and no
    // listing states a record without a TTL: every record has an explicit TTL and no read
    // reports "the provider's default". That is `Absent` (decided by the maintainer on
    // 2026-12-06; design section 13.4, item 25): a request for the provider's default is
    // refused before any request, the `ttl` setting is a number (default 600), and every
    // create and update states its TTL.
    provider_default_ttl: ProviderDefaultTtl::Absent,
    asynchronous: false,
    list_is_transfer: false,
    // A call dropped part-way leaves nothing a repeat does not settle: a subdomain added before
    // the create is found by the repeat, whose create then goes through; a TXT value created is
    // found by the repeat (`AlreadyPresent`); a replacement or delete cut short is read again and
    // finished. The provider's TXT record at a new subdomain is what a completed call leaves as
    // well, since the client deletes nothing it did not write (decided by the maintainer on
    // 2026-12-07, `subdomains.rs`); it was the one reason this flag was false.
    cancel_safe: true,
    check_and_list_zones_cancel_safe: true,
    staged_changes: false,
    // Observed against the live API of Timeweb Cloud on 2026-12-06 (`subdomains.rs`, "The
    // provider's TXT record at a new subdomain"): right after `POST
    // /v1/domains/{zone}/subdomains/label` the zone's listing showed a TXT record
    // `v=spf1 include:_spf.timeweb.ru ~all` at `label` that no request had created, as at each
    // subdomain the live tests had added that day, and the name servers served it. The client
    // deletes no record it did not write (decided by the maintainer on 2026-12-07, design
    // section 13.3, decision 129), so it stays.
    provider_added_records: &[ProviderAddedRecord {
        rtype: RecordType::TXT,
        data: Some("\"v=spf1 include:_spf.timeweb.ru ~all\""),
        when: AddedWhen::NewSubdomain,
    }],
    // Not offered (design section 11.3). The kept reading: the API carries a TXT record
    // as the value itself, one string (`records.rs`; observed on 2026-12-06 and 2026-12-07). The
    // SOA: the API has none. The apex NS rrset: NS is not among `record_types`, an NS create was
    // refused (observed on 2026-12-07). Who moves the serial is a fact of the provider, stated
    // below.
    txt_boundaries: TxtBoundarySupport::NotKept,
    get_soa: false,
    update_soa: false,
    soa_fields: &[],
    soa_fields_by_plan: &[],
    // Observed at the zone's name servers on 2026-12-06 to 2026-12-08 (the client's `records.rs`):
    // the SOA serial advanced after each change of the zone through the API. The API has no SOA.
    soa_serial: SoaSerial::Provider,
    apex_ns: ApexNs::NotWritable,
};
