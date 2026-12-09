//! Metadata of the Yandex Cloud provider: configuration fields, capabilities and defaults.
//!
//! Present in every build. Field keys, defaults and ranges are those of the earlier TXT-only
//! implementation, with the changes listed in design section 11.3; the client carries the
//! references to the provider's documentation (hard rule 3).
//!
//! Capabilities describe what this version of the crate implements: `check`, `list_zones`, the
//! record-level operations for the types whose data form a source establishes (the client's
//! `records.rs` gives the sources), TXT records in the kept reading, `get_soa` and `update_soa`
//! of every SOA field, the NS rrset at the zone apex, and the TXT value operations on values of
//! any bytes.

use crate::id::ProviderId;
use crate::meta::{
    ApexNs, Capabilities, ConfigField, FieldConstraint, FieldKind, JsonShape, Preconditions,
    ProviderDefaultTtl, ProviderMeta, SoaSerial, TtlSupport, TxtBoundarySupport, TypeSet,
    ValueGuarantee,
};
use crate::record::{RecordType, SoaField};

/// The metadata of Yandex Cloud.
pub(crate) static META: ProviderMeta = ProviderMeta {
    id: ProviderId::YandexCloud,
    name: "Yandex Cloud",
    verified: true,
    // No provider-specific value: the application uses its own default. Observed against the
    // live API of Yandex Cloud on 2026-12-06 (the live tests of this client, which ask the
    // zone's two name servers after each write): a new record set was served at the first look,
    // milliseconds after the write returned, and a removed one was no longer served about 6
    // seconds after its removal. The field is for a provider known to need more or less than
    // usual (`ProviderMeta`), and the provider states no recommendation (design section 11.3);
    // one day's runs on one zone show nothing unusual, so none is stated.
    default_propagation_timeout: None,
    fields: FIELDS,
    // The client's `config.rs` (`validate`): refused when there is neither a folder nor a zone
    // in `zone_ids`; both together are accepted (zones listed in `zone_ids` are used by their
    // ID, every other zone is looked up in the folder).
    constraints: &[FieldConstraint::AtLeastOne(&["folder_id", "zone_ids"])],
    capabilities: CAPABILITIES,
};

/// Settings keys (non-secret) and credentials keys (secret).
const FIELDS: &[ConfigField] = &[
    ConfigField {
        key: "folder_id",
        secret: false,
        required: false,
        kind: FieldKind::Text,
        default: None,
        label: "Folder ID",
        help: "The folder whose public zones are used; at least one of folder_id and zone_ids is required.",
        advanced: false,
    },
    ConfigField {
        key: "zone_ids",
        secret: false,
        required: false,
        kind: FieldKind::Json {
            shape: JsonShape::Object,
        },
        default: None,
        label: "Zone IDs (JSON)",
        help: "A JSON object mapping zone names to zone IDs, for accounts whose role is granted on zones; at least one of folder_id and zone_ids is required.",
        advanced: true,
    },
    ConfigField {
        key: "authorized_key",
        secret: true,
        required: true,
        kind: FieldKind::Json {
            shape: JsonShape::Object,
        },
        default: None,
        label: "Service account authorized key (JSON)",
        help: "The authorized key of a service account with the dns.editor role on the zones to manage.",
        advanced: false,
    },
    ConfigField {
        key: "ttl",
        secret: false,
        required: false,
        kind: FieldKind::Ttl {
            min: 60,
            max: 604800,
            provider_default: false,
        },
        default: Some("60"),
        label: "Record TTL, s",
        help: "TTL of a new rrset, in seconds.",
        advanced: true,
    },
    ConfigField {
        key: "operation_poll_ms",
        secret: false,
        required: false,
        kind: FieldKind::Integer {
            min: 250,
            max: 60000,
        },
        default: Some("1000"),
        label: "Polling interval, ms",
        help: "Interval between two polls of a provider-side operation, in milliseconds; at least 250.",
        advanced: true,
    },
    ConfigField {
        key: "dns_url",
        secret: false,
        required: false,
        kind: FieldKind::Url,
        default: Some("https://dns.api.cloud.yandex.net/dns/v1"),
        label: "DNS API URL",
        help: "Endpoint of the provider's API; change it only to point the client at a test server.",
        advanced: true,
    },
    ConfigField {
        key: "iam_url",
        secret: false,
        required: false,
        kind: FieldKind::Url,
        default: Some("https://iam.api.cloud.yandex.net/iam/v1/tokens"),
        label: "IAM token URL",
        help: "Endpoint of the provider's API; change it only to point the client at a test server.",
        advanced: true,
    },
    ConfigField {
        key: "operation_url",
        secret: false,
        required: false,
        kind: FieldKind::Url,
        default: Some("https://operation.api.cloud.yandex.net/operations"),
        label: "Operation API URL",
        help: "Endpoint of the provider's API; change it only to point the client at a test server.",
        advanced: true,
    },
];

/// What this version of the crate implements for Yandex Cloud.
const CAPABILITIES: Capabilities = Capabilities {
    list_zones: true,
    list_rrsets: true,
    get_rrset: true,
    set_rrset: true,
    delete_rrset: true,
    add_txt_value: true,
    remove_txt_value: true,
    // The types of the Cloud DNS record types page (design section 11.2), and TLSA, which the
    // page does not list and the API accepts (observed on 2026-12-06; the client's `records.rs`
    // records the discrepancy).
    record_types: TypeSet::Listed(&[
        RecordType::A,
        RecordType::AAAA,
        RecordType::ANAME,
        RecordType::CAA,
        RecordType::CNAME,
        RecordType::HTTPS,
        RecordType::MX,
        RecordType::NS,
        RecordType::PTR,
        RecordType::SOA,
        RecordType::SRV,
        RecordType::SVCB,
        RecordType::TLSA,
        RecordType::TXT,
    ]),
    // Created with the zone and never written by `set_rrset`; `update_soa` changes its fields
    // (design section 3.4; the client's `records.rs` and `soa.rs`).
    read_only_types: &[RecordType::SOA],
    // A value of any bytes is written as quoted strings with the escapes `\"`, `\\` and `\DDD`,
    // which the API was observed to take and its name servers to serve as the octets they
    // denote (2026-12-06; the client's `txt.rs`).
    txt_plain_only: false,
    // Every write carries the old set in the strict call's deletions (design sections 3.4 and
    // 3.5).
    txt_values: ValueGuarantee::Conditional,
    preconditions: Preconditions::Atomic,
    // One `updateRecordSets` call replaces the record set (design section 11.1).
    atomic_rrset_write: true,
    // What the API accepts for a TTL a caller requests: 0 to 2147483647
    // (https://yandex.cloud/en/docs/dns/api-ref/DnsZone/updateRecordSets, `ttl`). The narrower
    // range of the `ttl` setting (config.rs) concerns the configured default only.
    // Observed against the live API of Yandex Cloud on 2026-12-06 (`live_yandex_cloud_probes`:
    // `set_rrset` with each bound, then `get_rrset`): a record set with the TTL 0 and one with
    // the TTL 2147483647 were accepted and read back with that TTL. The standard probe `ttl` of
    // 2026-12-07 (plain requests): 1, 59 and 604801 are stored and served as sent, 0 and
    // 2147483647 are served as sent too, a set sent without a TTL is stored with 0 (and every
    // answer leaves out a TTL of 0), and 2147483648 and -1 are refused with `400`, code 3,
    // "Value must be in the range of 0 to 2147483647": the range is the API's own.
    ttl: TtlSupport::PerRrset {
        min: 0,
        max: 2_147_483_647,
    },
    provider_default_ttl: ProviderDefaultTtl::Absent,
    // A write is answered with an `Operation`, which the API documents as possibly unfinished.
    // Every one observed on 2026-12-06 was finished in that answer (the client's `api.rs`).
    asynchronous: true,
    list_is_transfer: false,
    cancel_safe: true,
    check_and_list_zones_cancel_safe: true,
    staged_changes: false,
    provider_added_records: &[],
    // Observed against the live API of Yandex Cloud on 2026-12-06, 2026-12-07 and 2026-12-09
    // (design section 2.6; the client's `txt.rs` and `records.rs`, "TXT records in the kept
    // reading"): quoted strings are listed as sent and served as those strings.
    txt_boundaries: TxtBoundarySupport::Kept,
    // Observed against the live API of Yandex Cloud on 2026-12-09 (a probe of plain requests in
    // a throwaway zone that was never delegated, its assigned name servers answering it; the
    // client's `soa.rs`): every SOA field and the TTL of the SOA set, MNAME included, changed by
    // an `updateRecordSets` that deletes the set as read and adds the new one, was taken, read
    // back and served at once.
    get_soa: true,
    update_soa: true,
    soa_fields: &SoaField::ALL,
    soa_fields_by_plan: &[],
    // Documented (Cloud DNS, concepts, "Resource records", SOA): the service "does not change
    // the `SERIAL` field value"; "increase the value in this field manually"
    // (https://yandex.cloud/en/docs/dns/concepts/resource-record). Observed on 2026-12-09 (the
    // same probe): an A record set written below the apex left the serial as it was, read and
    // served; a smaller serial was taken, so the API applies no serial arithmetic.
    soa_serial: SoaSerial::Application,
    // Observed on 2026-12-09 (the same probe; the client's `records.rs`, "The NS rrset at the
    // zone apex"): the apex NS set widened by a target, the extra target alone without the
    // provider's servers, and the set as read were each taken, read back and served.
    apex_ns: ApexNs::Writable,
};
