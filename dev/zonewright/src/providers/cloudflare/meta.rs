//! Metadata of the Cloudflare provider: configuration fields, capabilities and defaults.
//!
//! Present in every build. Field keys, defaults and ranges are those of the earlier TXT-only
//! implementation, with the changes listed in design section 11.3; the client carries the
//! references to the provider's documentation (hard rule 3).
//!
//! Capabilities describe what this version of the crate implements: `check`, `list_zones`, the
//! record-level operations for the types whose fields the sources establish (see the client's
//! `records.rs`) and the TXT value operations.

use std::time::Duration;

use crate::id::ProviderId;
use crate::meta::{
    ApexNs, Capabilities, ConfigField, FieldKind, Preconditions, ProviderDefaultTtl, ProviderMeta,
    SoaSerial, TtlSupport, TxtBoundarySupport, TypeSet, ValueGuarantee,
};
use crate::record::RecordType;

/// The metadata of Cloudflare.
pub(crate) static META: ProviderMeta = ProviderMeta {
    id: ProviderId::Cloudflare,
    name: "Cloudflare",
    verified: true,
    default_propagation_timeout: Some(Duration::from_secs(120)),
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
        label: "API token",
        help: "An API token (not the Global API Key) with Zone:DNS:Edit and Zone:Zone:Read on the zones to manage.",
        advanced: false,
    },
    ConfigField {
        key: "ttl",
        secret: false,
        required: false,
        kind: FieldKind::Ttl {
            min: 60,
            max: 86_400,
            provider_default: true,
        },
        default: Some("120"),
        label: "Record TTL, s",
        help: "TTL of new records, in seconds, or provider_default for automatic (a stored 1 means the same).",
        advanced: true,
    },
    ConfigField {
        key: "base_url",
        secret: false,
        required: false,
        kind: FieldKind::Url,
        default: Some("https://api.cloudflare.com/client/v4"),
        label: "API URL",
        help: "Endpoint of the provider's API; change it only to point the client at a test server.",
        advanced: true,
    },
];

/// What this version of the crate implements for Cloudflare.
const CAPABILITIES: Capabilities = Capabilities {
    list_zones: true,
    list_rrsets: true,
    get_rrset: true,
    set_rrset: true,
    delete_rrset: true,
    add_txt_value: true,
    remove_txt_value: true,
    // The types whose fields the provider's documentation or dns-update establish, or that were
    // observed against the live API, for reading and writing (the client's `records.rs`):
    // SSHFP, HTTPS and SVCB since a probe of 2026-12-08. The other types the API knows (CERT,
    // DNSKEY, DS, LOC, NAPTR, OPENPGPKEY, SMIMEA, URI) appear in a listing only, as their
    // formatted `content` (canonical where it parses, DS among them since decision 146): the
    // client does not build their `data` objects. The API has no SOA record.
    record_types: TypeSet::Listed(&[
        RecordType::A,
        RecordType::AAAA,
        RecordType::CAA,
        RecordType::CNAME,
        RecordType::HTTPS,
        RecordType::MX,
        RecordType::NS,
        RecordType::PTR,
        RecordType::SRV,
        RecordType::SSHFP,
        RecordType::SVCB,
        RecordType::TLSA,
        RecordType::TXT,
    ]),
    // Every listed type can be written; the apex NS set is refused by the record layer.
    read_only_types: &[],
    // Observed against the live API of Cloudflare on 2026-12-06, 2026-12-07 and 2026-12-08 (the client's
    // `records.rs`, "TXT content"): quoted content is read by zone-file rules, so every value is
    // written in quoted strings with escapes, at both levels, control octets, octets that are
    // not UTF-8, a zero octet and long text outside ASCII included. An empty value, which the
    // API refuses, is refused.
    txt_plain_only: false,
    // Every value is a record of its own; requests name only our records (design section 3.5).
    txt_values: ValueGuarantee::PerValue,
    // The expectation is evaluated on a read; the writes carry no condition.
    preconditions: Preconditions::ReadThenWrite,
    // Individual records with IDs: a replacement is several requests (the batch endpoint is not
    // used, see the client's `records.rs`).
    atomic_rrset_write: false,
    ttl: TtlSupport::PerRecord {
        min: 60,
        max: 86_400,
    },
    // A TTL of 1 means "automatic" (design section 3.6): such a record reads as the provider's
    // default, and a create or a `PATCH` with `ttl: 1` requests it, also in place of an explicit
    // TTL. The TTL of a proxied record is always automatic; an explicit one is refused there.
    provider_default_ttl: ProviderDefaultTtl::Requestable,
    asynchronous: false,
    list_is_transfer: false,
    cancel_safe: true,
    check_and_list_zones_cancel_safe: true,
    staged_changes: false,
    provider_added_records: &[],
    // Observed against the live API of Cloudflare on 2026-12-06, 2026-12-07 and 2026-12-08 (the
    // client's `records.rs`, "TXT strings kept"; design section 4.4): quoted strings are stored
    // as sent and served as written, a string of 255 octets stays one. Refused before any write:
    // a record with an empty string (the API refuses empty content, code 9007).
    txt_boundaries: TxtBoundarySupport::Kept,
    // Not offered by this version of the client: the zone's SOA settings
    // (`PATCH /zones/{zone_id}/dns_settings`, documented) wait for a probe in a zone created
    // for it and not delegated (design section 11.3), which decides the fields the API takes on
    // the plan; no serial is reported. The apex NS set is the provider's: the assigned name servers "cannot be
    // changed" (design section 11.3).
    get_soa: false,
    update_soa: false,
    soa_fields: &[],
    soa_fields_by_plan: &[],
    soa_serial: SoaSerial::Unknown,
    apex_ns: ApexNs::NotWritable,
};
