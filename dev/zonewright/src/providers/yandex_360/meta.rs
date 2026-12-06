//! Metadata of the Yandex 360 provider: configuration fields, capabilities and defaults.
//!
//! Present in every build. Field keys and defaults are those of the earlier TXT-only
//! implementation, with the changes listed in design section 11.3; the client carries the
//! references to the provider's documentation and to what was observed at its live API (hard
//! rule 3).
//!
//! Capabilities describe what this version of the crate implements: `check`, `list_zones`, the
//! record-level operations for the types of the API's type enum (see the client's
//! `records.rs`), and the TXT value operations.

use std::time::Duration;

use crate::id::ProviderId;
use crate::meta::{
    Capabilities, ConfigField, FieldKind, Preconditions, ProviderDefaultTtl, ProviderMeta,
    TtlSupport, TypeSet, ValueGuarantee,
};
use crate::record::RecordType;

/// The metadata of Yandex 360.
pub(crate) static META: ProviderMeta = ProviderMeta {
    id: ProviderId::Yandex360,
    name: "Yandex 360",
    verified: true,
    // Observed against the live API of Yandex 360 on 2026-12-06 (three waits of the live tests
    // for a new rrset at the domain's two name servers, `dns1.yandex.net` and
    // `dns2.yandex.net`, asked every five seconds):
    // - an A set of two records was served by both after 123 s, and gone from both 100 s
    //   after its delete;
    // - a TXT set of two values was first served by one server after 73 s and by the other
    //   after 108 s, each answering "no such name" again at later looks, and by both at one
    //   look only after 190 s;
    // - a TXT set of two values was not served by both within 300 s: one server showed it at
    //   299 s, the other had shown it at 289 s and answered "no such name" at the last look.
    // Each name stands for several machines that are not updated together, and both servers
    // answered `SERVFAIL` for single questions during the minutes after a change. The general
    // default of 300 s was too short in one run of three. 600 s is twice the longest wait that
    // was seen to end and twice the wait that did not; a longer one was not measured.
    default_propagation_timeout: Some(Duration::from_secs(600)),
    fields: FIELDS,
    constraints: &[],
    capabilities: CAPABILITIES,
};

/// Settings keys (non-secret) and credentials keys (secret).
const FIELDS: &[ConfigField] = &[
    ConfigField {
        key: "org_id",
        secret: false,
        required: true,
        kind: FieldKind::Text,
        default: None,
        label: "Organization ID",
        help: "The numeric ID of the Yandex 360 organization.",
        advanced: false,
    },
    ConfigField {
        key: "oauth_token",
        secret: true,
        required: true,
        kind: FieldKind::Text,
        default: None,
        label: "OAuth token",
        help: "An application token with the directory:read_domains and directory:manage_dns scopes.",
        advanced: false,
    },
    ConfigField {
        key: "ttl",
        secret: false,
        required: false,
        // The range the API was seen to accept (`config.rs`).
        kind: FieldKind::Ttl {
            min: 0,
            max: 2_147_483_647,
            provider_default: false,
        },
        default: Some("300"),
        label: "Record TTL, s",
        help: "TTL of new records, in seconds.",
        advanced: true,
    },
    ConfigField {
        key: "base_url",
        secret: false,
        required: false,
        kind: FieldKind::Url,
        default: Some("https://api360.yandex.net"),
        label: "API URL",
        help: "Endpoint of the provider's API; change it only to point the client at a test server.",
        advanced: true,
    },
];

/// What this version of the crate implements for Yandex 360.
const CAPABILITIES: Capabilities = Capabilities {
    list_zones: true,
    list_rrsets: true,
    get_rrset: true,
    set_rrset: true,
    delete_rrset: true,
    add_txt_value: true,
    remove_txt_value: true,
    // The API's type enum (Create, List, Edit), every member of which the live API accepted
    // on 2026-12-06 (`records.rs`); a TLSA record was refused as an "invalid type".
    record_types: TypeSet::Listed(&[
        RecordType::A,
        RecordType::AAAA,
        RecordType::CAA,
        RecordType::CNAME,
        RecordType::MX,
        RecordType::NS,
        RecordType::SRV,
        RecordType::TXT,
    ]),
    read_only_types: &[],
    // The API takes the value itself and its name servers serve it octet for octet: spaces,
    // semicolons, quotes, backslashes and text outside ASCII were observed on 2026-12-06. The
    // values it changes or refuses are refused by the client (`records::unsendable_text`).
    txt_plain_only: false,
    // Every value is a record of its own, created and deleted by identifier (design section
    // 3.5).
    txt_values: ValueGuarantee::PerValue,
    preconditions: Preconditions::ReadThenWrite,
    // Individual records with IDs: a replacement is several requests.
    atomic_rrset_write: false,
    // Every record carries its own `ttl` (Create, List). The range is the one the API was seen
    // to accept, see `config.rs`.
    ttl: TtlSupport::PerRecord {
        min: 0,
        max: 2_147_483_647,
    },
    // Observed against the live API of Yandex 360 on 2026-12-06 (a create without `ttl`):
    // refused, `400` "invalid ttl". Every record has the TTL it was created with; the API has
    // none of its own to fall back on.
    provider_default_ttl: ProviderDefaultTtl::Absent,
    asynchronous: false,
    list_is_transfer: false,
    cancel_safe: true,
};
