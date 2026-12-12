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
    ApexNs, Capabilities, ConfigField, FieldKind, Preconditions, ProviderDefaultTtl, ProviderMeta,
    SoaSerial, TtlSupport, TxtBoundarySupport, TypeSet, ValueGuarantee,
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
    // default of 300 s was too short in one run of three. 600 s was twice the longest wait that
    // was seen to end and twice the wait that did not.
    // Observed against the live API of Yandex 360 on 2026-12-07 (two series of the live tests,
    // the name servers asked every five seconds): in the first, every wait ended within 242 s.
    // In the second, the waits of `live_yandex_360_assumptions` took 434 s (14 sets as
    // written) and 562 s (8 sets as changed), and the wait for 15 deleted sets did not end
    // within 600 s: both servers still served the deleted records (TTL 0 and 60, so not from a
    // cache for their TTL) for about 9 minutes after the deletes, and then answered `SERVFAIL`
    // to between one question in ten and one in four, so that no look found every set gone at
    // both. 1200 s is twice the wait that did not end, and more than twice the longest that did.
    // A third run that day waited 585 s (as written) and 828 s (as changed), and the deleted
    // records were served until about 13 minutes after their deletes; the wait of 1200 s then
    // failed on SERVFAIL answers alone, which the live test now repeats within a round.
    // The two passing runs of `live_yandex_360_assumptions` that followed waited at most 656 s
    // and 666 s (the final series of 2026-12-07). The largest wait seen to end, 828 s, is more
    // than half of 1200 s; by the rule of `TESTING_PROVIDERS.md` (step 13) the default is at
    // least twice it in whole minutes: 1680 s.
    // On 2026-12-12 the two-value TXT readiness check first agreed after 632 s, reset
    // 34 times and passed after 1659.62 s. Twice that wait rounded up to whole minutes
    // is 56 minutes. This is the total budget, not the required stability window.
    default_propagation_timeout: Some(Duration::from_secs(3360)),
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
    check_and_list_zones_cancel_safe: true,
    staged_changes: false,
    provider_added_records: &[],
    // Not offered (design section 11.3). The kept reading: the API carries a TXT record
    // as the value itself, one string (`records.rs`; observed on 2026-12-06 and 2026-12-07). The
    // SOA: not a type of the API. The apex NS rrset: no source says it can be written, and an NS
    // record with the target `.` broke the zone's serving (observed on 2026-12-08).
    txt_boundaries: TxtBoundarySupport::NotKept,
    get_soa: false,
    update_soa: false,
    soa_fields: &[],
    soa_fields_by_plan: &[],
    soa_serial: SoaSerial::Unknown,
    apex_ns: ApexNs::NotWritable,
};
