//! Metadata of the reg.ru provider: configuration fields, capabilities and defaults.
//!
//! Present in every build. Field keys, defaults and ranges are those of the earlier TXT-only
//! implementation, with the changes listed in design section 11.3; the client carries the
//! references to the provider's documentation (hard rule 3).
//!
//! Capabilities describe what this version of the crate implements: `check`, the TXT value
//! operations, the record-level operations for A, AAAA, TXT, CNAME, MX, NS, SRV and CAA, the
//! two SOA times of a zone (`get_soa`) and MINIMUM (`update_soa`). The API has no zone listing.

use std::time::Duration;

use crate::id::ProviderId;
use crate::meta::{
    ApexNs, Capabilities, ConfigField, FieldConstraint, FieldKind, Preconditions,
    ProviderDefaultTtl, ProviderMeta, SoaSerial, TtlSupport, TxtBoundarySupport, TypeSet,
    ValueGuarantee,
};
use crate::record::{RecordType, SoaField};

/// The metadata of reg.ru.
pub(crate) static META: ProviderMeta = ProviderMeta {
    id: ProviderId::Regru,
    name: "reg.ru",
    verified: true,
    // Observed against the live API of reg.ru on 2026-12-06 (`live_regru_add_and_remove` twice
    // and `live_regru_record_round_trip`, six waits at the 16 addresses behind `ns1.reg.ru` and
    // `ns2.reg.ru`): a written set was served by every address after 135, 154 and 262 s, and a
    // removed set was gone from every address after 251, 278 and 297 s, each counted from the
    // start of the wait, a few seconds after the write. A probe of the same day found every
    // record served by both names five minutes after the last write. The general default of
    // 300 s is too close to the longest wait seen (297 s); 600 s is twice that.
    default_propagation_timeout: Some(Duration::from_secs(600)),
    fields: FIELDS,
    // The client's `config.rs` (`RegruCredentials::identity`): a certificate without its key,
    // or a key without its certificate, is refused.
    constraints: &[FieldConstraint::AllOrNone(&["tls_cert_pem", "tls_key_pem"])],
    capabilities: CAPABILITIES,
};

/// Settings keys (non-secret) and credentials keys (secret).
const FIELDS: &[ConfigField] = &[
    ConfigField {
        key: "username",
        secret: false,
        required: true,
        kind: FieldKind::Text,
        default: None,
        label: "Login",
        help: "Login of the reg.ru account.",
        advanced: false,
    },
    ConfigField {
        key: "password",
        secret: true,
        required: true,
        kind: FieldKind::Text,
        default: None,
        label: "API password",
        help: "The alternative API password set in the account, not the sign-in password.",
        advanced: false,
    },
    ConfigField {
        key: "tls_cert_pem",
        secret: true,
        required: false,
        kind: FieldKind::Multiline,
        default: None,
        label: "Client certificate (PEM)",
        help: "The API client certificate, when certificate access is enabled in the account; given together with its key.",
        advanced: true,
    },
    ConfigField {
        key: "tls_key_pem",
        secret: true,
        required: false,
        kind: FieldKind::Multiline,
        default: None,
        label: "Client certificate key (PEM)",
        help: "The private key of the client certificate (PEM: PKCS#8, PKCS#1 or SEC1); given together with the certificate.",
        advanced: true,
    },
    ConfigField {
        key: "min_request_interval_ms",
        secret: false,
        required: false,
        kind: FieldKind::Integer { min: 0, max: 60000 },
        default: Some("3000"),
        label: "Minimum request interval, ms",
        help: "Minimum time between two requests to the provider, in milliseconds.",
        advanced: true,
    },
    ConfigField {
        key: "base_url",
        secret: false,
        required: false,
        kind: FieldKind::Url,
        default: Some("https://api.reg.ru/api/regru2"),
        label: "API URL",
        help: "Endpoint of the provider's API; change it only to point the client at a test server.",
        advanced: true,
    },
];

/// What this version of the crate implements for reg.ru.
const CAPABILITIES: Capabilities = Capabilities {
    list_zones: false,
    list_rrsets: true,
    get_rrset: true,
    set_rrset: true,
    delete_rrset: true,
    add_txt_value: true,
    remove_txt_value: true,
    // A, AAAA and TXT: the types whose add function, listing form and removal the documentation
    // gives (9.2, 9.3, 9.9, 9.11, 9.18). CNAME, MX, NS, SRV and CAA: observed against the live
    // API of reg.ru on 2026-12-06 (probe: each was added, listed, served by both name servers
    // and removed; `records.rs` has the forms). HTTPS: observed on the same day in one form
    // (`zone/add_https` accepted, the record listed, its removal found by one spelling of the
    // content only; what the name servers serve was not asked), so the client reads it and does
    // not write it.
    record_types: TypeSet::Listed(&[
        RecordType::A,
        RecordType::AAAA,
        RecordType::TXT,
        RecordType::CNAME,
        RecordType::MX,
        RecordType::NS,
        RecordType::SRV,
        RecordType::CAA,
        RecordType::HTTPS,
    ]),
    read_only_types: &[RecordType::HTTPS],
    // The documentation allows only alphanumeric ASCII characters in the text of a TXT record
    // (9.9). Observed against the live API of reg.ru on 2026-12-06 (probe): the API does not
    // enforce that; it stored and served texts with `-`, `_`, spaces, `=`, `:`, `~` and `;`, and
    // a text of 300 characters. A second probe: a `"` inside a text is stored and served as
    // written, a `\` is dropped by the name servers, and quotes around a text are stripped. The
    // client sends printable ASCII, spaces, `\` (doubled) and `"` inside the text or at one end
    // included, and the control characters seen stored and served inside a text, without a space
    // or a control character at either end and not with a `"` at both ends (`txt.rs`, with the
    // probes of 2026-12-07), which is more than plain values.
    txt_plain_only: false,
    // Every value is a record of its own, identified by its content and removed by it (design
    // section 3.5).
    txt_values: ValueGuarantee::PerValue,
    // The client reads, compares and writes; no request carries a condition on the rrset.
    preconditions: Preconditions::ReadThenWrite,
    // Individual records without IDs: a replacement is several requests.
    atomic_rrset_write: false,
    // No add function has a TTL parameter (documentation 9.2, 9.3, 9.9), and the listing states
    // none per record (9.11). Observed against the live API of reg.ru on 2026-12-06 (live tests
    // and probe): the add functions of the other types were called without one, a set written
    // without a TTL read back with `RrsetTtl::ProviderDefault`, and both name servers served
    // every record of the probe with a TTL of 86400.
    // Observed on 2026-12-07 (probes `ttl` and `ttl2`): `zone/add_alias` with an undocumented
    // `ttl` field of 1, 60 or 2147483647, and `zone/add_txt`, `add_cname`, `add_mx`, `add_ns`,
    // `add_srv`, `add_caa` and `add_aaaa` with `ttl` 60, were accepted, the field ignored, and
    // every record served with 86400. On 2026-12-08 (probe `soa`): `zone/update_soa` with `ttl`
    // `1h` made both name servers serve every record of the zone, and the SOA, with 3600, and was
    // set back to `1d`; that TTL is the zone's, not an rrset's, so no record write uses it, and
    // `update_soa` does not change it either (`soa.rs`).
    ttl: TtlSupport::NotSettable,
    // The provider's TTL is the only one: records read with it, and a write may ask for it.
    provider_default_ttl: ProviderDefaultTtl::Requestable,
    asynchronous: false,
    list_is_transfer: false,
    cancel_safe: true,
    check_and_list_zones_cancel_safe: true,
    staged_changes: false,
    provider_added_records: &[],
    // The kept reading is not offered: a TXT record is one text, its strings are the
    // provider's (observed on 2026-12-06 and 2026-12-07, design section 4.4).
    txt_boundaries: TxtBoundarySupport::NotKept,
    // The zone's `soa` object of `zone/get_resource_records` and `zone/update_soa`, which carry
    // the TTL of the whole zone and MINIMUM and nothing else (the client's `soa.rs` and
    // `api.rs` have the sources: the documentation's `zone/update_soa` as the Perl SDK
    // Regru-API 0.044 mirrors it, and the probe `soa` of 2026-12-08). `get_soa` reads both;
    // `update_soa` changes MINIMUM only. The TTL is not offered: it is the TTL every record of
    // the zone is served with (observed on 2026-12-08), so a change of it changes more than the
    // SOA (design section 3.6). Observed on 2026-12-09 (a probe of plain calls on the test zone):
    // `ttl` must be sent with `minimum_ttl` (`NO_PARAM` without it), MINIMUM `1h` and `3h` were
    // applied, read back at once and served, `4h` was answered `success` and not applied, which
    // the read after the write reports as `Error::Rejected` (`soa.rs`); `2h` was applied and read
    // back by the live test `live_regru_apex` the same day, its serving not checked.
    get_soa: true,
    update_soa: true,
    soa_fields: &[SoaField::Minimum],
    soa_fields_by_plan: &[],
    // Observed against the live API of reg.ru on 2026-12-09 (a probe of plain calls): each
    // applied change of MINIMUM moved the serial both name servers served, with no serial sent
    // (the API has none to send). Whether a change of a record moves it was not probed.
    soa_serial: SoaSerial::Provider,
    // Not writable: the apex NS set is the provider's (`ns1.reg.ru`, `ns2.reg.ru`, listed with
    // the numbers 0 and 1), and "managing the zone is possible only if the domain uses the name
    // servers ns1.reg.ru and ns2.reg.ru" (documentation 9.1); whether `zone/add_ns` takes `@`
    // is not documented and was never tried.
    apex_ns: ApexNs::NotWritable,
};
