// Test code: a failed assumption is a failed test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
//! Checks that span providers (design section 12.3): provider IDs, metadata, `PROVIDERS.md`,
//! agreement of capabilities and behavior, and source scans.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use zonewright::{
    AddedWhen, AnyProvider, ApexNs, CharacterStrings, CheckReport, Detail, DomainName, Error,
    ErrorKind, Expect, FieldConstraint, FieldKind, JsonShape, Operation, OperationPart,
    Preconditions, Provider, ProviderDefaultTtl, ProviderId, RecordData, RecordType, RrSet,
    RrsetTtl, SoaField, SoaFields, SoaSerial, Ttl, TtlSupport, Txt, TxtBoundaries,
    TxtBoundarySupport, TypeSet, ValueGuarantee, ZoneCheck,
};

use common::{context, dn, sample_client};

/// The persisted strings, written out literally: a change here is a change of a persisted value.
const IDS: &[(ProviderId, &str)] = &[
    (ProviderId::AcmeDns, "acme_dns"),
    (ProviderId::AzureDns, "azure_dns"),
    (ProviderId::Beget, "beget"),
    (ProviderId::CloudRu, "cloud_ru"),
    (ProviderId::Cloudflare, "cloudflare"),
    (ProviderId::Desec, "desec"),
    (ProviderId::DigitalOcean, "digitalocean"),
    (ProviderId::Dnsimple, "dnsimple"),
    (ProviderId::EdgeCenter, "edgecenter"),
    (ProviderId::Gandi, "gandi"),
    (ProviderId::Gcore, "gcore"),
    (ProviderId::GoDaddy, "godaddy"),
    (ProviderId::GoogleCloud, "google_cloud"),
    (ProviderId::Hetzner, "hetzner"),
    (ProviderId::Nicru, "nicru"),
    (ProviderId::Ovh, "ovh"),
    (ProviderId::Porkbun, "porkbun"),
    (ProviderId::Regru, "regru"),
    (ProviderId::Rfc2136, "rfc2136"),
    (ProviderId::Route53, "route53"),
    (ProviderId::SelectelV2, "selectel_v2"),
    (ProviderId::TimewebCloud, "timeweb_cloud"),
    (ProviderId::VkCloud, "vk_cloud"),
    (ProviderId::Yandex360, "yandex_360"),
    (ProviderId::YandexCloud, "yandex_cloud"),
];

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// True when the tests run from the published package rather than from the repository. Cargo adds
/// `.cargo_vcs_info.json` to every package it builds from a git checkout. The checks that compare
/// the crate with files of the repository (`PROVIDERS.md`, the license texts) do not apply there:
/// those files are not in the package.
fn packaged() -> bool {
    manifest_dir().join(".cargo_vcs_info.json").exists()
}

// ---- Provider IDs ------------------------------------------------------------------------------

#[test]
fn ids_match_the_literal_table() {
    let all: Vec<ProviderId> = IDS.iter().map(|&(id, _)| id).collect();
    assert_eq!(ProviderId::ALL, all.as_slice());
    for &(id, text) in IDS {
        assert_eq!(id.as_str(), text);
        assert_eq!(id.to_string(), text);
        assert_eq!(ProviderId::parse(text), Some(id));
        assert_eq!(text.parse::<ProviderId>().unwrap(), id);
    }
}

#[test]
fn ids_round_trip() {
    for &id in ProviderId::ALL {
        assert_eq!(ProviderId::parse(id.as_str()), Some(id));
        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(json, format!("\"{}\"", id.as_str()));
        assert_eq!(serde_json::from_str::<ProviderId>(&json).unwrap(), id);
    }
}

#[test]
fn parse_is_exact() {
    for text in [
        "",
        "Cloudflare",
        "CLOUDFLARE",
        " cloudflare",
        "cloudflare ",
        "selectel-v2",
        "selectel",
        "yandex360",
        "unmanaged",
    ] {
        assert_eq!(ProviderId::parse(text), None, "{text:?}");
        assert!(text.parse::<ProviderId>().is_err());
        assert!(serde_json::from_str::<ProviderId>(&format!("{text:?}")).is_err());
    }
    let long = "x".repeat(1000);
    let err = long.parse::<ProviderId>().unwrap_err();
    assert!(err.to_string().len() < 100);
}

#[test]
fn available_follows_the_features() {
    let expected = [
        (ProviderId::AcmeDns, cfg!(feature = "acme_dns")),
        (ProviderId::AzureDns, cfg!(feature = "azure_dns")),
        (ProviderId::Beget, cfg!(feature = "beget")),
        (ProviderId::CloudRu, cfg!(feature = "cloud_ru")),
        (ProviderId::Cloudflare, cfg!(feature = "cloudflare")),
        (ProviderId::Desec, cfg!(feature = "desec")),
        (ProviderId::DigitalOcean, cfg!(feature = "digitalocean")),
        (ProviderId::Dnsimple, cfg!(feature = "dnsimple")),
        (ProviderId::EdgeCenter, cfg!(feature = "edgecenter")),
        (ProviderId::Gandi, cfg!(feature = "gandi")),
        (ProviderId::Gcore, cfg!(feature = "gcore")),
        (ProviderId::GoDaddy, cfg!(feature = "godaddy")),
        (ProviderId::GoogleCloud, cfg!(feature = "google_cloud")),
        (ProviderId::Hetzner, cfg!(feature = "hetzner")),
        (ProviderId::Nicru, cfg!(feature = "nicru")),
        (ProviderId::Ovh, cfg!(feature = "ovh")),
        (ProviderId::Porkbun, cfg!(feature = "porkbun")),
        (ProviderId::Regru, cfg!(feature = "regru")),
        (ProviderId::Rfc2136, cfg!(feature = "rfc2136")),
        (ProviderId::Route53, cfg!(feature = "route53")),
        (ProviderId::SelectelV2, cfg!(feature = "selectel_v2")),
        (ProviderId::TimewebCloud, cfg!(feature = "timeweb_cloud")),
        (ProviderId::VkCloud, cfg!(feature = "vk_cloud")),
        (ProviderId::Yandex360, cfg!(feature = "yandex_360")),
        (ProviderId::YandexCloud, cfg!(feature = "yandex_cloud")),
    ];
    for (id, on) in expected {
        assert_eq!(id.available(), on, "{id}");
    }
}

// ---- PROVIDERS.md ------------------------------------------------------------------------------

/// The providers of `PROVIDERS.md` by section: section heading -> (ID -> name column).
fn providers_md() -> BTreeMap<String, BTreeMap<String, String>> {
    let path = manifest_dir().join("../../PROVIDERS.md");
    let text = std::fs::read_to_string(&path).unwrap();
    let mut sections: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut section = String::new();
    for line in text.lines() {
        if let Some(heading) = line.strip_prefix("## ") {
            section = heading.trim().to_owned();
            sections.entry(section.clone()).or_default();
            continue;
        }
        let Some(row) = line.strip_prefix('|') else {
            continue;
        };
        let cells: Vec<&str> = row.split('|').map(str::trim).collect();
        if cells.len() < 2 {
            continue;
        }
        let id_cell = cells[1];
        let Some(id) = id_cell
            .strip_prefix('`')
            .and_then(|rest| rest.strip_suffix('`'))
        else {
            continue;
        };
        let previous = sections
            .entry(section.clone())
            .or_default()
            .insert(id.to_owned(), cells[0].to_owned());
        assert!(previous.is_none(), "{id} listed twice in {section}");
    }
    sections
}

#[test]
fn ids_equal_providers_md() {
    if packaged() {
        return;
    }
    let sections = providers_md();
    let mut listed = BTreeSet::new();
    for ids in sections.values() {
        for id in ids.keys() {
            assert!(
                listed.insert(id.clone()),
                "{id} is in more than one section"
            );
        }
    }
    let known: BTreeSet<String> = ProviderId::ALL
        .iter()
        .map(|id| id.as_str().to_owned())
        .collect();
    assert_eq!(listed, known);
}

#[test]
fn names_equal_providers_md() {
    if packaged() {
        return;
    }
    let sections = providers_md();
    for ids in sections.values() {
        for (id, name) in ids {
            let id = ProviderId::parse(id).unwrap();
            assert_eq!(id.meta().name, name, "{id}");
        }
    }
}

#[test]
fn verified_flags_equal_providers_md() {
    if packaged() {
        return;
    }
    let sections = providers_md();
    let verified = sections
        .get("Verified against the live API")
        .expect("PROVIDERS.md has a section \"Verified against the live API\"");
    for &id in ProviderId::ALL {
        assert_eq!(
            id.meta().verified,
            verified.contains_key(id.as_str()),
            "{id}: the verified flag and PROVIDERS.md disagree"
        );
    }
}

/// The table "Record-level extras" of `PROVIDERS.md` states each client's kept reading of TXT,
/// `get_soa`, the SOA fields `update_soa` changes (those of `soa_fields_by_plan` marked "by
/// plan"), who moves the serial and whether the apex NS rrset is written, in the words of its
/// "How to read this file", for every provider once.
#[test]
fn providers_md_extras_equal_the_capabilities() {
    if packaged() {
        return;
    }
    let text = std::fs::read_to_string(manifest_dir().join("../../PROVIDERS.md")).unwrap();
    let section = text
        .split("\n## ")
        .find(|section| section.starts_with("Record-level extras"))
        .expect("PROVIDERS.md has a section \"Record-level extras\"");
    let mut seen = BTreeSet::new();
    for line in section.lines().filter(|line| line.starts_with("| `")) {
        let cells: Vec<&str> = line.trim_matches('|').split('|').map(str::trim).collect();
        let [id, txt, get_soa, fields, serial, apex] = cells[..] else {
            panic!("a row of six cells: {line}");
        };
        let id = ProviderId::parse(id.trim_matches('`')).unwrap();
        assert!(seen.insert(id), "{id} listed twice");
        let caps = &id.meta().capabilities;
        let txt_expected = if caps.keeps_txt_boundaries() {
            "kept"
        } else {
            "not kept"
        };
        assert_eq!(txt, txt_expected, "{id}: TXT strings");
        assert_eq!(get_soa, if caps.get_soa { "yes" } else { "no" }, "{id}");
        let fields_expected = if caps.soa_fields.is_empty() {
            "—".to_owned()
        } else {
            caps.soa_fields
                .iter()
                .map(|field| {
                    if caps.soa_fields_by_plan.contains(field) {
                        format!("{field} (by plan)")
                    } else {
                        field.to_string()
                    }
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        assert_eq!(fields, fields_expected, "{id}: SOA fields written");
        let serial_expected = match caps.soa_serial {
            SoaSerial::Provider => "the provider's",
            SoaSerial::Application => "the application's",
            _ => "not stated",
        };
        assert_eq!(serial, serial_expected, "{id}: SOA serial");
        let apex_expected = match caps.apex_ns {
            ApexNs::Writable => "written",
            ApexNs::WritableKeepingProviderServers => "written, keeping the provider's servers",
            _ => "not written",
        };
        assert_eq!(apex, apex_expected, "{id}: apex NS");
    }
    assert_eq!(
        seen,
        ProviderId::ALL.iter().copied().collect::<BTreeSet<_>>()
    );
}

// ---- Metadata ----------------------------------------------------------------------------------

#[test]
fn metadata_is_sane() {
    for &id in ProviderId::ALL {
        let meta = id.meta();
        assert_eq!(meta.id, id);
        assert!(!meta.name.is_empty());
        assert!(!meta.fields.is_empty(), "{id}");
        assert!(
            meta.fields.iter().any(|f| f.secret),
            "{id}: no secret field"
        );
        if let Some(timeout) = meta.default_propagation_timeout {
            assert!(!timeout.is_zero(), "{id}");
        }
        let mut keys = BTreeSet::new();
        for field in meta.fields {
            let key = field.key;
            assert!(keys.insert(key), "{id}: duplicate key {key}");
            assert!(meta.field(key).is_some());
            assert!(
                key.starts_with(|c: char| c.is_ascii_lowercase())
                    && key
                        .chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
                "{id}: key {key} is not snake_case"
            );
            assert_ne!(key, "propagation_timeout_s", "{id}: removed by design 11.3");
            assert!(!field.label.is_empty(), "{id}.{key}");
            assert!(
                field.help.ends_with('.'),
                "{id}.{key}: help is one sentence"
            );
            if field.required {
                assert_eq!(field.default, None, "{id}.{key}: required with a default");
            }
            if field.secret {
                assert_eq!(field.default, None, "{id}.{key}: secret with a default");
            }
            if key.ends_with("_url") {
                assert_eq!(field.kind, FieldKind::Url, "{id}.{key}");
            }
            if key == "ttl" {
                assert!(matches!(field.kind, FieldKind::Ttl { .. }), "{id}.{key}");
            }
            if key.ends_with("_ms") {
                assert!(
                    matches!(field.kind, FieldKind::Integer { .. }),
                    "{id}.{key}"
                );
            }
            match field.kind {
                FieldKind::Url => {
                    if let Some(default) = field.default {
                        assert!(
                            default.starts_with("https://"),
                            "{id}.{key}: default endpoint is not https"
                        );
                    }
                }
                FieldKind::Integer { min, max } => {
                    assert!(min <= max, "{id}.{key}");
                    if key.ends_with("_poll_ms") {
                        assert!(min >= 250, "{id}.{key}: polling floor is 250 ms");
                    }
                    if let Some(default) = field.default {
                        let value: i64 = default.parse().unwrap();
                        assert!((min..=max).contains(&value), "{id}.{key}");
                    }
                }
                FieldKind::Ttl {
                    min,
                    max,
                    provider_default,
                } => {
                    assert!(min <= max, "{id}.{key}");
                    match field.default {
                        Some("provider_default") => assert!(provider_default, "{id}.{key}"),
                        Some(default) => {
                            let value: u32 = default.parse().unwrap();
                            assert!((min..=max).contains(&value), "{id}.{key}");
                        }
                        None => {}
                    }
                }
                FieldKind::Json { shape } => {
                    assert!(
                        matches!(shape, JsonShape::Object | JsonShape::ObjectOrArray),
                        "{id}.{key}: unknown shape"
                    );
                    assert_eq!(field.default, None, "{id}.{key}: a document has no default");
                }
                FieldKind::Text | FieldKind::Multiline => {}
                _ => panic!("{id}.{key}: unknown field kind"),
            }
        }
    }
}

/// The bounds of every integer field are integers an IEEE 754 double holds exactly, so that a
/// form generated in a browser reads them as stated (`FieldKind::Integer`). The bounds of a TTL
/// field are `u32` and keep to it by their type.
#[test]
fn integer_fields_keep_to_the_bounds_a_double_holds() {
    const SAFE: i64 = 9_007_199_254_740_991;
    assert_eq!(FieldKind::MAX_SAFE_INTEGER, SAFE);
    let mut integer_fields = 0;
    for &id in ProviderId::ALL {
        for field in id.meta().fields {
            let key = field.key;
            if let FieldKind::Integer { min, max } = field.kind {
                integer_fields += 1;
                for bound in [min, max] {
                    assert!(
                        (-SAFE..=SAFE).contains(&bound),
                        "{id}.{key}: the bound {bound} is outside what a double holds exactly"
                    );
                    // The bound as a consumer that reads numbers as doubles sees it.
                    let text = bound.to_string();
                    let seen: f64 = text.parse().unwrap();
                    assert_eq!(format!("{seen}"), text, "{id}.{key}");
                }
            }
        }
    }
    // The loop saw the fields it is about.
    assert!(integer_fields >= 10, "{integer_fields}");
}

/// The cross-field constraints of every provider are well formed: each names at least two
/// distinct keys, every key is an optional field of the provider, and the help text of each of
/// those fields names the other keys, so that a form without support for constraints still
/// tells its user.
#[test]
fn constraints_name_optional_fields() {
    for &id in ProviderId::ALL {
        let meta = id.meta();
        for constraint in meta.constraints {
            assert!(
                matches!(
                    constraint,
                    FieldConstraint::ExactlyOne(_)
                        | FieldConstraint::AtLeastOne(_)
                        | FieldConstraint::AllOrNone(_)
                ),
                "{id}: unknown constraint {constraint:?}"
            );
            let keys = constraint.keys();
            assert!(keys.len() >= 2, "{id}: {constraint:?}");
            let distinct: BTreeSet<&str> = keys.iter().copied().collect();
            assert_eq!(distinct.len(), keys.len(), "{id}: {constraint:?}");
            for key in keys {
                let field = meta
                    .field(key)
                    .unwrap_or_else(|| panic!("{id}: {constraint:?} names no field {key}"));
                assert!(!field.required, "{id}.{key}: required and in a constraint");
                assert_eq!(
                    field.default, None,
                    "{id}.{key}: a default and a constraint"
                );
            }
            // The words of the rule are in the help of at least one of its fields, with every
            // key of the rule or the word that stands for them ("together").
            assert!(
                keys.iter().any(|key| {
                    let help = meta.field(key).unwrap().help;
                    keys.iter().all(|other| help.contains(other)) || help.contains("together")
                }),
                "{id}: no help text states {constraint:?}"
            );
        }
        // Every given set of keys is judged the same by the list and by its members.
        let all: Vec<&str> = meta.fields.iter().map(|f| f.key).collect();
        for given in [&[][..], &all[..]] {
            let violated: Vec<&FieldConstraint> = meta.violated_constraints(given).collect();
            let expected: Vec<&FieldConstraint> = meta
                .constraints
                .iter()
                .filter(|c| !c.holds(given))
                .collect();
            assert_eq!(violated, expected, "{id}");
        }
    }
    // The providers that have a constraint, written out: a constraint added or removed is a
    // change of what a generated form requires.
    let with: Vec<(ProviderId, &[FieldConstraint])> = ProviderId::ALL
        .iter()
        .map(|&id| (id, id.meta().constraints))
        .filter(|(_, constraints)| !constraints.is_empty())
        .collect();
    assert_eq!(
        with,
        [
            (
                ProviderId::Regru,
                &[FieldConstraint::AllOrNone(&["tls_cert_pem", "tls_key_pem"])][..]
            ),
            (
                ProviderId::SelectelV2,
                &[FieldConstraint::ExactlyOne(&["project_id", "project_name"])][..]
            ),
            (
                ProviderId::YandexCloud,
                &[FieldConstraint::AtLeastOne(&["folder_id", "zone_ids"])][..]
            ),
        ]
    );
}

/// The two capability flags that warn an application, written out: `list_is_transfer` is the
/// RFC 2136 client's alone and goes with a record listing, and `cancel_safe` is false for
/// nic.ru alone.
#[test]
fn warning_capabilities_are_the_documented_ones() {
    for &id in ProviderId::ALL {
        let caps = &id.meta().capabilities;
        assert_eq!(caps.list_is_transfer, id == ProviderId::Rfc2136, "{id}");
        assert!(!caps.list_is_transfer || caps.list_rrsets, "{id}");
        assert_eq!(caps.cancel_safe, id != ProviderId::Nicru, "{id}");
    }
}

/// The records a provider adds of its own accord, written out: Timeweb Cloud's TXT record at a
/// new subdomain alone. Every listed record is of a type the client reads, so that an
/// application can find it, and data that is stated is canonical, so that it compares directly
/// with what a read returns.
#[test]
fn provider_added_records_are_the_documented_ones() {
    for &id in ProviderId::ALL {
        let caps = &id.meta().capabilities;
        if id == ProviderId::TimewebCloud {
            assert_eq!(caps.provider_added_records.len(), 1);
            let record = caps.provider_added_records[0];
            assert_eq!(record.rtype, RecordType::TXT);
            assert_eq!(record.data, Some("\"v=spf1 include:_spf.timeweb.ru ~all\""));
            assert_eq!(record.when, AddedWhen::NewSubdomain);
        } else {
            assert!(caps.provider_added_records.is_empty(), "{id}");
        }
        for record in caps.provider_added_records {
            assert!(caps.can_read(record.rtype), "{id}");
            if let Some(text) = record.data {
                let data = RecordData::parse(record.rtype, text).unwrap();
                assert!(data.is_canonical(), "{id}");
                assert_eq!(data.as_str(), text, "{id}");
            }
        }
    }
}

#[test]
fn capabilities_are_consistent() {
    for &id in ProviderId::ALL {
        let caps = &id.meta().capabilities;
        let record_level =
            caps.list_rrsets || caps.get_rrset || caps.set_rrset || caps.delete_rrset;
        if let TypeSet::Listed(types) = caps.record_types {
            assert_eq!(!types.is_empty(), record_level, "{id}");
            for rtype in caps.read_only_types {
                assert!(
                    types.contains(rtype),
                    "{id}: read-only type outside record_types"
                );
            }
        }
        assert_eq!(
            caps.txt_values == ValueGuarantee::NotOffered,
            !caps.add_txt_value,
            "{id}: txt_values and add_txt_value disagree"
        );
        if caps.remove_txt_value {
            assert!(caps.add_txt_value, "{id}");
        }
        match caps.ttl {
            TtlSupport::PerRrset { min, max } | TtlSupport::PerRecord { min, max } => {
                assert!(min <= max, "{id}");
            }
            TtlSupport::NotSettable => {}
            _ => panic!("{id}: unknown TTL support"),
        }
        if caps.preconditions == Preconditions::Atomic && caps.set_rrset {
            assert!(caps.atomic_rrset_write, "{id}");
        }
        // Design 2.5: the record-level extras of 0.5.
        assert_eq!(
            caps.update_soa,
            !caps.soa_fields.is_empty(),
            "{id}: update_soa exactly where soa_fields is not empty"
        );
        for field in caps.soa_fields_by_plan {
            assert!(caps.soa_fields.contains(field), "{id}: {field} by plan");
        }
        if caps.update_soa {
            assert!(caps.get_soa, "{id}: update_soa reads the SOA first");
        }
        if caps.apex_ns.is_writable() {
            assert!(
                caps.set_rrset && caps.get_rrset && caps.can_write(RecordType::NS),
                "{id}: an apex NS write is a set_rrset of NS under Matches"
            );
        }
        if caps.keeps_txt_boundaries() {
            assert!(caps.get_rrset && caps.can_read(RecordType::TXT), "{id}");
            // A kept client reads the strings (design section 2.4): its reads take the reading
            // and its values go through the kept reader. That it writes them string by string,
            // not through `Txt::from_data` (which joins), is held by its required test
            // `<id>_kept_txt_round_trip`.
            // The kept reader is one of the forms the clients use: the core's provider reading
            // (`RecordData::from_provider_kept`), the wire decoder of the strings
            // (`CharacterStrings::decode`, RFC 2136, which reads RDATA), or strings built one by
            // one (`CharacterStrings::new`, Porkbun). That a kept read really keeps the strings
            // is held by the required test `<id>_kept_txt_tells_cuts_apart`.
            for needle in ["fn read_with", "Listing::new_with"] {
                assert!(
                    provider_sources_contain(id, needle),
                    "{id}: offers the kept reading and its sources lack `{needle}`"
                );
            }
            assert!(
                [
                    "from_provider_kept",
                    "CharacterStrings::decode",
                    "CharacterStrings::new",
                ]
                .iter()
                .any(|reader| provider_sources_contain(id, reader)),
                "{id}: offers the kept reading and its sources hold no kept reader"
            );
        }
    }
}

/// The record-level extras of each provider (design sections 2.6 and 3.6): whether TXT records
/// are offered in the kept reading, `get_soa`, the SOA fields `update_soa` changes and those of
/// them that depend on the account's plan, who moves the serial, and whether the apex NS rrset is
/// written. Written out, so that a change is deliberate; the piece that implements a provider
/// changes its row together with the reason.
///
/// (id, kept TXT, get_soa, soa_fields, soa_fields_by_plan, soa_serial, apex NS)
type Extras = (
    ProviderId,
    TxtBoundarySupport,
    bool,
    &'static [SoaField],
    &'static [SoaField],
    SoaSerial,
    ApexNs,
);

/// Every provider, with the reason beside each row that offers something; the sources are in the
/// provider's `meta.rs`, and `PROVIDERS.md` states the same values in its table "Record-level
/// extras" ([`providers_md_extras_equal_the_capabilities`]). A row without a comment offers
/// nothing of it. The serial is the provider's where its documentation says so (deSEC, Cloud.ru)
/// or a live run saw it advance (Timeweb Cloud); elsewhere as the row's comment says.
const EXTRAS: &[Extras] = &[
    (
        ProviderId::AcmeDns,
        TxtBoundarySupport::NotKept,
        false,
        &[],
        &[],
        SoaSerial::Unknown,
        ApexNs::NotWritable,
    ),
    // Azure DNS: the SOA record set at `@`, every field but `host`; the serial is the
    // application's; the apex NS set keeps the zone's name servers (dns-zones-records).
    (
        ProviderId::AzureDns,
        TxtBoundarySupport::NotKept,
        true,
        &[
            SoaField::Rname,
            SoaField::Serial,
            SoaField::Refresh,
            SoaField::Retry,
            SoaField::Expire,
            SoaField::Minimum,
            SoaField::Ttl,
        ],
        &[],
        SoaSerial::Application,
        ApexNs::WritableKeepingProviderServers,
    ),
    (
        ProviderId::Beget,
        TxtBoundarySupport::NotKept,
        false,
        &[],
        &[],
        SoaSerial::Unknown,
        ApexNs::NotWritable,
    ),
    (
        ProviderId::CloudRu,
        TxtBoundarySupport::NotKept,
        false,
        &[],
        &[],
        SoaSerial::Provider,
        ApexNs::NotWritable,
    ),
    // Kept TXT: quoted strings stored as sent and served as written (observed 2026-12-06 to
    // 2026-12-09). The throwaway-zone probe of 2026-12-09: every SOA field refused on the Free
    // plan (code 1003), the serial moved by Cloudflare on its own, an apex NS record stored and
    // not served.
    (
        ProviderId::Cloudflare,
        TxtBoundarySupport::Kept,
        false,
        &[],
        &[],
        SoaSerial::Provider,
        ApexNs::NotWritable,
    ),
    (
        ProviderId::Desec,
        TxtBoundarySupport::NotKept,
        false,
        &[],
        &[],
        SoaSerial::Provider,
        ApexNs::NotWritable,
    ),
    // DigitalOcean: the SOA record's `ttl`, its one writable member, sets MINIMUM and the TTL
    // together (so only both, with one value); the zone file's serial moves with every change;
    // the apex NS records created and deleted one at a time, the provider's own included
    // (observed in a throwaway domain, 2026-12-09).
    (
        ProviderId::DigitalOcean,
        TxtBoundarySupport::NotKept,
        true,
        &[SoaField::Minimum, SoaField::Ttl],
        &[],
        SoaSerial::Provider,
        ApexNs::Writable,
    ),
    // DNSimple: the SOA system record is read, never written; DNSimple moves the serial; the
    // apex NS records through the zone NS records endpoint (support "SOA records"; API "Zone NS
    // Records").
    (
        ProviderId::Dnsimple,
        TxtBoundarySupport::NotKept,
        true,
        &[],
        &[],
        SoaSerial::Provider,
        ApexNs::Writable,
    ),
    // EdgeCenter: the SOA as the zone's settings, `GET`/`PUT /v2/zones/{name}` (its spec's
    // `InputZone`); RNAME (`contact`, form not established) and the TTL (no member) not offered;
    // the primary name server by plan (`can_edit_primary_ns`).
    (
        ProviderId::EdgeCenter,
        TxtBoundarySupport::NotKept,
        true,
        &[
            SoaField::Mname,
            SoaField::Serial,
            SoaField::Refresh,
            SoaField::Retry,
            SoaField::Expire,
            SoaField::Minimum,
        ],
        &[SoaField::Mname],
        SoaSerial::Unknown,
        ApexNs::NotWritable,
    ),
    // Gandi: NS records at `@` are the zone's ("Retrieve this domain's nameservers").
    (
        ProviderId::Gandi,
        TxtBoundarySupport::NotKept,
        false,
        &[],
        &[],
        SoaSerial::Unknown,
        ApexNs::Writable,
    ),
    // Gcore: the SOA as the zone's settings; REFRESH, RETRY and EXPIRE, and MINIMUM with the TTL
    // (`nx_ttl` sets both), taken and served; MNAME and RNAME refused by the Free plan; the
    // serial the Unix time of every write; the apex NS set taken whole, with or without the
    // provider's servers (observed in a throwaway zone, 2026-12-09).
    (
        ProviderId::Gcore,
        TxtBoundarySupport::NotKept,
        true,
        &[
            SoaField::Refresh,
            SoaField::Retry,
            SoaField::Expire,
            SoaField::Minimum,
            SoaField::Ttl,
        ],
        &[],
        SoaSerial::Provider,
        ApexNs::Writable,
    ),
    // The DNS record API exposes SOA and does not let clients change it or the apex NS.
    // P1 (2026-12-10): 256 raw octets split at 255; apparent quoted fields did not
    // preserve their boundaries. GoDaddy offers the joined TXT reading only.
    (
        ProviderId::GoDaddy,
        TxtBoundarySupport::NotKept,
        true,
        &[],
        &[],
        SoaSerial::Unknown,
        ApexNs::NotWritable,
    ),
    // The SOA is an rrset "you can modify ... as needed", MNAME not documented as changeable;
    // the apex NS "must match the name servers for your zone" (records-overview page).
    (
        ProviderId::GoogleCloud,
        TxtBoundarySupport::NotKept,
        true,
        &[
            SoaField::Rname,
            SoaField::Serial,
            SoaField::Refresh,
            SoaField::Retry,
            SoaField::Expire,
            SoaField::Minimum,
            SoaField::Ttl,
        ],
        &[],
        SoaSerial::Unknown,
        ApexNs::NotWritable,
    ),
    // Hetzner: the SOA is the rrset `@` of type `SOA`, read like any rrset; no source says a
    // change of it is taken. The serial: "Hetzner automatically increases the `SOA` record
    // serial number" (the reference, tag Zones).
    (
        ProviderId::Hetzner,
        TxtBoundarySupport::NotKept,
        true,
        &[],
        &[],
        SoaSerial::Provider,
        ApexNs::NotWritable,
    ),
    // Kept TXT with limits: the `string` elements listed as sent and served as listed while
    // the record's text fits 254 octets (observed 2026-12-07 to 2026-12-09); the SOA read from
    // the zone listing (documentation 4.5.1, 4.5.2, 4.6.1), never written.
    (
        ProviderId::Nicru,
        TxtBoundarySupport::Kept,
        true,
        &[],
        &[],
        SoaSerial::Unknown,
        ApexNs::NotWritable,
    ),
    // OVHcloud: the `soa` endpoint (`domain.zone.Soa` of its schema); no RETRY member, RNAME
    // (`email`) and the TTL (`ttl`) not established.
    (
        ProviderId::Ovh,
        TxtBoundarySupport::NotKept,
        true,
        &[
            SoaField::Mname,
            SoaField::Serial,
            SoaField::Refresh,
            SoaField::Expire,
            SoaField::Minimum,
        ],
        &[],
        SoaSerial::Unknown,
        ApexNs::NotWritable,
    ),
    // Kept TXT: quoted strings and bare words served one string each (observed 2026-12-07).
    (
        ProviderId::Porkbun,
        TxtBoundarySupport::Kept,
        false,
        &[],
        &[],
        SoaSerial::Unknown,
        ApexNs::NotWritable,
    ),
    // The zone's `soa` object carries the TTL of the whole zone and MINIMUM, read with the
    // records and changed by `zone/update_soa` (documentation, as the Perl SDK mirrors it;
    // observed 2026-12-08). Only MINIMUM is changed: the TTL is that of every record of the zone.
    // The provider moved the served serial on each applied change (observed 2026-12-09).
    (
        ProviderId::Regru,
        TxtBoundarySupport::NotKept,
        true,
        &[SoaField::Minimum],
        &[],
        SoaSerial::Provider,
        ApexNs::NotWritable,
    ),
    // RFC 2136: TXT RDATA is the strings, the SOA is a record any UPDATE can replace, the apex
    // NS rrset is replaced adds first (RFC 1035 3.3.14; RFC 2136 3.4.2.2 to 3.4.2.4); the server
    // decides about the serial; the TTL of the SOA rrset is withheld, PowerDNS 4.9.20 keeps it
    // (local runs of 2026-12-09, `tests/rfc2136_servers.rs`).
    (
        ProviderId::Rfc2136,
        TxtBoundarySupport::Kept,
        true,
        &[
            SoaField::Mname,
            SoaField::Rname,
            SoaField::Serial,
            SoaField::Refresh,
            SoaField::Retry,
            SoaField::Expire,
            SoaField::Minimum,
        ],
        &[],
        SoaSerial::Unknown,
        ApexNs::Writable,
    ),
    // The SOA is a record set, read; the serial never moved by Route 53 (Developer Guide, "NS
    // and SOA records that Amazon Route 53 creates for a public hosted zone"). No source names
    // the API action that changes the SOA or the apex NS set, and the provider's Terraform
    // resource uses an `UPSERT`, which is not conditional: neither is written until a live run.
    (
        ProviderId::Route53,
        TxtBoundarySupport::NotKept,
        true,
        &[],
        &[],
        SoaSerial::Application,
        ApexNs::NotWritable,
    ),
    // Kept TXT observed live (2026-12-06, 2026-12-08, 2026-12-09); the SOA listed, "cannot be
    // edited", its serial "changes when the zone is updated"; the apex NS "cannot be edited or
    // deleted".
    (
        ProviderId::SelectelV2,
        TxtBoundarySupport::Kept,
        true,
        &[],
        &[],
        SoaSerial::Provider,
        ApexNs::NotWritable,
    ),
    (
        ProviderId::TimewebCloud,
        TxtBoundarySupport::NotKept,
        false,
        &[],
        &[],
        SoaSerial::Provider,
        ApexNs::NotWritable,
    ),
    // VK Cloud: the zone (`Dns_Get`) carries every SOA field but the TTL; its update
    // (`Dns_Update`) carries `soa_admin_email` alone.
    (
        ProviderId::VkCloud,
        TxtBoundarySupport::NotKept,
        true,
        &[SoaField::Rname],
        &[],
        SoaSerial::Unknown,
        ApexNs::NotWritable,
    ),
    (
        ProviderId::Yandex360,
        TxtBoundarySupport::NotKept,
        false,
        &[],
        &[],
        SoaSerial::Unknown,
        ApexNs::NotWritable,
    ),
    // Kept TXT observed live (2026-12-06, 2026-12-07, 2026-12-09); the SOA a record set, every
    // field and its TTL taken, read back and served, and the apex NS set taken also without the
    // provider's servers (the throwaway-zone probe of 2026-12-09); the serial is the
    // application's ("increase the value in this field manually", the concepts page on resource
    // records; a write below the apex left it as it was, observed on 2026-12-09).
    (
        ProviderId::YandexCloud,
        TxtBoundarySupport::Kept,
        true,
        &SoaField::ALL,
        &[],
        SoaSerial::Application,
        ApexNs::Writable,
    ),
];

#[test]
fn record_level_extras_are_the_listed_ones() {
    // Every provider once: a repeated row cannot hide a missing one.
    let ids: BTreeSet<ProviderId> = EXTRAS.iter().map(|row| row.0).collect();
    assert_eq!(ids.len(), EXTRAS.len(), "a provider has two rows");
    assert_eq!(
        ids,
        ProviderId::ALL.iter().copied().collect::<BTreeSet<_>>()
    );
    for &(id, txt, get_soa, fields, by_plan, serial, apex) in EXTRAS {
        let caps = &id.meta().capabilities;
        assert_eq!(caps.txt_boundaries, txt, "{id}");
        assert_eq!(caps.get_soa, get_soa, "{id}");
        assert_eq!(caps.soa_fields, fields, "{id}");
        assert_eq!(caps.soa_fields_by_plan, by_plan, "{id}");
        assert_eq!(caps.soa_serial, serial, "{id}");
        assert_eq!(caps.apex_ns, apex, "{id}");
    }
}

/// `Capabilities::atomic_rrset_write` per provider: whether replacing an rrset is one request at
/// the provider (design sections 2.5 and 11.1). For a provider without record-level operations
/// the flag says what a set replacement is at its API. Written out, with the reason, so that a
/// change is deliberate.
const ATOMIC_RRSET_WRITE: &[(ProviderId, bool)] = &[
    // No rrset can be replaced: the API only adds a value to a rotating pair.
    (ProviderId::AcmeDns, false),
    // One PUT carries the whole record set with its TTL, conditional on the etag read.
    (ProviderId::AzureDns, true),
    // `dns/changeRecords` replaces the TXT set of a name in one request.
    (ProviderId::Beget, true),
    // One record per name and type holds the list of values; one request replaces it.
    (ProviderId::CloudRu, true),
    // Individual records: a replacement is several requests.
    (ProviderId::Cloudflare, false),
    // One POST (create) or PATCH (change) carries the whole rrset with its TTL.
    (ProviderId::Desec, true),
    (ProviderId::DigitalOcean, false),
    // Individual records with IDs: a replacement is several requests (the batch endpoint is not
    // used).
    (ProviderId::Dnsimple, false),
    // An rrset addressed by zone, name and type, created by one POST or replaced by one PUT.
    (ProviderId::EdgeCenter, true),
    // An rrset addressed by domain, name and type, created by one POST or replaced by one PUT,
    // each carrying the values and the TTL.
    (ProviderId::Gandi, true),
    (ProviderId::Gcore, true),
    (ProviderId::GoDaddy, false),
    // One `changes.create` deletes the rrset as read and adds the new one, atomically.
    (ProviderId::GoogleCloud, true),
    // `set_records` replaces the records of an rrset in one request and `POST …/rrsets` creates
    // it with its records, but a replacement that also changes the TTL of an existing rrset is
    // `set_records` and then `change_ttl`: two requests.
    (ProviderId::Hetzner, false),
    // Individual records, staged and committed: several requests.
    (ProviderId::Nicru, false),
    // Individual records with IDs: a replacement is several staged requests (creates, then
    // deletes), published together by one refresh of the zone.
    (ProviderId::Ovh, false),
    // Individual records with IDs: a replacement is several requests (creates, then deletes).
    (ProviderId::Porkbun, false),
    (ProviderId::Regru, false),
    // One UPDATE deletes the RRset and adds the new RRs as one transaction (RFC 2136).
    (ProviderId::Rfc2136, true),
    // One change batch, applied atomically.
    (ProviderId::Route53, true),
    // An rrset with an ID, created or replaced in one request.
    (ProviderId::SelectelV2, true),
    (ProviderId::TimewebCloud, false),
    (ProviderId::VkCloud, false),
    (ProviderId::Yandex360, false),
    // One `updateRecordSets` call.
    (ProviderId::YandexCloud, true),
];

#[test]
fn atomic_rrset_write_follows_the_native_unit() {
    assert_eq!(ATOMIC_RRSET_WRITE.len(), ProviderId::ALL.len());
    for &(id, atomic) in ATOMIC_RRSET_WRITE {
        assert_eq!(
            id.meta().capabilities.atomic_rrset_write,
            atomic,
            "{id}: atomic_rrset_write"
        );
    }
}

/// `Capabilities::provider_default_ttl` per provider: whether an rrset or a record can have no
/// explicit TTL at the provider, so that it reads as `RrsetTtl::ProviderDefault`, and whether a
/// write can ask for it (design sections 2.5 and 3.6). Written out, with the reason, so that a
/// change is deliberate.
const PROVIDER_DEFAULT_TTL: &[(ProviderId, ProviderDefaultTtl)] = &[
    // The server serves every value with a TTL of its own choosing: it is the only TTL there is.
    (ProviderId::AcmeDns, ProviderDefaultTtl::Requestable),
    // What a record set written without `TTL` gets is not documented; the client always sends
    // a number, and a set read without one reads with no TTL stated.
    (ProviderId::AzureDns, ProviderDefaultTtl::Absent),
    // Every record carries a TTL; no read, so nothing reads as the default.
    (ProviderId::Beget, ProviderDefaultTtl::Absent),
    // A record's `ttl` is a number of seconds.
    (ProviderId::CloudRu, ProviderDefaultTtl::Absent),
    // `1` means automatic, on a create and on a PATCH alike.
    (ProviderId::Cloudflare, ProviderDefaultTtl::Requestable),
    // `ttl` is mandatory on every rrset: there is no TTL of the provider's own to ask for.
    (ProviderId::Desec, ProviderDefaultTtl::Absent),
    // Every record carries a TTL in the documented answers.
    (ProviderId::DigitalOcean, ProviderDefaultTtl::Absent),
    // `ttl` is a required member of every record in an answer (OpenAPI `ZoneRecord`).
    (ProviderId::Dnsimple, ProviderDefaultTtl::Absent),
    // An rrset written without `ttl` gets 300, which a read shows as a number.
    (ProviderId::EdgeCenter, ProviderDefaultTtl::Absent),
    // What an rrset written without `rrset_ttl` gets is not documented; the client always sends
    // a number, and an rrset read without one reads with no TTL stated.
    (ProviderId::Gandi, ProviderDefaultTtl::Absent),
    (ProviderId::Gcore, ProviderDefaultTtl::Absent),
    (ProviderId::GoDaddy, ProviderDefaultTtl::Absent),
    // `ttl` is a number on every rrset the client writes; there is no TTL of the provider's
    // own to ask for.
    (ProviderId::GoogleCloud, ProviderDefaultTtl::Absent),
    // An rrset's `ttl` may be `null`: the zone's default applies; a create without `ttl` and a
    // `change_ttl` with `null` ask for it.
    (ProviderId::Hetzner, ProviderDefaultTtl::Requestable),
    // A record's `ttl` is optional; without one the zone's default applies (Docs 4.6). A TTL
    // change stages the record again, with or without `<ttl>`.
    (ProviderId::Nicru, ProviderDefaultTtl::Requestable),
    // The client writes an explicit `ttl` on every record; what `0` and `null` mean is not
    // documented, so a record read with either is reported without a TTL.
    (ProviderId::Ovh, ProviderDefaultTtl::Absent),
    // A record created without `ttl` gets the account's minimum, which a read shows as a
    // number.
    (ProviderId::Porkbun, ProviderDefaultTtl::Absent),
    // No TTL can be set, and the listing states none: the provider's is the only one.
    (ProviderId::Regru, ProviderDefaultTtl::Requestable),
    // Every RR carries a TTL on the wire.
    (ProviderId::Rfc2136, ProviderDefaultTtl::Absent),
    // A plain rrset carries a TTL.
    (ProviderId::Route53, ProviderDefaultTtl::Absent),
    (ProviderId::SelectelV2, ProviderDefaultTtl::Absent),
    // A record written without `ttl` gets 600, which a read shows as a number (observed against
    // the live API on 2026-12-06): no read reports a TTL of the provider's own.
    (ProviderId::TimewebCloud, ProviderDefaultTtl::Absent),
    (ProviderId::VkCloud, ProviderDefaultTtl::Absent),
    (ProviderId::Yandex360, ProviderDefaultTtl::Absent),
    (ProviderId::YandexCloud, ProviderDefaultTtl::Absent),
];

#[test]
fn provider_default_ttl_is_consistent() {
    assert_eq!(PROVIDER_DEFAULT_TTL.len(), ProviderId::ALL.len());
    for &(id, expected) in PROVIDER_DEFAULT_TTL {
        let meta = id.meta();
        let caps = &meta.capabilities;
        assert_eq!(caps.provider_default_ttl, expected, "{id}");
        assert_eq!(
            caps.accepts_ttl(RrsetTtl::ProviderDefault),
            expected.can_request(),
            "{id}"
        );
        // A provider that chooses every TTL itself has nothing but its own TTL, and a request
        // for it is always satisfied.
        if caps.ttl == TtlSupport::NotSettable {
            assert_eq!(
                caps.provider_default_ttl,
                ProviderDefaultTtl::Requestable,
                "{id}: NotSettable without a requestable provider TTL"
            );
            continue;
        }
        // Where a TTL can be set, a write without one falls back on the `ttl` setting (design
        // section 3.6): for a new rrset always, and for an existing one that reads with no TTL
        // where the provider has no TTL of its own. The setting offers the provider's default
        // exactly where a write can ask for it, and no number the capabilities refuse.
        if caps.set_rrset || caps.add_txt_value {
            let field = meta.field("ttl");
            assert!(field.is_some(), "{id}: no ttl setting to fall back on");
            let Some(FieldKind::Ttl {
                min,
                max,
                provider_default,
            }) = field.map(|f| f.kind)
            else {
                panic!("{id}: the ttl setting is not of kind Ttl");
            };
            assert_eq!(provider_default, expected.can_request(), "{id}");
            let (cap_min, cap_max) = match caps.ttl {
                TtlSupport::PerRrset { min, max } | TtlSupport::PerRecord { min, max } => {
                    (min, max)
                }
                _ => panic!("{id}: unknown TTL support"),
            };
            assert!(
                cap_min <= min && max <= cap_max,
                "{id}: the ttl setting allows a TTL the capabilities refuse"
            );
        }
    }
}

/// The `ttl` setting: `"provider_default"` builds a client exactly where the provider has a
/// default a write can ask for, and is a `Config` error naming the key elsewhere; the default,
/// the smallest and the largest number of the metadata build a client everywhere, and a
/// configuration without the key serializes the metadata's default.
#[test]
fn ttl_setting_spells_the_provider_default() {
    let ctx = context();
    for &id in ProviderId::ALL.iter().filter(|id| id.available()) {
        let meta = id.meta();
        let Some(FieldKind::Ttl {
            min,
            max,
            provider_default,
        }) = meta.field("ttl").map(|f| f.kind)
        else {
            continue;
        };
        let (settings, credentials) = common::sample_config(id);
        let build = |ttl: serde_json::Value| {
            let settings = edit_object(settings, "ttl", Some(ttl));
            AnyProvider::from_json(id, &settings, &credentials.to_owned().into(), &ctx)
        };
        match build(serde_json::json!("provider_default")) {
            Ok(_) => assert!(provider_default, "{id}: accepted without the capability"),
            Err(e) => {
                assert!(!provider_default, "{id}: refused with the capability: {e}");
                assert_eq!(e.kind(), ErrorKind::Config, "{id}");
                assert!(e.to_string().contains("ttl"), "{id}: {e}");
            }
        }
        for secs in [min, max] {
            assert!(build(serde_json::json!(secs)).is_ok(), "{id}: {secs}");
        }
        for bad in [
            serde_json::json!("Provider_Default"),
            serde_json::json!("300"),
            serde_json::json!(-1),
        ] {
            let e = build(bad.clone()).map(drop).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Config, "{id}: {bad}");
        }
        let without = edit_object(settings, "ttl", None);
        let object = config_type_object(id, &without).unwrap();
        let default = meta.field("ttl").and_then(|f| f.default);
        let text = match &object["ttl"] {
            serde_json::Value::String(text) => Some(text.clone()),
            serde_json::Value::Number(number) => Some(number.to_string()),
            _ => None,
        };
        assert_eq!(text.as_deref(), default, "{id}");
    }
}

// ---- Metadata fields and configuration types ---------------------------------------------------

/// The provider's `…Config` type with `settings` deserialized into it and serialized again, as
/// a JSON object. Every field of the type is serialized (none is skipped), so its keys are all
/// the type's keys. `None` when the provider is not compiled in.
fn config_type_object(
    id: ProviderId,
    #[allow(unused_variables)] // Reason: unused in a build without providers.
    settings: &str,
) -> Option<serde_json::Map<String, serde_json::Value>> {
    #[allow(dead_code)] // Reason: unused in a build without providers.
    fn keys<T: serde::de::DeserializeOwned + serde::Serialize>(
        settings: &str,
    ) -> serde_json::Map<String, serde_json::Value> {
        let config: T = serde_json::from_str(settings).unwrap();
        match serde_json::to_value(&config).unwrap() {
            serde_json::Value::Object(map) => map,
            other => panic!("the settings type serializes to {other}"),
        }
    }
    #[allow(unused_imports)] // Reason: unused in a build without providers.
    use zonewright::providers::*;
    match id {
        #[cfg(feature = "acme_dns")]
        ProviderId::AcmeDns => Some(keys::<acme_dns::AcmeDnsConfig>(settings)),
        #[cfg(feature = "azure_dns")]
        ProviderId::AzureDns => Some(keys::<azure_dns::AzureDnsConfig>(settings)),
        #[cfg(feature = "beget")]
        ProviderId::Beget => Some(keys::<beget::BegetConfig>(settings)),
        #[cfg(feature = "cloud_ru")]
        ProviderId::CloudRu => Some(keys::<cloud_ru::CloudRuConfig>(settings)),
        #[cfg(feature = "cloudflare")]
        ProviderId::Cloudflare => Some(keys::<cloudflare::CloudflareConfig>(settings)),
        #[cfg(feature = "desec")]
        ProviderId::Desec => Some(keys::<desec::DesecConfig>(settings)),
        #[cfg(feature = "digitalocean")]
        ProviderId::DigitalOcean => Some(keys::<digitalocean::DigitalOceanConfig>(settings)),
        #[cfg(feature = "dnsimple")]
        ProviderId::Dnsimple => Some(keys::<dnsimple::DnsimpleConfig>(settings)),
        #[cfg(feature = "edgecenter")]
        ProviderId::EdgeCenter => Some(keys::<edgecenter::EdgeCenterConfig>(settings)),
        #[cfg(feature = "gandi")]
        ProviderId::Gandi => Some(keys::<gandi::GandiConfig>(settings)),
        #[cfg(feature = "gcore")]
        ProviderId::Gcore => Some(keys::<gcore::GcoreConfig>(settings)),
        #[cfg(feature = "godaddy")]
        ProviderId::GoDaddy => Some(keys::<godaddy::GoDaddyConfig>(settings)),
        #[cfg(feature = "google_cloud")]
        ProviderId::GoogleCloud => Some(keys::<google_cloud::GoogleCloudConfig>(settings)),
        #[cfg(feature = "hetzner")]
        ProviderId::Hetzner => Some(keys::<hetzner::HetznerConfig>(settings)),
        #[cfg(feature = "nicru")]
        ProviderId::Nicru => Some(keys::<nicru::NicruConfig>(settings)),
        #[cfg(feature = "ovh")]
        ProviderId::Ovh => Some(keys::<ovh::OvhConfig>(settings)),
        #[cfg(feature = "porkbun")]
        ProviderId::Porkbun => Some(keys::<porkbun::PorkbunConfig>(settings)),
        #[cfg(feature = "regru")]
        ProviderId::Regru => Some(keys::<regru::RegruConfig>(settings)),
        #[cfg(feature = "rfc2136")]
        ProviderId::Rfc2136 => Some(keys::<rfc2136::Rfc2136Config>(settings)),
        #[cfg(feature = "route53")]
        ProviderId::Route53 => Some(keys::<route53::Route53Config>(settings)),
        #[cfg(feature = "selectel_v2")]
        ProviderId::SelectelV2 => Some(keys::<selectel_v2::SelectelV2Config>(settings)),
        #[cfg(feature = "timeweb_cloud")]
        ProviderId::TimewebCloud => Some(keys::<timeweb_cloud::TimewebCloudConfig>(settings)),
        #[cfg(feature = "vk_cloud")]
        ProviderId::VkCloud => Some(keys::<vk_cloud::VkCloudConfig>(settings)),
        #[cfg(feature = "yandex_360")]
        ProviderId::Yandex360 => Some(keys::<yandex_360::Yandex360Config>(settings)),
        #[cfg(feature = "yandex_cloud")]
        ProviderId::YandexCloud => Some(keys::<yandex_cloud::YandexCloudConfig>(settings)),
        _ => None,
    }
}

/// The field names of the provider's `…Credentials` type, read from its definition in
/// `src/providers/<id>/config.rs`. The credentials types hold secrets and are not
/// serializable, so their fields are read from the source; a serde attribute that renames a
/// field would make the names differ from the keys and fails the scan.
fn credentials_type_fields(id: ProviderId) -> BTreeSet<String> {
    let path = manifest_dir()
        .join("src/providers")
        .join(id.as_str())
        .join("config.rs");
    let text = std::fs::read_to_string(&path).unwrap();
    let start = text
        .lines()
        .position(|line| line.starts_with("pub struct ") && line.contains("Credentials {"))
        .unwrap_or_else(|| panic!("{}: no pub struct …Credentials", path.display()));
    let mut fields = BTreeSet::new();
    for line in text.lines().skip(start + 1) {
        let line = line.trim();
        if line == "}" {
            break;
        }
        assert!(
            !(line.starts_with("#[serde") && (line.contains("rename") || line.contains("alias"))),
            "{}: a credentials field is renamed",
            path.display()
        );
        if let Some(rest) = line.strip_prefix("pub ") {
            let name = rest.split(':').next().unwrap().trim();
            fields.insert(name.to_owned());
        }
    }
    assert!(
        !fields.is_empty(),
        "{}: no credentials field",
        path.display()
    );
    fields
}

/// `text` (a JSON object) without `key`, or with `key` set to `value`.
fn edit_object(text: &str, key: &str, value: Option<serde_json::Value>) -> String {
    let mut object: serde_json::Map<String, serde_json::Value> =
        serde_json::from_str(text).unwrap();
    match value {
        Some(value) => object.insert(key.to_owned(), value),
        None => object.remove(key),
    };
    serde_json::Value::Object(object).to_string()
}

/// Every metadata field is a key of the provider's `…Config` type (non-secret) or of its
/// `…Credentials` type (secret), and every key of those types is a metadata field. Checked with
/// the types themselves (the settings type serialized, the credentials type read from its
/// definition) and by building the client through `AnyProvider::from_json` from the sample
/// configuration with one key removed, added or put into the wrong object at a time: a
/// required key is required, an optional key with a default accepts it, a secret key is refused
/// in the settings, and an unknown settings key is refused. All misses are reported together.
#[test]
fn metadata_fields_equal_the_configuration_types() {
    // No request is made: the clients are only built. A context without `loopback_only`, so
    // that default endpoints (public https URLs) are accepted.
    let ctx = zonewright::Context::new(zonewright::ContextOptions::default()).unwrap();
    let build = |id: ProviderId, settings: &str, credentials: &str| {
        AnyProvider::from_json(id, settings, &credentials.to_owned().into(), &ctx)
    };
    let mut misses: Vec<String> = Vec::new();
    for &id in ProviderId::ALL.iter().filter(|id| id.available()) {
        let meta = id.meta();
        let (settings, credentials) = common::sample_config(id);
        let settings_fields: BTreeSet<String> = meta
            .fields
            .iter()
            .filter(|f| !f.secret)
            .map(|f| f.key.to_owned())
            .collect();
        let secret_fields: BTreeSet<String> = meta
            .fields
            .iter()
            .filter(|f| f.secret)
            .map(|f| f.key.to_owned())
            .collect();
        let config_keys: BTreeSet<String> = config_type_object(id, settings)
            .unwrap()
            .keys()
            .cloned()
            .collect();
        if config_keys != settings_fields {
            misses.push(format!(
                "{id}: settings fields {settings_fields:?} differ from the config type's keys {config_keys:?}"
            ));
        }
        let credential_keys = credentials_type_fields(id);
        if credential_keys != secret_fields {
            misses.push(format!(
                "{id}: secret fields {secret_fields:?} differ from the credentials type's fields {credential_keys:?}"
            ));
        }
        if let Err(e) = build(id, settings, credentials) {
            misses.push(format!("{id}: the sample configuration is refused: {e}"));
            continue;
        }
        for field in meta.fields {
            let key = field.key;
            let (object, other) = if field.secret {
                (credentials, settings)
            } else {
                (settings, credentials)
            };
            let with = |text: &str| {
                if field.secret {
                    build(id, other, text)
                } else {
                    build(id, text, other)
                }
            };
            if field.required {
                match with(&edit_object(object, key, None)) {
                    Err(e) if e.kind() == ErrorKind::Config => {}
                    Err(e) => misses.push(format!("{id}.{key}: removed, {e:?}")),
                    Ok(_) => misses.push(format!("{id}.{key}: required, but accepted without it")),
                }
            } else if let Some(default) = field.default {
                let value = match field.kind {
                    FieldKind::Integer { .. } => {
                        serde_json::Value::from(default.parse::<i64>().unwrap())
                    }
                    // A TTL is a number, or the string "provider_default".
                    FieldKind::Ttl { .. } => default.parse::<i64>().map_or_else(
                        |_| serde_json::Value::from(default),
                        serde_json::Value::from,
                    ),
                    _ => serde_json::Value::from(default),
                };
                if let Err(e) = with(&edit_object(object, key, Some(value))) {
                    misses.push(format!("{id}.{key}: its default is refused: {e}"));
                }
            }
            if field.secret {
                let misplaced = edit_object(settings, key, Some(serde_json::Value::from("x")));
                match build(id, &misplaced, credentials) {
                    Err(e) if e.kind() == ErrorKind::Config => {}
                    other => misses.push(format!(
                        "{id}.{key}: a secret key in the settings is not refused: {:?}",
                        other.map(drop)
                    )),
                }
            }
        }
        let unknown = edit_object(
            settings,
            "zz_not_a_field",
            Some(serde_json::Value::from("x")),
        );
        if build(id, &unknown, credentials).is_ok() {
            misses.push(format!("{id}: an unknown settings key is accepted"));
        }
    }
    assert!(misses.is_empty(), "{}", misses.join("\n"));
}

/// A valid value for an optional key that the sample configuration leaves out, for the tests of
/// the cross-field constraints and of the JSON fields. Synthetic values only. A key without an
/// entry fails the test that asks for it: a new constraint or JSON field needs a value here.
fn optional_sample(id: ProviderId, key: &str) -> serde_json::Value {
    /// A client certificate and its key, generated once per test process.
    fn certificate() -> &'static (String, String) {
        static PAIR: std::sync::OnceLock<(String, String)> = std::sync::OnceLock::new();
        PAIR.get_or_init(|| {
            let certified =
                rcgen::generate_simple_self_signed(vec!["client.example".to_owned()]).unwrap();
            (certified.cert.pem(), certified.signing_key.serialize_pem())
        })
    }
    match (id, key) {
        (ProviderId::SelectelV2, "project_id") => "project-a".into(),
        (ProviderId::SelectelV2, "project_name") => "zw-test-project".into(),
        (ProviderId::YandexCloud, "folder_id") => "b1gtestfolder000001".into(),
        (ProviderId::YandexCloud, "zone_ids") => r#"{"example.org":"dns0testzone00000001"}"#.into(),
        (ProviderId::GoogleCloud, "managed_zones") => r#"{"example.org":"zw-test-zone"}"#.into(),
        (ProviderId::Regru, "tls_cert_pem") => certificate().0.clone().into(),
        (ProviderId::Regru, "tls_key_pem") => certificate().1.clone().into(),
        _ => panic!("{id}.{key}: no sample value; add one to optional_sample"),
    }
}

/// The keys an object of stored configuration gives: those with a value other than `null`.
fn given_keys(text: &str) -> Vec<String> {
    let object: serde_json::Map<String, serde_json::Value> = serde_json::from_str(text).unwrap();
    object
        .into_iter()
        .filter(|(_, value)| !value.is_null())
        .map(|(key, _)| key)
        .collect()
}

/// The constraints the metadata declares are the ones the clients enforce. For every
/// constraint of every provider and every subset of its keys, the client is built through
/// `AnyProvider::from_json` from the sample configuration with exactly that subset given
/// (valid values, the other keys of the constraint removed, and once more with them `null`):
/// a configuration the metadata says violates a constraint is `Error::Config`, and one that
/// keeps every constraint builds, so it is not refused for that reason or any other.
#[test]
fn declared_constraints_are_what_the_clients_enforce() {
    let ctx = zonewright::Context::new(zonewright::ContextOptions::default()).unwrap();
    let mut misses: Vec<String> = Vec::new();
    let mut refused = 0;
    for &id in ProviderId::ALL.iter().filter(|id| id.available()) {
        let meta = id.meta();
        let (sample_settings, sample_credentials) = common::sample_config(id);
        for constraint in meta.constraints {
            let keys = constraint.keys();
            for subset in 0..(1_usize << keys.len()) {
                for absent_as_null in [false, true] {
                    let mut settings = sample_settings.to_owned();
                    let mut credentials = sample_credentials.to_owned();
                    for (index, key) in keys.iter().enumerate() {
                        let given = subset & (1 << index) != 0;
                        let value = if given {
                            Some(optional_sample(id, key))
                        } else if absent_as_null {
                            Some(serde_json::Value::Null)
                        } else {
                            None
                        };
                        if meta.field(key).unwrap().secret {
                            credentials = edit_object(&credentials, key, value);
                        } else {
                            settings = edit_object(&settings, key, value);
                        }
                    }
                    let mut given = given_keys(&settings);
                    given.extend(given_keys(&credentials));
                    let given: Vec<&str> = given.iter().map(String::as_str).collect();
                    let violated: Vec<&FieldConstraint> =
                        meta.violated_constraints(&given).collect();
                    // The subset decides this constraint, whatever else the sample gives.
                    let chosen: Vec<&str> = keys
                        .iter()
                        .enumerate()
                        .filter(|(index, _)| subset & (1 << index) != 0)
                        .map(|(_, key)| *key)
                        .collect();
                    assert_eq!(
                        violated.contains(&constraint),
                        !constraint.holds(&chosen),
                        "{id}: {constraint:?} with {chosen:?}"
                    );
                    let built = AnyProvider::from_json(id, &settings, &credentials.into(), &ctx);
                    match (violated.is_empty(), built) {
                        (true, Ok(_)) => {}
                        (false, Err(e)) if e.kind() == ErrorKind::Config => {
                            refused += 1;
                            // The refusal names a key of the constraint.
                            let text = e.to_string();
                            if !keys.iter().any(|key| text.contains(key)) {
                                misses.push(format!(
                                    "{id}: {chosen:?} is refused without naming a key of \
                                     {constraint:?}: {text}"
                                ));
                            }
                        }
                        (true, Err(e)) => misses.push(format!(
                            "{id}: {chosen:?} keeps every constraint and is refused: {e}"
                        )),
                        (false, Err(e)) => misses.push(format!(
                            "{id}: {chosen:?} violates {violated:?} and fails otherwise: {e:?}"
                        )),
                        (false, Ok(_)) => misses.push(format!(
                            "{id}: {chosen:?} violates {violated:?} and is accepted"
                        )),
                    }
                }
            }
        }
    }
    assert!(misses.is_empty(), "{}", misses.join("\n"));
    // With every provider compiled in, the test refused something.
    if cfg!(feature = "all-providers") {
        assert!(refused >= 6, "{refused}");
    }
}

/// A `FieldKind::Json` field takes its document as a string holding the JSON text, and the
/// document has the shape the metadata states: the client is built through
/// `AnyProvider::from_json` with the field's value from the sample configuration (or from
/// `optional_sample`) given as such a string.
#[test]
fn json_fields_take_the_document_as_a_string() {
    let ctx = zonewright::Context::new(zonewright::ContextOptions::default()).unwrap();
    let mut json_fields = 0;
    for &id in ProviderId::ALL.iter().filter(|id| id.available()) {
        let meta = id.meta();
        let (settings, credentials) = common::sample_config(id);
        for field in meta.fields {
            let FieldKind::Json { shape } = field.kind else {
                continue;
            };
            json_fields += 1;
            let key = field.key;
            let object = if field.secret { credentials } else { settings };
            let sample: serde_json::Map<String, serde_json::Value> =
                serde_json::from_str(object).unwrap();
            // The document: the sample's value, which is its text or the document itself.
            let document = match sample.get(key) {
                Some(serde_json::Value::String(text)) => {
                    serde_json::from_str::<serde_json::Value>(text).unwrap()
                }
                Some(value) => value.clone(),
                None => match optional_sample(id, key) {
                    serde_json::Value::String(text) => serde_json::from_str(&text).unwrap(),
                    other => other,
                },
            };
            match shape {
                JsonShape::Object => assert!(document.is_object(), "{id}.{key}"),
                JsonShape::ObjectOrArray => {
                    assert!(document.is_object() || document.is_array(), "{id}.{key}");
                }
                _ => panic!("{id}.{key}: unknown shape"),
            }
            let as_text = edit_object(
                object,
                key,
                Some(serde_json::Value::String(document.to_string())),
            );
            let built = if field.secret {
                AnyProvider::from_json(id, settings, &as_text.into(), &ctx)
            } else {
                AnyProvider::from_json(id, &as_text, &credentials.to_owned().into(), &ctx)
            };
            if let Err(e) = built {
                panic!("{id}.{key}: the document as a string is refused: {e}");
            }
            // Text that is not JSON is refused.
            let broken = edit_object(object, key, Some(serde_json::Value::from("{not json")));
            let built = if field.secret {
                AnyProvider::from_json(id, settings, &broken.into(), &ctx)
            } else {
                AnyProvider::from_json(id, &broken, &credentials.to_owned().into(), &ctx)
            };
            assert_eq!(
                built.map(drop).unwrap_err().kind(),
                ErrorKind::Config,
                "{id}.{key}"
            );
        }
    }
    if cfg!(feature = "all-providers") {
        assert_eq!(json_fields, 5);
    }
}

/// A `FieldKind::Json` field whose document is empty (`{}`) counts as not given (the rule of
/// `FieldConstraint`): building the client with the key set to `{}`, as text and as a JSON
/// object, has the outcome of building it with the key left out. For a required field both are
/// refused as `Config`; for an optional one both build, or both are refused because another
/// field is then missing (Yandex Cloud without `folder_id`).
#[test]
fn an_empty_json_document_counts_as_not_given() {
    let ctx = zonewright::Context::new(zonewright::ContextOptions::default()).unwrap();
    let mut json_fields = 0;
    for &id in ProviderId::ALL.iter().filter(|id| id.available()) {
        let (settings, credentials) = common::sample_config(id);
        for field in id.meta().fields {
            if !matches!(field.kind, FieldKind::Json { .. }) {
                continue;
            }
            json_fields += 1;
            let key = field.key;
            let object = if field.secret { credentials } else { settings };
            let outcome = |value: Option<serde_json::Value>| {
                let edited = edit_object(object, key, value);
                let built = if field.secret {
                    AnyProvider::from_json(id, settings, &edited.into(), &ctx)
                } else {
                    AnyProvider::from_json(id, &edited, &credentials.to_owned().into(), &ctx)
                };
                built.map(drop).map_err(|e| e.kind())
            };
            let absent = outcome(None);
            let as_text = outcome(Some(serde_json::Value::from("{}")));
            let as_object = outcome(Some(serde_json::json!({})));
            assert_eq!(as_text, absent, "{id}.{key}: `{{}}` as text");
            assert_eq!(as_object, absent, "{id}.{key}: `{{}}` as an object");
            if field.required {
                assert_eq!(absent, Err(ErrorKind::Config), "{id}.{key}");
            }
        }
    }
    if cfg!(feature = "all-providers") {
        assert_eq!(json_fields, 5);
    }
}

/// The defaults the metadata states are the defaults of the `…Config` type: a settings object
/// with only the required keys, deserialized into the type and serialized again, holds the
/// metadata's default at every key that has one (as text, an integer compared by its decimal
/// form). A field the type leaves unset (`null`) while the metadata states a default is a miss,
/// as is a required key that the type fills in on its own. All misses are reported together.
#[test]
fn metadata_defaults_equal_the_configuration_types() {
    let mut misses: Vec<String> = Vec::new();
    for &id in ProviderId::ALL.iter().filter(|id| id.available()) {
        let meta = id.meta();
        let (settings, _) = common::sample_config(id);
        let sample: serde_json::Map<String, serde_json::Value> =
            serde_json::from_str(settings).unwrap();
        let required: serde_json::Map<String, serde_json::Value> = sample
            .into_iter()
            .filter(|(key, _)| meta.field(key).is_some_and(|f| f.required && !f.secret))
            .collect();
        let required_text = serde_json::Value::Object(required.clone()).to_string();
        let object = config_type_object(id, &required_text).unwrap();
        for field in meta.fields.iter().filter(|f| !f.secret) {
            let key = field.key;
            let value = object.get(key).unwrap_or(&serde_json::Value::Null);
            match field.default {
                Some(default) => {
                    let text = match value {
                        serde_json::Value::String(text) => Some(text.clone()),
                        serde_json::Value::Number(number) => Some(number.to_string()),
                        serde_json::Value::Bool(flag) => Some(flag.to_string()),
                        _ => None,
                    };
                    if text.as_deref() != Some(default) {
                        misses.push(format!(
                            "{id}.{key}: the metadata's default is {default:?}, the config type's is {value}"
                        ));
                    }
                }
                None if field.required && !required.contains_key(key) => {
                    misses.push(format!(
                        "{id}.{key}: required, but missing from the sample configuration"
                    ));
                }
                None => {}
            }
        }
        // A required key has no default in the type: without it, the settings do not
        // deserialize.
        for field in meta.fields.iter().filter(|f| f.required && !f.secret) {
            let without = edit_object(&required_text, field.key, None);
            if config_deserializes(id, &without) {
                misses.push(format!(
                    "{id}.{}: required, but the config type deserializes without it",
                    field.key
                ));
            }
        }
    }
    assert!(misses.is_empty(), "{}", misses.join("\n"));
}

/// Whether `settings` deserializes into the provider's `…Config` type (no validation).
fn config_deserializes(
    id: ProviderId,
    #[allow(unused_variables)] // Reason: unused in a build without providers.
    settings: &str,
) -> bool {
    #[allow(dead_code)] // Reason: unused in a build without providers.
    fn parses<T: serde::de::DeserializeOwned>(settings: &str) -> bool {
        serde_json::from_str::<T>(settings).is_ok()
    }
    #[allow(unused_imports)] // Reason: unused in a build without providers.
    use zonewright::providers::*;
    match id {
        #[cfg(feature = "acme_dns")]
        ProviderId::AcmeDns => parses::<acme_dns::AcmeDnsConfig>(settings),
        #[cfg(feature = "azure_dns")]
        ProviderId::AzureDns => parses::<azure_dns::AzureDnsConfig>(settings),
        #[cfg(feature = "beget")]
        ProviderId::Beget => parses::<beget::BegetConfig>(settings),
        #[cfg(feature = "cloud_ru")]
        ProviderId::CloudRu => parses::<cloud_ru::CloudRuConfig>(settings),
        #[cfg(feature = "cloudflare")]
        ProviderId::Cloudflare => parses::<cloudflare::CloudflareConfig>(settings),
        #[cfg(feature = "desec")]
        ProviderId::Desec => parses::<desec::DesecConfig>(settings),
        #[cfg(feature = "digitalocean")]
        ProviderId::DigitalOcean => parses::<digitalocean::DigitalOceanConfig>(settings),
        #[cfg(feature = "dnsimple")]
        ProviderId::Dnsimple => parses::<dnsimple::DnsimpleConfig>(settings),
        #[cfg(feature = "edgecenter")]
        ProviderId::EdgeCenter => parses::<edgecenter::EdgeCenterConfig>(settings),
        #[cfg(feature = "gandi")]
        ProviderId::Gandi => parses::<gandi::GandiConfig>(settings),
        #[cfg(feature = "gcore")]
        ProviderId::Gcore => parses::<gcore::GcoreConfig>(settings),
        #[cfg(feature = "godaddy")]
        ProviderId::GoDaddy => parses::<godaddy::GoDaddyConfig>(settings),
        #[cfg(feature = "google_cloud")]
        ProviderId::GoogleCloud => parses::<google_cloud::GoogleCloudConfig>(settings),
        #[cfg(feature = "hetzner")]
        ProviderId::Hetzner => parses::<hetzner::HetznerConfig>(settings),
        #[cfg(feature = "nicru")]
        ProviderId::Nicru => parses::<nicru::NicruConfig>(settings),
        #[cfg(feature = "ovh")]
        ProviderId::Ovh => parses::<ovh::OvhConfig>(settings),
        #[cfg(feature = "porkbun")]
        ProviderId::Porkbun => parses::<porkbun::PorkbunConfig>(settings),
        #[cfg(feature = "regru")]
        ProviderId::Regru => parses::<regru::RegruConfig>(settings),
        #[cfg(feature = "rfc2136")]
        ProviderId::Rfc2136 => parses::<rfc2136::Rfc2136Config>(settings),
        #[cfg(feature = "route53")]
        ProviderId::Route53 => parses::<route53::Route53Config>(settings),
        #[cfg(feature = "selectel_v2")]
        ProviderId::SelectelV2 => parses::<selectel_v2::SelectelV2Config>(settings),
        #[cfg(feature = "timeweb_cloud")]
        ProviderId::TimewebCloud => parses::<timeweb_cloud::TimewebCloudConfig>(settings),
        #[cfg(feature = "vk_cloud")]
        ProviderId::VkCloud => parses::<vk_cloud::VkCloudConfig>(settings),
        #[cfg(feature = "yandex_360")]
        ProviderId::Yandex360 => parses::<yandex_360::Yandex360Config>(settings),
        #[cfg(feature = "yandex_cloud")]
        ProviderId::YandexCloud => parses::<yandex_cloud::YandexCloudConfig>(settings),
        _ => false,
    }
}

// ---- Behavior agrees with capabilities ---------------------------------------------------------

/// Every operation a client implements in its `impl Provider` block (design section 5.6); the
/// two of staged changes are nic.ru's alone.
const OPERATIONS: [Operation; 10] = [
    Operation::Check,
    Operation::ListZones,
    Operation::ListRrsets,
    Operation::GetRrset,
    Operation::SetRrset,
    Operation::DeleteRrset,
    Operation::AddTxtValue,
    Operation::RemoveTxtValue,
    Operation::GetSoa,
    Operation::UpdateSoa,
];

/// The operations whose absence asks a provider's test file for a test of its own
/// (`<id>_unsupported_operations_send_nothing`); the SOA operations are covered for every
/// provider here (`unsupported_operations_return_unsupported`).
const BASE_OPERATIONS: [Operation; 8] = [
    Operation::Check,
    Operation::ListZones,
    Operation::ListRrsets,
    Operation::GetRrset,
    Operation::SetRrset,
    Operation::DeleteRrset,
    Operation::AddTxtValue,
    Operation::RemoveTxtValue,
];

/// Calls `op` with arguments that pass every other check.
async fn call(client: &AnyProvider, op: Operation) -> Result<(), Error> {
    let zone = dn("example.org");
    let name = dn("_acme-challenge.example.org");
    let value = Txt::new("conformance-value").unwrap();
    let rrset = RrSet::new(
        name.clone(),
        RecordType::TXT,
        None,
        [value.to_data().unwrap()],
    )
    .unwrap();
    match op {
        Operation::Check => client.check(&[zone]).await.map(drop),
        Operation::ListZones => client.list_zones().await.map(drop),
        Operation::ListRrsets => client.list_rrsets(&zone).await.map(drop),
        Operation::GetRrset => client
            .get_rrset(&zone, &name, RecordType::TXT)
            .await
            .map(drop),
        Operation::SetRrset => client.set_rrset(&zone, &rrset, Expect::Any).await.map(drop),
        Operation::DeleteRrset => client
            .delete_rrset(&zone, &name, RecordType::TXT, Expect::Any)
            .await
            .map(drop),
        Operation::AddTxtValue => client
            .add_txt_value(&zone, &name, &value, None)
            .await
            .map(drop),
        Operation::RemoveTxtValue => client
            .remove_txt_value(&zone, &name, &value)
            .await
            .map(drop),
        Operation::GetSoa => client.get_soa(&zone).await.map(drop),
        Operation::UpdateSoa => client
            .update_soa(
                &zone,
                &SoaFields {
                    minimum: Some(300),
                    ..SoaFields::default()
                },
            )
            .await
            .map(drop),
        _ => panic!("unknown operation {op}"),
    }
}

/// Every operation whose capability flag is false returns `Unsupported` for that provider and
/// operation, before any request: every endpoint of the sample configuration points at a
/// loopback port with a TCP listener and a UDP socket, and neither sees anything.
#[tokio::test]
async fn unsupported_operations_return_unsupported() {
    let ctx = context();
    let (tcp, udp) = silent_endpoint();
    let addr = tcp.local_addr().unwrap();
    let assert_untouched = |what: &str| {
        let would_block =
            |e: std::io::Error| assert_eq!(e.kind(), std::io::ErrorKind::WouldBlock, "{what}: {e}");
        match tcp.accept() {
            Ok(_) => panic!("{what}: a TCP connection was made"),
            Err(e) => would_block(e),
        }
        let mut buf = [0u8; 512];
        match udp.recv_from(&mut buf) {
            Ok(_) => panic!("{what}: a UDP datagram was sent"),
            Err(e) => would_block(e),
        }
    };
    for &id in ProviderId::ALL.iter().filter(|id| id.available()) {
        let (settings, credentials) = common::sample_config(id);
        assert!(
            settings.contains("127.0.0.1:9"),
            "{id}: sample has no endpoint"
        );
        let settings = settings.replace("127.0.0.1:9", &addr.to_string());
        let client =
            AnyProvider::from_json(id, &settings, &credentials.to_owned().into(), &ctx).unwrap();
        assert_eq!(client.id(), id);
        assert!(std::ptr::eq(client.capabilities(), &id.meta().capabilities));
        assert!(!format!("{client:?}").is_empty());
        let caps = client.capabilities();
        for op in OPERATIONS {
            if caps.supports(op) {
                continue;
            }
            let err = call(&client, op).await.unwrap_err();
            match err {
                Error::Unsupported {
                    provider,
                    operation,
                    ..
                } => {
                    assert_eq!(provider, id);
                    assert_eq!(operation, op);
                }
                other => panic!("{id} {op}: expected Unsupported, got {other:?}"),
            }
            assert_untouched(&format!("{id} {op}"));
        }
        refused_parts_send_nothing(&client, id).await;
        assert_untouched(&format!("{id}: the parts of operations it does not offer"));
    }
}

/// The parts of offered operations a provider does not offer are refused before any request:
/// the kept reading of TXT, a write of the apex NS rrset, an SOA field (design sections 2.4, 3.3
/// and 3.8).
async fn refused_parts_send_nothing(client: &AnyProvider, id: ProviderId) {
    let caps = client.capabilities();
    let zone = dn("example.org");
    let name = dn("_acme-challenge.example.org");
    let feature_of = |e: &Error, op: Operation| match e {
        Error::Unsupported {
            provider,
            operation,
            part,
            ..
        } => {
            assert_eq!(*provider, id);
            assert_eq!(*operation, op, "{id}");
            *part
        }
        other => panic!("{id} {op}: expected Unsupported, got {other:?}"),
    };
    let kept_part = |op: Operation| {
        caps.supports(op)
            .then_some(OperationPart::TxtBoundariesKept)
    };
    if !caps.keeps_txt_boundaries() {
        let kept = RrSet::new_txt_kept(
            name.clone(),
            None,
            [CharacterStrings::new(["a", "b"]).unwrap()],
        )
        .unwrap();
        let e = client
            .get_rrset_with(&zone, &name, RecordType::TXT, TxtBoundaries::Kept)
            .await
            .unwrap_err();
        assert_eq!(
            feature_of(&e, Operation::GetRrset),
            kept_part(Operation::GetRrset)
        );
        let e = client
            .list_rrsets_with(&zone, TxtBoundaries::Kept)
            .await
            .unwrap_err();
        assert_eq!(
            feature_of(&e, Operation::ListRrsets),
            kept_part(Operation::ListRrsets)
        );
        if caps.set_rrset && caps.can_write(RecordType::TXT) {
            let e = client
                .set_rrset(&zone, &kept, Expect::Any)
                .await
                .unwrap_err();
            assert_eq!(
                feature_of(&e, Operation::SetRrset),
                Some(OperationPart::TxtBoundariesKept)
            );
        }
        if caps.delete_rrset && caps.can_write(RecordType::TXT) {
            let e = client
                .delete_rrset(&zone, &name, RecordType::TXT, Expect::Matches(&kept))
                .await
                .unwrap_err();
            assert_eq!(
                feature_of(&e, Operation::DeleteRrset),
                Some(OperationPart::TxtBoundariesKept)
            );
        }
    }
    if caps.set_rrset && caps.can_write(RecordType::NS) {
        let apex = RrSet::new(
            zone.clone(),
            RecordType::NS,
            None,
            [RecordData::parse(RecordType::NS, "ns1.example.net.").unwrap()],
        )
        .unwrap();
        if caps.apex_ns.is_writable() {
            for expect in [Expect::Any, Expect::Absent] {
                let e = client.set_rrset(&zone, &apex, expect).await.unwrap_err();
                assert_eq!(e.kind(), ErrorKind::InvalidInput, "{id}");
            }
        } else {
            let e = client
                .set_rrset(&zone, &apex, Expect::Matches(&apex))
                .await
                .unwrap_err();
            assert_eq!(
                feature_of(&e, Operation::SetRrset),
                Some(OperationPart::ApexNs),
                "{id}"
            );
        }
        if caps.delete_rrset {
            let e = client
                .delete_rrset(&zone, &zone, RecordType::NS, Expect::Matches(&apex))
                .await
                .unwrap_err();
            assert_eq!(e.kind(), ErrorKind::InvalidInput, "{id}");
        }
    }
    if caps.update_soa {
        let host = zonewright::TargetName::parse("ns9.example.net.").unwrap();
        for field in SoaField::ALL {
            if caps.soa_fields.contains(&field) {
                continue;
            }
            let mut update = SoaFields::default();
            match field {
                SoaField::Mname => update.mname = Some(host.clone()),
                SoaField::Rname => update.rname = Some(host.clone()),
                SoaField::Serial => update.serial = Some(1),
                SoaField::Refresh => update.refresh = Some(3600),
                SoaField::Retry => update.retry = Some(600),
                SoaField::Expire => update.expire = Some(604_800),
                SoaField::Minimum => update.minimum = Some(300),
                SoaField::Ttl => update.ttl = Some(RrsetTtl::from_secs(3600).unwrap()),
            }
            let e = client.update_soa(&zone, &update).await.unwrap_err();
            assert_eq!(
                feature_of(&e, Operation::UpdateSoa),
                Some(OperationPart::SoaField(field)),
                "{id}"
            );
        }
    }
}

/// A loopback port bound for TCP and for UDP, both non-blocking, that nothing should talk to.
/// The UDP port of a TCP port the system just handed out can be taken by another process, so
/// the pair is looked for a few times.
fn silent_endpoint() -> (std::net::TcpListener, std::net::UdpSocket) {
    let mut last = None;
    for _ in 0..32 {
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        match std::net::UdpSocket::bind(tcp.local_addr().unwrap()) {
            Ok(udp) => {
                tcp.set_nonblocking(true).unwrap();
                udp.set_nonblocking(true).unwrap();
                return (tcp, udp);
            }
            Err(e) => last = Some(e),
        }
    }
    panic!("no loopback port free for both TCP and UDP: {last:?}");
}

/// A request for the provider's default TTL, at a provider that has none a write can ask for,
/// is `InvalidInput` before any request, for `set_rrset` and `add_txt_value` alike; an explicit
/// TTL outside the capabilities is refused the same way. Endpoints as in
/// `unsupported_operations_return_unsupported`: a loopback port that must see nothing.
#[tokio::test]
async fn ttl_requests_the_provider_refuses_send_nothing() {
    let ctx = context();
    let (tcp, udp) = silent_endpoint();
    let addr = tcp.local_addr().unwrap();
    let assert_untouched = |what: &str| {
        let would_block =
            |e: std::io::Error| assert_eq!(e.kind(), std::io::ErrorKind::WouldBlock, "{what}: {e}");
        match tcp.accept() {
            Ok(_) => panic!("{what}: a TCP connection was made"),
            Err(e) => would_block(e),
        }
        let mut buf = [0u8; 512];
        match udp.recv_from(&mut buf) {
            Ok(_) => panic!("{what}: a UDP datagram was sent"),
            Err(e) => would_block(e),
        }
    };
    let zone = dn("example.org");
    let name = dn("_acme-challenge.example.org");
    let value = Txt::new("conformance-value").unwrap();
    let mut refused = 0;
    for &id in ProviderId::ALL.iter().filter(|id| id.available()) {
        let (settings, credentials) = common::sample_config(id);
        let settings = settings.replace("127.0.0.1:9", &addr.to_string());
        let client =
            AnyProvider::from_json(id, &settings, &credentials.to_owned().into(), &ctx).unwrap();
        let caps = client.capabilities();
        // Decided from the capability fields themselves, not from `accepts_ttl`, so that a
        // wrong answer of that method cannot hide a request that goes out.
        let mut requests = Vec::new();
        if !caps.ttl.accepts(Ttl::MAX.as_secs()) {
            requests.push(Some(RrsetTtl::Explicit(Ttl::MAX)));
        }
        if !caps.provider_default_ttl.can_request() {
            requests.push(Some(RrsetTtl::ProviderDefault));
        }
        for ttl in requests {
            let rrset = RrSet::new(
                name.clone(),
                RecordType::TXT,
                ttl,
                [value.to_data().unwrap()],
            )
            .unwrap();
            if caps.set_rrset && caps.can_write(RecordType::TXT) {
                let e = client
                    .set_rrset(&zone, &rrset, Expect::Any)
                    .await
                    .unwrap_err();
                assert_eq!(e.kind(), ErrorKind::InvalidInput, "{id} set {ttl:?}: {e}");
                assert_untouched(&format!("{id} set_rrset {ttl:?}"));
                refused += 1;
            }
            if caps.add_txt_value {
                let e = client
                    .add_txt_value(&zone, &name, &value, ttl)
                    .await
                    .unwrap_err();
                assert_eq!(e.kind(), ErrorKind::InvalidInput, "{id} add {ttl:?}: {e}");
                assert_untouched(&format!("{id} add_txt_value {ttl:?}"));
                refused += 1;
            }
        }
    }
    // A single provider may accept every TTL request (Hetzner takes the whole range and the
    // provider's default), so the loop can be empty for one feature alone. With all providers
    // compiled in it must not be: several of them refuse the provider's default.
    if cfg!(feature = "all-providers") {
        assert!(refused > 0);
    }
}

#[test]
fn ids_without_their_feature_are_not_compiled() {
    let ctx = context();
    for &id in ProviderId::ALL.iter().filter(|id| !id.available()) {
        let err = sample_client(id, &ctx).unwrap_err();
        match err {
            Error::NotCompiled { provider, .. } => assert_eq!(provider, id),
            other => panic!("{id}: expected NotCompiled, got {other:?}"),
        }
    }
}

#[test]
fn malformed_configuration_is_a_config_error_without_the_input() {
    let ctx = context();
    let canary = "canary-Secret-7f3a";
    for &id in ProviderId::ALL.iter().filter(|id| id.available()) {
        for (settings, credentials) in [
            (format!("[\"{canary}\"]"), "{}".to_owned()),
            ("{}".to_owned(), format!("\"{canary}\"")),
            (format!("{{\"a\": \"{canary}\""), "{}".to_owned()),
        ] {
            let err = AnyProvider::from_json(id, &settings, &credentials.into(), &ctx).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::Config, "{id}");
            assert!(!err.to_string().contains(canary), "{id}");
            assert!(!format!("{err:?}").contains(canary), "{id}");
        }
    }
}

/// A settings object that lacks a required key is refused with a text that names the key
/// (design section 2.8), for every key the metadata marks as required and every client: the
/// application's operator is told which key to add, not a position in the text.
#[test]
fn a_missing_required_setting_is_named() {
    let ctx = context();
    let mut misses: Vec<String> = Vec::new();
    for &id in ProviderId::ALL.iter().filter(|id| id.available()) {
        let (settings, credentials) = common::sample_config(id);
        for field in id.meta().fields.iter().filter(|f| f.required && !f.secret) {
            let without = edit_object(settings, field.key, None);
            let wanted = format!(
                "invalid provider configuration: the settings lack the required key {}",
                field.key
            );
            match AnyProvider::from_json(id, &without, &credentials.to_owned().into(), &ctx) {
                Err(e) if e.kind() == ErrorKind::Config && e.to_string() == wanted => {}
                Err(e) => misses.push(format!("{id}.{}: {e}", field.key)),
                Ok(_) => misses.push(format!("{id}.{}: built without the key", field.key)),
            }
        }
    }
    assert!(misses.is_empty(), "{}", misses.join("\n"));
}

/// Stored configuration is two JSON objects. A JSON array is refused for either, also one
/// that holds the values of a valid configuration: a deserializer derived for a struct would
/// read such an array as the struct, its elements taken for the fields in order. The error is
/// `Config` and holds none of the values.
#[test]
fn an_array_is_not_stored_configuration() {
    let ctx = context();
    let values = |object: &str| -> Vec<serde_json::Value> {
        let object: serde_json::Map<String, serde_json::Value> =
            serde_json::from_str(object).unwrap();
        object.into_iter().map(|(_, value)| value).collect()
    };
    for &id in ProviderId::ALL.iter().filter(|id| id.available()) {
        let (settings, credentials) = common::sample_config(id);
        // The values in the order of the keys and in the opposite one: for a credentials
        // object with one key, which most clients have, that is the order of the fields.
        for reversed in [false, true] {
            let mut of_settings = values(settings);
            let mut of_credentials = values(credentials);
            if reversed {
                of_settings.reverse();
                of_credentials.reverse();
            }
            let settings_array = serde_json::Value::Array(of_settings).to_string();
            let credentials_array = serde_json::Value::Array(of_credentials.clone()).to_string();

            let err = AnyProvider::from_json(
                id,
                &format!(" \n{settings_array}"),
                &credentials.to_owned().into(),
                &ctx,
            )
            .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::Config, "{id}");
            assert_eq!(
                err.to_string(),
                "invalid provider configuration: the settings are not a valid settings object \
                 (line 2, column 1); unknown keys are refused",
                "{id}"
            );

            let err =
                AnyProvider::from_json(id, settings, &credentials_array.into(), &ctx).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::Config, "{id}");
            let text = format!("{err} | {err:?}");
            assert!(
                text.contains("the credentials must be a JSON object"),
                "{id}: {text}"
            );
            for value in of_credentials.iter().filter_map(|value| value.as_str()) {
                assert!(!text.contains(value), "{id}: {text}");
            }
        }
    }
}

/// A credential value that is itself JSON text is held to the same rule: the registrations of
/// acme-dns, one or a list, and the key file of Yandex Cloud and of Google Cloud DNS given as a
/// string. An array that holds the values of a valid object in the order of the client's fields
/// is refused with the client's fixed credentials text, and the same values as an object build
/// the client.
#[test]
fn an_array_is_not_a_json_text_inside_credentials() {
    let ctx = context();
    // For each client: the key of the credentials object, whether the sample holds the value as
    // an object (it is then given as text here), and the order of the fields the client reads.
    let cases: [(ProviderId, &str, &[&str]); 3] = [
        (
            ProviderId::AcmeDns,
            "registrations",
            &["username", "password", "subdomain", "fulldomain"],
        ),
        (
            ProviderId::YandexCloud,
            "authorized_key",
            &["id", "service_account_id", "private_key"],
        ),
        (
            ProviderId::GoogleCloud,
            "service_account_key",
            &["type", "client_email", "private_key_id", "private_key"],
        ),
    ];
    let mut checked = 0;
    for (id, key, fields) in cases {
        if !id.available() {
            continue;
        }
        checked += 1;
        let (settings, credentials) = common::sample_config(id);
        let credentials: serde_json::Value = serde_json::from_str(credentials).unwrap();
        // The inner object, whether the sample holds it as an object or as its text.
        let inner: serde_json::Map<String, serde_json::Value> = match &credentials[key] {
            serde_json::Value::String(text) => serde_json::from_str(text).unwrap(),
            serde_json::Value::Object(object) => object.clone(),
            other => panic!("{id}: {other}"),
        };
        let in_order: Vec<serde_json::Value> = fields
            .iter()
            .map(|field| {
                inner
                    .get(*field)
                    .cloned()
                    .unwrap_or(serde_json::Value::Null)
            })
            .collect();
        assert!(
            in_order.iter().filter(|value| value.is_string()).count() >= 3,
            "{id}: the sample lacks the fields"
        );
        let object_text = serde_json::Value::Object(inner).to_string();
        let array_text = serde_json::Value::Array(in_order.clone()).to_string();
        let with = |text: String| serde_json::json!({ key: text }).to_string();

        // The object as text builds the client: the refusals below are about the array.
        AnyProvider::from_json(id, settings, &with(object_text.clone()).into(), &ctx)
            .unwrap_or_else(|e| panic!("{id}: {e}"));

        let mut refused = vec![array_text.clone(), format!(" \n{array_text}")];
        if id == ProviderId::AcmeDns {
            // A list of registrations: each element has to be an object.
            refused.push(format!("[{array_text}]"));
            refused.push(format!("[{object_text},{array_text}]"));
        }
        for text in refused {
            let err =
                AnyProvider::from_json(id, settings, &with(text.clone()).into(), &ctx).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::Config, "{id}: {text}");
            let shown = format!("{err} | {err:?}");
            // The `type` of a Google key file, `service_account`, is no secret and is part of
            // the name of the key in the fixed text.
            for value in in_order
                .iter()
                .filter_map(|value| value.as_str())
                .filter(|value| *value != "service_account")
            {
                assert!(!shown.contains(value), "{id}: {shown}");
            }
        }
    }
    // With every provider compiled in, all three were checked.
    if ProviderId::ALL.iter().all(|id| id.available()) {
        assert_eq!(checked, 3);
    }
}

/// The futures of `AnyProvider` are `Send`, whatever is compiled in. Checked at compile time.
#[allow(dead_code)] // Reason: only compiled, never run.
fn any_provider_futures_are_send(client: &AnyProvider, zone: &DomainName, value: &Txt) {
    fn send<T: Send>(_: T) {}
    send(client.check(&[]));
    send(client.list_zones());
    send(client.list_rrsets(zone));
    send(client.get_rrset(zone, zone, RecordType::A));
    send(client.add_txt_value(zone, zone, value, None));
    send(client.remove_txt_value(zone, zone, value));
    send(client.delete_rrset(zone, zone, RecordType::A, Expect::Absent));
    send(client.list_rrsets_with(zone, TxtBoundaries::Kept));
    send(client.get_rrset_with(zone, zone, RecordType::TXT, TxtBoundaries::Kept));
    send(client.get_soa(zone));
    let update = SoaFields::default();
    send(client.update_soa(zone, &update));
}

/// The trait can be implemented outside the crate with the public constructors alone, and its
/// default methods answer `Unsupported`.
#[tokio::test]
async fn provider_trait_is_implementable_outside_the_crate() {
    struct Double;

    impl Provider for Double {
        fn id(&self) -> ProviderId {
            ProviderId::Cloudflare
        }

        async fn check<'a>(
            &self,
            zones: impl IntoIterator<Item = &'a DomainName> + Send,
        ) -> Result<CheckReport, Error> {
            let zones: Vec<DomainName> = zones.into_iter().cloned().collect();
            let zones = zones.as_slice();
            let zones = zones
                .iter()
                .map(|zone| ZoneCheck::new(zone.clone(), true, Some(Detail::new("ok"))))
                .collect();
            Ok(CheckReport::new(true, zones))
        }
    }

    fn assert_send<T: Send>(value: T) -> T {
        value
    }

    let double = Double;
    let report = double.check(&[dn("example.org")]).await.unwrap();
    assert!(report.credentials_verified);
    assert_eq!(report.zones.len(), 1);
    assert!(report.zones[0].found);

    // `check` takes any list of zone references, and its future is `Send` for each of them.
    let zones = vec![dn("example.org"), dn("example.net")];
    let one = assert_send(double.check([&zones[0]])).await.unwrap();
    assert_eq!(one.zones.len(), 1);
    let all = assert_send(double.check(&zones)).await.unwrap();
    assert_eq!(all.zones.len(), 2);
    let slice = assert_send(double.check(zones.as_slice())).await.unwrap();
    assert_eq!(slice.zones.len(), 2);
    let tail = assert_send(double.check(zones.iter().skip(1)))
        .await
        .unwrap();
    assert_eq!(tail.zones.len(), 1);
    let none = assert_send(double.check([])).await.unwrap();
    assert!(none.credentials_verified);
    assert!(none.zones.is_empty());
    let zone = dn("example.org");
    let err = double.list_zones().await.unwrap_err();
    assert!(matches!(
        err,
        Error::Unsupported {
            operation: Operation::ListZones,
            ..
        }
    ));
    let err = double
        .add_txt_value(&zone, &zone, &Txt::new("v").unwrap(), None)
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Unsupported);
    let data = RecordData::parse(RecordType::A, "192.0.2.1").unwrap();
    let set = RrSet::new(zone.clone(), RecordType::A, None, [data]).unwrap();
    let err = double
        .set_rrset(&zone, &set, Expect::Matches(&set))
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Unsupported);
    assert!(std::ptr::eq(
        double.capabilities(),
        &ProviderId::Cloudflare.meta().capabilities
    ));
}

#[test]
fn error_kind_identifiers_are_stable() {
    let errors = [
        (Error::config("x"), "config"),
        (Error::not_compiled(ProviderId::Beget), "not_compiled"),
        (
            Error::unsupported(ProviderId::Beget, Operation::Check),
            "unsupported",
        ),
        (
            Error::unsupported_record_type(ProviderId::Beget, RecordType::TLSA),
            "unsupported_record_type",
        ),
        (Error::invalid_input("x"), "invalid_input"),
        (
            Error::name_outside_zone(dn("a.example.net"), dn("example.org")),
            "name_outside_zone",
        ),
        (Error::zone_not_found(dn("example.org")), "zone_not_found"),
        (Error::proxy_auth(), "proxy_auth"),
        (Error::auth("x"), "auth"),
        (Error::forbidden("x"), "forbidden"),
        (Error::rate_limited(None), "rate_limited"),
        (Error::precondition_failed("x"), "precondition_failed"),
        (Error::conflict("x"), "conflict"),
        (Error::transient("x"), "transient"),
        (Error::rejected(Some(400), "x"), "rejected"),
        (Error::protocol("x"), "protocol"),
    ];
    for (err, text) in errors {
        assert_eq!(err.kind().as_str(), text);
    }
    let ops = [
        "check",
        "list_zones",
        "list_rrsets",
        "get_rrset",
        "set_rrset",
        "delete_rrset",
        "add_txt_value",
        "remove_txt_value",
        "get_soa",
        "update_soa",
    ];
    for (op, text) in OPERATIONS.iter().zip(ops) {
        assert_eq!(op.to_string(), text);
    }
    assert_eq!(
        Error::name_outside_zone(dn("a.example.net"), dn("example.org")).to_string(),
        "name a.example.net. is outside zone example.org."
    );
}

// ---- Source scans ------------------------------------------------------------------------------

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

/// Provider clients build error text only through a scrubber or from constants (design section
/// 2.9): no file under `src/providers/` calls `Detail::new` or an `Error` constructor that takes
/// text.
#[test]
fn provider_sources_use_no_text_constructors() {
    let forbidden = [
        "Detail::new(",
        "Error::config(",
        "Error::invalid_input(",
        "Error::auth(",
        "Error::forbidden(",
        "Error::precondition_failed(",
        "Error::conflict(",
        "Error::transient(",
        "Error::rejected(",
        "Error::protocol(",
    ];
    let mut files = Vec::new();
    rust_files(&manifest_dir().join("src/providers"), &mut files);
    assert!(files.len() >= 45, "the scan found too few files");
    for path in files {
        let text = std::fs::read_to_string(&path).unwrap();
        for needle in forbidden {
            assert!(!text.contains(needle), "{} calls {needle}", path.display());
        }
    }
}

/// The code of a source file without its test modules: every `#[cfg(test)]` that gates a `mod`
/// (after other attributes) is blanked with the module, a `mod name;` line alone or a
/// `mod name { … }` block to its closing brace, and the scan goes on after it, so that library
/// code after a test module is read too. Blanked lines stay as empty lines, so line numbers hold.
/// A file that is a test module of its own (`live.rs`) is all test code.
fn library_code(path: &Path, text: &str) -> String {
    if path.file_name().is_some_and(|name| name == "live.rs") {
        return String::new();
    }
    let lines: Vec<&str> = text.lines().collect();
    let mut kept: Vec<&str> = Vec::with_capacity(lines.len());
    let mut at = 0;
    while at < lines.len() {
        if lines[at].trim() == "#[cfg(test)]" {
            // Other attributes, then the item the attribute gates.
            let item = (at + 1..lines.len())
                .find(|&i| !lines[i].trim_start().starts_with("#["))
                .unwrap_or(lines.len());
            if lines
                .get(item)
                .is_some_and(|line| line.trim_start().starts_with("mod "))
            {
                let end = if lines[item].trim_end().ends_with(';') {
                    item
                } else {
                    block_end(&lines, item)
                };
                kept.extend(std::iter::repeat_n("", end + 1 - at));
                at = end + 1;
                continue;
            }
        }
        kept.push(lines[at]);
        at += 1;
    }
    kept.join("\n")
}

/// The index of the line that closes the block opened on line `start`: braces are counted
/// outside comments, string literals (raw ones included) and character literals. The last line
/// when the block does not close.
fn block_end(lines: &[&str], start: usize) -> usize {
    let mut depth = 0_usize;
    let mut opened = false;
    // Inside a block comment (its depth), a string, or a raw string with this many `#`.
    let mut comment = 0_usize;
    let mut string = false;
    let mut raw: Option<usize> = None;
    for (index, line) in lines.iter().enumerate().skip(start) {
        let chars: Vec<char> = line.chars().collect();
        let mut i = 0;
        while i < chars.len() {
            let c = chars[i];
            let next = chars.get(i + 1).copied();
            if comment > 0 {
                if c == '*' && next == Some('/') {
                    comment -= 1;
                    i += 1;
                } else if c == '/' && next == Some('*') {
                    comment += 1;
                    i += 1;
                }
            } else if let Some(hashes) = raw {
                if c == '"'
                    && chars
                        .get(i + 1..=i + hashes)
                        .is_some_and(|h| h.iter().all(|&h| h == '#'))
                {
                    raw = None;
                    i += hashes;
                }
            } else if string {
                if c == '\\' {
                    i += 1;
                } else if c == '"' {
                    string = false;
                }
            } else if c == '/' && next == Some('/') {
                break;
            } else if c == '/' && next == Some('*') {
                comment = 1;
                i += 1;
            } else if c == 'r'
                && (next == Some('"') || next == Some('#'))
                && (i == 0 || !(chars[i - 1].is_alphanumeric() || chars[i - 1] == '_'))
            {
                let hashes = chars[i + 1..].iter().take_while(|&&h| h == '#').count();
                if chars.get(i + 1 + hashes) == Some(&'"') {
                    raw = Some(hashes);
                    i += 1 + hashes;
                }
            } else if c == '"' {
                string = true;
            } else if c == '\'' {
                // A character literal (`'{'`, `'\\''`); a lifetime has no closing quote.
                if next == Some('\\') {
                    if let Some(close) = (i + 2..chars.len()).find(|&j| chars[j] == '\'') {
                        i = close;
                    }
                } else if chars.get(i + 2) == Some(&'\'') {
                    i += 2;
                }
            } else if c == '{' {
                depth += 1;
                opened = true;
            } else if c == '}' {
                depth = depth.saturating_sub(1);
                if opened && depth == 0 {
                    return index;
                }
            }
            i += 1;
        }
    }
    lines.len().saturating_sub(1)
}

/// What in `code`, the library code of a provider source, waits or sends past the layers that
/// observe a stop (design section 3.9): a sleep that is not the work of `stop::pause` or
/// `stop::interruptible` (one of them within the three lines before it or on its line), an HTTP
/// request that is not made through the crate's transport, work spawned to run beside the call,
/// and a socket of a file that does not check the stop before an attempt and cut a read in
/// flight itself (`stop::before_request()` and `stop::cuts_reads()`: the RFC 2136 transport).
fn bypasses_the_stop(code: &str) -> Vec<String> {
    let mut found = Vec::new();
    let lines: Vec<&str> = code.lines().collect();
    for (at, line) in lines.iter().enumerate() {
        let line = line.split("//").next().unwrap_or_default();
        if line.contains("sleep(") || line.contains("sleep_until(") {
            let window = lines[at.saturating_sub(3)..=at].join("\n");
            if !window.contains("stop::pause(") && !window.contains("stop::interruptible(") {
                found.push(format!("line {}: a sleep the stop does not end", at + 1));
            }
        }
        for needle in [
            "reqwest::Client",
            "reqwest::get(",
            ".execute(",
            "tokio::spawn(",
            "std::thread::spawn(",
            "std::thread::sleep(",
        ] {
            if line.contains(needle) {
                found.push(format!("line {}: {needle}", at + 1));
            }
        }
    }
    let sockets = ["TcpStream::connect", "UdpSocket::bind", "TcpSocket::new"];
    if sockets.iter().any(|socket| code.contains(socket))
        && !(code.contains("stop::before_request()") && code.contains("stop::cuts_reads()"))
    {
        found.push("a socket of a transport that does not observe the stop".to_owned());
    }
    found
}

/// What in `code` waits for another task or call without a safe point of a stop (design section
/// 3.9): a lock, a semaphore, a cell another call fills, a notification or a channel, awaited
/// without `stop::interruptible` around it (within the 200 characters before it). The code is
/// read with its white space collapsed, so a chain over several lines counts.
fn waits_past_the_stop(code: &str) -> Vec<String> {
    let code: String = code
        .lines()
        .map(|line| line.split("//").next().unwrap_or_default())
        .collect::<Vec<_>>()
        .join(" ");
    let code = code.split_whitespace().collect::<Vec<_>>().join(" ");
    let code = code.replace(" .", ".");
    let mut found = Vec::new();
    for needle in [
        ".lock().await",
        ".lock_owned().await",
        ".read().await",
        ".write().await",
        ".acquire().await",
        ".acquire_owned().await",
        ".get_or_try_init(",
        ".get_or_init(",
        ".notified()",
        ".recv().await",
        ".changed().await",
    ] {
        for (at, _) in code.match_indices(needle) {
            let start = code[..at]
                .char_indices()
                .rev()
                .nth(200)
                .map_or(0, |(i, _)| i);
            if !code[start..at].contains("interruptible(") {
                let end = (at + needle.len() + 40).min(code.len());
                let end = (end..=code.len())
                    .find(|&i| code.is_char_boundary(i))
                    .unwrap_or(code.len());
                found.push(format!(
                    "a wait the stop does not end: …{}",
                    &code[start..end]
                ));
            }
        }
    }
    found
}

#[test]
fn the_wait_scan_reads_locks_cells_and_notifications() {
    assert_eq!(
        waits_past_the_stop("let g = self.slot\n    .lock()\n    .await;").len(),
        1
    );
    assert!(
        waits_past_the_stop("stop::interruptible(stop::at::TOKEN, self.slot.lock()).await?")
            .is_empty()
    );
    assert!(waits_past_the_stop("let g = map.lock().unwrap_or_else(f);").is_empty());
    assert_eq!(
        waits_past_the_stop("cell.get_or_try_init(|| async { x }).await?").len(),
        1
    );
    assert_eq!(waits_past_the_stop("notify.notified().await;").len(), 1);
    assert!(waits_past_the_stop("// self.slot.lock().await").is_empty());
}

/// The shared layers wait for other calls only at safe points of a stop (design section 3.9): a
/// lock, a cell, a notification or a sleep outside `stop::interruptible` and `stop::pause` fails
/// the scan. Every source file is read: the providers, the transport, the locks and the layers;
/// the inspector, which runs under deadlines of its own, the stop module itself, which
/// implements the waits, and the transport's test files are left out.
#[test]
fn every_wait_of_the_crate_is_a_safe_point() {
    let src = manifest_dir().join("src");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    let skipped = [
        "stop.rs",
        "http/tests.rs",
        "http/proxy_tests.rs",
        "http/testing.rs",
    ];
    let mut found = Vec::new();
    let mut read = 0;
    for path in files {
        let relative = path
            .strip_prefix(&src)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if relative.starts_with("inspector/") || skipped.contains(&relative.as_str()) {
            continue;
        }
        read += 1;
        let code = library_code(&path, &std::fs::read_to_string(&path).unwrap());
        for what in waits_past_the_stop(&code) {
            found.push(format!("{relative}: {what}"));
        }
        let lines: Vec<&str> = code.lines().collect();
        for (at, line) in lines.iter().enumerate() {
            let line = line.split("//").next().unwrap_or_default();
            if line.contains("sleep(") || line.contains("sleep_until(") {
                let window = lines[at.saturating_sub(3)..=at].join("\n");
                if !window.contains("stop::pause(") && !window.contains("interruptible(") {
                    found.push(format!(
                        "{relative}: line {}: a sleep the stop does not end",
                        at + 1
                    ));
                }
            }
        }
    }
    assert!(read >= 100, "the scan read too few files: {read}");
    assert!(found.is_empty(), "{}", found.join("\n"));
}

/// Provider clients wait and send only through the layers that observe a stop (design section
/// 3.9): the transport, the poller, the locks, `stop::pause` and `stop::interruptible`, and the
/// RFC 2136 transport, which observes it itself. A wait or a request past them would not end at
/// a stop, and work spawned beside a call would outlive a stopped call.
#[test]
fn provider_sources_wait_and_send_only_through_stop_aware_layers() {
    let mut files = Vec::new();
    rust_files(&manifest_dir().join("src/providers"), &mut files);
    assert!(files.len() >= 45, "the scan found too few files");
    let mut found = Vec::new();
    for path in files {
        let text = std::fs::read_to_string(&path).unwrap();
        for what in bypasses_the_stop(&library_code(&path, &text)) {
            found.push(format!("{}: {what}", path.display()));
        }
    }
    assert!(found.is_empty(), "{}", found.join("\n"));
}

#[test]
fn the_stop_bypass_scan_reads_waits_and_requests() {
    let clean = "async fn f() {\n    stop::pause(stop::at::PAUSE, wait).await?;\n    \
                 stop::interruptible(\n        stop::at::PACING,\n        \
                 tokio::time::sleep_until(at),\n    )\n    .await?;\n}\n";
    assert!(bypasses_the_stop(clean).is_empty());
    assert_eq!(
        bypasses_the_stop("fn f() {\n    tokio::time::sleep(wait).await;\n}\n").len(),
        1
    );
    assert!(bypasses_the_stop("// tokio::time::sleep(wait)\n").is_empty());
    assert_eq!(
        bypasses_the_stop("let c = reqwest::Client::new();").len(),
        1
    );
    assert_eq!(bypasses_the_stop("tokio::spawn(work);").len(), 1);
    assert_eq!(bypasses_the_stop("TcpStream::connect(addr)").len(), 1);
    assert!(
        bypasses_the_stop("stop::before_request()?;\nstop::cuts_reads();\nTcpStream::connect(a)")
            .is_empty()
    );
    let text = "fn f() {}\n#[cfg(test)]\nfn helper() {}\n#[cfg(test)]\nmod tests {\n    \
                tokio::spawn(x);\n}\n";
    let code = library_code(Path::new("api.rs"), text);
    assert!(code.contains("helper") && !code.contains("spawn"));
    assert!(library_code(Path::new("live.rs"), text).is_empty());
    // Library code after a test module, declared on one line or inline, is still read; braces in
    // strings, characters and comments of the module do not end it early.
    let text = "fn f() {}\n#[cfg(test)]\n#[path = \"t.rs\"]\nmod t;\nfn g() {\n    \
                tokio::spawn(a);\n}\n#[cfg(test)]\nmod tests {\n    const S: &str = \"}\";\n    \
                const R: &str = r#\"}\"#;\n    const C: char = '}';\n    // }\n    \
                fn h<'a>(x: &'a str) {}\n    tokio::spawn(b);\n}\nfn k() {\n    \
                std::thread::sleep(d);\n}\n";
    let code = library_code(Path::new("api.rs"), text);
    assert!(
        code.contains("spawn(a)") && !code.contains("spawn(b)"),
        "{code}"
    );
    assert!(code.contains("std::thread::sleep(d)"), "{code}");
    assert_eq!(code.lines().count(), text.lines().count());
    // The spawn, and the thread sleep (as a sleep and as a thread sleep).
    assert_eq!(bypasses_the_stop(&code).len(), 3, "{code}");
}

/// Every provider has a stop test (design section 3.9): a test file whose name holds `stop`
/// gates a module or a test on the provider's feature.
#[test]
fn every_provider_has_a_stop_test() {
    let mut texts = Vec::new();
    for entry in std::fs::read_dir(manifest_dir().join("tests")).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if name.contains("stop") && name.ends_with(".rs") {
            texts.push(std::fs::read_to_string(&path).unwrap());
        }
    }
    let missing: Vec<&str> = ProviderId::ALL
        .iter()
        .map(|id| id.as_str())
        .filter(|id| {
            let gate = format!("cfg(feature = \"{id}\")");
            !texts.iter().any(|text| text.contains(&gate))
        })
        .collect();
    assert!(missing.is_empty(), "no stop test for {missing:?}");
}

/// True when a file of the provider's module under `src/providers/<id>/` contains `needle`.
fn provider_sources_contain(id: ProviderId, needle: &str) -> bool {
    provider_sources_any(id, |text| text.contains(needle))
}

/// True when a file of the provider's module under `src/providers/<id>/` satisfies `test`.
fn provider_sources_any(id: ProviderId, test: impl Fn(&str) -> bool) -> bool {
    let mut files = Vec::new();
    rust_files(
        &manifest_dir().join("src/providers").join(id.as_str()),
        &mut files,
    );
    files
        .iter()
        .any(|path| test(&std::fs::read_to_string(path).unwrap()))
}

/// Whether `text` gives an error a provider code: it installs a code reader on the HTTP builder
/// (`.code(api::error_code)`), asks the scrubber for one (`.scrubber().code(&code)`), sets one
/// with `with_code`, or builds one with `ProviderCode::new`. A call `.code()` without an argument
/// is another method (the numeric code of a record type) and does not count. Whitespace is
/// ignored, so that the formatter's line breaks do not matter.
fn makes_provider_codes(text: &str) -> bool {
    let text: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    text.contains(".with_code(")
        || text.contains("ProviderCode::new(")
        || text
            .match_indices(".code(")
            .any(|(at, call)| !text[at + call.len()..].starts_with(')'))
}

/// The methods of the `impl Provider for` block in `text`: method name -> body, the body being
/// the lines after the signature up to the method's closing brace at four spaces of indentation.
fn provider_impl_methods(text: &str) -> BTreeMap<String, String> {
    let lines: Vec<&str> = text.lines().collect();
    let Some(start) = lines
        .iter()
        .position(|l| l.starts_with("impl Provider for "))
    else {
        return BTreeMap::new();
    };
    let end = lines[start..]
        .iter()
        .position(|l| *l == "}")
        .map_or(lines.len(), |at| start + at);
    let mut methods = BTreeMap::new();
    let mut at = start;
    while at < end {
        let line = lines[at].trim_start();
        let name = line
            .strip_prefix("async fn ")
            .or_else(|| line.strip_prefix("fn "))
            .and_then(|rest| rest.split(['(', '<']).next());
        let Some(name) = name.filter(|_| lines[at].starts_with("    ")) else {
            at += 1;
            continue;
        };
        let close = lines[at..end]
            .iter()
            .position(|l| *l == "    }")
            .map_or(end, |offset| at + offset);
        methods.insert(name.to_owned(), lines[at..close].join("\n"));
        at = close + 1;
    }
    methods
}

/// Whether a method body reports its call through the operation event: it names the call with
/// the constructor of its own name and runs it through `observe` or `unsupported`.
/// Whitespace is ignored, so that the formatter's line breaks do not matter.
fn routes_through_the_operation_event(method: &str, body: &str) -> bool {
    let body: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    body.contains(&format!("Call::{method}("))
        && (body.contains(".observe(self,") || body.contains(".unsupported(self)"))
}

/// Every client implements every method of `Provider`, and each of them runs through the
/// operation event (design section 5.6): the trait's default bodies emit nothing, so a method a
/// client leaves to the default would go unreported. `AnyProvider` forwards and emits nothing
/// itself, so that a call through it is reported once. All misses are reported together.
#[test]
fn provider_methods_emit_the_operation_event() {
    let mut missing: Vec<String> = Vec::new();
    for &id in ProviderId::ALL {
        let mut files = Vec::new();
        rust_files(
            &manifest_dir().join("src/providers").join(id.as_str()),
            &mut files,
        );
        let impls: Vec<(PathBuf, BTreeMap<String, String>)> = files
            .into_iter()
            .filter_map(|path| {
                let text = std::fs::read_to_string(&path).unwrap();
                text.contains("impl Provider for ")
                    .then(|| (path, provider_impl_methods(&text)))
            })
            .collect();
        let [(path, methods)] = impls.as_slice() else {
            missing.push(format!(
                "{}: expected one `impl Provider for` in its module, found {}",
                id.as_str(),
                impls.len()
            ));
            continue;
        };
        for op in OPERATIONS {
            let method = op.as_str();
            match methods.get(method) {
                None => missing.push(format!(
                    "{}: fn {method} is not implemented (the default emits no event)",
                    path.display()
                )),
                Some(body) if !routes_through_the_operation_event(method, body) => {
                    missing.push(format!(
                        "{}: fn {method} does not run through Call::{method}(..).observe(self, ..) \
                         or .unsupported(self)",
                        path.display()
                    ));
                }
                Some(_) => {}
            }
        }
        // The time bounds are the client's own, computed from its timing (design section 3.7):
        // the trait's default states none.
        if !methods
            .get("time_bound")
            .is_some_and(|body| body.contains("crate::bounds::time_bound("))
        {
            missing.push(format!(
                "{}: fn time_bound does not return crate::bounds::time_bound(..)",
                path.display()
            ));
        }
        // The two methods with a TXT reading report as the operation they read for: through
        // `Call::<operation>(..).observe` where the client offers the kept reading, through
        // `Call::<operation>(..).joined` (the joined reading is the method without one, the kept
        // one refused) where it does not.
        let kept = id.meta().capabilities.keeps_txt_boundaries();
        for (method, operation) in [
            ("get_rrset_with", "get_rrset"),
            ("list_rrsets_with", "list_rrsets"),
        ] {
            let ok = methods.get(method).is_some_and(|body| {
                let body: String = body.chars().filter(|c| !c.is_whitespace()).collect();
                body.contains(&format!("Call::{operation}("))
                    && if kept {
                        body.contains(".observe(self,")
                    } else {
                        body.contains(".joined(self,")
                    }
            });
            if !ok {
                missing.push(format!(
                    "{}: fn {method} does not run through Call::{operation}(..).{}",
                    path.display(),
                    if kept {
                        "observe(self, ..)"
                    } else {
                        "joined(self, ..)"
                    }
                ));
            }
        }
    }
    let forward = std::fs::read_to_string(manifest_dir().join("src/providers/mod.rs")).unwrap();
    if forward.contains("Call::") {
        missing.push("src/providers/mod.rs: AnyProvider must not emit an event of its own".into());
    }
    assert!(missing.is_empty(), "{}", missing.join("\n"));
}

/// The names of the methods of the trait `Provider`, read from its source.
fn trait_methods() -> BTreeSet<String> {
    let text = std::fs::read_to_string(manifest_dir().join("src/provider.rs")).unwrap();
    let start = text.find("pub trait Provider").unwrap();
    let end = start + text[start..].find("\n}\n").unwrap();
    text[start..end]
        .lines()
        .filter_map(|line| line.strip_prefix("    fn "))
        .filter_map(|rest| rest.split(['(', '<']).next())
        .map(str::to_owned)
        .collect()
}

/// The names of the methods of the block that starts with the line `header`.
fn block_methods(path: &str, header: &str) -> BTreeSet<String> {
    let text = std::fs::read_to_string(manifest_dir().join(path)).unwrap();
    let start = text
        .find(header)
        .unwrap_or_else(|| panic!("{path}: no {header}"));
    let end = start + text[start..].find("\n}\n").unwrap();
    text[start..end]
        .lines()
        .filter_map(|line| {
            line.strip_prefix("    async fn ")
                .or_else(|| line.strip_prefix("    fn "))
        })
        .filter_map(|rest| rest.split(['(', '<']).next())
        .map(str::to_owned)
        .collect()
}

/// `AnyProvider` and `Stoppable` forward every method of the trait (design section 2.6): a
/// method left to the trait's default would answer `Unsupported`, or read joined, whatever the
/// client offers.
#[test]
fn the_wrappers_forward_every_method_of_the_trait() {
    let methods = trait_methods();
    for name in [
        "get_rrset_with",
        "list_rrsets_with",
        "get_soa",
        "update_soa",
        "time_bound",
    ] {
        assert!(methods.contains(name), "{name}");
    }
    assert_eq!(methods.len(), 17, "{methods:?}");
    // `capabilities` has a default that reads the forwarded `id`.
    let forwarded: BTreeSet<String> = methods
        .iter()
        .filter(|name| *name != "capabilities")
        .cloned()
        .collect();
    for (path, header) in [
        ("src/providers/mod.rs", "impl Provider for AnyProvider {"),
        (
            "src/stop.rs",
            "impl<P: Provider> Provider for Stoppable<'_, P> {",
        ),
    ] {
        let block = block_methods(path, header);
        let missing: Vec<_> = forwarded.difference(&block).collect();
        assert!(missing.is_empty(), "{path}: {missing:?}");
    }
}

#[test]
fn the_operation_event_scan_reads_methods() {
    let text = "impl Provider for X {\n    fn id(&self) -> ProviderId {\n        X\n    }\n\n    \
                async fn check<'a>(\n        &self,\n    ) -> R {\n        let z = 1;\n        \
                Call::check(z)\n            .observe(self, async { Ok(()) })\n            \
                .await\n    }\n\n    async fn list_zones(&self) -> R {\n        \
                self.list().await\n    }\n}\n\nfn other() {\n    Call::list_zones()\n}\n";
    let methods = provider_impl_methods(text);
    assert_eq!(
        methods.keys().map(String::as_str).collect::<Vec<_>>(),
        ["check", "id", "list_zones"]
    );
    assert!(routes_through_the_operation_event(
        "check",
        &methods["check"]
    ));
    assert!(!routes_through_the_operation_event(
        "list_zones",
        &methods["list_zones"]
    ));
    // The constructor of another method does not count.
    assert!(!routes_through_the_operation_event(
        "list_zones",
        "        Call::check(1).observe(self, work).await"
    ));
    assert!(routes_through_the_operation_event(
        "list_zones",
        "        Call::list_zones().unsupported(self).await"
    ));
}

/// Every provider defines the tests that sections 12.2 and 12.3 require in its own test file.
/// Which ones are required is derived from its capabilities and, where the capabilities do not
/// say it, from its sources.
/// Every missing test of every provider is reported together.
#[test]
fn provider_test_files_define_the_required_tests() {
    let mut missing: Vec<String> = Vec::new();
    for &id in ProviderId::ALL {
        let caps = &id.meta().capabilities;
        let mut required: Vec<&str> = vec!["no_secret_in_logs"];
        // RFC 2136 has no HTTP echo; it has its own secret test (design section 12.2).
        if id == ProviderId::Rfc2136 {
            required.push("secret_not_in_errors");
        } else {
            required.push("secret_echo");
        }
        // Design 12.3: Route 53 signals throttling with a 400; a throttled read and a throttled
        // look are repeated, a throttled change batch is sent once.
        if id == ProviderId::Route53 {
            required.extend([
                "throttled_read_is_retried",
                "throttled_look_is_followed_by_another",
                "throttled_write_is_sent_once",
            ]);
        }
        let writes =
            caps.add_txt_value || caps.remove_txt_value || caps.set_rrset || caps.delete_rrset;
        if writes {
            // Design 12.3: name checks before any request, and the retry rule of section 5.3
            // (a write that is not idempotent is sent once).
            required.extend(["name_outside_zone_sends_nothing", "writes_are_sent_once"]);
        }
        // Design 2.5: an unsupported operation is `Unsupported` before any request.
        if BASE_OPERATIONS.iter().any(|&op| !caps.supports(op)) {
            required.push("unsupported_operations_send_nothing");
        }
        // Design 3.8 and 12.3: a client that caches zone identifiers tests a stale one. Whether
        // it caches them is read from its sources: the shared cache is `ZoneCache`.
        if provider_sources_contain(id, "ZoneCache") {
            required.push("stale_zone_id");
        }
        // Hard rule 1 and design 12.2: a client that carries a provider code tests that a refusal
        // carries it and that a code echoing a credential is dropped. Whether it carries one is
        // read from its sources. RFC 2136 builds its codes from its own table of RCODE mnemonics;
        // nothing the server sends enters them, and its file tests them under other names.
        if id != ProviderId::Rfc2136 && provider_sources_any(id, makes_provider_codes) {
            required.extend([
                "refusal_carries_the_provider_code",
                "provider_code_never_carries_a_credential",
            ]);
        }
        if caps.add_txt_value {
            required.extend(["add_is_idempotent", "concurrent_adds_are_serialized"]);
        }
        if caps.remove_txt_value {
            required.extend([
                "never_removes_foreign_value",
                "remove_last_value_deletes_rrset",
                "remove_is_idempotent",
            ]);
        }
        if caps.txt_values == ValueGuarantee::Conditional {
            required.push("concurrent_change_is_conflict");
        }
        if caps.set_rrset || caps.delete_rrset {
            required.push("failed_expectation_is_precondition_failed");
        }
        if caps.list_rrsets {
            required.push("listing_reports_skipped_sets");
        }
        // Design 2.7: a provider that offers the kept reading tests it, with the forms not seen
        // at the provider and the forms another writer stores.
        if caps.keeps_txt_boundaries() {
            required.extend([
                "kept_txt_round_trip",
                "kept_txt_refuses_unseen_forms",
                "kept_read_of_foreign_forms",
                "kept_txt_tells_cuts_apart",
                "kept_txt_joined_writes_keep_cuts",
            ]);
        }
        // Design 3.10: the SOA and the apex NS rrset, each against its mock, and the mock twin
        // of the apex test of a live run.
        if caps.get_soa {
            required.push("get_soa");
        }
        if caps.update_soa {
            required.extend([
                "update_soa_fields",
                "update_soa_refusals",
                "update_soa_read_back",
            ]);
        }
        if caps.apex_ns.is_writable() {
            required.push("apex_ns_replace");
        }
        if caps.update_soa || caps.apex_ns.is_writable() {
            required.push("apex_steps_hold_against_the_mock");
        }
        let path = manifest_dir()
            .join("tests")
            .join(format!("{}.rs", id.as_str()));
        let text = std::fs::read_to_string(&path).unwrap();
        // Design 12.2: the compile-time check that the client type and its credentials type
        // implement neither `Display` nor `Serialize`.
        if let Some(missing_check) = lacks_the_display_serialize_check(&text) {
            missing.push(format!("{}: {missing_check}", path.display()));
        }
        for suffix in required {
            let name = format!("{}_{suffix}", id.as_str());
            if !defines_test(&text, &name) {
                missing.push(format!(
                    "{}: fn {name} is missing or is not a test that runs",
                    path.display()
                ));
            }
        }
        // The shared checks these tests run, so that a test of the required name cannot check less:
        // the kept reading tells `"a" "b"` from `"ab"` against the mock, and joined writes keep the
        // strings of a record of several strings (`common/kept.rs`), and the apex steps are the one
        // function of `common/apex.rs`, which the live test of the provider runs too
        // (`common::live::apex`; reg.ru runs it in its delegated test zone through
        // `common::live::apex_at`, the one exception of `TESTING_PROVIDERS.md`, section 14). RFC
        // 2136 has no account to run a live apex test in: the local servers of
        // `tests/rfc2136_servers.rs` run the same steps.
        let mut calls = Vec::new();
        if caps.keeps_txt_boundaries() {
            calls.push((
                format!("{}_kept_txt_tells_cuts_apart", id.as_str()),
                "common::kept::tells_cuts_apart(",
            ));
            calls.push((
                format!("{}_kept_txt_joined_writes_keep_cuts", id.as_str()),
                "common::kept::joined_writes_keep_cuts(",
            ));
        }
        if caps.update_soa || caps.apex_ns.is_writable() {
            calls.push((
                format!("{}_apex_steps_hold_against_the_mock", id.as_str()),
                "::apex::twin(",
            ));
            if id != ProviderId::Rfc2136 {
                let live = if id == ProviderId::Regru {
                    "common::live::apex_at("
                } else {
                    "common::live::apex("
                };
                calls.push((format!("live_{}_apex", id.as_str()), live));
            }
        }
        // Gcore and EdgeCenter run their mock twin through the code they share.
        let shared =
            std::fs::read_to_string(manifest_dir().join("tests/common/gcore_shared.rs")).unwrap();
        let through_shared = |body: &str, call: &str| {
            body.contains("gcore_shared::apex_steps_hold_against_the_mock::<")
                && function_body(&shared, "apex_steps_hold_against_the_mock")
                    .is_some_and(|shared| shared.contains(call))
        };
        for (name, call) in calls {
            match function_body(&text, &name) {
                Some(body) if body.contains(call) || through_shared(body, call) => {}
                Some(_) => missing.push(format!(
                    "{}: fn {name} does not call `{call}`",
                    path.display()
                )),
                None => missing.push(format!("{}: fn {name} is missing", path.display())),
            }
        }
    }
    assert!(missing.is_empty(), "{}", missing.join("\n"));
}

/// The text of the top-level function `name` of a formatted file, from its `fn` line to the `}`
/// that closes it at the start of a line.
fn function_body<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    let start = [
        format!("\nasync fn {name}("),
        format!("\nfn {name}("),
        format!("\npub async fn {name}<"),
        format!("\npub async fn {name}("),
    ]
    .iter()
    .find_map(|head| text.find(head.as_str()))?;
    let end = text[start..]
        .find("\n}\n")
        .map_or(text.len(), |at| start + at + 3);
    Some(&text[start..end])
}

/// What is missing of the compile-time check of a provider's test file (design section 12.2):
/// `assert_not_impl!(<Client>: std::fmt::Display, serde::Serialize);` and the same line for
/// `<Client>Credentials`, each at the start of a line. `None` when both are there.
fn lacks_the_display_serialize_check(text: &str) -> Option<String> {
    const CHECK: &str = ": std::fmt::Display, serde::Serialize);";
    let checked: Vec<&str> = text
        .lines()
        .filter_map(|line| line.strip_prefix("assert_not_impl!(")?.strip_suffix(CHECK))
        .collect();
    let Some(client) = checked.iter().find_map(|t| t.strip_suffix("Credentials")) else {
        return Some(format!(
            "no `assert_not_impl!(<Client>Credentials{CHECK}` for the credentials type"
        ));
    };
    (!checked.contains(&client)).then(|| format!("no `assert_not_impl!({client}{CHECK}`"))
}

/// Whether `text` defines the function `name` as a test that runs: the lines directly above the
/// function (attributes and doc comments) carry `#[test]` or `#[tokio::test`, and none of them is
/// `#[ignore`. A name that only occurs in a comment, a helper function and an ignored test do not
/// count.
fn defines_test(text: &str, name: &str) -> bool {
    let lines: Vec<&str> = text.lines().map(str::trim).collect();
    let sync = format!("fn {name}(");
    let asynchronous = format!("async fn {name}(");
    lines.iter().enumerate().any(|(at, line)| {
        if !line.starts_with(&sync) && !line.starts_with(&asynchronous) {
            return false;
        }
        let above: Vec<&str> = lines[..at]
            .iter()
            .rev()
            .take_while(|l| l.starts_with("#[") || l.starts_with("///"))
            .copied()
            .collect();
        above
            .iter()
            .any(|l| l.starts_with("#[test]") || l.starts_with("#[tokio::test"))
            && !above.iter().any(|l| l.starts_with("#[ignore"))
    })
}

#[test]
fn a_required_test_must_be_a_test_that_runs() {
    let name = "x_secret_echo";
    assert!(defines_test(
        "#[tokio::test]\nasync fn x_secret_echo() {",
        name
    ));
    assert!(defines_test(
        "#[test]\n/// Doc.\nfn x_secret_echo() {",
        name
    ));
    assert!(defines_test(
        "    #[tokio::test(start_paused = true)]\n    async fn x_secret_echo() {",
        name
    ));
    assert!(!defines_test("// fn x_secret_echo() {", name));
    assert!(!defines_test("fn x_secret_echo() {", name));
    assert!(!defines_test(
        "#[test]\n\nfn other() {}\nfn x_secret_echo() {",
        name
    ));
    assert!(!defines_test(
        "#[tokio::test]\n#[ignore = \"live\"]\nasync fn x_secret_echo() {",
        name
    ));
    assert!(!defines_test(
        "#[tokio::test]\nasync fn x_secret_echo_more() {",
        name
    ));
}

#[test]
fn the_display_serialize_check_names_the_client_and_its_credentials() {
    let both = "assert_not_impl!(Foo: std::fmt::Display, serde::Serialize);\n\
                assert_not_impl!(FooCredentials: std::fmt::Display, serde::Serialize);";
    assert_eq!(lacks_the_display_serialize_check(both), None);
    let client_only = "assert_not_impl!(Foo: std::fmt::Display, serde::Serialize);";
    assert!(lacks_the_display_serialize_check(client_only).is_some());
    let credentials_only = "assert_not_impl!(FooCredentials: std::fmt::Display, serde::Serialize);";
    let missing = lacks_the_display_serialize_check(credentials_only).unwrap();
    assert!(missing.contains("assert_not_impl!(Foo:"), "{missing}");
    // A commented-out check or one that leaves out a trait does not count.
    let weakened = "// assert_not_impl!(Foo: std::fmt::Display, serde::Serialize);\n\
                    assert_not_impl!(FooCredentials: std::fmt::Display);";
    assert!(lacks_the_display_serialize_check(weakened).is_some());
}

// ---- Live tests --------------------------------------------------------------------------------

/// The call that ends the body of a live test before its cleanup, and the call that lets the
/// cleanup send a request, after a rate refusal (`TESTING_PROVIDERS.md`, section 4, rule 5), by
/// test file. Every file not named here uses the shared helpers; `common/live.rs`, which defines
/// them, and `common/gcore_shared.rs`, a sibling module, call them by shorter paths. deSEC's
/// client waits out a throttled read and repeats it, so a `429` in the request log is not a
/// refusal there; its file tells the two apart itself (`Requests::rate_refused`).
const RATE_STOPS: &[(&str, &str, &str)] = &[
    ("desec.rs", "live_rate_stop(", "live_cleanup_may_send("),
    ("live.rs", "body_ended(", "cleanup_may_send("),
    (
        "gcore_shared.rs",
        "live::body_ended(",
        "live::cleanup_may_send(",
    ),
];

/// The shared helpers of rule 5: [`RATE_STOPS`] for every other file.
const SHARED_RATE_STOP: (&str, &str) = (
    "common::live::body_ended(",
    "common::live::cleanup_may_send(",
);

type Function<'a> = (usize, &'a str, usize, Vec<&'a str>);

/// The functions a formatted file defines at its top level: the line of each `fn`, its name, the
/// line that closes its block, and the attribute, doc and comment lines directly above it, from
/// `raw`, the lines as they are (`code` holds them without comments).
fn functions<'a>(raw: &[&'a str], code: &[&'a str]) -> Vec<Function<'a>> {
    let mut found = Vec::new();
    for (at, line) in code.iter().enumerate() {
        let declaration = ["pub(crate) ", "pub(super) ", "pub "]
            .iter()
            .find_map(|visibility| line.strip_prefix(visibility))
            .unwrap_or(line);
        let Some(rest) = ["async fn ", "fn "]
            .iter()
            .find_map(|start| declaration.strip_prefix(start))
        else {
            continue;
        };
        let Some(name) = rest.split(['(', '<']).next().filter(|n| !n.is_empty()) else {
            continue;
        };
        // An attribute over several lines continues indented and closes with `)]`.
        let attributes: Vec<&str> = raw[..at]
            .iter()
            .rev()
            .take_while(|l| {
                l.starts_with("#[")
                    || l.starts_with("//")
                    || l.starts_with(")]")
                    || l.starts_with(' ')
            })
            .map(|l| l.trim())
            .collect();
        // The code is formatted: a top-level block closes with a `}` alone at the start of a line.
        let end = (at..code.len())
            .find(|&i| code[i] == "}")
            .unwrap_or(code.len() - 1);
        found.push((at, name, end, attributes));
    }
    found
}

/// Where the live tests of a test file (`#[ignore = "live API…"]`) can send a request after a
/// rate refusal, which `TESTING_PROVIDERS.md`, section 4, rule 5 forbids, the cleanup included.
/// A live test with a cleanup (it calls `report_cleanup`, section 4, rule 3), or a function of
/// the file that runs one for it, ends its body with `stop`, which keeps the cleanup from running
/// after a refusal, before the cleanup reports. After `stop`, every request (a line with
/// `.await`) has a `guard` on its line or above it with no other request between, or is a call
/// of a function of the file whose own requests are guarded the same way. The scan reads
/// formatted text: a request repeated in a loop is not seen as repeated (the guard belongs
/// inside that loop), and what a body sends before it ends is read by
/// [`requests_without_a_guard`].
fn sends_after_a_rate_refusal(text: &str, stop: &str, guard: &str) -> Vec<String> {
    let raw: Vec<&str> = text.lines().collect();
    let lines: Vec<&str> = raw
        .iter()
        .map(|line| line.split("//").next().unwrap_or_default())
        .collect();
    let functions = functions(&raw, &lines);
    let is_test = |attributes: &[&str]| {
        attributes
            .iter()
            .any(|a| a.starts_with("#[test]") || a.starts_with("#[tokio::test"))
    };
    let holds =
        |at: usize, end: usize, needle: &str| lines[at..=end].iter().any(|l| l.contains(needle));
    // A function that runs a live test for it: it reports a cleanup.
    let runs_a_test = |at: usize, end: usize, attributes: &[&str]| {
        !is_test(attributes) && holds(at + 1, end, "report_cleanup(")
    };
    let helpers: Vec<String> = functions
        .iter()
        .filter(|(at, _, end, attributes)| {
            !is_test(attributes) && !runs_a_test(*at, *end, attributes) && holds(*at, *end, guard)
        })
        .map(|(_, name, _, _)| format!("{name}("))
        .collect();
    let guarded = |line: &str| {
        line.contains(guard) || helpers.iter().any(|helper| line.contains(helper.as_str()))
    };
    // A line that awaits a request; awaiting the tasks of a `JoinSet` sends nothing itself.
    let sends = |line: &str| line.contains(".await") && !line.contains(".join_next().await");
    // The lines `from..=to` whose request has no guard.
    let unguarded = |from: usize, to: usize| -> Vec<usize> {
        (from..=to)
            .filter(|&at| sends(lines[at]) && !guarded(lines[at]))
            .filter(|&at| {
                !lines[from..at]
                    .iter()
                    .rev()
                    .take_while(|l| !sends(l))
                    .any(|l| guarded(l))
            })
            .collect()
    };
    let mut found = Vec::new();
    for (at, name, end, attributes) in &functions {
        let body = &lines[*at..=*end];
        let live = attributes
            .iter()
            .any(|a| a.starts_with("#[ignore = \"live API"));
        if !live && !runs_a_test(*at, *end, attributes) {
            if helpers.contains(&format!("{name}(")) {
                for line in unguarded(*at, *end) {
                    found.push(format!(
                        "fn {name}, line {}: a request no `{guard}` lets through",
                        line + 1
                    ));
                }
            }
            continue;
        }
        let reports = body.iter().position(|l| l.contains("report_cleanup("));
        if reports.is_none() {
            continue;
        }
        let Some(stopped) = body.iter().position(|l| l.contains(stop)) else {
            found.push(format!("fn {name}: its body does not end with `{stop}`"));
            continue;
        };
        if reports.is_some_and(|reports| reports < stopped) {
            found.push(format!("fn {name}: its cleanup reports before `{stop}`"));
        }
        // The cleanup begins after the statement that holds `stop`.
        let Some(ended) = (stopped..body.len()).find(|&i| body[i].trim_end().ends_with(';')) else {
            found.push(format!("fn {name}: `{stop}` does not end a statement"));
            continue;
        };
        if ended < body.len() - 1 {
            for line in unguarded(at + ended + 1, *end) {
                found.push(format!(
                    "fn {name}, line {}: a request after the body's end that no `{guard}` lets \
                     through",
                    line + 1
                ));
            }
        }
    }
    found
}

/// The live tests send nothing after a rate refusal, the cleanup included
/// (`TESTING_PROVIDERS.md`, section 4, rule 5; [`sends_after_a_rate_refusal`]), in every test
/// file.
#[test]
fn live_tests_send_nothing_after_a_rate_refusal() {
    let mut files = Vec::new();
    rust_files(&manifest_dir().join("tests"), &mut files);
    let mut found = Vec::new();
    let mut live = 0;
    for path in files {
        let file = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        if file == "conformance.rs" {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        if text.contains("#[ignore = \"live API") {
            live += 1;
        }
        let (stop, guard) = RATE_STOPS
            .iter()
            .find(|(f, _, _)| *f == file)
            .map_or(SHARED_RATE_STOP, |&(_, stop, guard)| (stop, guard));
        for what in sends_after_a_rate_refusal(&text, stop, guard) {
            found.push(format!("{}: {what}", path.display()));
        }
    }
    assert!(live >= 24, "the scan found too few live test files: {live}");
    assert!(found.is_empty(), "{}", found.join("\n"));
}

/// The calls of a client method that write.
const WRITE_CALLS: [&str; 5] = [
    ".set_rrset(",
    ".delete_rrset(",
    ".add_txt_value(",
    ".remove_txt_value(",
    ".update_soa(",
];

/// The calls of a client method that only read.
const READ_CALLS: [&str; 7] = [
    ".get_rrset(",
    ".get_rrset_with(",
    ".list_rrsets(",
    ".list_rrsets_with(",
    ".list_zones(",
    ".check(",
    ".get_soa(",
];

/// What stops a body, or keeps a cleanup from sending, after a rate refusal: the check before a
/// request, the cleanup's guard, a file's own check of an answer (beget), and `body_ended`, which
/// panics after a refusal before the cleanup sends.
const BODY_GUARDS: [&str; 4] = [
    "stop_if_rate_refused(",
    "cleanup_may_send(",
    "stop_at_rate_refusal(",
    "body_ended(",
];

/// Whether `text` calls the function or closure `name`, including a generic call with a
/// turbofish. A character of an identifier or a `.` before the name makes it a different call.
fn calls_fn(text: &str, name: &str) -> bool {
    text.match_indices(name).any(|(at, _)| {
        !text[..at]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '.')
            && starts_call(&text[at + name.len()..])
    })
}

/// A parameter list after a function name, with optional generic arguments before it.
fn starts_call(after_name: &str) -> bool {
    if after_name.starts_with('(') {
        return true;
    }
    let Some(arguments) = after_name.strip_prefix("::<") else {
        return false;
    };
    let mut depth = 1;
    for (at, c) in arguments.char_indices() {
        match c {
            '<' => depth += 1,
            '>' => depth -= 1,
            _ => (),
        }
        if depth == 0 {
            return arguments[at + 1..].trim_start().starts_with('(');
        }
    }
    false
}

/// The name a line binds with `let` (or `let mut`), and what it binds it to.
fn binding(line: &str) -> Option<(&str, &str)> {
    let rest = line.trim_start().strip_prefix("let ")?;
    let rest = rest.strip_prefix("mut ").unwrap_or(rest);
    let (name, value) = rest.split_once(" = ")?;
    name.chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        .then_some((name, value))
}

/// How much a line opens parentheses and brackets: `(` and `[` count one up, `)` and `]` one
/// down, outside the string literals that begin on the line.
fn nesting(line: &str) -> isize {
    let mut depth = 0;
    let mut chars = line.chars();
    let mut quoted = false;
    while let Some(c) = chars.next() {
        match (quoted, c) {
            (true, '\\') => {
                chars.next();
            }
            (_, '"') => quoted = !quoted,
            (false, '(' | '[') => depth += 1,
            (false, ')' | ']') => depth -= 1,
            _ => {}
        }
    }
    depth
}

/// How the first request of a call goes out after a rate refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sends {
    /// A guard comes before it, or it goes through a `settle` helper, which guards itself before
    /// it writes.
    Guarded,
    /// A write of a client method, with no guard of its own.
    Writes,
    /// A read, with no guard of its own.
    Reads,
}

/// One request of a function: the line that awaits it, how it goes out, whether it (or anything
/// the call sends) writes, and whether a guard ([`BODY_GUARDS`]) stands between the request
/// before it and it.
struct Request {
    at: usize,
    sends: Sends,
    writes: bool,
    guarded: bool,
}

/// The requests of the function at `at..=end`, in order. A request is a line with `.await` whose
/// statement calls a client method ([`WRITE_CALLS`], [`READ_CALLS`]), a `settle` helper, a
/// closure of the function whose body does one of these, or a function of the file in `callees`
/// (with how its first request goes out and whether it writes). The first request of a function
/// counts as guarded: its caller guards the call.
fn requests_in(
    lines: &[&str],
    at: usize,
    end: usize,
    callees: &BTreeMap<&str, (Sends, bool)>,
) -> Vec<Request> {
    let calls = |text: &str, set: &[&str]| set.iter().any(|call| text.contains(call));
    // The closures of the function that send: a body on the `let` line, or up to the line that
    // closes it at the same indentation.
    let mut closures: BTreeMap<&str, (Sends, bool)> = BTreeMap::new();
    for i in at..=end {
        let Some((name, value)) = binding(lines[i]) else {
            continue;
        };
        let head = ["move ", "async ", "move "]
            .iter()
            .fold(value, |v, p| v.strip_prefix(p).unwrap_or(v));
        if !head.starts_with('|') {
            continue;
        }
        let indent = lines[i].len() - lines[i].trim_start().len();
        let last = if lines[i].trim_end().ends_with(';') {
            i
        } else {
            (i + 1..=end)
                .find(|&k| {
                    let l = lines[k];
                    !l.trim().is_empty() && l.len() - l.trim_start().len() == indent
                })
                .unwrap_or(end)
        };
        let body = lines[i..=last].join(" ");
        let kind = if body.contains("settle") {
            Some((Sends::Guarded, true))
        } else if calls(&body, &WRITE_CALLS) {
            Some((Sends::Writes, true))
        } else if calls(&body, &READ_CALLS) {
            Some((Sends::Reads, false))
        } else {
            None
        };
        if let Some(kind) = kind {
            closures.insert(name, kind);
        }
    }
    let mut found: Vec<Request> = Vec::new();
    let mut statement = String::new();
    let mut depth = 0_isize;
    let mut guarded = true;
    for (i, &line) in lines.iter().enumerate().take(end + 1).skip(at + 1) {
        statement.push_str(line);
        statement.push(' ');
        if BODY_GUARDS.iter().any(|g| line.contains(g)) {
            guarded = true;
        }
        depth = (depth + nesting(line)).max(0);
        if !line.contains(".await") {
            // A statement ends at a `;`, `{` or `}` outside any parentheses or brackets: a
            // closure block passed as an argument stays in the call's statement.
            let t = line.trim_end();
            if depth == 0 && (t.ends_with(';') || t.ends_with('{') || t.ends_with('}')) {
                statement.clear();
            }
            continue;
        }
        depth = 0;
        // A closure shadows a function of the file of the same name.
        let called: Vec<(Sends, bool)> = callees
            .iter()
            .filter(|(name, _)| !closures.contains_key(*name))
            .chain(closures.iter())
            .filter(|(name, _)| calls_fn(&statement, name))
            .map(|(_, &kind)| kind)
            .collect();
        let writes_called = called.iter().any(|&(_, w)| w);
        let kind = if statement.contains("settle") {
            Some((Sends::Guarded, true))
        } else if calls(&statement, &WRITE_CALLS) || called.iter().any(|k| k.0 == Sends::Writes) {
            Some((Sends::Writes, true))
        } else if called.iter().any(|k| k.0 == Sends::Guarded) {
            Some((Sends::Guarded, writes_called))
        } else if calls(&statement, &READ_CALLS) || !called.is_empty() {
            Some((Sends::Reads, writes_called))
        } else {
            None
        };
        statement.clear();
        let Some((sends, writes)) = kind else {
            continue;
        };
        found.push(Request {
            at: i,
            sends,
            writes,
            guarded,
        });
        guarded = false;
    }
    found
}

/// Whether what follows a write that has no guard checks that this write sent nothing: a mark
/// taken since the request before it (`let mark = log.mark();`, or `let before = requests();`
/// where a closure counts the requests) and, after it, a check of that mark that counts every
/// request, not only the writes: `since(mark).is_empty()`, a value bound to `since(mark)` and
/// then `.is_empty()`, `.none(mark)`, or `requests()` compared with `before`. A check that only
/// nothing was written (`wrote(mark)`, `writes(mark)`) does not count: the client's own read
/// may still have been sent.
fn checks_it_sent_nothing(since_before: &[&str], after: &[&str]) -> bool {
    let Some(mark) = since_before.iter().rev().find_map(|line| {
        binding(line)
            .filter(|(_, value)| value.ends_with(".mark();") || *value == "requests();")
            .map(|(name, _)| name)
    }) else {
        return false;
    };
    let after = after.join(" ");
    let bound_since = after.split(';').any(|statement| {
        binding(statement)
            .filter(|(_, value)| value.contains(&format!("since({mark})")))
            .is_some_and(|(name, _)| after.contains(&format!("{name}.is_empty()")))
    });
    bound_since
        || after.contains(&format!("since({mark}).is_empty()"))
        || after.contains(&format!(".none({mark})"))
        || after.contains(&format!("requests(), {mark}"))
        || after.contains(&format!("requests() == {mark}"))
}

/// Whether a function's attributes identify a live test entry point.
fn is_live_test(attributes: &[&str]) -> bool {
    attributes
        .iter()
        .any(|a| a.starts_with("#[ignore = \"live API"))
}

fn is_test_function(attributes: &[&str]) -> bool {
    attributes
        .iter()
        .any(|a| a.starts_with("#[test]") || a.starts_with("#[tokio::test"))
}

/// The live entry points and the functions the scan follows through two calls in the same file.
fn reached_functions<'a>(
    lines: &[&str],
    functions: &[Function<'a>],
    entries: &[&'a str],
) -> BTreeSet<&'a str> {
    let mut reached: BTreeSet<_> = entries.iter().copied().collect();
    for _ in 0..2 {
        let next: Vec<_> = functions
            .iter()
            .filter(|(_, name, _, attributes)| {
                !reached.contains(name)
                    && !is_test_function(attributes)
                    && functions.iter().any(|(at, caller, end, _)| {
                        reached.contains(caller)
                            && lines[*at + 1..=*end]
                                .iter()
                                .any(|line| calls_fn(line, name))
                    })
            })
            .map(|(_, name, _, _)| *name)
            .collect();
        reached.extend(next);
    }
    reached
}

/// The actual entries into the Gcore family module from live wrappers. Its many helpers used
/// only by the mock twins have no live rate-refusal contract.
fn gcore_live_entries<'a>(helpers: &'a str, wrappers: &[&str]) -> Vec<&'a str> {
    let mut bodies = Vec::new();
    for text in wrappers {
        let raw: Vec<_> = text.lines().collect();
        let lines: Vec<_> = raw
            .iter()
            .map(|line| line.split("//").next().unwrap_or_default())
            .collect();
        let functions = functions(&raw, &lines);
        let live: Vec<_> = functions
            .iter()
            .filter(|(_, _, _, attributes)| is_live_test(attributes))
            .map(|(_, name, _, _)| *name)
            .collect();
        let reached = reached_functions(&lines, &functions, &live);
        bodies.extend(
            functions
                .iter()
                .filter(|(_, name, _, _)| reached.contains(name))
                .map(|(at, _, end, _)| lines[*at + 1..=*end].join(" ")),
        );
    }
    let raw: Vec<_> = helpers.lines().collect();
    functions(&raw, &raw)
        .into_iter()
        .map(|(_, name, _, _)| name)
        .filter(|name| {
            let qualified = format!("gcore_shared::{name}");
            bodies.iter().any(|body| calls_fn(body, &qualified))
        })
        .collect()
}

/// Where the body of a live test, or a shared helper it calls, can send a
/// request after a rate refusal inside the body (`TESTING_PROVIDERS.md`, section 4, rule 5;
/// [`sends_after_a_rate_refusal`] reads what follows the body).
///
/// A rate refusal is what `common::live::rate_refused` says: a `429` in the request log or a
/// noted `RateLimited`. The transport repeats a request refused with `429` by itself
/// (`src/http/retry.rs`), so an operation can succeed after a refusal that the log holds, and
/// the run must stop all the same. A write whose error ends the body (`.unwrap()`, `?`)
/// therefore needs its guard like any other.
///
/// - Every direct write (a client method that writes, or a closure or function of the file whose
///   first request is one) has a guard ([`BODY_GUARDS`]) since the request before it, unless a
///   check of its own mark shows that it sent nothing ([`checks_it_sent_nothing`]: a refusal
///   before any request). A `settle` helper guards itself before it writes.
/// - In the shared helpers (`shared`), also every request that follows a write has a guard since
///   that write, unless it goes through a `settle` helper. The read-only test and the apex
///   snapshot guard every read. The apex test also guards its separate call to the steps.
///   The apex mock twin never runs live.
/// - In a test file, the live tests are read, the functions of the file they call, and the
///   functions those call: two calls deep. A call of a function of the file is a request when the
///   function sends, directly or through one more function of the file, and it goes out as that
///   function's first request does ([`requests_in`]).
///
/// What a text scan cannot see, and the scan does not claim: a request through a function of
/// another file (apart from the apex steps), through a closure passed in as an
/// argument, or deeper than two calls; a function's later requests at a call site (they are read
/// in the function's own body when it is in reach); a statement whose parentheses a character
/// literal or a string continued over lines unbalances; and whether a check of its own (the
/// `go_on` of the reg.ru, VK Cloud and Yandex 360 steps, which sees a `RateLimited` error only)
/// stops a body: only the guards count. A request repeated in a loop is seen once.
fn requests_without_a_guard(text: &str, shared: bool) -> Vec<String> {
    scan_live_requests(text, shared, None)
}

/// When `entries` are supplied, a shared module has the same reachability limit as a test file.
fn scan_live_requests(text: &str, shared: bool, entries: Option<&[&str]>) -> Vec<String> {
    let raw: Vec<&str> = text.lines().collect();
    let lines: Vec<&str> = raw
        .iter()
        .map(|line| line.split("//").next().unwrap_or_default())
        .collect();
    let functions = functions(&raw, &lines);
    let live: Vec<_> = functions
        .iter()
        .filter(|(_, _, _, attributes)| is_live_test(attributes))
        .map(|(_, name, _, _)| *name)
        .collect();
    let reached = reached_functions(&lines, &functions, entries.unwrap_or(&live));
    // How the functions of the file send, as seen from a call: two passes, so that a call
    // through one more function of the file is seen.
    let mut callees: BTreeMap<&str, (Sends, bool)> = BTreeMap::new();
    for _ in 0..2 {
        let mut next = BTreeMap::new();
        for (at, name, end, attributes) in &functions {
            if is_test_function(attributes) || (entries.is_some() && !reached.contains(name)) {
                continue;
            }
            let mut others = callees.clone();
            others.remove(name);
            let requests = requests_in(&lines, *at, *end, &others);
            if let Some(first) = requests.first() {
                let explicit = lines[*at + 1..=first.at]
                    .iter()
                    .any(|l| BODY_GUARDS.iter().any(|g| l.contains(g)));
                let sends = if explicit {
                    Sends::Guarded
                } else {
                    first.sends
                };
                next.insert(*name, (sends, requests.iter().any(|r| r.writes)));
            }
        }
        callees = next;
    }
    let mut found = Vec::new();
    for (at, name, end, attributes) in &functions {
        if shared
            && attributes
                .iter()
                .any(|a| a.starts_with("/// The mock twin"))
        {
            continue;
        }
        if (!shared || entries.is_some()) && !reached.contains(name) {
            continue;
        }
        let mut others = callees.clone();
        others.remove(name);
        if shared && *name == "apex_at" {
            // The first request of common/apex.rs::apex_steps can be an SOA read. Its
            // caller must check for a refusal during the earlier apex_state snapshot.
            others.insert("apex_steps", (Sends::Reads, true));
        }
        let requests = requests_in(&lines, *at, *end, &others);
        let mut previous: Option<&Request> = None;
        for (n, request) in requests.iter().enumerate() {
            let from = previous.map_or(*at, |p| p.at + 1);
            let to = requests
                .get(n + 1)
                .map_or(*end, |r| r.at - 1)
                .min(request.at + 40);
            let every_read = shared && matches!(*name, "apex_state" | "read_only_at");
            let guarded = if every_read && n == 0 {
                lines[*at + 1..=request.at]
                    .iter()
                    .any(|line| BODY_GUARDS.iter().any(|guard| line.contains(guard)))
            } else {
                request.guarded
            };
            if request.sends == Sends::Writes
                && !guarded
                && !checks_it_sent_nothing(&lines[from..=request.at], &lines[request.at + 1..=to])
            {
                found.push(format!(
                    "fn {name}, line {}: a write without a guard since the request before it",
                    request.at + 1
                ));
            } else if shared
                && (every_read || previous.is_some_and(|p| p.writes || *name == "apex_at"))
                && !guarded
                && request.sends != Sends::Guarded
            {
                let prior = if previous.is_some_and(|p| p.writes) {
                    "after a write"
                } else if previous.is_some() {
                    "after a read"
                } else {
                    "at function entry"
                };
                found.push(format!(
                    "fn {name}, line {}: a request {prior} without a guard",
                    request.at + 1
                ));
            }
            previous = Some(request);
        }
        // A recovered 429 on the final read would otherwise leave a passing baseline log.
        if shared && *name == "read_only_at" {
            let from = previous.map_or(*at + 1, |request| request.at + 1);
            if !lines[from..=*end]
                .iter()
                .any(|line| line.contains("stop_if_rate_refused("))
            {
                found.push(format!(
                    "fn {name}, line {}: no final rate-refusal check",
                    end + 1
                ));
            }
        }
    }
    found
}

/// Inside the bodies of the live tests and in the shared helpers they call, nothing is sent after
/// a rate refusal where the scan can see it ([`requests_without_a_guard`]).
#[test]
fn live_bodies_send_nothing_after_a_rate_refusal() {
    let mut files = Vec::new();
    rust_files(&manifest_dir().join("tests"), &mut files);
    let mut found = Vec::new();
    for path in files {
        let file = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        if file == "conformance.rs" {
            continue;
        }
        let shared = path.ends_with("common/live.rs") || path.ends_with("common/apex.rs");
        let text = std::fs::read_to_string(&path).unwrap();
        let problems = if path.ends_with("common/gcore_shared.rs") {
            let tests = manifest_dir().join("tests");
            let gcore = std::fs::read_to_string(tests.join("gcore.rs")).unwrap();
            let edgecenter = std::fs::read_to_string(tests.join("edgecenter.rs")).unwrap();
            let entries = gcore_live_entries(&text, &[&gcore, &edgecenter]);
            assert!(
                !entries.is_empty(),
                "the scan found no live Gcore family helpers"
            );
            scan_live_requests(&text, true, Some(&entries))
        } else if shared || text.contains("#[ignore = \"live API") {
            requests_without_a_guard(&text, shared)
        } else {
            continue;
        };
        for what in problems {
            found.push(format!("{}: {what}", path.display()));
        }
    }
    assert!(found.is_empty(), "{}", found.join("\n"));
}

/// The two shapes the second review of 0.5.0 found are reported, and their guarded forms are
/// not: a read after a write in a shared helper, and a write that sends in a live body. A write
/// whose error ends the body needs its guard too (a `429` the transport repeated can end in a
/// success), a check that nothing was sent counts only for the write's own mark, and calls
/// through a closure or through two functions of the file are seen.
#[test]
fn the_body_scan_reads_writes_and_the_requests_after_them() {
    let helper = "pub async fn kept(test: &str) -> Vec<String> {\n    \
                  stop_if_rate_refused(test);\n    \
                  let repeat = client.set_rrset(zone, &wanted, Expect::Any).await;\n    \
                  let listing = client.list_rrsets(zone).await;\n    \
                  Vec::new()\n}\n";
    assert_eq!(requests_without_a_guard(helper, true).len(), 1);
    let fixed = helper.replace(
        "    let listing",
        "    stop_if_rate_refused(test);\n    let listing",
    );
    assert!(requests_without_a_guard(&fixed, true).is_empty());
    let settled = "pub async fn kept(test: &str) {\n    let x = settle_in(test, || w()).await;\n    \
                   let read = client.get_rrset(zone, name, T).await;\n}\n";
    assert_eq!(requests_without_a_guard(settled, true).len(), 1);
    // A read through a closure after a write.
    let closure = "pub async fn kept(test: &str) {\n    \
                   let read_it = || client.get_rrset(zone, name, T);\n    \
                   let x = settle_in(test, || w()).await;\n    \
                   let read = read_it().await;\n}\n";
    assert_eq!(requests_without_a_guard(closure, true).len(), 1);
    // A write whose error ends the helper, then a read.
    let unwrapped = fixed.replace(
        "Expect::Any).await;\n    stop_if_rate_refused(test);",
        "Expect::Any).await.unwrap();",
    );
    assert_eq!(requests_without_a_guard(&unwrapped, true).len(), 1);

    let live = "#[tokio::test]\n#[ignore = \"live API: run only by the maintainer\"]\n";
    let body = format!(
        "{live}async fn live_x_assumptions() {{\n    let read = client.get_rrset(&zone, &n, \
         T).await;\n    let outcome = client.set_rrset(&zone, &ds, Expect::Any).await;\n    \
         note(outcome.is_err());\n}}\n"
    );
    assert_eq!(requests_without_a_guard(&body, false).len(), 1);
    let guarded = body.replace(
        "    let outcome",
        "    common::live::stop_if_rate_refused(TEST);\n    let outcome",
    );
    assert!(requests_without_a_guard(&guarded, false).is_empty());
    // A refusal before any request, checked on the write's own mark.
    let refusal = body
        .replace(
            "    let outcome",
            "    let mark = log.mark();\n    let outcome",
        )
        .replace(
            "    note(outcome.is_err());",
            "    note(outcome.is_err() && log.since(mark).is_empty());",
        );
    assert!(requests_without_a_guard(&refusal, false).is_empty());
    // Not a check that nothing was sent: only the writes are counted, or the mark is older than
    // the request before the write.
    let writes_only = refusal.replace("log.since(mark)", "live_writes(mark)");
    assert_eq!(requests_without_a_guard(&writes_only, false).len(), 1);
    let older = body
        .replace("    let read", "    let mark = log.mark();\n    let read")
        .replace(
            "    note(outcome.is_err());",
            "    note(outcome.is_err() && log.since(mark).is_empty());",
        );
    assert_eq!(requests_without_a_guard(&older, false).len(), 1);
    // Loose text after the write is no check.
    let loose = body.replace(
        "    note(outcome.is_err());",
        "    eprintln!(\"{outcome:?}, sent before any request\");",
    );
    assert_eq!(requests_without_a_guard(&loose, false).len(), 1);
    // A write whose error ends the body still needs its guard.
    let unwrapped = body.replace(".await;", ".await.unwrap();");
    assert_eq!(requests_without_a_guard(&unwrapped, false).len(), 1);
    // A write through a closure, and through two functions of the file.
    let through_closure = body.replace(
        "    let outcome = client.set_rrset(&zone, &ds, Expect::Any).await;",
        "    let write = || client.set_rrset(&zone, &ds, Expect::Any);\n    \
         let outcome = write().await;",
    );
    assert_eq!(requests_without_a_guard(&through_closure, false).len(), 1);
    let two_deep = body.replace(
        "    let outcome = client.set_rrset(&zone, &ds, Expect::Any).await;",
        "    let outcome = outer(&client).await;",
    ) + "async fn outer(client: &C) -> R {\n    inner(client).await\n}\n\
         async fn inner(client: &C) -> R {\n    \
         client.set_rrset(&zone, &ds, Expect::Any).await\n}\n";
    assert_eq!(requests_without_a_guard(&two_deep, false).len(), 1);
    let guarded_inside = two_deep.replace(
        "    client.set_rrset",
        "    common::live::stop_if_rate_refused(TEST);\n    client.set_rrset",
    );
    assert!(
        requests_without_a_guard(&guarded_inside, false).is_empty(),
        "{:?}",
        requests_without_a_guard(&guarded_inside, false)
    );
    // A test that is not live is not read.
    let mock = body.replace(live.lines().nth(1).unwrap(), "");
    assert!(requests_without_a_guard(&mock, false).is_empty());
}

/// Removes the direct guard before a request in the actual formatted source. The scan must
/// report the resulting gap. Dropping the whole guard line preserves the request's order.
fn without_request_guard(text: &str, function: &str, request: &str) -> String {
    let lines: Vec<_> = text.lines().collect();
    let (begin, _, end, _) = functions(&lines, &lines)
        .into_iter()
        .find(|(_, name, _, _)| *name == function)
        .unwrap();
    let request = (begin + 1..=end)
        .find(|&at| lines[at].split("//").next().unwrap().contains(request))
        .unwrap();
    let guard = (begin + 1..request)
        .rev()
        .find(|&at| {
            lines[at]
                .split("//")
                .next()
                .unwrap()
                .contains("stop_if_rate_refused(")
        })
        .unwrap();
    let mut changed = lines;
    changed[guard] = "";
    changed.join("\n")
}

/// Real-source mutations prove the read-to-read and cross-file apex requests are in the scan.
#[test]
fn the_body_scan_requires_the_apex_read_guards() {
    let text = std::fs::read_to_string(manifest_dir().join("tests/common/live.rs")).unwrap();
    for (name, request) in [
        ("apex_state", ".get_soa("),
        ("apex_state", ".get_rrset("),
        ("apex_at", "super::apex::apex_steps("),
    ] {
        let changed = without_request_guard(&text, name, request);
        let problems = requests_without_a_guard(&changed, true);
        assert!(
            problems
                .iter()
                .any(|problem| problem.starts_with(&format!("fn {name},"))),
            "{name} {request}: {problems:?}"
        );
    }
}

#[test]
fn the_body_scan_requires_the_read_only_guards() {
    let text = std::fs::read_to_string(manifest_dir().join("tests/common/live.rs")).unwrap();
    let name = "read_only_at";
    for request in [
        ".check(",
        ".list_zones(",
        ".list_rrsets(",
        ".get_soa(",
        "requests in all",
    ] {
        let changed = without_request_guard(&text, name, request);
        let problems = requests_without_a_guard(&changed, true);
        assert!(
            problems
                .iter()
                .any(|problem| problem.starts_with(&format!("fn {name},"))),
            "{request}: {problems:?}"
        );
    }
}

/// A live wrapper can enter a generic helper through another wrapper. A neighboring helper
/// called solely by a mock twin does not become a live root.
#[test]
fn the_body_scan_follows_generic_gcore_wrappers() {
    let wrapper = r#"
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_from_wrapper() {
    through_wrapper().await;
}
async fn through_wrapper() {
    gcore_shared::live_body::<Outer<Family>>().await;
}
#[tokio::test]
async fn mock_twin() {
    gcore_shared::mock_body::<Family>().await;
}
"#;
    let helpers = r#"
pub async fn live_body<F: Family>() {
    step::<F>().await;
}
pub(crate) async fn step<F: Family>() {
    client.check([zone]).await.unwrap();
    client.add_txt_value(zone, name, value, None).await.unwrap();
}
pub async fn mock_body<F: Family>() {
    client.check([zone]).await.unwrap();
    client.add_txt_value(zone, name, value, None).await.unwrap();
}
"#;
    let entries = gcore_live_entries(helpers, &[wrapper]);
    assert_eq!(entries, ["live_body"]);
    let problems = scan_live_requests(helpers, true, Some(&entries));
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(problems[0].starts_with("fn step,"), "{problems:?}");
}

/// Mutate the guard in the shared code reached by the real Gcore live wrapper.
#[test]
fn the_body_scan_requires_the_shared_gcore_add_guard() {
    let tests = manifest_dir().join("tests");
    let helpers = std::fs::read_to_string(tests.join("common/gcore_shared.rs")).unwrap();
    let gcore = std::fs::read_to_string(tests.join("gcore.rs")).unwrap();
    let edgecenter = std::fs::read_to_string(tests.join("edgecenter.rs")).unwrap();
    let entries = gcore_live_entries(&helpers, &[&gcore, &edgecenter]);
    assert!(entries.contains(&"live_add_and_remove"));
    let name = "live_add_and_remove_at";
    let changed = without_request_guard(&helpers, name, ".add_txt_value(");
    let problems = scan_live_requests(&changed, true, Some(&entries));
    assert!(
        problems
            .iter()
            .any(|problem| problem.starts_with(&format!("fn {name},"))),
        "{problems:?}"
    );
}

#[test]
fn the_rate_refusal_scan_reads_bodies_and_cleanups() {
    let (stop, guard) = SHARED_RATE_STOP;
    let scan = |text: &str| sends_after_a_rate_refusal(text, stop, guard);
    let live = "#[tokio::test]\n#[ignore = \"live API: run only by the maintainer\"]\n";
    let body = "    let body = tokio::spawn(work());\n";
    let kept = format!(
        "{live}async fn live_x_add() {{\n{body}    let outcome = \
         common::live::body_ended(\n        TEST,\n        &[&name],\n        body.await,\n    \
         );\n    let mut left = Vec::new();\n    for value in &values {{\n        if \
         !common::live::cleanup_may_send(&mut left, \"v\") {{\n            continue;\n        \
         }}\n        if let Err(e) = client\n            .remove_txt_value(&zone, &name, value)\n  \
         .await\n        {{\n            left.push(e.to_string());\n        }}\n    }}\n    \
         common::live::report_cleanup(TEST, &left);\n}}\n"
    );
    assert!(scan(&kept).is_empty(), "{:?}", scan(&kept));
    // Without the end of the body, or with a cleanup that sends without a guard.
    let unended = format!(
        "{live}async fn live_x_add() {{\n{body}    let outcome = body.await;\n    \
         common::live::report_cleanup(TEST, &[]);\n}}\n"
    );
    assert_eq!(scan(&unended).len(), 1, "{:?}", scan(&unended));
    let unguarded = format!(
        "{live}async fn live_x_add() {{\n{body}    let outcome = \
         common::live::body_ended(TEST, &[&name], body.await);\n    \
         let _ = client.delete_rrset(&zone, &name, A, Expect::Any).await;\n    \
         common::live::report_cleanup(TEST, &[]);\n}}\n"
    );
    assert_eq!(scan(&unguarded).len(), 1, "{:?}", scan(&unguarded));
    // One guard lets one request through, not the next one.
    let twice = format!(
        "{live}async fn live_x_add() {{\n{body}    let outcome = \
         common::live::body_ended(TEST, &[&name], body.await);\n    \
         if common::live::cleanup_may_send(&mut left, \"a\") {{\n        \
         let _ = client.delete_rrset(&zone, &a, A, Expect::Any).await;\n        \
         let _ = client.delete_rrset(&zone, &b, A, Expect::Any).await;\n    }}\n    \
         common::live::report_cleanup(TEST, &left);\n}}\n"
    );
    assert_eq!(scan(&twice).len(), 1, "{:?}", scan(&twice));
    // A helper of the file that guards its own requests is a guard; one that does not guard
    // each of them is reported itself.
    let helper = "async fn live_cleanup(left: &mut Vec<String>) {\n    \
                  if common::live::cleanup_may_send(left, \"a\") {\n        \
                  let _ = client.list_rrsets(&zone).await;\n    }\n}\n";
    let through = format!(
        "{helper}{live}async fn live_x_add() {{\n{body}    let outcome = \
         common::live::body_ended(TEST, &[&name], body.await);\n    \
         live_cleanup(&mut left).await;\n    common::live::report_cleanup(TEST, &left);\n}}\n"
    );
    assert!(scan(&through).is_empty(), "{:?}", scan(&through));
    let leaky = helper.replace(
        "    }\n}\n",
        "    }\n    let _ = client.check(z).await;\n}\n",
    );
    assert_eq!(scan(&leaky).len(), 1, "{:?}", scan(&leaky));
    // A test that is not live, a commented request and a live test without a body or a cleanup
    // are not read.
    let other = format!(
        "#[tokio::test]\nasync fn x_twin() {{\n{body}    let _ = body.await;\n    \
         common::live::report_cleanup(TEST, &[]);\n}}\n{live}async fn live_x_read_only() {{\n    \
         common::live::read_only(ID).await;\n}}\n"
    );
    assert!(scan(&other).is_empty(), "{:?}", scan(&other));
    let commented = kept.replace(
        "    common::live::report_cleanup(",
        "    // client.check(z).await;\n    common::live::report_cleanup(",
    );
    assert!(scan(&commented).is_empty(), "{:?}", scan(&commented));
}

// ---- Cargo features ----------------------------------------------------------------------------

/// The `[features]` table of the crate's manifest: feature -> what it enables. Read as text; the
/// table holds only arrays of plain strings, on one line or on several.
fn manifest_features() -> BTreeMap<String, Vec<String>> {
    let text = std::fs::read_to_string(manifest_dir().join("Cargo.toml")).unwrap();
    let mut features: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut in_table = false;
    let mut open: Option<String> = None;
    for line in text.lines() {
        let line = line.split('#').next().unwrap().trim();
        if line.starts_with('[') {
            in_table = line == "[features]";
            continue;
        }
        if !in_table || line.is_empty() {
            continue;
        }
        let values = match &open {
            Some(_) => line,
            None => {
                let (name, values) = line.split_once('=').expect("a feature line");
                open = Some(name.trim().trim_matches('"').to_owned());
                values.trim().strip_prefix('[').expect("an array")
            }
        };
        let name = open.clone().unwrap();
        let entry = features.entry(name).or_default();
        entry.extend(
            values
                .trim_end_matches(']')
                .split(',')
                .map(|value| value.trim().trim_matches('"').to_owned())
                .filter(|value| !value.is_empty()),
        );
        if values.ends_with(']') {
            open = None;
        }
    }
    assert!(open.is_none(), "an unterminated feature array");
    features
}

/// Everything `feature` enables, itself included, through the features it names.
fn enabled_by(features: &BTreeMap<String, Vec<String>>, feature: &str) -> BTreeSet<String> {
    let mut seen = BTreeSet::new();
    let mut queue = vec![feature.to_owned()];
    while let Some(next) = queue.pop() {
        if seen.insert(next.clone()) {
            queue.extend(features.get(&next).into_iter().flatten().cloned());
        }
    }
    seen
}

/// Design section 9.1: the shared code of the provider clients is gated on internal features, and
/// every provider feature enables the layers its client uses. The public features are the
/// provider IDs and four more; `all-providers` is exactly the provider IDs.
#[test]
fn provider_features_enable_their_layers() {
    let features = manifest_features();
    let ids: BTreeSet<&str> = ProviderId::ALL.iter().map(|id| id.as_str()).collect();
    let umbrella: BTreeSet<&str> = features["all-providers"]
        .iter()
        .map(String::as_str)
        .collect();
    assert_eq!(umbrella, ids, "all-providers");
    for name in features.keys() {
        let public = ids.contains(name.as_str())
            || [
                "default",
                "all-providers",
                "inspector",
                "socks",
                "platform-verifier",
            ]
            .contains(&name.as_str());
        assert_eq!(
            public,
            !name.starts_with("__"),
            "{name}: an internal feature starts with two underscores"
        );
    }
    for &id in ProviderId::ALL {
        assert!(features.contains_key(id.as_str()), "{id}: no feature");
        let enabled = enabled_by(&features, id.as_str());
        let caps = &id.meta().capabilities;
        // The client's own directory; for Gcore and EdgeCenter also the code they share.
        let uses = |needle: &str| {
            provider_sources_contain(id, needle)
                || (matches!(id, ProviderId::Gcore | ProviderId::EdgeCenter)
                    && shared_sources_contain("gcore_shared", needle))
        };
        assert!(enabled.contains("__provider"), "{id}: __provider");
        assert_eq!(
            enabled.contains("__rrsets"),
            caps.list_rrsets || caps.get_rrset || caps.set_rrset || caps.delete_rrset,
            "{id}: __rrsets is for the clients with record-level operations"
        );
        assert_eq!(
            enabled.contains("__txt_dialect"),
            uses("TxtDialect"),
            "{id}: __txt_dialect is for the clients that use TxtDialect"
        );
        assert_eq!(
            enabled.contains("__record_text"),
            uses("RecordData::from_provider("),
            "{id}: __record_text is for the clients that call RecordData::from_provider"
        );
        assert_eq!(
            enabled.contains("__http"),
            id != ProviderId::Rfc2136,
            "{id}: __http is for the HTTP clients"
        );
    }
}

/// True when a file under `src/providers/<dir>/` contains `needle`.
fn shared_sources_contain(dir: &str, needle: &str) -> bool {
    let mut files = Vec::new();
    rust_files(&manifest_dir().join("src/providers").join(dir), &mut files);
    files
        .iter()
        .any(|path| std::fs::read_to_string(path).unwrap().contains(needle))
}

/// The largest number of provider features one `cfg` condition names in `text`, with the
/// condition. A condition is the parenthesized text after `cfg`, `cfg_attr` or `cfg!`.
fn longest_provider_list(text: &str) -> (usize, String) {
    let mut longest = (0, String::new());
    let mut rest = text;
    while let Some(at) = rest.find("cfg") {
        rest = &rest[at + 3..];
        let after = rest.strip_prefix("_attr").unwrap_or(rest);
        let after = after.strip_prefix('!').unwrap_or(after);
        if !after.starts_with('(') {
            continue;
        }
        let mut depth = 0usize;
        let mut end = after.len();
        for (index, c) in after.char_indices() {
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        end = index + 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        let condition = &after[..end];
        let named = ProviderId::ALL
            .iter()
            .filter(|id| condition.contains(&format!("feature = \"{}\"", id.as_str())))
            .count();
        if named > longest.0 {
            longest = (
                named,
                condition.split_whitespace().collect::<Vec<_>>().join(" "),
            );
        }
    }
    longest
}

/// Design section 9.1: outside a provider's own directory no `cfg` condition repeats the list of
/// provider features. Code that most clients need is gated on an internal feature of the
/// manifest, so that a new provider is one line there; a condition may still name the few
/// clients that use one helper.
#[test]
fn shared_sources_hold_no_list_of_provider_features() {
    const MOST: usize = 8;
    let src = manifest_dir().join("src");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    assert!(files.len() >= 150, "the scan found too few files");
    let own: Vec<PathBuf> = ProviderId::ALL
        .iter()
        .map(|id| src.join("providers").join(id.as_str()))
        .collect();
    let mut shared = 0;
    for path in files {
        if own.iter().any(|dir| path.starts_with(dir)) {
            continue;
        }
        shared += 1;
        let text = std::fs::read_to_string(&path).unwrap();
        let (named, condition) = longest_provider_list(&text);
        assert!(
            named <= MOST,
            "{}: a condition names {named} provider features: {condition}",
            path.display()
        );
    }
    assert!(shared >= 50, "the scan found too few shared files");
}

#[test]
fn the_feature_list_scan_reads_conditions() {
    let listed = "#[cfg(any(\n    feature = \"beget\",\n    feature = \"nicru\"\n))]\nmod x;";
    assert_eq!(
        longest_provider_list(listed),
        (
            2,
            "(any( feature = \"beget\", feature = \"nicru\" ))".to_owned()
        )
    );
    // Conditions are counted one by one, and only provider features count.
    let single = "#[cfg(feature = \"beget\")]\nmod a;\n#[cfg(feature = \"nicru\")]\nmod b;\n\
                  #[cfg_attr(not(feature = \"all-providers\"), allow(dead_code))]\nmod c;";
    assert_eq!(longest_provider_list(single).0, 1);
    assert_eq!(
        longest_provider_list("if cfg!(all(feature = \"ovh\", feature = \"gandi\")) {}").0,
        2
    );
    assert_eq!(longest_provider_list("let cfg = 1; // no condition").0, 0);
}

#[test]
fn the_provider_code_scan_reads_the_ways_to_make_one() {
    assert!(makes_provider_codes(
        "let http = Http::builder(ctx)\n    .code(api::error_code)\n    .build()?;"
    ));
    assert!(makes_provider_codes(
        "let c = self.http.scrubber().code(&code);"
    ));
    assert!(makes_provider_codes(
        "self.http\n    .scrubber()\n    .code(\n        code,\n    )"
    ));
    assert!(makes_provider_codes(
        "self.http.reject(response).with_code(code)"
    ));
    assert!(makes_provider_codes("ProviderCode::new(mnemonic)"));
    // The numeric code of a record type is another method.
    assert!(!makes_provider_codes("let n = rtype.code().ok_or(e)?;"));
    assert!(!makes_provider_codes(
        "let n = rtype\n    .code ()\n    .ok_or(e)?;"
    ));
    assert!(!makes_provider_codes(
        "fn error_code(body: &str) -> Option<&str> {"
    ));
    assert!(!makes_provider_codes(""));
}

/// Both crate directories carry the license texts, so that they are in the published packages;
/// they are copies of the repository's and must not drift from them.
#[test]
fn crate_license_files_equal_the_repository_ones() {
    if packaged() {
        return;
    }
    let root = manifest_dir().join("../..");
    for krate in [manifest_dir(), manifest_dir().join("../mock")] {
        for name in ["LICENSE-MIT", "LICENSE-APACHE"] {
            let ours = std::fs::read(krate.join(name))
                .unwrap_or_else(|e| panic!("{}/{name}: {e}", krate.display()));
            let theirs = std::fs::read(root.join(name)).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert!(!ours.is_empty(), "{name}");
            assert_eq!(ours, theirs, "{}/{name}", krate.display());
        }
    }
}
