//! A cooperative stop against the mocks of Google Cloud DNS, Hetzner, Porkbun, reg.ru, Selectel
//! v2, VK Cloud, Yandex 360 and Yandex Cloud (design section 3.9). For each client and each of
//! its write shapes the stop is fired while each request of the operation is in flight, and
//! before the call: the result is the normal one or `Error::Stopped`, no request follows the one
//! in flight, the zone is in a state a repeat converges from (`common::stop::judge`), and a
//! repeat without the stop converges with nothing of another writer lost.
//!
//! The operations: adding and removing a TXT value next to another writer's, replacing a two-member
//! A set by another that shares one member, and at the per-record clients replacing a CNAME (a
//! singleton type: its delete and create are one settling section, so the name is never left
//! without its CNAME), and where the client offers it an update of the SOA. The clients with
//! polling (Google Cloud DNS, Hetzner, Yandex Cloud) are set to answer each change as pending
//! twice, so that the looks and the waits between them are stopped too.
// Test code: a failed assumption is a failed test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

/// Runs one operation of a client through the matrix of the stop tests and returns the number
/// of requests it takes without a stop.
///
/// `prepare` builds a fresh mock and client with the zone in its state before the call, `held`
/// reads the part of the zone the call changes, `prefixes` lists the states a prefix of the
/// call's steps may leave, `|p| call` is the operation on `p` (the client or its `Stoppable`
/// view), and `repeat` is the pattern a repeat after the stop must match.
#[allow(unused_macros)]
macro_rules! every_stop {
    (
        $label:expr,
        $prepare:expr,
        $held:expr,
        $prefixes:expr,
        |$p:ident| $call:expr,
        $repeat:pat $(,)?
    ) => {
        every_stop!(
            $label,
            $prepare,
            $held,
            $prefixes,
            completes = crate::common::stop::completes_from,
            |$p| $call,
            $repeat,
        )
    };
    (
        $label:expr,
        $prepare:expr,
        $held:expr,
        $prefixes:expr,
        completes = $completes:expr,
        |$p:ident| $call:expr,
        $repeat:pat $(,)?
    ) => {{
        let label: &str = $label;
        let prepare = $prepare;
        let held = $held;
        let (mock, client) = prepare().await;
        let before = held(&mock);
        {
            let $p = &client;
            let done = $call.await;
            assert!(done.is_ok(), "{label}: {done:?}");
        }
        let (after, n) = (held(&mock), mock.log().len());
        assert_ne!(before, after, "{label}: the call changes the zone");
        let prefixes = $prefixes;
        let allowed = crate::common::stop::Allowed {
            before: &before,
            after: &after,
            prefixes: &prefixes[..],
            completes_from: ($completes)(&mock.log().entries()),
        };
        for k in (0..n).map(Some).chain([None]) {
            let (mock, client) = prepare().await;
            let stop = zonewright::StopSignal::new();
            match k {
                Some(k) => crate::common::stop::fire_on(mock.faults(), k, &stop),
                None => stop.stop(),
            }
            let started = std::time::Instant::now();
            let result = {
                let view = zonewright::Stoppable::new(&client, stop);
                let $p = &view;
                $call.await
            };
            crate::common::stop::returned_within(label, k, &client, None, started);
            crate::common::stop::judge(label, k, &result, mock.log().len(), &held(&mock), &allowed);
            let repeat = {
                let $p = &client;
                $call.await
            };
            assert!(
                matches!(repeat, $repeat),
                "{label}, stopped at request {k:?}: the repeat: {repeat:?}"
            );
            assert_eq!(
                held(&mock),
                after,
                "{label}, stopped at request {k:?}: the repeat"
            );
        }
        n
    }};
}

/// Helpers the client modules share.
#[allow(dead_code)]
mod shared {
    use zonewright::{RecordData, RecordType, RrSet, Txt};

    use super::common::dn;

    /// The owner name of the TXT values.
    pub const NAME: &str = "_acme-challenge.example.org";
    /// The owner name of the A sets.
    pub const REC: &str = "rec.example.org";
    /// The owner name of the CNAME.
    pub const ALIAS: &str = "alias.example.org";
    /// The A set before the replacement, and the one it is replaced by.
    pub const A_BEFORE: [&str; 2] = ["192.0.2.1", "192.0.2.2"];
    pub const A_AFTER: [&str; 2] = ["192.0.2.2", "192.0.2.3"];

    /// The TXT value the operations add and remove.
    pub fn ours() -> Txt {
        Txt::new("ours").unwrap()
    }

    /// An rrset of `rtype` at `name`, without a TTL.
    pub fn rrset(name: &str, rtype: RecordType, values: &[&str]) -> RrSet {
        RrSet::new(
            dn(name),
            rtype,
            None,
            values.iter().map(|v| RecordData::parse(rtype, v).unwrap()),
        )
        .unwrap()
    }

    /// The A set the replacement writes.
    pub fn a_after() -> RrSet {
        rrset(REC, RecordType::A, &A_AFTER)
    }

    /// The CNAME the replacement writes.
    pub fn cname_after() -> RrSet {
        rrset(ALIAS, RecordType::CNAME, &["new.example.net."])
    }

    /// The states a per-record replacement of [`A_BEFORE`] by [`A_AFTER`] may leave part-way:
    /// the new member created and the old one not yet deleted (creates come first, design
    /// section 3.4).
    pub fn a_prefixes() -> Vec<Vec<String>> {
        vec![vec![
            "192.0.2.1".to_owned(),
            "192.0.2.2".to_owned(),
            "192.0.2.3".to_owned(),
        ]]
    }

    /// `values`, sorted.
    pub fn sorted(mut values: Vec<String>) -> Vec<String> {
        values.sort();
        values
    }
}

#[cfg(feature = "google_cloud")]
mod google_cloud {
    use serde_json::json;
    use zonewright::providers::google_cloud::{
        GoogleCloud, GoogleCloudConfig, GoogleCloudCredentials,
    };
    use zonewright::{AddOutcome, Expect, Provider, RemoveOutcome, SetOutcome, SoaFields};
    use zonewright_mock::google_cloud::{GoogleCloudMock, Seed, test_key};

    use super::common::{capped_context, dn};
    use super::shared::{A_BEFORE, NAME, REC, a_after, ours, sorted};

    const ZONE: &str = "example.org";

    async fn setup() -> (GoogleCloudMock, GoogleCloud) {
        let mock = GoogleCloudMock::start(Seed::standard()).await;
        let mut config = GoogleCloudConfig::new("zw-test-project".into());
        config.dns_url = mock.dns_url();
        config.token_url = mock.token_url();
        config.change_poll_ms = 250;
        let key = Seed::standard().key_file(&test_key().private_pem);
        let credentials: GoogleCloudCredentials =
            serde_json::from_value(json!({ "service_account_key": key })).unwrap();
        let client = GoogleCloud::new(config, credentials, &capped_context(1)).unwrap();
        // Every change is answered `pending` twice: two looks and two waits before `done`.
        mock.control().set_change_polls(2);
        mock.control()
            .insert_rrset(ZONE, NAME, "TXT", 600, &["\"foreign\""]);
        mock.control().insert_rrset(ZONE, REC, "A", 300, &A_BEFORE);
        (mock, client)
    }

    fn txt(mock: &GoogleCloudMock) -> Vec<String> {
        sorted(mock.control().txt(ZONE, NAME))
    }

    fn a(mock: &GoogleCloudMock) -> Vec<String> {
        sorted(
            mock.control()
                .rrset(ZONE, REC, "A")
                .map(|set| set.rrdatas)
                .unwrap_or_default(),
        )
    }

    #[tokio::test]
    async fn google_cloud_stops_at_every_safe_point() {
        let (zone, name, ours) = (dn(ZONE), dn(NAME), ours());
        every_stop!(
            "google_cloud add",
            setup,
            txt,
            Vec::new(),
            |p| p.add_txt_value(&zone, &name, &ours, None),
            Ok(AddOutcome::Appended | AddOutcome::AlreadyPresent),
        );
        let with_ours = || async {
            let (mock, client) = setup().await;
            mock.control()
                .insert_rrset(ZONE, NAME, "TXT", 600, &["\"foreign\"", "\"ours\""]);
            (mock, client)
        };
        every_stop!(
            "google_cloud remove",
            with_ours,
            txt,
            Vec::new(),
            |p| p.remove_txt_value(&zone, &name, &ours),
            Ok(RemoveOutcome::Removed | RemoveOutcome::NotPresent),
        );
        let wanted = a_after();
        every_stop!(
            "google_cloud set_rrset",
            setup,
            a,
            Vec::new(),
            |p| p.set_rrset(&zone, &wanted, Expect::Any),
            Ok(SetOutcome::Replaced | SetOutcome::Unchanged),
        );
        // The SOA: one change that deletes the SOA as read and adds the new one.
        let update = SoaFields {
            refresh: Some(7200),
            ..SoaFields::default()
        };
        let soa = |mock: &GoogleCloudMock| mock.control().rrset(ZONE, ZONE, "SOA");
        every_stop!(
            "google_cloud update_soa",
            setup,
            soa,
            Vec::new(),
            |p| p.update_soa(&zone, &update),
            Ok(SetOutcome::Replaced | SetOutcome::Unchanged),
        );
    }
}

#[cfg(feature = "hetzner")]
mod hetzner {
    use secrecy::SecretString;
    use zonewright::providers::hetzner::{Hetzner, HetznerConfig, HetznerCredentials};
    use zonewright::{AddOutcome, Expect, Provider, RemoveOutcome, SetOutcome};
    use zonewright_mock::hetzner::{HetznerMock, Seed};

    use super::common::{capped_context, dn};
    use super::shared::{A_BEFORE, NAME, a_after, ours, sorted};

    const RR: &str = "_acme-challenge";

    async fn setup() -> (HetznerMock, Hetzner) {
        let mock = HetznerMock::start(Seed::standard()).await;
        let mut config = HetznerConfig::default();
        config.base_url = mock.base_url();
        config.action_poll_ms = 250;
        let credentials = HetznerCredentials::new(SecretString::from("test-only-token"));
        let client = Hetzner::new(config, credentials, &capped_context(1)).unwrap();
        // Every action is answered `running` once: two looks and a wait between them.
        mock.control().set_action_looks(2);
        mock.control()
            .insert_rrset("example.org", RR, "TXT", Some(600), &["\"foreign\""]);
        mock.control()
            .insert_rrset("example.org", "rec", "A", Some(300), &A_BEFORE);
        (mock, client)
    }

    fn txt(mock: &HetznerMock) -> Vec<String> {
        sorted(mock.control().txt_values(RR))
    }

    fn a(mock: &HetznerMock) -> Vec<String> {
        sorted(
            mock.control()
                .rrset("rec", "A")
                .map(|set| set.values())
                .unwrap_or_default(),
        )
    }

    #[tokio::test]
    async fn hetzner_stops_at_every_safe_point() {
        let (zone, name, ours) = (dn("example.org"), dn(NAME), ours());
        every_stop!(
            "hetzner add",
            setup,
            txt,
            Vec::new(),
            |p| p.add_txt_value(&zone, &name, &ours, None),
            Ok(AddOutcome::Appended | AddOutcome::AlreadyPresent),
        );
        let with_ours = || async {
            let (mock, client) = setup().await;
            mock.control()
                .add_value("example.org", RR, "TXT", "\"ours\"", "");
            (mock, client)
        };
        every_stop!(
            "hetzner remove",
            with_ours,
            txt,
            Vec::new(),
            |p| p.remove_txt_value(&zone, &name, &ours),
            Ok(RemoveOutcome::Removed | RemoveOutcome::NotPresent),
        );
        let wanted = a_after();
        every_stop!(
            "hetzner set_rrset",
            setup,
            a,
            Vec::new(),
            |p| p.set_rrset(&zone, &wanted, Expect::Any),
            Ok(SetOutcome::Replaced | SetOutcome::Unchanged),
        );
    }
}

#[cfg(feature = "porkbun")]
mod porkbun {
    use secrecy::SecretString;
    use zonewright::providers::porkbun::{Porkbun, PorkbunConfig, PorkbunCredentials};
    use zonewright::{AddOutcome, Expect, Provider, RemoveOutcome, SetOutcome};
    use zonewright_mock::porkbun::{PorkbunMock, Seed};

    use super::common::{capped_context, dn};
    use super::shared::{
        A_BEFORE, ALIAS, NAME, REC, a_after, a_prefixes, cname_after, ours, sorted,
    };

    async fn setup() -> (PorkbunMock, Porkbun) {
        let mock = PorkbunMock::start(Seed::standard()).await;
        let mut config = PorkbunConfig::default();
        config.base_url = mock.base_url();
        config.min_request_interval_ms = 0;
        let credentials = PorkbunCredentials::new(
            SecretString::from("pk1_test-only-key"),
            SecretString::from("sk1_test-only-secret"),
        );
        let client = Porkbun::new(config, credentials, &capped_context(1)).unwrap();
        let control = mock.control();
        control.insert_record("example.org", NAME, "TXT", "foreign", 600);
        for value in A_BEFORE {
            control.insert_record("example.org", REC, "A", value, 600);
        }
        control.insert_record("example.org", ALIAS, "CNAME", "old.example.net", 600);
        (mock, client)
    }

    fn txt(mock: &PorkbunMock) -> Vec<String> {
        sorted(mock.control().txt_values(NAME))
    }

    fn held(mock: &PorkbunMock, name: &str, rtype: &str) -> Vec<String> {
        sorted(
            mock.control()
                .records_at(name, rtype)
                .into_iter()
                .map(|r| r.content)
                .collect(),
        )
    }

    #[tokio::test]
    async fn porkbun_stops_at_every_safe_point() {
        let (zone, name, ours) = (dn("example.org"), dn(NAME), ours());
        every_stop!(
            "porkbun add",
            setup,
            txt,
            Vec::new(),
            |p| p.add_txt_value(&zone, &name, &ours, None),
            Ok(AddOutcome::Appended | AddOutcome::AlreadyPresent),
        );
        // A value two records hold: a prefix of the deletes leaves one of them.
        let with_ours = || async {
            let (mock, client) = setup().await;
            for _ in 0..2 {
                mock.control()
                    .insert_record("example.org", NAME, "TXT", "ours", 600);
            }
            (mock, client)
        };
        every_stop!(
            "porkbun remove",
            with_ours,
            txt,
            [vec!["foreign".to_owned(), "ours".to_owned()]],
            |p| p.remove_txt_value(&zone, &name, &ours),
            Ok(RemoveOutcome::Removed | RemoveOutcome::NotPresent),
        );
        let wanted = a_after();
        every_stop!(
            "porkbun set_rrset",
            setup,
            |mock: &PorkbunMock| held(mock, REC, "A"),
            a_prefixes(),
            |p| p.set_rrset(&zone, &wanted, Expect::Any),
            Ok(SetOutcome::Replaced | SetOutcome::Unchanged),
        );
        let wanted = cname_after();
        every_stop!(
            "porkbun set_rrset CNAME",
            setup,
            |mock: &PorkbunMock| held(mock, ALIAS, "CNAME"),
            Vec::new(),
            |p| p.set_rrset(&zone, &wanted, Expect::Any),
            Ok(SetOutcome::Replaced | SetOutcome::Unchanged),
        );
    }
}

#[cfg(feature = "regru")]
mod regru {
    use secrecy::SecretString;
    use zonewright::providers::regru::{Regru, RegruConfig, RegruCredentials};
    use zonewright::{AddOutcome, Expect, Provider, RemoveOutcome, SetOutcome, SoaFields};
    use zonewright_mock::regru::{RegruMock, Seed};

    use super::common::{capped_context, dn};
    use super::shared::{A_BEFORE, NAME, a_after, a_prefixes, cname_after, ours, sorted};

    const SUB: &str = "_acme-challenge";

    async fn setup() -> (RegruMock, Regru) {
        let mock = RegruMock::start(Seed::standard()).await;
        let mut config = RegruConfig::new("zw-test-user".to_owned());
        config.base_url = mock.base_url();
        config.min_request_interval_ms = 0;
        let credentials = RegruCredentials::new(SecretString::from("test-only-password"));
        let client = Regru::new(config, credentials, &capped_context(1)).unwrap();
        let control = mock.control();
        control.add_record("example.org", SUB, "TXT", "foreign");
        for value in A_BEFORE {
            control.add_record("example.org", "rec", "A", value);
        }
        control.add_record("example.org", "alias", "CNAME", "old.example.net.");
        (mock, client)
    }

    fn held(mock: &RegruMock, sub: &str, rtype: &str) -> Vec<String> {
        sorted(mock.control().contents("example.org", sub, rtype))
    }

    #[tokio::test]
    async fn regru_stops_at_every_safe_point() {
        let (zone, name, ours) = (dn("example.org"), dn(NAME), ours());
        let txt = |mock: &RegruMock| held(mock, SUB, "TXT");
        every_stop!(
            "regru add",
            setup,
            txt,
            Vec::new(),
            |p| p.add_txt_value(&zone, &name, &ours, None),
            Ok(AddOutcome::Appended | AddOutcome::AlreadyPresent),
        );
        let with_ours = || async {
            let (mock, client) = setup().await;
            mock.control().add_record("example.org", SUB, "TXT", "ours");
            (mock, client)
        };
        every_stop!(
            "regru remove",
            with_ours,
            txt,
            Vec::new(),
            |p| p.remove_txt_value(&zone, &name, &ours),
            Ok(RemoveOutcome::Removed | RemoveOutcome::NotPresent),
        );
        let wanted = a_after();
        every_stop!(
            "regru set_rrset",
            setup,
            |mock: &RegruMock| held(mock, "rec", "A"),
            a_prefixes(),
            |p| p.set_rrset(&zone, &wanted, Expect::Any),
            Ok(SetOutcome::Replaced | SetOutcome::Unchanged),
        );
        let wanted = cname_after();
        every_stop!(
            "regru set_rrset CNAME",
            setup,
            |mock: &RegruMock| held(mock, "alias", "CNAME"),
            Vec::new(),
            // The delete and the create are one settling section, run to its end.
            completes = |log: &[zonewright_mock::LoggedRequest]| log
                .iter()
                .position(|e| e.path.contains("remove_record"))
                .unwrap(),
            |p| p.set_rrset(&zone, &wanted, Expect::Any),
            Ok(SetOutcome::Replaced | SetOutcome::Unchanged),
        );
        // MINIMUM of the SOA: the read, `zone/update_soa` and the read after it.
        let update = SoaFields {
            minimum: Some(7200),
            ..SoaFields::default()
        };
        every_stop!(
            "regru update_soa",
            setup,
            |mock: &RegruMock| mock.control().soa("example.org"),
            Vec::new(),
            |p| p.update_soa(&zone, &update),
            Ok(SetOutcome::Replaced | SetOutcome::Unchanged),
        );
    }
}

#[cfg(feature = "selectel_v2")]
mod selectel_v2 {
    use secrecy::SecretString;
    use zonewright::providers::selectel_v2::{SelectelV2, SelectelV2Config, SelectelV2Credentials};
    use zonewright::{AddOutcome, Expect, Provider, RemoveOutcome, SetOutcome};
    use zonewright_mock::selectel_v2::{Seed, SelectelV2Mock};

    use super::common::{capped_context, dn};
    use super::shared::{A_BEFORE, NAME, REC, a_after, ours, sorted};

    async fn setup() -> (SelectelV2Mock, SelectelV2) {
        let mock = SelectelV2Mock::start(Seed::standard()).await;
        let mut config = SelectelV2Config::new("123456".into(), "zw-test-user".into());
        config.project_id = Some("project-a".into());
        config.base_url = mock.base_url();
        config.auth_url = mock.auth_url();
        let credentials = SelectelV2Credentials::new(SecretString::from("test-only-password"));
        let client = SelectelV2::new(config, credentials, &capped_context(1)).unwrap();
        mock.control()
            .insert_rrset("example.org", NAME, "TXT", 60, &["\"foreign\""]);
        mock.control()
            .insert_rrset("example.org", REC, "A", 300, &A_BEFORE);
        (mock, client)
    }

    fn txt(mock: &SelectelV2Mock) -> Vec<String> {
        sorted(mock.control().txt_values(NAME))
    }

    fn a(mock: &SelectelV2Mock) -> Vec<String> {
        sorted(
            mock.control()
                .contents(REC, "A")
                .into_iter()
                .map(|(content, _)| content)
                .collect(),
        )
    }

    #[tokio::test]
    async fn selectel_v2_stops_at_every_safe_point() {
        let (zone, name, ours) = (dn("example.org"), dn(NAME), ours());
        every_stop!(
            "selectel_v2 add",
            setup,
            txt,
            Vec::new(),
            |p| p.add_txt_value(&zone, &name, &ours, None),
            Ok(AddOutcome::Appended | AddOutcome::AlreadyPresent),
        );
        let with_ours = || async {
            let (mock, client) = setup().await;
            mock.control().delete_rrset(NAME, "TXT");
            mock.control().insert_rrset(
                "example.org",
                NAME,
                "TXT",
                60,
                &["\"foreign\"", "\"ours\""],
            );
            (mock, client)
        };
        every_stop!(
            "selectel_v2 remove",
            with_ours,
            txt,
            Vec::new(),
            |p| p.remove_txt_value(&zone, &name, &ours),
            Ok(RemoveOutcome::Removed | RemoveOutcome::NotPresent),
        );
        let wanted = a_after();
        every_stop!(
            "selectel_v2 set_rrset",
            setup,
            a,
            Vec::new(),
            |p| p.set_rrset(&zone, &wanted, Expect::Any),
            Ok(SetOutcome::Replaced | SetOutcome::Unchanged),
        );
    }
}

#[cfg(feature = "vk_cloud")]
mod vk_cloud {
    use secrecy::SecretString;
    use serde_json::json;
    use zonewright::providers::vk_cloud::{VkCloud, VkCloudConfig, VkCloudCredentials};
    use zonewright::{
        AddOutcome, Expect, Provider, RemoveOutcome, SetOutcome, SoaFields, TargetName,
    };
    use zonewright_mock::vk_cloud::{PROJECT, Seed, VkCloudMock};

    use super::common::{capped_context, dn};
    use super::shared::{A_BEFORE, NAME, a_after, a_prefixes, cname_after, ours, sorted};

    const ZONE: &str = "example.org";
    const REL: &str = "_acme-challenge";

    async fn setup() -> (VkCloudMock, VkCloud) {
        let mock = VkCloudMock::start(Seed::standard()).await;
        let mut config = VkCloudConfig::new(PROJECT.into(), "dns@example.test".into());
        config.dns_url = mock.dns_url();
        config.identity_url = mock.identity_url();
        let credentials = VkCloudCredentials::new(SecretString::from("test-only-password"));
        let client = VkCloud::new(config, credentials, &capped_context(1)).unwrap();
        let control = mock.control();
        control.insert_txt(ZONE, REL, "foreign", 300);
        for value in A_BEFORE {
            control.insert_record(ZONE, "a", "rec", json!({ "ipv4": value }), 300);
        }
        control.insert_record(
            ZONE,
            "cname",
            "alias",
            json!({ "content": "old.example.net" }),
            300,
        );
        (mock, client)
    }

    fn txt(mock: &VkCloudMock) -> Vec<String> {
        sorted(mock.control().txt_values(ZONE, REL))
    }

    fn held(mock: &VkCloudMock, kind: &str, rel: &str, field: &str) -> Vec<String> {
        sorted(
            mock.control()
                .records_of(ZONE, kind, rel)
                .iter()
                .map(|r| r.field(field).unwrap_or_default())
                .collect(),
        )
    }

    #[tokio::test]
    async fn vk_cloud_stops_at_every_safe_point() {
        let (zone, name, ours) = (dn(ZONE), dn(NAME), ours());
        every_stop!(
            "vk_cloud add",
            setup,
            txt,
            Vec::new(),
            |p| p.add_txt_value(&zone, &name, &ours, None),
            Ok(AddOutcome::Appended | AddOutcome::AlreadyPresent),
        );
        // A value two records hold: a prefix of the deletes leaves one of them.
        let with_ours = || async {
            let (mock, client) = setup().await;
            for _ in 0..2 {
                mock.control().insert_txt(ZONE, REL, "ours", 300);
            }
            (mock, client)
        };
        every_stop!(
            "vk_cloud remove",
            with_ours,
            txt,
            [vec!["foreign".to_owned(), "ours".to_owned()]],
            |p| p.remove_txt_value(&zone, &name, &ours),
            Ok(RemoveOutcome::Removed | RemoveOutcome::NotPresent),
        );
        let wanted = a_after();
        every_stop!(
            "vk_cloud set_rrset",
            setup,
            |mock: &VkCloudMock| held(mock, "a", "rec", "ipv4"),
            a_prefixes(),
            |p| p.set_rrset(&zone, &wanted, Expect::Any),
            Ok(SetOutcome::Replaced | SetOutcome::Unchanged),
        );
        let wanted = cname_after();
        every_stop!(
            "vk_cloud set_rrset CNAME",
            setup,
            |mock: &VkCloudMock| held(mock, "cname", "alias", "content"),
            Vec::new(),
            |p| p.set_rrset(&zone, &wanted, Expect::Any),
            Ok(SetOutcome::Replaced | SetOutcome::Unchanged),
        );
        // RNAME of the SOA: the zone read, its `PUT` and the read after it.
        let update = SoaFields {
            rname: Some(TargetName::parse("hostmaster-zw.example.org.").unwrap()),
            ..SoaFields::default()
        };
        every_stop!(
            "vk_cloud update_soa",
            setup,
            |mock: &VkCloudMock| mock.control().soa(ZONE),
            Vec::new(),
            |p| p.update_soa(&zone, &update),
            Ok(SetOutcome::Replaced | SetOutcome::Unchanged),
        );
    }
}

#[cfg(feature = "yandex_360")]
mod yandex_360 {
    use secrecy::SecretString;
    use serde_json::json;
    use zonewright::providers::yandex_360::{Yandex360, Yandex360Config, Yandex360Credentials};
    use zonewright::{AddOutcome, Expect, Provider, RemoveOutcome, SetOutcome};
    use zonewright_mock::yandex_360::{ORG_ID, Seed, Yandex360Mock};

    use super::common::{capped_context, dn};
    use super::shared::{
        A_BEFORE, ALIAS, NAME, REC, a_after, a_prefixes, cname_after, ours, sorted,
    };

    async fn setup() -> (Yandex360Mock, Yandex360) {
        let mock = Yandex360Mock::start(Seed::standard()).await;
        let mut config = Yandex360Config::new(ORG_ID);
        config.base_url = mock.base_url();
        let credentials = Yandex360Credentials::new(SecretString::from("test-only-token"));
        let client = Yandex360::new(config, credentials, &capped_context(1)).unwrap();
        let control = mock.control();
        control.insert_record("example.org", NAME, "TXT", "foreign", 300);
        for value in A_BEFORE {
            control.insert_fields("example.org", REC, "A", json!({ "address": value }), 300);
        }
        control.insert_fields(
            "example.org",
            ALIAS,
            "CNAME",
            json!({ "target": "old.example.net." }),
            300,
        );
        (mock, client)
    }

    fn txt(mock: &Yandex360Mock) -> Vec<String> {
        sorted(mock.control().txt_values(NAME))
    }

    fn held(mock: &Yandex360Mock, name: &str, rtype: &str, field: &str) -> Vec<String> {
        sorted(
            mock.control()
                .records_at(name, rtype)
                .iter()
                .map(|r| r.field(field).unwrap_or_default().to_owned())
                .collect(),
        )
    }

    #[tokio::test]
    async fn yandex_360_stops_at_every_safe_point() {
        let (zone, name, ours) = (dn("example.org"), dn(NAME), ours());
        every_stop!(
            "yandex_360 add",
            setup,
            txt,
            Vec::new(),
            |p| p.add_txt_value(&zone, &name, &ours, None),
            Ok(AddOutcome::Appended | AddOutcome::AlreadyPresent),
        );
        // A value two records hold: a prefix of the deletes leaves one of them.
        let with_ours = || async {
            let (mock, client) = setup().await;
            for _ in 0..2 {
                mock.control()
                    .insert_record("example.org", NAME, "TXT", "ours", 300);
            }
            (mock, client)
        };
        every_stop!(
            "yandex_360 remove",
            with_ours,
            txt,
            [vec!["foreign".to_owned(), "ours".to_owned()]],
            |p| p.remove_txt_value(&zone, &name, &ours),
            Ok(RemoveOutcome::Removed | RemoveOutcome::NotPresent),
        );
        let wanted = a_after();
        every_stop!(
            "yandex_360 set_rrset",
            setup,
            |mock: &Yandex360Mock| held(mock, REC, "A", "address"),
            a_prefixes(),
            |p| p.set_rrset(&zone, &wanted, Expect::Any),
            Ok(SetOutcome::Replaced | SetOutcome::Unchanged),
        );
        let wanted = cname_after();
        every_stop!(
            "yandex_360 set_rrset CNAME",
            setup,
            |mock: &Yandex360Mock| held(mock, ALIAS, "CNAME", "target"),
            Vec::new(),
            |p| p.set_rrset(&zone, &wanted, Expect::Any),
            Ok(SetOutcome::Replaced | SetOutcome::Unchanged),
        );
    }
}

#[cfg(feature = "yandex_cloud")]
mod yandex_cloud {
    use serde_json::json;
    use zonewright::providers::yandex_cloud::{
        YandexCloud, YandexCloudConfig, YandexCloudCredentials,
    };
    use zonewright::{
        AddOutcome, Expect, Provider, RemoveOutcome, SetOutcome, SoaFields, StopSignal, Stoppable,
    };
    use zonewright_mock::Fault;
    use zonewright_mock::yandex_cloud::{Seed, YandexCloudMock, test_key};

    use super::common::stop::{Allowed, fire_on, judge};
    use super::common::{capped_context, dn};
    use super::shared::{A_BEFORE, NAME, REC, a_after, ours, sorted};

    const ZONE: &str = "example.org";
    const UPDATE: &str = "/dns/v1/zones/*:updateRecordSets";

    async fn setup() -> (YandexCloudMock, YandexCloud) {
        let mock = YandexCloudMock::start(Seed::standard()).await;
        let mut config = YandexCloudConfig::new("b1gtestfolder000001".into());
        config.dns_url = mock.dns_url();
        config.iam_url = mock.iam_url();
        config.operation_url = mock.operation_url();
        config.operation_poll_ms = 250;
        let key = Seed::standard().authorized_key(&test_key().private_pem);
        let credentials: YandexCloudCredentials =
            serde_json::from_value(json!({ "authorized_key": key })).unwrap();
        let client = YandexCloud::new(config, credentials, &capped_context(1)).unwrap();
        // Every operation is answered not done twice: two looks and two waits before it is.
        mock.control().set_operation_polls(2);
        mock.control()
            .insert_rrset(ZONE, NAME, "TXT", "600", &["foreign"]);
        mock.control()
            .insert_rrset(ZONE, REC, "A", "300", &A_BEFORE);
        (mock, client)
    }

    fn txt(mock: &YandexCloudMock) -> Vec<String> {
        sorted(mock.control().txt(ZONE, NAME))
    }

    fn a(mock: &YandexCloudMock) -> Vec<String> {
        sorted(
            mock.control()
                .rrset(ZONE, REC, "A")
                .map(|set| set.data)
                .unwrap_or_default(),
        )
    }

    #[tokio::test]
    async fn yandex_cloud_stops_at_every_safe_point() {
        let (zone, name, ours) = (dn(ZONE), dn(NAME), ours());
        every_stop!(
            "yandex_cloud add",
            setup,
            txt,
            Vec::new(),
            |p| p.add_txt_value(&zone, &name, &ours, None),
            Ok(AddOutcome::Appended | AddOutcome::AlreadyPresent),
        );
        let with_ours = || async {
            let (mock, client) = setup().await;
            mock.control()
                .insert_rrset(ZONE, NAME, "TXT", "600", &["foreign", "ours"]);
            (mock, client)
        };
        every_stop!(
            "yandex_cloud remove",
            with_ours,
            txt,
            Vec::new(),
            |p| p.remove_txt_value(&zone, &name, &ours),
            Ok(RemoveOutcome::Removed | RemoveOutcome::NotPresent),
        );
        let wanted = a_after();
        every_stop!(
            "yandex_cloud set_rrset",
            setup,
            a,
            Vec::new(),
            |p| p.set_rrset(&zone, &wanted, Expect::Any),
            Ok(SetOutcome::Replaced | SetOutcome::Unchanged),
        );
        // The SOA: one strict `updateRecordSets` that deletes the SOA set as read and adds the
        // new one, in a zone that holds the sets the provider creates with it.
        let with_apex = || async {
            let (mock, client) = setup().await;
            mock.control().insert_apex(ZONE);
            (mock, client)
        };
        let update = SoaFields {
            refresh: Some(14_400),
            ..SoaFields::default()
        };
        let soa = |mock: &YandexCloudMock| mock.control().rrset(ZONE, ZONE, "SOA");
        every_stop!(
            "yandex_cloud update_soa",
            with_apex,
            soa,
            Vec::new(),
            |p| p.update_soa(&zone, &update),
            Ok(SetOutcome::Replaced | SetOutcome::Unchanged),
        );
    }

    /// Another writer appends a value between the read and the conditional write: the write is
    /// refused, the client reads again and writes again. A stop with each request in flight,
    /// the refused write and the read after it included, ends the call as `Stopped` (a stop is
    /// not a refusal: no read and no write follows it), and the other writer's value stays.
    #[tokio::test]
    async fn yandex_cloud_stops_around_the_read_after_a_refusal() {
        let (zone, name, ours) = (dn(ZONE), dn(NAME), ours());
        // The other writer's append, run when the first write arrives; with `stop`, the stop is
        // fired then too, while that write is in flight. Pushed before any other fault, it
        // takes the first write and no other request.
        let interleave = |mock: &YandexCloudMock, stop: Option<StopSignal>| {
            let control = mock.control().clone();
            mock.faults().push(
                Fault::on("POST", UPDATE)
                    .run(move || {
                        control.append_txt(ZONE, NAME, "other");
                        if let Some(stop) = &stop {
                            stop.stop();
                        }
                    })
                    .pass(),
            );
        };
        let (mock, client) = setup().await;
        interleave(&mock, None);
        client
            .add_txt_value(&zone, &name, &ours, None)
            .await
            .unwrap();
        let after = txt(&mock);
        assert_eq!(after, ["foreign", "other", "ours"]);
        let log = mock.log().entries();
        let writes: Vec<usize> = (0..log.len())
            .filter(|&i| log[i].method == "POST" && log[i].path.ends_with(":updateRecordSets"))
            .collect();
        // The refused write and the one after the new read.
        assert_eq!(writes.len(), 2, "{log:?}");
        let refused = writes[0];
        let (n, untouched, appended) = (
            log.len(),
            vec!["foreign".to_owned()],
            vec!["foreign".to_owned(), "other".to_owned()],
        );
        for k in (0..n).map(Some).chain([None]) {
            let (mock, client) = setup().await;
            let stop = StopSignal::new();
            match k {
                Some(k) if k == refused => interleave(&mock, Some(stop.clone())),
                Some(k) => {
                    interleave(&mock, None);
                    // The first write is the interleaving fault's, not counted by this one.
                    fire_on(mock.faults(), if k < refused { k } else { k - 1 }, &stop);
                }
                None => {
                    interleave(&mock, None);
                    stop.stop();
                }
            }
            let started = std::time::Instant::now();
            let result = Stoppable::new(&client, stop)
                .add_txt_value(&zone, &name, &ours, None)
                .await;
            crate::common::stop::returned_within("stop_clients_b.rs", k, &client, None, started);
            // Before the call's own write, the state the call starts from: the other writer's
            // value is there once the first write has arrived.
            let before = if k.is_some_and(|k| k >= refused) {
                &appended
            } else {
                &untouched
            };
            let allowed = Allowed {
                before,
                after: &after,
                prefixes: &[],
                completes_from: n - 1,
            };
            judge(
                "yandex_cloud add after a refusal",
                k,
                &result,
                mock.log().len(),
                &txt(&mock),
                &allowed,
            );
            if k.is_some_and(|k| k >= refused && k < writes[1]) {
                // Stopped with the refused write in flight or before the second one: nothing of the
                // call applied.
                assert!(!result.unwrap_err().maybe_applied(), "{k:?}");
            }
            let repeat = client.add_txt_value(&zone, &name, &ours, None).await;
            assert!(
                matches!(
                    repeat,
                    Ok(AddOutcome::Appended | AddOutcome::AlreadyPresent)
                ),
                "{k:?}: {repeat:?}"
            );
            assert_eq!(txt(&mock), after, "{k:?}: the repeat");
        }
    }
}
