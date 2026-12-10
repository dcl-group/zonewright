//! A cooperative stop against the mocks of Azure DNS, Beget, Cloud.ru, DigitalOcean, DNSimple,
//! EdgeCenter, Gandi, Gcore and GoDaddy (design section 3.9): for each write operation (including
//! SOA updates and apex NS writes, where offered), the stop is fired while each request is in
//! flight and before the call. The result, the requests that followed and the zone are judged
//! (`common::stop::judge`): the result is the normal one or
//! `Error::Stopped`, no request follows the one in flight, `maybe_applied` false means the zone is
//! as before, and the zone holds a state the call without a stop passes through (for a
//! single-record type only the state before or after: the replacement is a settling section). A
//! foreign value is never lost, and a repeat without the stop converges.
//!
//! The states a call passes through are recorded by a hook that runs when each request arrives,
//! before the mock answers it: the zone before every request, and after the last one.
// Test code: a failed assumption is a failed test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

#[cfg(any(
    feature = "azure_dns",
    feature = "beget",
    feature = "cloud_ru",
    feature = "digitalocean",
    feature = "dnsimple",
    feature = "edgecenter",
    feature = "gandi",
    feature = "gcore",
    feature = "godaddy"
))]
// Each client uses a different part: Beget, for one, has no record-level operations.
#[allow(dead_code)]
mod harness {
    use std::ops::Deref;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use zonewright::{
        Error, ErrorKind, Expect, Provider, RecordData, RecordType, RrSet, RrsetTtl, SoaFields,
        StopSignal, Stoppable, Txt,
    };
    use zonewright_mock::{Fault, MockServer};

    use super::common::dn;
    use super::common::stop::{Allowed, completes_from, judge};

    pub const ZONE: &str = "example.org";
    pub const NAME: &str = "_acme-challenge.example.org";
    pub const REC: &str = "rec.example.org";
    #[cfg(any(feature = "digitalocean", feature = "dnsimple"))]
    pub const ALIAS: &str = "alias.example.org";

    /// The zone as lines of text, sorted: one per record value, without identifiers.
    pub type State = Vec<String>;

    /// Reads the state of a mock.
    pub type Reader = Arc<dyn Fn() -> State + Send + Sync>;

    /// Records the state a request found.
    type Recorder = Box<dyn Fn() + Send + Sync>;

    /// What every request the mock receives runs: it records the state the request found (once
    /// a recorder is set) and fires the stop when request number `fire_at + 1` arrives.
    #[derive(Clone)]
    pub struct Probe {
        seen: Arc<AtomicUsize>,
        fire_at: Option<usize>,
        stop: StopSignal,
        recorder: Arc<Mutex<Option<Recorder>>>,
    }

    impl Probe {
        fn new(fire_at: Option<usize>, stop: StopSignal) -> Probe {
            Probe {
                seen: Arc::new(AtomicUsize::new(0)),
                fire_at,
                stop,
                recorder: Arc::new(Mutex::new(None)),
            }
        }

        /// One request arrived. A fault a case pushes with its own hook calls this first.
        pub fn hit(&self) {
            if let Some(record) = &*self.recorder.lock().unwrap() {
                record();
            }
            let n = self.seen.fetch_add(1, Ordering::SeqCst);
            if Some(n) == self.fire_at {
                self.stop.stop();
            }
        }

        /// A probe that never fires: for a setup that only reads.
        pub fn idle() -> Probe {
            Probe::new(None, StopSignal::new())
        }

        fn fault(&self) -> Fault {
            let probe = self.clone();
            Fault::any().always().run(move || probe.hit())
        }
    }

    /// A mock seeded for a case, a client pointed at it and the reader of its state.
    pub struct Setup<M, C> {
        pub mock: M,
        pub client: C,
        pub state: Reader,
    }

    /// The operation of a case.
    pub enum Call {
        /// `add_txt_value` of the value at [`NAME`].
        Add(&'static str),
        /// `remove_txt_value` of the value at [`NAME`].
        Remove(&'static str),
        /// `set_rrset` of the set, without a precondition.
        Set(RrSet),
        /// `update_soa` of the fields.
        Soa(SoaFields),
        /// `set_rrset` of the second NS rrset at the zone apex under `Expect::Matches` of the
        /// first. A repeat that finds the second already written converges: the precondition
        /// no longer holds, and the set read is the one asked for.
        ApexNs(RrSet, RrSet),
    }

    impl Call {
        pub async fn run(&self, client: &impl Provider) -> Result<(), Error> {
            let (zone, name) = (dn(ZONE), dn(NAME));
            match self {
                Call::Add(value) => client
                    .add_txt_value(&zone, &name, &Txt::new(*value).unwrap(), None)
                    .await
                    .map(drop),
                Call::Remove(value) => client
                    .remove_txt_value(&zone, &name, &Txt::new(*value).unwrap())
                    .await
                    .map(drop),
                Call::Set(rrset) => client.set_rrset(&zone, rrset, Expect::Any).await.map(drop),
                Call::Soa(update) => client.update_soa(&zone, update).await.map(drop),
                Call::ApexNs(from, to) => {
                    match client.set_rrset(&zone, to, Expect::Matches(from)).await {
                        Err(e) if e.kind() == ErrorKind::PreconditionFailed => {
                            let read = client.get_rrset(&zone, &zone, RecordType::NS).await?;
                            if read.is_some_and(|read| read.same_records(to)) {
                                Ok(())
                            } else {
                                Err(e)
                            }
                        }
                        result => result.map(drop),
                    }
                }
            }
        }

        /// A replacement of a single-record type: one settling section, so a stop leaves the
        /// old record or the new one, nothing between.
        fn singleton(&self) -> bool {
            matches!(self, Call::Set(rrset) if rrset.rtype() == RecordType::CNAME)
        }
    }

    /// An rrset of canonical texts with the TTL `ttl`.
    pub fn rrset(name: &str, rtype: RecordType, ttl: u32, texts: &[&str]) -> RrSet {
        RrSet::new(
            dn(name),
            rtype,
            Some(RrsetTtl::from_secs(ttl).unwrap()),
            texts.iter().map(|t| RecordData::parse(rtype, t).unwrap()),
        )
        .unwrap()
    }

    /// The NS rrset at the apex of [`ZONE`] as `client` reads it, and the same set with one more
    /// name server: the precondition and the set of a [`Call::ApexNs`].
    pub async fn apex_ns(client: &impl Provider) -> Call {
        let zone = dn(ZONE);
        let from = client
            .get_rrset(&zone, &zone, RecordType::NS)
            .await
            .unwrap()
            .expect("the zone has an NS rrset at its apex");
        let to = RrSet::new(
            zone,
            RecordType::NS,
            from.ttl(),
            from.records().iter().cloned().chain([RecordData::parse(
                RecordType::NS,
                "ns-zw-stop.example.net.",
            )
            .unwrap()]),
        )
        .unwrap();
        Call::ApexNs(from, to)
    }

    /// The replacement of the two-member A set at [`REC`] by another two-member set.
    pub fn two_members() -> Call {
        Call::Set(rrset(REC, RecordType::A, 300, &["192.0.2.3", "192.0.2.4"]))
    }

    /// The replacement of the CNAME at [`ALIAS`].
    #[cfg(any(feature = "digitalocean", feature = "dnsimple"))]
    pub fn cname() -> Call {
        Call::Set(
            RrSet::new(
                dn(ALIAS),
                RecordType::CNAME,
                None,
                [RecordData::parse(RecordType::CNAME, "new.example.net.").unwrap()],
            )
            .unwrap(),
        )
    }

    fn keeps_foreign(state: &State) -> bool {
        state.iter().any(|line| line.contains("foreign"))
    }

    /// Runs `call` once without a stop, recording the states it passes through, then once per
    /// request with the stop fired while that request is in flight, and once stopped before it
    /// starts, each against a fresh mock from `prepare`. `prepare` seeds the mock (every case
    /// holds a foreign TXT value at [`NAME`]) and may push faults of its own, whose hooks call
    /// [`Probe::hit`] first; the probe's own fault takes every other request.
    pub async fn every_safe_point<M, C, F, Fut>(label: &str, call: &Call, prepare: F)
    where
        M: Deref<Target = MockServer>,
        C: Provider,
        F: Fn(Probe) -> Fut,
        Fut: Future<Output = Setup<M, C>>,
    {
        let probe = Probe::new(None, StopSignal::new());
        let setup = prepare(probe.clone()).await;
        let before = (setup.state)();
        let passed: Arc<Mutex<Vec<State>>> = Arc::default();
        {
            let (passed, state) = (passed.clone(), setup.state.clone());
            *probe.recorder.lock().unwrap() =
                Some(Box::new(move || passed.lock().unwrap().push(state())));
        }
        setup.mock.faults().push(probe.fault());
        call.run(&setup.client)
            .await
            .unwrap_or_else(|e| panic!("{label}, without a stop: {e:?}"));
        let after = (setup.state)();
        let n = setup.mock.log().len();
        assert_ne!(before, after, "{label}: the call changes nothing");
        assert!(keeps_foreign(&before) && keeps_foreign(&after), "{label}");
        let prefixes = if call.singleton() {
            Vec::new()
        } else {
            passed.lock().unwrap().clone()
        };
        let allowed = Allowed {
            before: &before,
            after: &after,
            prefixes: &prefixes,
            completes_from: completes_from(&setup.mock.log().entries()),
        };
        let mut stopped = 0;
        for k in (0..n).map(Some).chain([None]) {
            let stop = StopSignal::new();
            let probe = Probe::new(k, stop.clone());
            let setup = prepare(probe.clone()).await;
            setup.mock.faults().push(probe.fault());
            if k.is_none() {
                stop.stop();
            }
            let started = std::time::Instant::now();
            let result = call.run(&Stoppable::new(&setup.client, stop)).await;
            crate::common::stop::returned_within(
                "stop_clients_a.rs",
                k,
                &setup.client,
                None,
                started,
            );
            let held = (setup.state)();
            if judge(label, k, &result, setup.mock.log().len(), &held, &allowed) {
                stopped += 1;
            }
            assert!(keeps_foreign(&held), "{label}, stopped at {k:?}: {held:?}");
            setup.mock.faults().clear();
            call.run(&setup.client)
                .await
                .unwrap_or_else(|e| panic!("{label}, stopped at {k:?}, the repeat: {e:?}"));
            assert_eq!(
                (setup.state)(),
                after,
                "{label}, stopped at {k:?}: the repeat"
            );
        }
        // At least the stop before the call and the stop in the first request.
        assert!(stopped >= 2, "{label}: {stopped}");
    }

    /// `items` as sorted lines.
    pub fn lines(items: impl IntoIterator<Item = String>) -> State {
        let mut lines: State = items.into_iter().collect();
        lines.sort();
        lines
    }
}

#[cfg(feature = "azure_dns")]
mod azure_dns {
    use std::sync::Arc;

    use secrecy::SecretString;
    use serde_json::json;
    use zonewright::providers::azure_dns::{AzureDns, AzureDnsConfig, AzureDnsCredentials};
    use zonewright_mock::azure_dns::{AzureDnsMock, Seed};

    use zonewright::SoaFields;

    use super::common::capped_context;
    use super::harness::{
        Call, NAME, Probe, REC, Setup, apex_ns, every_safe_point, lines, two_members,
    };

    async fn prepare(_: Probe, txt: serde_json::Value) -> Setup<AzureDnsMock, AzureDns> {
        let seed = Seed::standard();
        let mock = AzureDnsMock::start(Seed::standard()).await;
        let mut config = AzureDnsConfig::new(
            seed.tenant_id.clone(),
            seed.client_id.clone(),
            seed.subscription_id.clone(),
            seed.resource_group.clone(),
        );
        config.login_url = mock.login_url();
        config.management_url = mock.management_url();
        let client = AzureDns::new(
            config,
            AzureDnsCredentials::new(SecretString::from("test-only-secret")),
            &capped_context(1),
        )
        .unwrap();
        let control = mock.control().clone();
        control.insert_rrset(NAME, "TXT", 600, txt);
        control.insert_rrset(
            REC,
            "A",
            300,
            json!([{"ipv4Address": "192.0.2.1"}, {"ipv4Address": "192.0.2.2"}]),
        );
        let state = Arc::new(move || {
            lines(control.rrsets().into_iter().flat_map(|set| {
                set.records()
                    .into_iter()
                    .map(move |record| {
                        format!("{} {} {:?} {record}", set.fqdn(), set.rtype, set.ttl())
                    })
                    .collect::<Vec<_>>()
            }))
        });
        Setup {
            mock,
            client,
            state,
        }
    }

    #[tokio::test]
    async fn azure_dns_stops_at_every_safe_point() {
        let foreign = || json!([{"value": ["foreign"]}]);
        let both = || json!([{"value": ["foreign"]}, {"value": ["ours"]}]);
        every_safe_point("azure_dns add", &Call::Add("ours"), |p| {
            prepare(p, foreign())
        })
        .await;
        every_safe_point("azure_dns remove", &Call::Remove("ours"), |p| {
            prepare(p, both())
        })
        .await;
        every_safe_point("azure_dns set", &two_members(), |p| prepare(p, foreign())).await;
        let soa = Call::Soa(SoaFields {
            refresh: Some(7300),
            ..SoaFields::default()
        });
        every_safe_point("azure_dns update_soa", &soa, |p| prepare(p, foreign())).await;
        let apex = apex_ns(&prepare(Probe::idle(), foreign()).await.client).await;
        every_safe_point("azure_dns apex NS", &apex, |p| prepare(p, foreign())).await;
    }
}

#[cfg(feature = "beget")]
mod beget {
    use std::sync::Arc;

    use secrecy::SecretString;
    use zonewright::providers::beget::{Beget, BegetConfig, BegetCredentials};
    use zonewright_mock::beget::{BegetMock, Seed};

    use super::common::capped_context;
    use super::harness::{Call, NAME, Probe, Setup, every_safe_point, lines};

    async fn prepare(_: Probe, values: &[&str]) -> Setup<BegetMock, Beget> {
        let mock = BegetMock::start(Seed::standard()).await;
        let mut config = BegetConfig::new("test-only-login".to_owned());
        config.base_url = mock.base_url();
        config.min_request_interval_ms = 0;
        let client = Beget::new(
            config,
            BegetCredentials::new(SecretString::from("test-only-password")),
            &capped_context(1),
        )
        .unwrap();
        let control = mock.control().clone();
        for value in values {
            control.insert_txt(NAME, value, 600);
        }
        let state = Arc::new(move || {
            lines(control.records(NAME).into_iter().map(|record| {
                format!(
                    "{} {} {} {:?}",
                    record.rtype, record.value, record.priority, record.ttl
                )
            }))
        });
        Setup {
            mock,
            client,
            state,
        }
    }

    #[tokio::test]
    async fn beget_stops_at_every_safe_point() {
        every_safe_point("beget add", &Call::Add("ours"), |p| {
            prepare(p, &["foreign"])
        })
        .await;
        every_safe_point("beget remove", &Call::Remove("ours"), |p| {
            prepare(p, &["foreign", "ours"])
        })
        .await;
    }
}

#[cfg(feature = "cloud_ru")]
mod cloud_ru {
    use std::sync::Arc;

    use secrecy::SecretString;
    use zonewright::providers::cloud_ru::{CloudRu, CloudRuConfig, CloudRuCredentials};
    use zonewright_mock::cloud_ru::{CloudRuMock, Seed};

    use super::common::capped_context;
    use super::harness::{
        Call, NAME, Probe, REC, Setup, ZONE, every_safe_point, lines, two_members,
    };

    /// Every write is answered with an operation that is done at the second look: a stop in
    /// each look and in each wait between two.
    async fn prepare(_: Probe, values: &[&str]) -> Setup<CloudRuMock, CloudRu> {
        let seed = Seed::standard();
        let mock = CloudRuMock::start(Seed::standard()).await;
        let mut config = CloudRuConfig::new(seed.project_id.clone(), seed.key_id.clone());
        config.dns_url = mock.dns_url();
        config.iam_url = mock.iam_url();
        config.operation_poll_ms = 250;
        let client = CloudRu::new(
            config,
            CloudRuCredentials::new(SecretString::from(seed.secret.clone())),
            &capped_context(1),
        )
        .unwrap();
        let control = mock.control().clone();
        control.set_operation_polls(2);
        control.insert_record(ZONE, NAME, "txt", 600, values);
        control.insert_record(ZONE, REC, "a", 300, &["192.0.2.1", "192.0.2.2"]);
        let state = Arc::new(move || {
            lines(control.records().into_iter().flat_map(|record| {
                record
                    .values
                    .iter()
                    .map(|value| {
                        format!("{} {} {} {value}", record.owner, record.rtype, record.ttl)
                    })
                    .collect::<Vec<_>>()
            }))
        });
        Setup {
            mock,
            client,
            state,
        }
    }

    #[tokio::test]
    async fn cloud_ru_stops_at_every_safe_point_polls_included() {
        every_safe_point("cloud_ru add", &Call::Add("ours"), |p| {
            prepare(p, &["foreign"])
        })
        .await;
        every_safe_point("cloud_ru remove", &Call::Remove("ours"), |p| {
            prepare(p, &["foreign", "ours"])
        })
        .await;
        every_safe_point("cloud_ru set", &two_members(), |p| prepare(p, &["foreign"])).await;
    }
}

#[cfg(feature = "digitalocean")]
mod digitalocean {
    use std::sync::Arc;

    use secrecy::SecretString;
    use zonewright::providers::digitalocean::{
        DigitalOcean, DigitalOceanConfig, DigitalOceanCredentials,
    };
    use zonewright_mock::digitalocean::{DigitalOceanMock, Seed};

    use zonewright::{RrsetTtl, SoaFields};

    use super::common::capped_context;
    use super::harness::{
        ALIAS, Call, NAME, Probe, REC, Setup, ZONE, apex_ns, cname, every_safe_point, lines,
        two_members,
    };

    async fn prepare(_: Probe, values: &[&str]) -> Setup<DigitalOceanMock, DigitalOcean> {
        let mock = DigitalOceanMock::start(Seed::standard()).await;
        let mut config = DigitalOceanConfig::default();
        config.base_url = mock.base_url();
        let client = DigitalOcean::new(
            config,
            DigitalOceanCredentials::new(SecretString::from("test-only-token")),
            &capped_context(1),
        )
        .unwrap();
        let control = mock.control().clone();
        // The SOA and the NS records at the apex, as system records.
        control.insert_zone_defaults(ZONE);
        for value in values {
            control.insert_record(ZONE, NAME, "TXT", value, 600);
        }
        control.insert_record(ZONE, REC, "A", "192.0.2.1", 300);
        control.insert_record(ZONE, REC, "A", "192.0.2.2", 300);
        control.insert_record(ZONE, ALIAS, "CNAME", "old.example.net", 300);
        let state = Arc::new(move || {
            lines(control.records().into_iter().map(|record| {
                format!(
                    "{} {} {} {} {}",
                    record.domain, record.name, record.rtype, record.ttl, record.data
                )
            }))
        });
        Setup {
            mock,
            client,
            state,
        }
    }

    #[tokio::test]
    async fn digitalocean_stops_at_every_safe_point() {
        every_safe_point("digitalocean add", &Call::Add("ours"), |p| {
            prepare(p, &["foreign"])
        })
        .await;
        // A value two records hold: a stop between the two deletes.
        every_safe_point("digitalocean remove", &Call::Remove("ours"), |p| {
            prepare(p, &["foreign", "ours", "ours"])
        })
        .await;
        every_safe_point("digitalocean set", &two_members(), |p| {
            prepare(p, &["foreign"])
        })
        .await;
        every_safe_point("digitalocean cname", &cname(), |p| prepare(p, &["foreign"])).await;
        // MINIMUM and the TTL of the SOA: the SOA record's read, the domain's read, the
        // `PATCH` and the two reads after it.
        let soa = Call::Soa(SoaFields {
            minimum: Some(3600),
            ttl: Some(RrsetTtl::from_secs(3600).unwrap()),
            ..SoaFields::default()
        });
        every_safe_point("digitalocean update_soa", &soa, |p| {
            prepare(p, &["foreign"])
        })
        .await;
        // The apex NS rrset widened by one record: the read and the create.
        let setup = prepare(Probe::idle(), &["foreign"]).await;
        let apex = apex_ns(&setup.client).await;
        every_safe_point("digitalocean apex NS", &apex, |p| prepare(p, &["foreign"])).await;
    }
}

#[cfg(feature = "dnsimple")]
mod dnsimple {
    use std::sync::Arc;

    use secrecy::SecretString;
    use zonewright::providers::dnsimple::{Dnsimple, DnsimpleConfig, DnsimpleCredentials};
    use zonewright_mock::dnsimple::{DnsimpleMock, Seed};

    use super::common::capped_context;
    use super::harness::{
        ALIAS, Call, NAME, Probe, REC, Setup, ZONE, apex_ns, cname, every_safe_point, lines,
        two_members,
    };

    async fn prepare(_: Probe, values: &[&str]) -> Setup<DnsimpleMock, Dnsimple> {
        let mock = DnsimpleMock::start(Seed::standard()).await;
        let mut config = DnsimpleConfig::default();
        config.base_url = mock.base_url();
        let client = Dnsimple::new(
            config,
            DnsimpleCredentials::new(SecretString::from("test-only-token")),
            &capped_context(1),
        )
        .unwrap();
        let control = mock.control().clone();
        // The SOA and the NS records at the apex, as system records.
        control.insert_zone_defaults(ZONE);
        for value in values {
            control.insert_record(ZONE, NAME, "TXT", value, 600);
        }
        control.insert_record(ZONE, REC, "A", "192.0.2.1", 300);
        control.insert_record(ZONE, REC, "A", "192.0.2.2", 300);
        control.insert_record(ZONE, ALIAS, "CNAME", "old.example.net", 300);
        let state = Arc::new(move || {
            lines(control.records().into_iter().map(|record| {
                format!(
                    "{} {} {} {} {}",
                    record.zone, record.name, record.rtype, record.ttl, record.content
                )
            }))
        });
        Setup {
            mock,
            client,
            state,
        }
    }

    #[tokio::test]
    async fn dnsimple_stops_at_every_safe_point() {
        every_safe_point("dnsimple add", &Call::Add("ours"), |p| {
            prepare(p, &["foreign"])
        })
        .await;
        // A value two records hold: a stop between the two deletes.
        every_safe_point("dnsimple remove", &Call::Remove("ours"), |p| {
            prepare(p, &["foreign", "ours", "ours"])
        })
        .await;
        every_safe_point("dnsimple set", &two_members(), |p| prepare(p, &["foreign"])).await;
        every_safe_point("dnsimple cname", &cname(), |p| prepare(p, &["foreign"])).await;
        let apex = apex_ns(&prepare(Probe::idle(), &["foreign"]).await.client).await;
        every_safe_point("dnsimple apex NS", &apex, |p| prepare(p, &["foreign"])).await;
    }
}

#[cfg(feature = "gandi")]
mod gandi {
    use std::sync::Arc;

    use secrecy::SecretString;
    use zonewright::providers::gandi::{Gandi, GandiConfig, GandiCredentials};
    use zonewright_mock::gandi::{GandiMock, Seed};

    use super::common::capped_context;
    use super::harness::{Call, Probe, Setup, ZONE, apex_ns, every_safe_point, lines, two_members};

    async fn prepare(_: Probe, values: &[&str]) -> Setup<GandiMock, Gandi> {
        let mock = GandiMock::start(Seed::standard()).await;
        let mut config = GandiConfig::default();
        config.base_url = mock.base_url();
        let client = Gandi::new(
            config,
            GandiCredentials::new(SecretString::from("test-only-token")),
            &capped_context(1),
        )
        .unwrap();
        let control = mock.control().clone();
        control.insert_rrset(ZONE, "_acme-challenge", "TXT", Some(600), values);
        control.insert_rrset(ZONE, "rec", "A", Some(300), &["192.0.2.1", "192.0.2.2"]);
        control.insert_rrset(
            ZONE,
            "@",
            "NS",
            Some(10_800),
            &["ns1.example.net.", "ns2.example.net."],
        );
        let state = Arc::new(move || {
            lines(control.rrsets().into_iter().flat_map(|rrset| {
                rrset
                    .values
                    .iter()
                    .map(|value| {
                        format!(
                            "{} {} {} {:?} {value}",
                            rrset.zone, rrset.name, rrset.rtype, rrset.ttl
                        )
                    })
                    .collect::<Vec<_>>()
            }))
        });
        Setup {
            mock,
            client,
            state,
        }
    }

    #[tokio::test]
    async fn gandi_stops_at_every_safe_point() {
        every_safe_point("gandi add", &Call::Add("ours"), |p| {
            prepare(p, &["\"foreign\""])
        })
        .await;
        every_safe_point("gandi remove", &Call::Remove("ours"), |p| {
            prepare(p, &["\"foreign\"", "\"ours\""])
        })
        .await;
        every_safe_point("gandi set", &two_members(), |p| {
            prepare(p, &["\"foreign\""])
        })
        .await;
        let apex = apex_ns(&prepare(Probe::idle(), &["\"foreign\""]).await.client).await;
        every_safe_point("gandi apex NS", &apex, |p| prepare(p, &["\"foreign\""])).await;
    }
}

/// Gcore and EdgeCenter share their client code and their mock: one module each, from one
/// template. Besides add, remove and a replacement, an add whose write is answered `500` after
/// the mock applied it: the client settles it by a read, and a stop in that read ends the call.
macro_rules! gcore_family {
    (#[$gate:meta] $module:ident, $label:literal, $test:ident, $client:ident, $config:ident,
     $credentials:ident, $mock_module:ident, $mock:ident, $spacing:expr) => {
        #[$gate]
        mod $module {
            use std::sync::Arc;

            use secrecy::SecretString;
            use serde_json::{Value, json};
            use zonewright::providers::$module::{$client, $config, $credentials};
            use zonewright_mock::Fault;
            use zonewright_mock::$mock_module::{Record, Seed, $mock};

            use zonewright::{Provider, SoaFields};

            use super::common::capped_context;
            use super::harness::{
                Call, NAME, Probe, REC, Setup, ZONE, apex_ns, every_safe_point, lines, two_members,
            };

            /// The replacement of the TXT rrset.
            const TXT_RRSET: &str = "/dns/v2/zones/*/*/TXT";

            async fn prepare(probe: Probe, values: &[&str], lost: bool) -> Setup<$mock, $client> {
                let mock = $mock::start(Seed::standard()).await;
                let mut config = $config::default();
                config.base_url = mock.base_url();
                $spacing(&mut config);
                let client = $client::new(
                    config,
                    $credentials::new(SecretString::from("test-only-token")),
                    &capped_context(1),
                )
                .unwrap();
                let control = mock.control().clone();
                let contents: Vec<Value> = values.iter().map(|v| json!([v])).collect();
                control.insert_rrset(ZONE, NAME, "TXT", 600, &contents);
                control.insert_rrset(
                    ZONE,
                    REC,
                    "A",
                    300,
                    &[json!(["192.0.2.1"]), json!(["192.0.2.2"])],
                );
                if lost {
                    let hook = control.clone();
                    mock.faults()
                        .push(Fault::on("PUT", TXT_RRSET).status(500).run(move || {
                            probe.hit();
                            hook.edit_rrset(NAME, "TXT", |rrset| {
                                rrset.records.push(Record {
                                    id: 999,
                                    content: vec![json!("ours")],
                                    enabled: true,
                                    meta: None,
                                });
                            });
                        }));
                }
                // The NS rrset at the apex, where the client writes it (Gcore: a new zone holds
                // it, observed on 2026-12-09).
                if client.capabilities().apex_ns.is_writable() {
                    control.insert_rrset(
                        ZONE,
                        ZONE,
                        "NS",
                        3600,
                        &[json!(["ns1.example.net"]), json!(["ns2.example.net"])],
                    );
                }
                let state = Arc::new(move || {
                    // The zone's SOA settings but the serial (Gcore sets it to the Unix time
                    // of a write, observed on 2026-12-09), and every record.
                    let soa = control.soa(ZONE).map(|mut soa| {
                        soa.serial = 0;
                        soa
                    });
                    let soa = format!("SOA {soa:?}");
                    lines(
                        control
                            .rrsets()
                            .into_iter()
                            .flat_map(|rrset| {
                                rrset
                                    .records
                                    .iter()
                                    .map(|record| {
                                        format!(
                                            "{} {} {} {:?} {}",
                                            rrset.name,
                                            rrset.rtype,
                                            rrset.ttl,
                                            record.content,
                                            record.enabled
                                        )
                                    })
                                    .collect::<Vec<_>>()
                            })
                            .chain([soa]),
                    )
                });
                Setup {
                    mock,
                    client,
                    state,
                }
            }

            #[tokio::test]
            async fn $test() {
                every_safe_point(concat!($label, " add"), &Call::Add("ours"), |p| {
                    prepare(p, &["foreign"], false)
                })
                .await;
                every_safe_point(concat!($label, " remove"), &Call::Remove("ours"), |p| {
                    prepare(p, &["foreign", "ours"], false)
                })
                .await;
                every_safe_point(concat!($label, " set"), &two_members(), |p| {
                    prepare(p, &["foreign"], false)
                })
                .await;
                every_safe_point(
                    concat!($label, " add of unknown outcome"),
                    &Call::Add("ours"),
                    |p| prepare(p, &["foreign"], true),
                )
                .await;
                // The SOA, where the client offers it: the zone read, its `PUT` and the read
                // after it.
                let offered = prepare(Probe::idle(), &["foreign"], false)
                    .await
                    .client
                    .capabilities()
                    .update_soa;
                if offered {
                    let soa = Call::Soa(SoaFields {
                        refresh: Some(7300),
                        ..SoaFields::default()
                    });
                    every_safe_point(concat!($label, " update_soa"), &soa, |p| {
                        prepare(p, &["foreign"], false)
                    })
                    .await;
                }
                // The apex NS rrset, where the client writes it: its read and its `PUT`.
                let setup = prepare(Probe::idle(), &["foreign"], false).await;
                if setup.client.capabilities().apex_ns.is_writable() {
                    let apex = apex_ns(&setup.client).await;
                    every_safe_point(concat!($label, " apex NS"), &apex, |p| {
                        prepare(p, &["foreign"], false)
                    })
                    .await;
                }
            }
        }
    };
}

gcore_family!(
    #[cfg(feature = "edgecenter")]
    edgecenter,
    "edgecenter",
    edgecenter_stops_at_every_safe_point,
    EdgeCenter,
    EdgeCenterConfig,
    EdgeCenterCredentials,
    edgecenter,
    EdgeCenterMock,
    |config: &mut EdgeCenterConfig| config.min_request_interval_ms = 0
);

gcore_family!(
    #[cfg(feature = "gcore")]
    gcore,
    "gcore",
    gcore_stops_at_every_safe_point,
    Gcore,
    GcoreConfig,
    GcoreCredentials,
    gcore,
    GcoreMock,
    |_: &mut GcoreConfig| {}
);

#[cfg(feature = "godaddy")]
mod godaddy {
    use std::sync::Arc;

    use secrecy::SecretString;
    use zonewright::RecordType;
    use zonewright::providers::godaddy::{GoDaddy, GoDaddyConfig, GoDaddyCredentials};
    use zonewright_mock::godaddy::{GoDaddyMock, Seed};

    use super::common::capped_context;
    use super::harness::{Call, Probe, REC, Setup, ZONE, every_safe_point, lines, rrset};

    async fn prepare(_: Probe, values: &[&str]) -> Setup<GoDaddyMock, GoDaddy> {
        let mock = GoDaddyMock::start(Seed::standard()).await;
        let mut config = GoDaddyConfig::default();
        config.base_url = mock.base_url();
        let client = GoDaddy::new(
            config,
            GoDaddyCredentials::new(SecretString::from("test-only-token")),
            &capped_context(1),
        )
        .unwrap();
        let control = mock.control().clone();
        control.set_page_cap(1);
        for value in values {
            control.insert_record(ZONE, "_acme-challenge", "TXT", value, 600);
        }
        control.insert_record(ZONE, "rec", "A", "192.0.2.1", 600);
        control.insert_record(ZONE, "rec", "A", "192.0.2.2", 600);
        control.insert_record(ZONE, "alias", "CNAME", "old.example.net.", 600);
        let state = Arc::new(move || {
            lines(control.records().into_iter().map(|record| {
                format!(
                    "{} {} {} {} {}",
                    record.zone, record.name, record.rtype, record.ttl, record.data
                )
            }))
        });
        Setup {
            mock,
            client,
            state,
        }
    }

    #[tokio::test]
    async fn godaddy_stops_at_every_safe_point() {
        every_safe_point("godaddy add", &Call::Add("ours"), |p| {
            prepare(p, &["foreign"])
        })
        .await;
        every_safe_point("godaddy remove", &Call::Remove("ours"), |p| {
            prepare(p, &["foreign", "ours", "ours"])
        })
        .await;
        let set = Call::Set(rrset(REC, RecordType::A, 900, &["192.0.2.3", "192.0.2.4"]));
        every_safe_point("godaddy set", &set, |p| prepare(p, &["foreign"])).await;
        let alias = Call::Set(rrset(
            "alias.example.org",
            RecordType::CNAME,
            900,
            &["new.example.net."],
        ));
        every_safe_point("godaddy cname", &alias, |p| prepare(p, &["foreign"])).await;
    }
}
