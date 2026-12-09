//! A cooperative stop against the mocks of three client shapes (design section 3.9): a per-record
//! client (Cloudflare), a whole-set client (deSEC) and an asynchronous client with a conditional
//! write and polling (Route 53). For each operation the stop is fired while each request is in
//! flight, and the result, the requests that followed and the zone are judged
//! (`common::stop::judge`); a repeat without the stop converges. nic.ru has its own file
//! (`nicru_stop.rs`).
// Test code: a failed assumption is a failed test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

#[cfg(feature = "cloudflare")]
mod cloudflare {
    use std::time::{Duration, Instant};

    use secrecy::SecretString;
    use zonewright::providers::cloudflare::{Cloudflare, CloudflareConfig, CloudflareCredentials};
    use zonewright::{
        AddOutcome, ErrorKind, Provider, RemoveOutcome, StopCause, StopSignal, Stoppable, Txt,
    };
    use zonewright_mock::Fault;
    use zonewright_mock::cloudflare::{CloudflareMock, Seed};

    use super::common::stop::{Allowed, completes_from, fire_on, judge, with_rising_deadline};
    use super::common::{capped_context, dn};

    const NAME: &str = "_acme-challenge.example.org";

    async fn setup() -> (CloudflareMock, Cloudflare) {
        let mock = CloudflareMock::start(Seed::standard()).await;
        let mut config = CloudflareConfig::default();
        config.base_url = mock.base_url();
        let credentials = CloudflareCredentials::new(SecretString::from("cf-test-token"));
        let client = Cloudflare::new(config, credentials, &capped_context(1)).unwrap();
        mock.control()
            .insert_record("example.org", NAME, "TXT", "\"foreign\"", 600);
        (mock, client)
    }

    fn values(mock: &CloudflareMock) -> Vec<String> {
        let mut values = mock.control().txt_values(NAME);
        values.sort();
        values
    }

    #[tokio::test]
    async fn cloudflare_add_and_remove_stop_at_every_safe_point() {
        let (zone, name, ours) = (dn("example.org"), dn(NAME), Txt::new("ours").unwrap());
        // Add: a zone lookup, a read, a create.
        let (mock, client) = setup().await;
        let before = values(&mock);
        client
            .add_txt_value(&zone, &name, &ours, None)
            .await
            .unwrap();
        let (after, n) = (values(&mock), mock.log().len());
        let allowed = Allowed {
            before: &before,
            after: &after,
            prefixes: &[],
            completes_from: completes_from(&mock.log().entries()),
        };
        for k in (0..n).map(Some).chain([None]) {
            let (mock, client) = setup().await;
            let stop = StopSignal::new();
            match k {
                Some(k) => fire_on(mock.faults(), k, &stop),
                None => stop.stop(),
            }
            let started = std::time::Instant::now();
            let result = Stoppable::new(&client, stop)
                .add_txt_value(&zone, &name, &ours, None)
                .await;
            crate::common::stop::returned_within("stop.rs", k, &client, None, started);
            judge(
                "cloudflare add",
                k,
                &result,
                mock.log().len(),
                &values(&mock),
                &allowed,
            );
            let repeat = client.add_txt_value(&zone, &name, &ours, None).await;
            assert!(
                matches!(
                    repeat,
                    Ok(AddOutcome::Appended | AddOutcome::AlreadyPresent)
                ),
                "{repeat:?}"
            );
            assert_eq!(values(&mock), after);
        }

        // Remove a value two records hold: a lookup, a read, two deletes.
        let prepare = || async {
            let (mock, client) = setup().await;
            mock.control()
                .insert_record("example.org", NAME, "TXT", "\"ours\"", 600);
            mock.control()
                .insert_record("example.org", NAME, "TXT", "\"ours\"", 600);
            (mock, client)
        };
        let (mock, client) = prepare().await;
        let before = values(&mock);
        client.remove_txt_value(&zone, &name, &ours).await.unwrap();
        let (after, n) = (values(&mock), mock.log().len());
        let prefix = [vec!["foreign".to_owned(), "ours".to_owned()]];
        let allowed = Allowed {
            before: &before,
            after: &after,
            prefixes: &prefix,
            completes_from: completes_from(&mock.log().entries()),
        };
        for k in (0..n).map(Some).chain([None]) {
            let (mock, client) = prepare().await;
            let stop = StopSignal::new();
            match k {
                Some(k) => fire_on(mock.faults(), k, &stop),
                None => stop.stop(),
            }
            let started = std::time::Instant::now();
            let result = Stoppable::new(&client, stop)
                .remove_txt_value(&zone, &name, &ours)
                .await;
            crate::common::stop::returned_within("stop.rs", k, &client, None, started);
            let stopped = judge(
                "cloudflare remove",
                k,
                &result,
                mock.log().len(),
                &values(&mock),
                &allowed,
            );
            // A delete answered before the stop was observed was applied, and says so.
            if stopped && values(&mock) != before {
                assert!(result.unwrap_err().maybe_applied());
            }
            let repeat = client.remove_txt_value(&zone, &name, &ours).await;
            assert!(
                matches!(
                    repeat,
                    Ok(RemoveOutcome::Removed | RemoveOutcome::NotPresent)
                ),
                "{repeat:?}"
            );
            assert_eq!(values(&mock), after);
        }
    }

    /// A deadline ends a read that takes too long, at the deadline, with the cause `Deadline`.
    /// The mock holds the first request for an hour, so the deadline cannot come after its
    /// answer; a deadline that came before the request was sent is retried longer
    /// (`with_rising_deadline`).
    #[tokio::test]
    async fn cloudflare_a_deadline_ends_a_slow_read() {
        // A stop that fires while the read is at the provider (the mock fires it before it
        // answers) abandons the read: nothing waits for the answer.
        let (mock, client) = setup().await;
        let stop = StopSignal::new();
        let fire = stop.clone();
        mock.faults().push(Fault::any().run(move || fire.stop()));
        let e = Stoppable::new(&client, stop)
            .add_txt_value(
                &dn("example.org"),
                &dn(NAME),
                &Txt::new("ours").unwrap(),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Stopped);
        assert_eq!(e.stop_cause(), Some(StopCause::Signal));
        assert!(e.detail().unwrap().as_str().contains("only reads"), "{e}");
        assert!(!e.maybe_applied());
        assert_eq!(mock.log().len(), 1);

        // A deadline ends a read the provider holds back for an hour.
        let deadlines = [300, 1000, 5000, 20_000].map(Duration::from_millis);
        with_rising_deadline("cloudflare slow read", &deadlines, |deadline| async move {
            let (mock, client) = setup().await;
            mock.faults()
                .push(Fault::any().delay(Duration::from_secs(3600)));
            let started = Instant::now();
            let e = Stoppable::new(&client, StopSignal::after(deadline))
                .add_txt_value(
                    &dn("example.org"),
                    &dn(NAME),
                    &Txt::new("ours").unwrap(),
                    None,
                )
                .await
                .unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Stopped);
            assert_eq!(e.stop_cause(), Some(StopCause::Deadline));
            assert!(!e.maybe_applied());
            assert!(started.elapsed() < Duration::from_secs(60));
            // The read in flight, or nothing sent yet.
            let sent = mock.log().len();
            assert!(sent <= 1, "{:?}", mock.log().entries());
            sent == 1 && e.detail().unwrap().as_str().contains("only reads")
        })
        .await;
    }
}

#[cfg(feature = "desec")]
mod desec {
    use secrecy::SecretString;
    use zonewright::providers::desec::{Desec, DesecConfig, DesecCredentials};
    use zonewright::{AddOutcome, Provider, RemoveOutcome, StopSignal, Stoppable, Txt};
    use zonewright_mock::desec::{DesecMock, Seed};

    use super::common::stop::{Allowed, completes_from, fire_on, judge};
    use super::common::{capped_context, dn};

    const NAME: &str = "_acme-challenge.example.org";

    async fn setup() -> (DesecMock, Desec) {
        let mock = DesecMock::start(Seed::standard()).await;
        let mut config = DesecConfig::default();
        config.base_url = mock.base_url();
        let credentials = DesecCredentials::new(SecretString::from("test-only-token"));
        let client = Desec::new(config, credentials, &capped_context(1)).unwrap();
        mock.control()
            .insert_rrset("example.org", NAME, "TXT", 3600, &["\"foreign\""]);
        (mock, client)
    }

    fn values(mock: &DesecMock) -> Vec<String> {
        let mut values = mock.control().records(NAME, "TXT");
        values.sort();
        values
    }

    #[tokio::test]
    async fn desec_add_and_remove_stop_at_every_safe_point() {
        let (zone, name, ours) = (dn("example.org"), dn(NAME), Txt::new("ours").unwrap());
        for remove in [false, true] {
            let prepare = || async {
                let (mock, client) = setup().await;
                if remove {
                    mock.control().insert_rrset(
                        "example.org",
                        NAME,
                        "TXT",
                        3600,
                        &["\"foreign\"", "\"ours\""],
                    );
                }
                (mock, client)
            };
            let label = if remove { "desec remove" } else { "desec add" };
            let (mock, client) = prepare().await;
            let before = values(&mock);
            if remove {
                client.remove_txt_value(&zone, &name, &ours).await.unwrap();
            } else {
                client
                    .add_txt_value(&zone, &name, &ours, None)
                    .await
                    .unwrap();
            }
            let (after, n) = (values(&mock), mock.log().len());
            let allowed = Allowed {
                before: &before,
                after: &after,
                prefixes: &[],
                completes_from: completes_from(&mock.log().entries()),
            };
            for k in (0..n).map(Some).chain([None]) {
                let (mock, client) = prepare().await;
                let stop = StopSignal::new();
                match k {
                    Some(k) => fire_on(mock.faults(), k, &stop),
                    None => stop.stop(),
                }
                let view = Stoppable::new(&client, stop);
                let started = std::time::Instant::now();
                if remove {
                    let result = view.remove_txt_value(&zone, &name, &ours).await;
                    crate::common::stop::returned_within(label, k, &client, None, started);
                    judge(
                        label,
                        k,
                        &result,
                        mock.log().len(),
                        &values(&mock),
                        &allowed,
                    );
                    let repeat = client.remove_txt_value(&zone, &name, &ours).await;
                    assert!(matches!(
                        repeat,
                        Ok(RemoveOutcome::Removed | RemoveOutcome::NotPresent)
                    ));
                } else {
                    let result = view.add_txt_value(&zone, &name, &ours, None).await;
                    crate::common::stop::returned_within(label, k, &client, None, started);
                    judge(
                        label,
                        k,
                        &result,
                        mock.log().len(),
                        &values(&mock),
                        &allowed,
                    );
                    let repeat = client.add_txt_value(&zone, &name, &ours, None).await;
                    assert!(matches!(
                        repeat,
                        Ok(AddOutcome::Appended | AddOutcome::AlreadyPresent)
                    ));
                }
                assert_eq!(values(&mock), after, "{label}: the repeat");
            }
        }
    }
}

#[cfg(feature = "route53")]
mod route53 {
    use secrecy::SecretString;
    use zonewright::providers::route53::{Route53, Route53Config, Route53Credentials};
    use zonewright::{
        AddOutcome, Error, ErrorKind, Expect, Provider, RecordData, RecordType, RrSet, SoaFields,
        StopCause, StopSignal, Stoppable, Txt,
    };
    use zonewright_mock::route53::{Route53Mock, Seed};

    use super::common::echo::LogCapture;

    use super::common::stop::{Allowed, completes_from, fire_on, judge};
    use super::common::{capped_context, dn};

    const NAME: &str = "_acme-challenge.example.org";

    async fn setup() -> (Route53Mock, Route53) {
        let seed = Seed::standard();
        let secret = seed.secret_access_key.clone();
        let access_key = seed.access_key_id.clone();
        let mock = Route53Mock::start(seed).await;
        let mut config = Route53Config::new(access_key);
        config.base_url = mock.base_url();
        config.change_poll_ms = 250;
        let client = Route53::new(
            config,
            Route53Credentials::new(SecretString::from(secret)),
            &capped_context(1),
        )
        .unwrap();
        // Every change is answered `PENDING` twice: two looks and two waits before `INSYNC`.
        mock.control().set_pending_polls(2);
        (mock, client)
    }

    /// A stop that fires while the client waits between two looks at the accepted change ends
    /// the wait at once: `Stopped` in the wait, with `maybe_applied` true, before the next look
    /// (the review of 2026-12-08: the request-by-request matrix below never fires during a
    /// wait). The stop fires after the first look has been answered, however long the requests
    /// before it took: the transport's event of that look, emitted in the call, spawns the task
    /// that fires it, and on this current-thread runtime that task runs only when the call
    /// yields, which after the look it first does in the wait.
    #[tokio::test]
    async fn route53_a_stop_ends_the_wait_between_two_looks() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let seed = Seed::standard();
        let secret = seed.secret_access_key.clone();
        let mock = Route53Mock::start(seed.clone()).await;
        let mut config = Route53Config::new(seed.access_key_id.clone());
        config.base_url = mock.base_url();
        config.change_poll_ms = 5000;
        let client = Route53::new(
            config,
            Route53Credentials::new(SecretString::from(secret)),
            &capped_context(1),
        )
        .unwrap();
        mock.control().set_pending_polls(5);
        let stop = StopSignal::new();
        let fire = stop.clone();
        let armed = AtomicBool::new(true);
        let (_capture, _guard) = LogCapture::install_with(move |event| {
            if event.target == "zonewright::http"
                && event.field("method") == Some("GET")
                && event.field("path").is_some_and(|p| p.contains("/change/"))
                && event.field("status").is_some()
                && armed.swap(false, Ordering::SeqCst)
            {
                let fire = fire.clone();
                tokio::spawn(async move { fire.stop() });
            }
        });
        let e = Stoppable::new(&client, stop.clone())
            .add_txt_value(
                &dn("example.org"),
                &dn(NAME),
                &Txt::new("ours").unwrap(),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Stopped, "{e:?}");
        assert!(
            e.detail()
                .unwrap()
                .as_str()
                .contains("waiting for the provider's operation"),
            "{e:?}"
        );
        assert_eq!(e.stop_cause(), Some(StopCause::Signal));
        assert!(e.maybe_applied());
        // One look only: the wait after it did not run out.
        assert_eq!(mock.log().count(Some("GET"), "/2013-04-01/change/*"), 1);
        assert_eq!(mock.control().txt_values(NAME), ["ours"]);
    }

    /// A stop in every request of an add, the change status looks included: a stop after the
    /// accepted change, in a look or in a wait between two, is `Stopped` with `maybe_applied`
    /// true, and the value is there.
    #[tokio::test]
    async fn route53_add_stops_at_every_safe_point_polls_included() {
        let (zone, name, ours) = (dn("example.org"), dn(NAME), Txt::new("ours").unwrap());
        let (mock, client) = setup().await;
        client
            .add_txt_value(&zone, &name, &ours, None)
            .await
            .unwrap();
        let (after, n) = (mock.control().txt_values(NAME), mock.log().len());
        let before: Vec<String> = Vec::new();
        let allowed = Allowed {
            before: &before,
            after: &after,
            prefixes: &[],
            completes_from: completes_from(&mock.log().entries()),
        };
        let mut stopped_after_the_change = 0;
        for k in (0..n).map(Some).chain([None]) {
            let (mock, client) = setup().await;
            let stop = StopSignal::new();
            match k {
                Some(k) => fire_on(mock.faults(), k, &stop),
                None => stop.stop(),
            }
            let started = std::time::Instant::now();
            let result = Stoppable::new(&client, stop)
                .add_txt_value(&zone, &name, &ours, None)
                .await;
            crate::common::stop::returned_within("stop.rs", k, &client, None, started);
            let held = mock.control().txt_values(NAME);
            let stopped = judge("route53 add", k, &result, mock.log().len(), &held, &allowed);
            if stopped && held == after {
                let e = result.unwrap_err();
                assert_eq!(e.kind(), ErrorKind::Stopped);
                assert!(e.maybe_applied(), "{k:?}: {e:?}");
                stopped_after_the_change += 1;
            }
            let repeat = client.add_txt_value(&zone, &name, &ours, None).await;
            assert!(matches!(
                repeat,
                Ok(AddOutcome::Created | AddOutcome::AlreadyPresent)
            ));
            assert_eq!(mock.control().txt_values(NAME), after);
        }
        // The change request itself and the looks after it.
        assert!(stopped_after_the_change >= 2, "{stopped_after_the_change}");
    }

    /// An apex write: an update of the SOA, or the NS rrset at the apex replaced by the second
    /// set under `Expect::Matches` of the first.
    enum Apex {
        Soa(SoaFields),
        Ns(RrSet, RrSet),
    }

    /// Runs `op`. A repeat of the NS replacement that finds the new set already written
    /// converges: the precondition no longer holds, and the set read is the one asked for.
    async fn apex(provider: &impl Provider, op: &Apex) -> Result<(), Error> {
        let zone = dn("example.org");
        match op {
            Apex::Soa(update) => provider.update_soa(&zone, update).await.map(drop),
            Apex::Ns(from, to) => {
                match provider.set_rrset(&zone, to, Expect::Matches(from)).await {
                    Err(e) if e.kind() == ErrorKind::PreconditionFailed => {
                        let read = provider.get_rrset(&zone, &zone, RecordType::NS).await?;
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

    /// The SOA and the NS rrset at the apex as the mock holds them.
    fn apex_state(mock: &Route53Mock) -> Vec<String> {
        let mut held: Vec<String> = mock
            .control()
            .rrsets()
            .into_iter()
            .filter(|r| r.name == "example.org." && (r.rtype == "SOA" || r.rtype == "NS"))
            .map(|r| format!("{:?}", r))
            .collect();
        held.sort();
        held
    }

    /// An update of the SOA and a replacement of the apex NS rrset, each one change batch that
    /// deletes the set as read and creates the new one, then the looks at the change: a stop in
    /// each request leaves the state before or after, and a repeat converges.
    #[tokio::test]
    async fn route53_apex_writes_stop_at_every_safe_point() {
        let zone = dn("example.org");
        let (_mock, client) = setup().await;
        let from = client
            .get_rrset(&zone, &zone, RecordType::NS)
            .await
            .unwrap()
            .unwrap();
        let to = RrSet::new(
            zone.clone(),
            RecordType::NS,
            from.ttl(),
            from.records().iter().cloned().chain([RecordData::parse(
                RecordType::NS,
                "ns-zw-stop.example.net.",
            )
            .unwrap()]),
        )
        .unwrap();
        let soa = Apex::Soa(SoaFields {
            refresh: Some(7300),
            ..SoaFields::default()
        });
        for (label, op) in [
            ("route53 update_soa", soa),
            ("route53 apex NS", Apex::Ns(from, to)),
        ] {
            let (mock, client) = setup().await;
            let before = apex_state(&mock);
            apex(&client, &op).await.unwrap();
            let (after, n) = (apex_state(&mock), mock.log().len());
            assert_ne!(before, after, "{label}");
            let allowed = Allowed {
                before: &before,
                after: &after,
                prefixes: &[],
                completes_from: completes_from(&mock.log().entries()),
            };
            for k in (0..n).map(Some).chain([None]) {
                let (mock, client) = setup().await;
                let stop = StopSignal::new();
                match k {
                    Some(k) => fire_on(mock.faults(), k, &stop),
                    None => stop.stop(),
                }
                let started = std::time::Instant::now();
                let result = apex(&Stoppable::new(&client, stop), &op).await;
                crate::common::stop::returned_within("stop.rs", k, &client, None, started);
                judge(
                    label,
                    k,
                    &result,
                    mock.log().len(),
                    &apex_state(&mock),
                    &allowed,
                );
                apex(&client, &op).await.unwrap();
                assert_eq!(
                    apex_state(&mock),
                    after,
                    "{label}, stopped at {k:?}: the repeat"
                );
            }
        }
    }
}

#[cfg(feature = "ovh")]
mod ovh {
    use std::time::{Duration, Instant};

    use secrecy::SecretString;
    use zonewright::providers::ovh::{Ovh, OvhConfig, OvhCredentials};
    use zonewright::{
        Error, ErrorKind, Expect, Provider, RecordData, RecordType, RrSet, SoaFields, StopCause,
        StopSignal, Stoppable, Txt,
    };
    use zonewright_mock::Fault;
    use zonewright_mock::ovh::{OvhMock, Seed};

    use super::common::stop::{fire_on, with_rising_deadline};
    use super::common::{capped_context, dn};

    const ZONE: &str = "example.org";
    const NAME: &str = "_acme-challenge.example.org";
    const REC: &str = "rec.example.org";
    const RECORDS: &str = "/1.0/domain/zone/*/record";
    const RECORD: &str = "/1.0/domain/zone/*/record/*";
    const REFRESH: &str = "/1.0/domain/zone/*/refresh";

    async fn setup() -> (OvhMock, Ovh) {
        let mock = OvhMock::start(Seed::standard()).await;
        let mut config = OvhConfig::new("test-only-ak".to_owned());
        config.base_url = Some(mock.base_url());
        config.read_retry_ms = 1;
        let credentials = OvhCredentials::new(
            SecretString::from("test-only-as".to_owned()),
            SecretString::from("test-only-ck".to_owned()),
        );
        let client = Ovh::new(config, credentials, &capped_context(1)).unwrap();
        mock.control()
            .insert_record(ZONE, NAME, "TXT", "\"foreign\"", Some(600));
        (mock, client)
    }

    /// The published records of the zone: owner, type and value, sorted.
    fn published(mock: &OvhMock) -> Vec<(String, String, String)> {
        let mut held: Vec<_> = mock
            .control()
            .published_records()
            .into_iter()
            .filter(|r| r.zone == ZONE)
            .map(|r| (r.sub_domain, r.field_type, r.target))
            .collect();
        held.sort();
        held
    }

    fn rrset(rtype: RecordType, values: &[&str]) -> RrSet {
        RrSet::new(
            dn(REC),
            rtype,
            None,
            values.iter().map(|v| RecordData::parse(rtype, v).unwrap()),
        )
        .unwrap()
    }

    #[derive(Clone, Copy, Debug)]
    enum Op {
        Add,
        Remove,
        SetA,
        SetCname,
        Soa,
    }

    /// What `op` is judged on: the published records, and for an update of the SOA the
    /// published SOA as well.
    fn state(mock: &OvhMock, op: Op) -> Vec<(String, String, String)> {
        let mut held = published(mock);
        if let Op::Soa = op {
            held.push((
                "@".to_owned(),
                "SOA".to_owned(),
                format!("{:?}", mock.control().published_soa(ZONE)),
            ));
            held.sort();
        }
        held
    }

    /// Seeds what `op` works on.
    fn prepare(mock: &OvhMock, op: Op) {
        let control = mock.control();
        match op {
            Op::Add => {}
            Op::Remove => {
                for _ in 0..2 {
                    control.insert_record(ZONE, NAME, "TXT", "\"ours\"", Some(600));
                }
            }
            Op::SetA => {
                for value in ["192.0.2.1", "192.0.2.2"] {
                    control.insert_record(ZONE, REC, "A", value, Some(600));
                }
            }
            Op::SetCname => {
                control.insert_record(ZONE, REC, "CNAME", "old.example.net.", Some(600));
            }
            Op::Soa => control.edit_soa(ZONE, |soa| soa.refresh = 86_400),
        }
    }

    /// Runs `op` through `provider`; the outcome as text.
    async fn run(provider: &impl Provider, op: Op) -> Result<String, Error> {
        let (zone, name, ours) = (dn(ZONE), dn(NAME), Txt::new("ours").unwrap());
        Ok(match op {
            Op::Add => format!(
                "{:?}",
                provider.add_txt_value(&zone, &name, &ours, None).await?
            ),
            Op::Remove => format!(
                "{:?}",
                provider.remove_txt_value(&zone, &name, &ours).await?
            ),
            Op::SetA => format!(
                "{:?}",
                provider
                    .set_rrset(
                        &zone,
                        &rrset(RecordType::A, &["192.0.2.3", "192.0.2.4"]),
                        Expect::Any
                    )
                    .await?
            ),
            Op::SetCname => format!(
                "{:?}",
                provider
                    .set_rrset(
                        &zone,
                        &rrset(RecordType::CNAME, &["new.example.net."]),
                        Expect::Any
                    )
                    .await?
            ),
            Op::Soa => format!(
                "{:?}",
                provider
                    .update_soa(
                        &zone,
                        &SoaFields {
                            refresh: Some(7300),
                            ..SoaFields::default()
                        }
                    )
                    .await?
            ),
        })
    }

    /// A stop with each request of an operation in flight (an update of the SOA among them). The
    /// closing refresh is a settling
    /// section: whatever the result, nothing the call stored stays unpublished, and after a
    /// `Stopped` the only write that followed the one in flight is that refresh. The published
    /// state is the one before, the one after, or a prefix of the call's steps (one of two
    /// deletions; the creates of a replacement before its deletes); never a CNAME name without
    /// its record. A repeat converges.
    #[tokio::test]
    async fn ovh_operations_stop_at_every_safe_point_and_publish_what_they_stored() {
        let a = |v: &str| ("rec".to_owned(), "A".to_owned(), v.to_owned());
        let foreign = (
            "_acme-challenge".to_owned(),
            "TXT".to_owned(),
            "\"foreign\"".to_owned(),
        );
        let ours = (
            "_acme-challenge".to_owned(),
            "TXT".to_owned(),
            "\"ours\"".to_owned(),
        );
        for op in [Op::Add, Op::Remove, Op::SetA, Op::SetCname, Op::Soa] {
            let label = format!("ovh {op:?}");
            let (mock, client) = setup().await;
            prepare(&mock, op);
            let before = state(&mock, op);
            run(&client, op).await.unwrap();
            let (after, n) = (state(&mock, op), mock.log().len());
            let with = |extra: &[(String, String, String)]| {
                let mut held = after.clone();
                held.extend_from_slice(extra);
                held.sort();
                held
            };
            let prefixes: Vec<Vec<(String, String, String)>> = match op {
                Op::Remove => vec![with(std::slice::from_ref(&ours))],
                Op::SetA => {
                    let mut sets = Vec::new();
                    for values in [
                        &["192.0.2.1", "192.0.2.2", "192.0.2.3"][..],
                        &["192.0.2.1", "192.0.2.2", "192.0.2.4"],
                        &["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"],
                        &["192.0.2.1", "192.0.2.3", "192.0.2.4"],
                        &["192.0.2.2", "192.0.2.3", "192.0.2.4"],
                    ] {
                        let mut held: Vec<_> = values.iter().map(|v| a(v)).collect();
                        held.push(foreign.clone());
                        held.sort();
                        sets.push(held);
                    }
                    sets
                }
                Op::Add | Op::SetCname | Op::Soa => Vec::new(),
            };
            for k in (0..n).map(Some).chain([None]) {
                let (mock, client) = setup().await;
                prepare(&mock, op);
                let stop = StopSignal::new();
                match k {
                    Some(k) => fire_on(mock.faults(), k, &stop),
                    None => stop.stop(),
                }
                let started = std::time::Instant::now();
                let result = run(&Stoppable::new(&client, stop), op).await;
                crate::common::stop::returned_within("stop.rs", k, &client, None, started);
                let held = state(&mock, op);
                let case = format!("{label}, stopped at request {k:?}");
                assert!(!mock.control().pending(ZONE), "{case}: left unpublished");
                match &result {
                    Ok(_) => assert_eq!(held, after, "{case}"),
                    Err(e) => {
                        assert!(
                            matches!(
                                e,
                                Error::Stopped {
                                    unsettled: false,
                                    ..
                                }
                            ),
                            "{case}: {e:?}"
                        );
                        // Reads of single records run four at a time: those already under way
                        // when the stop fired may reach the mock after the one it fired in.
                        let later: Vec<_> = mock
                            .log()
                            .entries()
                            .into_iter()
                            .skip(k.map_or(0, |k| k + 1))
                            .filter(|e| e.method != "GET" && !e.path.ends_with("/refresh"))
                            .map(|e| format!("{} {}", e.method, e.path))
                            .collect();
                        assert!(later.is_empty(), "{case}: {later:?}");
                        if !e.maybe_applied() {
                            assert_eq!(held, before, "{case}: nothing applied, yet changed");
                        }
                        assert!(
                            held == before || held == after || prefixes.contains(&held),
                            "{case}: {held:?}"
                        );
                    }
                }
                run(&client, op).await.unwrap();
                assert_eq!(state(&mock, op), after, "{case}: the repeat");
            }
        }
    }

    /// With a grace period, a stop whose record write ends after the grace period has passed
    /// sends no refresh: the call returns `Stopped` with `unsettled` true, the change stored and
    /// not published. The client's next operation in the zone publishes it.
    #[tokio::test]
    async fn ovh_a_grace_period_cuts_the_refresh_and_says_unsettled() {
        let (mock, client) = setup().await;
        // The stop fires when the record write arrives at the mock, so it lands on the write
        // however long the reads before it take; the grace period of 100 ms ends before the
        // write is answered 800 ms later. The predicate is the fault's first step on a request:
        // it runs on arrival, before the delay.
        let stop = StopSignal::new().with_grace(Duration::from_millis(100));
        let fire = stop.clone();
        mock.faults().push(
            Fault::on("POST", RECORDS)
                .when(move |_| {
                    fire.stop();
                    true
                })
                .delay(Duration::from_millis(800))
                .pass(),
        );
        let e = Stoppable::new(&client, stop.clone())
            .add_txt_value(&dn(ZONE), &dn(NAME), &Txt::new("ours").unwrap(), None)
            .await
            .unwrap_err();
        assert!(stop.is_stopped(), "the write never arrived: {e:?}");
        assert!(
            matches!(
                e,
                Error::Stopped {
                    cause: StopCause::Signal,
                    unsettled: true,
                    ..
                }
            ),
            "{e:?}"
        );
        assert!(e.maybe_applied());
        assert!(e.detail().unwrap().as_str().contains("grace period"), "{e}");
        assert_eq!(mock.log().count(Some("POST"), RECORDS), 1);
        assert_eq!(mock.log().count(Some("POST"), REFRESH), 0);
        assert!(mock.control().pending(ZONE));
        assert_eq!(mock.control().published_txt_values(NAME), ["\"foreign\""]);
        // A read refreshes first: what it reports is published.
        let read = client
            .get_rrset(&dn(ZONE), &dn(NAME), RecordType::TXT)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(read.records().len(), 2);
        assert!(!mock.control().pending(ZONE));
        assert_eq!(
            mock.control().published_txt_values(NAME),
            ["\"foreign\"", "\"ours\""]
        );
    }

    /// The pause before a record that is not readable yet is read again is a safe point: a
    /// deadline ends it, and nothing is sent after. A deadline that fired before the pause, on
    /// a request on the way to it, is retried longer (`with_rising_deadline`); the pause lasts a
    /// minute, longer than any of the deadlines.
    #[tokio::test]
    async fn ovh_a_stop_ends_the_read_pause() {
        let deadlines = [300, 1000, 5000, 20_000].map(Duration::from_millis);
        with_rising_deadline("ovh read pause", &deadlines, ovh_read_pause).await;
    }

    /// One attempt of `ovh_a_stop_ends_the_read_pause`: whether the deadline ended the pause.
    async fn ovh_read_pause(deadline: Duration) -> bool {
        let mock = OvhMock::start(Seed::standard()).await;
        let mut config = OvhConfig::new("test-only-ak".to_owned());
        config.base_url = Some(mock.base_url());
        config.read_retry_ms = 60_000;
        let client = Ovh::new(
            config,
            OvhCredentials::new(
                SecretString::from("test-only-as".to_owned()),
                SecretString::from("test-only-ck".to_owned()),
            ),
            &capped_context(1),
        )
        .unwrap();
        mock.control().set_read_lag(10);
        client
            .add_txt_value(&dn(ZONE), &dn(NAME), &Txt::new("ours").unwrap(), None)
            .await
            .unwrap();
        let sent = mock.log().len();
        let started = Instant::now();
        let e = Stoppable::new(&client, StopSignal::after(deadline))
            .get_rrset(&dn(ZONE), &dn(NAME), RecordType::TXT)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Stopped, "{e:?}");
        assert_eq!(e.stop_cause(), Some(StopCause::Deadline));
        assert!(!e.maybe_applied());
        assert!(started.elapsed() < Duration::from_secs(30));
        if !e.detail().unwrap().as_str().contains("pause") {
            return false;
        }
        // The listing, the read answered `404`, the new listing; then the pause.
        let log = mock.log();
        assert_eq!(log.len(), sent + 3, "{:?}", log.entries());
        assert_eq!(log.count(Some("GET"), RECORD), 1);
        true
    }
}

#[cfg(feature = "timeweb_cloud")]
mod timeweb_cloud {
    use std::time::Duration;

    use secrecy::SecretString;
    use zonewright::providers::timeweb_cloud::{
        TimewebCloud, TimewebCloudConfig, TimewebCloudCredentials,
    };
    use zonewright::{AddOutcome, Error, Provider, StopCause, StopSignal, Stoppable, Txt};
    use zonewright_mock::Fault;
    use zonewright_mock::timeweb_cloud::{SUBDOMAIN_SPF, Seed, TimewebCloudMock};

    use super::common::stop::{Allowed, fire_on, judge};
    use super::common::{capped_context, dn};

    /// A name that is not a subdomain yet: a create there adds the subdomain first.
    const WWW: &str = "www.example.org";
    const CREATE: &str = "/api/v2/domains/*/dns-records";
    const ADD_SUBDOMAIN: &str = "/api/v1/domains/example.org/subdomains/www";

    async fn setup() -> (TimewebCloudMock, TimewebCloud) {
        let mock = TimewebCloudMock::start(Seed::standard()).await;
        let mut config = TimewebCloudConfig::default();
        config.base_url = mock.base_url();
        config.min_request_interval_ms = 0;
        let credentials = TimewebCloudCredentials::new(SecretString::from("test-only-token"));
        let client = TimewebCloud::new(config, credentials, &capped_context(1)).unwrap();
        (mock, client)
    }

    /// The TXT values at [`WWW`] and the domain's subdomains.
    fn state(mock: &TimewebCloudMock) -> (Vec<String>, Vec<String>) {
        let mut values = mock.control().txt_values(WWW);
        values.sort();
        (values, mock.control().subdomains())
    }

    async fn add(provider: &impl Provider) -> Result<AddOutcome, Error> {
        provider
            .add_txt_value(
                &dn("example.org"),
                &dn(WWW),
                &Txt::new("ours").unwrap(),
                None,
            )
            .await
    }

    /// A create at a name that needs a subdomain: the read, the create answered "not found",
    /// the lookup of the domain, the subdomain, the create again. A stop with any request in
    /// flight leaves the state before or the state after, never the subdomain without the
    /// record it was added for: a stop from the addition of the subdomain on is inside the
    /// settling section, and the call completes.
    #[tokio::test]
    async fn timeweb_cloud_a_create_with_its_subdomain_stops_only_before_the_subdomain() {
        let (mock, client) = setup().await;
        let before = state(&mock);
        assert_eq!(add(&client).await.unwrap(), AddOutcome::Created);
        let (after, n) = (state(&mock), mock.log().len());
        let subdomain_at = mock
            .log()
            .entries()
            .iter()
            .position(|e| e.method == "POST" && e.path.ends_with("/subdomains/www"))
            .unwrap();
        assert_eq!(subdomain_at + 2, n, "the subdomain, then the create");
        let allowed = Allowed {
            before: &before,
            after: &after,
            prefixes: &[],
            completes_from: subdomain_at,
        };
        for k in (0..n).map(Some).chain([None]) {
            let (mock, client) = setup().await;
            let stop = StopSignal::new();
            match k {
                Some(k) => fire_on(mock.faults(), k, &stop),
                None => stop.stop(),
            }
            let started = std::time::Instant::now();
            let result = add(&Stoppable::new(&client, stop)).await;
            crate::common::stop::returned_within("stop.rs", k, &client, None, started);
            if k.is_some_and(|k| k >= subdomain_at) {
                assert_eq!(result.as_ref().unwrap(), &AddOutcome::Created, "{k:?}");
            }
            judge(
                "timeweb_cloud create_at",
                k,
                &result,
                mock.log().len(),
                &state(&mock),
                &allowed,
            );
            let repeat = add(&client).await;
            assert!(
                matches!(repeat, Ok(AddOutcome::Created | AddOutcome::AlreadyPresent)),
                "{repeat:?}"
            );
            assert_eq!(state(&mock), after, "{k:?}: the repeat");
        }
    }

    /// With a grace period that passes while the subdomain is being added, the create is not
    /// sent: the call returns `Stopped`, saying that it may have changed something, and the
    /// subdomain stays without the record, as after a failed create; a repeat creates it.
    #[tokio::test]
    async fn timeweb_cloud_a_grace_period_ends_the_section_before_the_create() {
        let (mock, client) = setup().await;
        // The stop fires when the subdomain's request arrives at the mock, so it lands on that
        // request however long the reads before it take; the grace period of 100 ms ends
        // before it is answered 800 ms later. The predicate is the fault's first step on a
        // request: it runs on arrival, before the delay.
        let stop = StopSignal::new().with_grace(Duration::from_millis(100));
        let fire = stop.clone();
        mock.faults().push(
            Fault::on("POST", ADD_SUBDOMAIN)
                .when(move |_| {
                    fire.stop();
                    true
                })
                .delay(Duration::from_millis(800))
                .pass(),
        );
        let e = add(&Stoppable::new(&client, stop.clone()))
            .await
            .unwrap_err();
        assert!(
            stop.is_stopped(),
            "the subdomain's request never arrived: {e:?}"
        );
        assert!(
            matches!(
                e,
                Error::Stopped {
                    cause: StopCause::Signal,
                    unsettled: false,
                    ..
                }
            ),
            "{e:?}"
        );
        assert!(e.maybe_applied());
        assert!(e.detail().unwrap().as_str().contains("grace period"), "{e}");
        assert_eq!(mock.log().count(Some("POST"), CREATE), 1);
        assert_eq!(mock.control().subdomains(), [WWW]);
        assert_eq!(mock.control().txt_values(WWW), [SUBDOMAIN_SPF]);
        assert!(matches!(
            add(&client).await,
            Ok(AddOutcome::Created | AddOutcome::Appended)
        ));
        let mut values = mock.control().txt_values(WWW);
        values.sort();
        let mut wanted = vec![SUBDOMAIN_SPF.to_owned(), "ours".to_owned()];
        wanted.sort();
        assert_eq!(values, wanted);
    }
}

#[cfg(feature = "acme_dns")]
mod acme_dns {
    use std::time::Duration;

    use secrecy::SecretString;
    use zonewright::providers::acme_dns::{AcmeDns, AcmeDnsConfig, AcmeDnsCredentials};
    use zonewright::{
        AddOutcome, DomainName, Error, ErrorKind, Provider, StopCause, StopSignal, Stoppable, Txt,
    };
    use zonewright_mock::Fault;
    use zonewright_mock::acme_dns::{AcmeDnsMock, Seed};

    use super::common::stop::{fire_on, with_rising_deadline};
    use super::common::{capped_context, dn};

    const ZONE: &str = "auth.example.org";
    const UPDATE: &str = "/update";

    async fn setup() -> (AcmeDnsMock, AcmeDns) {
        let mock = AcmeDnsMock::start(Seed::standard()).await;
        let client = AcmeDns::new(
            AcmeDnsConfig::new(mock.base_url()),
            AcmeDnsCredentials::new(SecretString::from(mock.control().registrations_text())),
            &capped_context(1),
        )
        .unwrap();
        (mock, client)
    }

    fn name(mock: &AcmeDnsMock) -> DomainName {
        dn(&mock.control().fulldomain(0))
    }

    async fn add(
        mock: &AcmeDnsMock,
        provider: &impl Provider,
        c: char,
    ) -> Result<AddOutcome, Error> {
        let value = Txt::new(c.to_string().repeat(43)).unwrap();
        provider
            .add_txt_value(&dn(ZONE), &name(mock), &value, None)
            .await
    }

    fn updates(mock: &AcmeDnsMock) -> usize {
        mock.log().count(Some("POST"), UPDATE)
    }

    /// A stop before the call and a stop in the pace wait send nothing and record nothing in the
    /// client's memory: a repeat sends the value.
    #[tokio::test]
    async fn acme_dns_a_stop_before_the_send_sends_nothing() {
        let (mock, client) = setup().await;
        let stop = StopSignal::new();
        stop.stop();
        let e = add(&mock, &Stoppable::new(&client, stop), 'a')
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Stopped);
        assert!(!e.maybe_applied());
        assert_eq!(updates(&mock), 0);
        assert_eq!(
            add(&mock, &client, 'a').await.unwrap(),
            AddOutcome::Accepted
        );
        assert_eq!(updates(&mock), 1);

        // The next send to the name waits out the pace (1.1 s); a deadline ends the wait. A
        // deadline that fired before the call reached the wait is retried longer, one that
        // came after the wait had run out (the call then sends) shorter ones did not reach
        // (`with_rising_deadline`).
        let deadlines = [200, 400, 700].map(Duration::from_millis);
        with_rising_deadline("acme-dns pace", &deadlines, acme_dns_pace).await;
    }

    /// One attempt of the pace part of `acme_dns_a_stop_before_the_send_sends_nothing`: whether
    /// the deadline ended the wait for the pace.
    async fn acme_dns_pace(deadline: Duration) -> bool {
        let (mock, client) = setup().await;
        assert_eq!(
            add(&mock, &client, 'a').await.unwrap(),
            AddOutcome::Accepted
        );
        let result = add(
            &mock,
            &Stoppable::new(&client, StopSignal::after(deadline)),
            'b',
        )
        .await;
        let Err(e) = result else {
            // The wait ran out before the deadline: the value was sent.
            assert_eq!(updates(&mock), 2);
            return false;
        };
        assert_eq!(e.kind(), ErrorKind::Stopped);
        assert_eq!(e.stop_cause(), Some(StopCause::Deadline));
        assert!(!e.maybe_applied());
        assert_eq!(updates(&mock), 1);
        // The memory holds no send of the stopped call: the repeat is sent.
        assert_eq!(
            add(&mock, &client, 'b').await.unwrap(),
            AddOutcome::Accepted
        );
        assert_eq!(updates(&mock), 2);
        let subdomain = mock.control().subdomain(0);
        assert!(mock.control().values(&subdomain).contains(&"b".repeat(43)));
        e.detail().unwrap().as_str().contains("pacing")
    }

    /// A stop with the send in flight is inside the settling section: the call completes with
    /// the send's own result, a success or an error of unknown outcome, never `Stopped`, and the
    /// memory records that outcome.
    #[tokio::test]
    async fn acme_dns_a_stop_with_the_send_in_flight_does_not_end_the_call() {
        let (mock, client) = setup().await;
        let stop = StopSignal::new();
        fire_on(mock.faults(), 0, &stop);
        assert_eq!(
            add(&mock, &Stoppable::new(&client, stop), 'a')
                .await
                .unwrap(),
            AddOutcome::Accepted
        );
        let subdomain = mock.control().subdomain(0);
        assert!(mock.control().values(&subdomain).contains(&"a".repeat(43)));

        // A send answered `503` with the stop fired while it was in flight: the outcome is
        // unknown and the call says so; the stop does not stand for it.
        let (mock, client) = setup().await;
        let stop = StopSignal::new();
        let fire = stop.clone();
        mock.faults().push(
            Fault::on("POST", UPDATE)
                .run(move || fire.stop())
                .status(503),
        );
        let e = add(&mock, &Stoppable::new(&client, stop), 'a')
            .await
            .unwrap_err();
        assert_ne!(e.kind(), ErrorKind::Stopped, "{e:?}");
        assert!(e.maybe_applied(), "{e:?}");
        assert_eq!(updates(&mock), 1);
    }
}

/// A CNAME replaced by a delete and a create (reg.ru: no in-place update) under a stop with a
/// grace period: the stop fires while the delete is in flight, and the create, which waits at the
/// pacing gate past the grace period, is sent all the same: the name is never left without its
/// CNAME (design section 3.9, rule 6). Found by the review of 2026-12-08.
#[cfg(feature = "regru")]
mod regru {
    use std::time::Duration;

    use secrecy::SecretString;
    use zonewright::providers::regru::{Regru, RegruConfig, RegruCredentials};
    use zonewright::{
        Expect, Provider, RecordData, RecordType, RrSet, SetOutcome, StopSignal, Stoppable,
    };
    use zonewright_mock::Fault;
    use zonewright_mock::regru::{RegruMock, Seed};

    use super::common::{capped_context, dn};

    #[tokio::test]
    async fn regru_a_cname_replacement_is_not_cut_by_the_grace_period() {
        let mock = RegruMock::start(Seed::standard()).await;
        let mut config = RegruConfig::new("zw-test-user".to_owned());
        config.base_url = mock.base_url();
        config.min_request_interval_ms = 1000;
        let client = Regru::new(
            config,
            RegruCredentials::new(SecretString::from("test-only-password")),
            &capped_context(1),
        )
        .unwrap();
        mock.control()
            .add_record("example.org", "alias", "CNAME", "old.example.net.");
        let stop = StopSignal::new().with_grace(Duration::from_millis(100));
        let fire = stop.clone();
        mock.faults().push(
            Fault::path("**/zone/remove_record")
                .run(move || fire.stop())
                .pass(),
        );
        let wanted = RrSet::new(
            dn("alias.example.org"),
            RecordType::CNAME,
            None,
            [RecordData::parse(RecordType::CNAME, "new.example.net.").unwrap()],
        )
        .unwrap();
        let result = Stoppable::new(&client, stop)
            .set_rrset(&dn("example.org"), &wanted, Expect::Any)
            .await;
        assert_eq!(result.unwrap(), SetOutcome::Replaced);
        assert_eq!(
            mock.control().contents("example.org", "alias", "CNAME"),
            ["new.example.net."]
        );
    }
}
