//! The check every provider that offers the kept reading of TXT runs against its mock
//! (`<id>_kept_txt_tells_cuts_apart`, required by the conformance test for every provider whose
//! `Capabilities::txt_boundaries` is `Kept`): a record written as the strings `"a" "b"` and one
//! written as `"ab"` read back as different records in the kept reading and as the same value in
//! the joined one, and a change of the cuts alone is a write (design sections 2.3 and 2.4).
//!
//! The second check (`<id>_kept_txt_joined_writes_keep_cuts`, required alike): writes of the
//! joined reading next to a record of several strings never change its strings (design section
//! 3.5): a change of the TTL alone, a joined write that adds a value, and the TXT value
//! operations.

use zonewright::{
    CharacterStrings, DomainName, Expect, Provider, RecordType, RrSet, RrsetTtl, SetOutcome, Txt,
    TxtBoundaries,
};

/// Runs the check in `zone` under two names below `<label>-split` and `<label>-whole`, and
/// deletes both afterwards.
pub async fn tells_cuts_apart(client: &impl Provider, zone: &DomainName, label: &str) {
    assert!(client.capabilities().keeps_txt_boundaries());
    let split = zone.prepend(&format!("{label}-split")).unwrap();
    let whole = zone.prepend(&format!("{label}-whole")).unwrap();
    let two = CharacterStrings::new(["a", "b"]).unwrap();
    let one = CharacterStrings::new(["ab"]).unwrap();
    for (name, strings) in [(&split, &two), (&whole, &one)] {
        let set = RrSet::new_txt_kept(name.clone(), None, [strings.clone()]).unwrap();
        assert_eq!(
            client.set_rrset(zone, &set, Expect::Absent).await.unwrap(),
            SetOutcome::Created,
            "{name}"
        );
        let read = kept(client, zone, name).await;
        assert_eq!(read.txt_boundaries(), TxtBoundaries::Kept, "{name}");
        let [record] = read.records() else {
            panic!("{name}: {read:?}");
        };
        assert_eq!(
            &CharacterStrings::from_data(record).unwrap(),
            strings,
            "{name}"
        );
        assert_eq!(
            client
                .set_rrset(zone, &set, Expect::Matches(&read))
                .await
                .unwrap(),
            SetOutcome::Unchanged,
            "{name}: repeated"
        );
        // The joined reading of the same record: the value `ab`.
        let joined = client
            .get_rrset(zone, name, RecordType::TXT)
            .await
            .unwrap()
            .unwrap();
        let [record] = joined.records() else {
            panic!("{name}: {joined:?}");
        };
        assert_eq!(
            Txt::from_data(record).unwrap(),
            Txt::new("ab").unwrap(),
            "{name}"
        );
    }
    let (a, b) = (
        kept(client, zone, &split).await,
        kept(client, zone, &whole).await,
    );
    assert_ne!(a.records(), b.records(), "the cuts are told apart");

    // A change of the cuts alone is a write, and reads back.
    let recut = RrSet::new_txt_kept(split.clone(), a.ttl(), [one.clone()]).unwrap();
    assert_eq!(
        client
            .set_rrset(zone, &recut, Expect::Matches(&a))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    let read = kept(client, zone, &split).await;
    assert_eq!(read.records(), b.records());

    for name in [&split, &whole] {
        client
            .delete_rrset(zone, name, RecordType::TXT, Expect::Any)
            .await
            .unwrap();
    }
}

/// Runs the second check in `zone` under the name `<label>`, and deletes the set afterwards: a
/// record of the strings `txtvers=1` and `pdl=a/b` (a DNS-SD record, RFC 6763 section 6; a record
/// text of 19 octets, which every kept client writes, nic.ru included)
/// is created in the kept reading; then, each in the joined reading, the TTL of the set alone is
/// changed under `Expect::Matches`, a value is added by `set_rrset`, and a value is added and
/// removed by the TXT value operations where they are offered. After each, the kept read still
/// holds the record with its two strings.
pub async fn joined_writes_keep_cuts(client: &impl Provider, zone: &DomainName, label: &str) {
    assert!(client.capabilities().keeps_txt_boundaries());
    let name = zone.prepend(label).unwrap();
    let dns_sd = CharacterStrings::new(["txtvers=1", "pdl=a/b"]).unwrap();
    let ttl = |secs| Some(RrsetTtl::from_secs(secs).unwrap());
    let set = RrSet::new_txt_kept(name.clone(), ttl(3600), [dns_sd.clone()]).unwrap();
    assert_eq!(
        client.set_rrset(zone, &set, Expect::Absent).await.unwrap(),
        SetOutcome::Created
    );
    let record = dns_sd.to_data().unwrap();
    let holds_it = |read: &RrSet, step: &str| {
        assert!(
            read.records().contains(&record),
            "{step}: the record of two strings is gone or re-cut: {read:?}"
        );
    };
    holds_it(&kept(client, zone, &name).await, "created");

    // The TTL alone, in the joined reading.
    let joined = joined_read(client, zone, &name).await;
    let retimed = joined.clone().with_ttl(ttl(7200));
    assert_eq!(
        client
            .set_rrset(zone, &retimed, Expect::Matches(&joined))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    let read = kept(client, zone, &name).await;
    holds_it(&read, "TTL change");
    assert_eq!(read.ttl(), ttl(7200));
    assert_eq!(read.records().len(), 1, "{read:?}");

    // A value added by a joined write.
    let joined = joined_read(client, zone, &name).await;
    let added = Txt::new("added").unwrap().to_data().unwrap();
    let wider = RrSet::new(
        name.clone(),
        RecordType::TXT,
        joined.ttl(),
        joined.records().iter().cloned().chain([added]),
    )
    .unwrap();
    assert_eq!(
        client
            .set_rrset(zone, &wider, Expect::Matches(&joined))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    let read = kept(client, zone, &name).await;
    holds_it(&read, "joined write");
    assert_eq!(read.records().len(), 2, "{read:?}");

    // The TXT value operations.
    let caps = client.capabilities();
    let token = Txt::new("token").unwrap();
    if caps.add_txt_value {
        client
            .add_txt_value(zone, &name, &token, None)
            .await
            .unwrap();
        holds_it(&kept(client, zone, &name).await, "add_txt_value");
    }
    if caps.add_txt_value && caps.remove_txt_value {
        client.remove_txt_value(zone, &name, &token).await.unwrap();
        let read = kept(client, zone, &name).await;
        holds_it(&read, "remove_txt_value");
        assert_eq!(read.records().len(), 2, "{read:?}");
    }

    client
        .delete_rrset(zone, &name, RecordType::TXT, Expect::Any)
        .await
        .unwrap();
}

/// The TXT set at `name` in the joined reading.
async fn joined_read(client: &impl Provider, zone: &DomainName, name: &DomainName) -> RrSet {
    client
        .get_rrset(zone, name, RecordType::TXT)
        .await
        .unwrap()
        .expect("the set reads back")
}

/// The TXT set at `name` in the kept reading.
async fn kept(client: &impl Provider, zone: &DomainName, name: &DomainName) -> RrSet {
    client
        .get_rrset_with(zone, name, RecordType::TXT, TxtBoundaries::Kept)
        .await
        .unwrap()
        .expect("the set reads back")
}
