//! The check every provider that offers the kept reading of TXT runs against its mock
//! (`<id>_kept_txt_tells_cuts_apart`, required by the conformance test for every provider whose
//! `Capabilities::txt_boundaries` is `Kept`): a record written as the strings `"a" "b"` and one
//! written as `"ab"` read back as different records in the kept reading and as the same value in
//! the joined one, and a change of the cuts alone is a write (design sections 2.3 and 2.4).

use zonewright::{
    CharacterStrings, DomainName, Expect, Provider, RecordType, RrSet, SetOutcome, Txt,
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

/// The TXT set at `name` in the kept reading.
async fn kept(client: &impl Provider, zone: &DomainName, name: &DomainName) -> RrSet {
    client
        .get_rrset_with(zone, name, RecordType::TXT, TxtBoundaries::Kept)
        .await
        .unwrap()
        .expect("the set reads back")
}
