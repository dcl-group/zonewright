//! The zone cuts that discovery from the root remembers between discoveries (design section
//! 8.12, "Delegations remembered between discoveries").
//!
//! A cut is remembered only as a referral that a walk followed gave it, and only when the chain
//! of referrals that led to it consists of glue alone: from a server of its top-level domain,
//! asked at an address the root's referral gave as glue, down to the server that referred to
//! the cut, every server was asked at an address the referral of its own cut gave as glue, none
//! at an address the walk had to look up and none at a root hint address. Each cut keeps the
//! address of the top-level server that chain began at (its source), and is used only by a
//! discovery whose own root referral for that top-level domain gives that address as glue
//! ([`CutMemory::recall`]). The root and the top-level domains are never taken from this
//! memory: every discovery has them from its own root answer.
//!
//! What is kept is what the referral said (the NS names, the glue before the address policy,
//! what was left out), never which servers to ask: those are worked out again from it, with the
//! address policy, each time the cut is used.
//!
//! Lifetime: a cut is used only while it is younger than the smallest TTL of its referral, than
//! `ns_cache_ttl` and than [`MAX_CUT_LIFE`], and only while the oldest thing the discovery that
//! learned it relied on is younger than the smaller of `ns_cache_ttl` and [`MAX_CUT_LIFE`].
//! Using it changes neither. Size: at most [`MAX_REMEMBERED_CUTS`]. No failure is kept here.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use tokio::time::Instant;

use crate::name::TargetName;

/// Most remembered cuts. The top-level domains are not among them.
pub(crate) const MAX_REMEMBERED_CUTS: usize = 512;

/// The longest a cut is used, counted from its arrival and from the oldest arrival it rests on,
/// whatever `ns_cache_ttl` and the TTL of its referral allow (the maintainer's decision of
/// 2026-12-08, the value chosen by measurement, decision 135): it bounds to this what a server
/// answering at the address of a top-level or zone server said, while a burst of checks keeps
/// the saving. 60 s saved more only for a new name of one zone asked every few seconds, and
/// nothing for the crate's own wait (`the_life_of_a_cut_is_set_by_what_it_saves`).
pub(crate) const MAX_CUT_LIFE: Duration = Duration::from_secs(30);

/// What a referral held that the cut read from it does not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LeftOut {
    /// An NS value that cannot be read.
    Unreadable,
    /// More NS names than [`MAX_NS_NAMES`](super::discovery::MAX_NS_NAMES): this many.
    Names(usize),
    /// More glue addresses of one name and family than
    /// [`MAX_ADDRESSES_PER_NAME`](super::discovery::MAX_ADDRESSES_PER_NAME): this many.
    Addresses(usize),
}

/// What a referral said about a zone cut.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Delegation {
    /// The NS names of the delegation.
    pub(crate) names: Vec<TargetName>,
    /// The glue of the delegation in the configured address families, by the wire form of the
    /// NS name, before the address policy.
    pub(crate) glue: Vec<(Vec<u8>, IpAddr)>,
    /// What was left out of `names` or `glue` when the referral was read.
    pub(crate) left_out: Option<LeftOut>,
}

/// What decides how long a cut is remembered.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Lifetime {
    /// When the referral arrived.
    pub(crate) learned: Instant,
    /// The oldest arrival of anything the cut rests on.
    pub(crate) basis: Instant,
    /// The smallest TTL of the referral's records, in seconds.
    pub(crate) ttl: u32,
    /// `ns_cache_ttl`; [`MAX_CUT_LIFE`] when that is longer.
    pub(crate) limit: Duration,
}

/// A remembered cut, as [`CutMemory::recall`] gives it.
#[derive(Clone, Debug)]
pub(crate) struct Remembered {
    pub(crate) delegation: Delegation,
    /// Which stored referral this is: [`CutMemory::forget`] takes it.
    pub(crate) id: u64,
    /// When the oldest thing the discovery that learned the cut relied on arrived: its own
    /// referral, or older. Never later than the referral.
    pub(crate) basis: Instant,
    /// The address of the server of the top-level domain the cut's chain of glue began at.
    pub(crate) source: IpAddr,
}

/// A remembered cut as it is stored: the glue names its NS name by its place in `names`, so
/// that a long name is not stored once per address.
#[derive(Debug)]
struct Stored {
    names: Vec<TargetName>,
    glue: Vec<(u8, IpAddr)>,
    left_out: Option<LeftOut>,
    id: u64,
    basis: Instant,
    source: IpAddr,
    learned: Instant,
    /// The first instant at which the cut is no longer used.
    expires: Instant,
}

impl Stored {
    /// `None` when a glue address belongs to no NS name of the delegation, which a referral
    /// as the walk reads it never gives: such a cut is not remembered rather than remembered
    /// with less.
    fn pack(
        delegation: Delegation,
        id: u64,
        basis: Instant,
        source: IpAddr,
        learned: Instant,
        expires: Instant,
    ) -> Option<Stored> {
        let Delegation {
            names,
            glue,
            left_out,
        } = delegation;
        let mut packed = Vec::with_capacity(glue.len());
        for (owner, ip) in glue {
            let at = names
                .iter()
                .position(|name| name.wire() == owner.as_slice())?;
            packed.push((u8::try_from(at).ok()?, ip));
        }
        Some(Stored {
            names,
            glue: packed,
            left_out,
            id,
            basis,
            source,
            learned,
            expires,
        })
    }

    fn delegation(&self) -> Delegation {
        let glue = self
            .glue
            .iter()
            .filter_map(|(at, ip)| {
                let name = self.names.get(usize::from(*at))?;
                Some((name.wire().to_vec(), *ip))
            })
            .collect();
        Delegation {
            names: self.names.clone(),
            glue,
            left_out: self.left_out,
        }
    }

    fn unpack(&self) -> Remembered {
        Remembered {
            delegation: self.delegation(),
            id: self.id,
            basis: self.basis,
            source: self.source,
        }
    }
}

/// The remembered cuts of one inspector.
#[derive(Debug)]
pub(crate) struct CutMemory {
    table: Mutex<Table>,
    /// What the tests read back: every cut [`CutMemory::recall`] gave out, and every cut a
    /// discovery stored with the cut whose server referred to it.
    #[cfg(test)]
    pub(crate) audit: Mutex<Audit>,
}

/// The test-only record of [`CutMemory`].
#[cfg(test)]
#[derive(Debug, Default)]
pub(crate) struct Audit {
    /// Each cut given out: its name, what was given, when, and until when it was in use.
    pub(crate) recalled: Vec<(Vec<u8>, Delegation, Instant, Instant)>,
    /// Each cut stored: its name and the cut whose server referred to it.
    pub(crate) stored: Vec<(Vec<u8>, Vec<u8>)>,
    /// The basis of each cut given out, in the order of `recalled`.
    pub(crate) bases: Vec<Instant>,
}

#[derive(Debug)]
struct Table {
    /// The cuts by wire name.
    cuts: HashMap<Vec<u8>, Stored>,
    /// The ceiling.
    limit: usize,
    /// The identity of the next cut stored.
    next: u64,
    /// Advances when an unusable root answer invalidates a top-level domain.
    invalidations: u64,
}

impl Default for CutMemory {
    fn default() -> CutMemory {
        CutMemory::with_limit(MAX_REMEMBERED_CUTS)
    }
}

impl CutMemory {
    /// A memory of at most `limit` cuts. Zero remembers nothing.
    pub(crate) fn with_limit(limit: usize) -> CutMemory {
        CutMemory {
            table: Mutex::new(Table {
                cuts: HashMap::new(),
                limit,
                next: 0,
                invalidations: 0,
            }),
            #[cfg(test)]
            audit: Mutex::new(Audit::default()),
        }
    }

    /// Remembers the cut `zone` (wire form, below a top-level domain) that a referral arriving
    /// at `learned` described, the smallest TTL of the referral's records being `ttl` seconds,
    /// whose chain of glue began at the top-level server at `source`, resting on nothing older
    /// than `basis` (all of these but `source` in `lifetime`). It is kept until the earliest of
    /// `learned` plus `ttl`, `learned` plus `limit` and `basis` plus `limit`, `limit` being no
    /// longer than [`MAX_CUT_LIFE`]; a cut that would
    /// expire by now is not kept. A cut already remembered under the name is replaced: the
    /// newer referral is what the parent says now. Returns the identity of the stored cut,
    /// `None` when it was not stored.
    ///
    /// When the table is full, expired cuts are dropped first, and then the cut that expires
    /// first, unless the new one would expire even sooner: then it is not stored.
    #[cfg(test)]
    pub(crate) fn remember(
        &self,
        zone: &[u8],
        delegation: Delegation,
        source: IpAddr,
        lifetime: Lifetime,
    ) -> Option<u64> {
        self.remember_if_current(zone, delegation, source, lifetime, self.generation())
    }

    pub(crate) fn generation(&self) -> u64 {
        self.table
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .invalidations
    }

    /// Publishes a referral if no root invalidation intervened after the discovery learned it.
    pub(crate) fn remember_if_current(
        &self,
        zone: &[u8],
        delegation: Delegation,
        source: IpAddr,
        lifetime: Lifetime,
        generation: u64,
    ) -> Option<u64> {
        let Lifetime {
            learned,
            basis,
            ttl,
            limit,
        } = lifetime;
        let limit = limit.min(MAX_CUT_LIFE);
        let by_ttl = learned.checked_add(Duration::from_secs(u64::from(ttl)).min(limit));
        let by_basis = basis.checked_add(limit);
        let expires = match (by_ttl, by_basis) {
            (Some(a), Some(b)) => a.min(b),
            (Some(at), None) | (None, Some(at)) => at,
            // Neither instant can be represented: the cut would never expire. Not kept.
            (None, None) => return None,
        };
        let now = Instant::now();
        if expires <= now {
            return None;
        }
        let mut table = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        if table.limit == 0 || table.invalidations != generation {
            return None;
        }
        // A slower discovery can publish an earlier referral after a faster discovery.
        if table
            .cuts
            .get(zone)
            .is_some_and(|cut| cut.learned > learned)
        {
            return None;
        }
        if !table.cuts.contains_key(zone) && table.cuts.len() >= table.limit {
            table.cuts.retain(|_, cut| cut.expires > now);
            if table.cuts.len() >= table.limit {
                let first = table
                    .cuts
                    .iter()
                    .min_by_key(|(_, cut)| cut.expires)
                    .map(|(name, cut)| (name.clone(), cut.expires));
                match first {
                    Some((_, soonest)) if expires <= soonest => return None,
                    Some((name, _)) => {
                        table.cuts.remove(&name);
                    }
                    None => {}
                }
            }
        }
        let id = table.next;
        table.next = table.next.wrapping_add(1);
        let stored = Stored::pack(delegation, id, basis.min(learned), source, learned, expires)?;
        table.cuts.insert(zone.to_vec(), stored);
        Some(id)
    }

    /// The deepest remembered cut that `name` (wire form) is at or below, that has more than
    /// `deeper_than` octets in its wire form and that is admitted, with its name, while it is in
    /// use. An expired cut met on the way is dropped; one not admitted is passed over and left.
    ///
    /// The rule decides what is trusted (design section 8.12, "Which remembered cut is
    /// trusted"): a cut is admitted when `glue`, the glue addresses of this discovery's own root
    /// referral for the top-level domain of `name`, holds the cut's source, the address of the
    /// top-level server its chain of glue began at. Nothing else of the two root referrals is
    /// compared: not the name sets, not the NS name the address was glue of, not the order, not
    /// the glue of other servers.
    pub(crate) fn recall(
        &self,
        name: &[u8],
        deeper_than: usize,
        glue: &[IpAddr],
    ) -> Option<(Vec<u8>, Remembered)> {
        let now = Instant::now();
        let mut table = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        let mut current = name;
        while current.len() > deeper_than {
            match table.cuts.get(current) {
                Some(cut) if cut.expires <= now => {
                    table.cuts.remove(current);
                }
                Some(cut) if glue.contains(&cut.source) => {
                    #[cfg(test)]
                    {
                        let mut audit = self.audit.lock().unwrap_or_else(PoisonError::into_inner);
                        audit
                            .recalled
                            .push((current.to_vec(), cut.delegation(), now, cut.expires));
                        audit.bases.push(cut.basis);
                    }
                    return Some((current.to_vec(), cut.unpack()));
                }
                _ => {}
            }
            current = match super::iterative::parent(current) {
                Some(above) => above,
                None => break,
            };
        }
        None
    }

    /// Forgets the cut `zone` if it is still the stored referral `id`. A newer referral for
    /// it that another discovery stored in the meantime stays.
    pub(crate) fn forget(&self, zone: &[u8], id: u64) {
        let mut table = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        if table.cuts.get(zone).is_some_and(|cut| cut.id == id) {
            table.cuts.remove(zone);
        }
    }

    /// Forgets every cut below the top-level domain `tld` (wire form): something answered at a
    /// root address unlike a root server in a discovery that had `tld` from the root.
    pub(crate) fn forget_under(&self, tld: &[u8]) {
        let mut table = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        table.invalidations = table.invalidations.wrapping_add(1);
        table
            .cuts
            .retain(|zone, _| !super::iterative::is_within(zone, tld));
    }

    /// Notes, for the tests, that a discovery stored `zone` from a referral by a server of
    /// `from`.
    #[cfg(test)]
    pub(crate) fn note_stored(&self, zone: &[u8], from: &[u8]) {
        self.audit
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .stored
            .push((zone.to_vec(), from.to_vec()));
    }

    /// The names of the remembered cuts, expired ones included.
    #[cfg(test)]
    pub(crate) fn zones(&self) -> Vec<Vec<u8>> {
        self.table
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .cuts
            .keys()
            .cloned()
            .collect()
    }

    /// The number of remembered cuts, expired ones included.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.table
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .cuts
            .len()
    }

    /// Whether `zone` is remembered and not expired, whatever its source.
    #[cfg(test)]
    pub(crate) fn holds(&self, zone: &str) -> bool {
        let wire = super::testing::wire(zone);
        let now = Instant::now();
        self.table
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .cuts
            .get(&wire)
            .is_some_and(|cut| cut.expires > now)
    }

    /// The source of the remembered cut `zone`.
    #[cfg(test)]
    pub(crate) fn source_of(&self, zone: &str) -> Option<IpAddr> {
        let wire = super::testing::wire(zone);
        self.table
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .cuts
            .get(&wire)
            .map(|cut| cut.source)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inspector::testing::wire;

    fn delegation(ns: &str) -> Delegation {
        Delegation {
            names: vec![TargetName::parse(ns).unwrap()],
            glue: vec![(wire(ns), "203.0.113.1".parse().unwrap())],
            left_out: None,
        }
    }

    /// The address of `a.nic.org` in these tests.
    fn org() -> IpAddr {
        "198.51.100.10".parse().unwrap()
    }

    const DAY: u32 = 86_400;
    const LIMIT: Duration = Duration::from_secs(300);

    fn at(learned: Instant, basis: Instant, ttl: u32) -> Lifetime {
        Lifetime {
            learned,
            basis,
            ttl,
            limit: LIMIT,
        }
    }

    fn remember(memory: &CutMemory, zone: &str, ttl: u32) -> Option<u64> {
        let now = Instant::now();
        memory.remember(
            &wire(zone),
            delegation("ns.example.net"),
            org(),
            at(now, now, ttl),
        )
    }

    #[tokio::test(start_paused = true)]
    async fn a_cut_is_recalled_for_names_below_it_from_its_source_and_the_deepest_wins() {
        let memory = CutMemory::default();
        remember(&memory, "example.org", DAY);
        remember(&memory, "sub.example.org", DAY);
        let glue = [org()];
        let name = wire("www.sub.example.org");
        let (found, _) = memory.recall(&name, 4, &glue).unwrap();
        assert_eq!(found, wire("sub.example.org"));
        let (found, _) = memory.recall(&wire("www.example.org"), 4, &glue).unwrap();
        assert_eq!(found, wire("example.org"));
        // Only cuts deeper than the given length count.
        assert!(
            memory
                .recall(&name, wire("sub.example.org").len(), &glue)
                .is_none()
        );
        assert!(memory.recall(&wire("example.com"), 1, &glue).is_none());
        // Without the source address in the root's glue of now, nothing; and the cut stays.
        assert!(
            memory
                .recall(&name, 4, &["203.0.113.66".parse().unwrap()])
                .is_none()
        );
        assert!(memory.recall(&name, 4, &[]).is_none());
        assert!(memory.holds("sub.example.org"));
        // A name cut short ends the search without a match.
        assert!(memory.recall(&[7, b'e', b'x'], 1, &glue).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn a_cut_lives_for_the_shorter_of_its_ttl_and_the_limit_counted_from_its_basis() {
        let memory = CutMemory::default();
        let start = Instant::now();
        // The TTL of the referral is the shorter.
        memory.remember(
            &wire("a.org"),
            delegation("ns.a.org"),
            org(),
            at(start, start, 12),
        );
        // The life of a cut (30 s, shorter than `ns_cache_ttl`) is the shorter.
        memory.remember(
            &wire("b.org"),
            delegation("ns.b.org"),
            org(),
            at(start, start, DAY),
        );
        // Learned later, by a discovery that relied on something from the start.
        tokio::time::advance(Duration::from_secs(20)).await;
        let later = Instant::now();
        memory.remember(
            &wire("c.org"),
            delegation("ns.c.org"),
            org(),
            at(later, start, DAY),
        );
        // A TTL of zero is not kept.
        assert!(
            memory
                .remember(
                    &wire("d.org"),
                    delegation("ns.d.org"),
                    org(),
                    at(later, later, 0)
                )
                .is_none()
        );
        assert!(!memory.holds("a.org"));
        assert!(memory.holds("b.org"));
        assert!(memory.holds("c.org"));
        assert!(!memory.holds("d.org"));
        tokio::time::advance(Duration::from_secs(9)).await;
        assert!(memory.holds("b.org"));
        assert!(memory.holds("c.org"));
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(!memory.holds("b.org"));
        assert!(!memory.holds("c.org"));
        // A shorter limit (`ns_cache_ttl`) is the limit.
        let short = CutMemory::default();
        let now = Instant::now();
        short.remember(
            &wire("f.org"),
            delegation("ns.f.org"),
            org(),
            Lifetime {
                learned: now,
                basis: now,
                ttl: DAY,
                limit: Duration::from_secs(10),
            },
        );
        tokio::time::advance(Duration::from_secs(9)).await;
        assert!(short.holds("f.org"));
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(!short.holds("f.org"));
        // A limit too large to add is 30 s too.
        let unbounded = CutMemory::default();
        let now = Instant::now();
        unbounded.remember(
            &wire("e.org"),
            delegation("ns.e.org"),
            org(),
            Lifetime {
                learned: now,
                basis: now,
                ttl: DAY,
                limit: Duration::MAX,
            },
        );
        tokio::time::advance(Duration::from_secs(29)).await;
        assert!(unbounded.holds("e.org"));
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(!unbounded.holds("e.org"));
    }

    #[tokio::test(start_paused = true)]
    async fn the_table_is_bounded_and_a_short_lived_cut_does_not_push_out_a_longer_one() {
        let memory = CutMemory::default();
        for zone in 0..MAX_REMEMBERED_CUTS * 3 {
            remember(&memory, &format!("z{zone}.example.org"), DAY);
        }
        assert_eq!(memory.len(), MAX_REMEMBERED_CUTS);
        // Full of cuts that live as long: the ones stored first stay. A flood of cuts that
        // expire sooner than every one stored changes nothing either.
        let kept: Vec<String> = (0..MAX_REMEMBERED_CUTS)
            .map(|zone| format!("z{zone}.example.org"))
            .collect();
        assert!(kept.iter().all(|zone| memory.holds(zone)));
        for zone in 0..MAX_REMEMBERED_CUTS {
            assert!(remember(&memory, &format!("short{zone}.example.org"), 1).is_none());
        }
        assert!(kept.iter().all(|zone| memory.holds(zone)));
        // One that lives longer takes the place of the one that expires first.
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(remember(&memory, "new.example.org", DAY).is_some());
        assert!(memory.holds("new.example.org"));
        assert_eq!(memory.len(), MAX_REMEMBERED_CUTS);
        assert_eq!(kept.iter().filter(|zone| !memory.holds(zone)).count(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn expired_cuts_make_room_before_any_cut_in_use_is_pushed_out() {
        let memory = CutMemory::with_limit(2);
        remember(&memory, "short.org", 10);
        remember(&memory, "long.org", DAY);
        tokio::time::advance(Duration::from_secs(10)).await;
        remember(&memory, "new.org", DAY);
        assert!(memory.holds("long.org"));
        assert!(memory.holds("new.org"));
        // Full of cuts in use: the one that expires first goes.
        tokio::time::advance(Duration::from_secs(1)).await;
        remember(&memory, "newest.org", DAY);
        assert!(!memory.holds("long.org"));
        assert!(memory.holds("new.org"));
        assert!(memory.holds("newest.org"));
        // A memory with no room remembers nothing.
        let off = CutMemory::with_limit(0);
        assert!(remember(&off, "example.org", DAY).is_none());
        assert_eq!(off.len(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn the_glue_comes_back_as_it_was_given() {
        let memory = CutMemory::default();
        let names = ["ns1.example.org", "ns2.example.org"];
        let delegation = Delegation {
            names: names
                .iter()
                .map(|ns| TargetName::parse(ns).unwrap())
                .collect(),
            glue: vec![
                (wire(names[1]), "203.0.113.2".parse().unwrap()),
                (wire(names[0]), "203.0.113.1".parse().unwrap()),
                (wire(names[1]), "2001:db8::2".parse().unwrap()),
            ],
            left_out: Some(LeftOut::Addresses(9)),
        };
        let now = Instant::now();
        memory.remember(
            &wire("example.org"),
            delegation.clone(),
            org(),
            at(now, now, DAY),
        );
        let (_, back) = memory.recall(&wire("example.org"), 4, &[org()]).unwrap();
        assert_eq!(back.delegation, delegation);
        assert_eq!(back.basis, now);
        assert_eq!(back.source, org());
        // Glue of a name the delegation does not hold is not remembered at all.
        let mut stray = delegation;
        stray
            .glue
            .push((wire("ns.example.net"), "203.0.113.9".parse().unwrap()));
        memory.remember(&wire("example.com"), stray, org(), at(now, now, DAY));
        assert!(!memory.holds("example.com"));
    }

    #[tokio::test(start_paused = true)]
    async fn forgetting_under_a_top_level_domain_takes_only_its_cuts() {
        let memory = CutMemory::default();
        for zone in ["a.org", "b.a.org", "c.org", "x.net"] {
            remember(&memory, zone, DAY);
        }
        memory.forget_under(&wire("org"));
        assert_eq!(memory.len(), 1);
        assert!(memory.holds("x.net"));
    }

    #[tokio::test(start_paused = true)]
    async fn a_cut_is_forgotten_only_as_it_was_stored() {
        let memory = CutMemory::default();
        // Two referrals stored at the same instant are still two.
        let first = remember(&memory, "example.org", DAY).unwrap();
        let second = remember(&memory, "example.org", DAY).unwrap();
        assert_ne!(first, second);
        // The discovery that used the first referral cannot forget the second.
        memory.forget(&wire("example.org"), first);
        assert!(memory.holds("example.org"));
        memory.forget(&wire("example.org"), second);
        assert!(!memory.holds("example.org"));
    }
}
