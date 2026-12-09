//! The SOA of a zone as zone settings: a helper for the provider mocks whose API keeps the SOA
//! as fields of the zone rather than as a record (Cloudflare's `dns_settings`, the zone object of
//! Gcore and EdgeCenter, OVHcloud's `soa` endpoint, VK Cloud's zone).
//!
//! A mock holds one [`ZoneSoa`] per zone, changes its fields as its API's requests say, calls
//! [`ZoneSoa::zone_changed`] when the zone's records change, and publishes it with
//! [`ZoneSoa::publish`], so that [`link`](crate::link) serves it at a [`DnsMock`] and the
//! inspector can be asked for it. What a provider does with the serial is the mock's
//! [`SerialPolicy`], chosen by what the provider's documentation says; each mock states its
//! choice and its source next to it.
//!
//! The default timers of [`ZoneSoa::new`] are the mock's own (invented), not a provider's: a
//! mock whose provider documents its defaults sets them.
//!
//! [`DnsMock`]: crate::dns::DnsMock

use crate::changes::Published;

/// Who moves the serial of a [`ZoneSoa`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SerialPolicy {
    /// The provider advances it by one with every change of the zone, an SOA update included;
    /// a serial a request names is taken as it is.
    Advances,
    /// The provider never changes it, and a serial a request names is ignored.
    Stays,
    /// Only a request that names the serial changes it.
    SetByRequest,
}

/// The fields of a zone's SOA record, kept as zone settings. The fields are public; a value is
/// built with [`ZoneSoa::new`], since the struct can gain fields.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ZoneSoa {
    /// MNAME, absolute, with the trailing dot.
    pub mname: String,
    /// RNAME, absolute, with the trailing dot.
    pub rname: String,
    /// SERIAL.
    pub serial: u32,
    /// REFRESH, seconds.
    pub refresh: u32,
    /// RETRY, seconds.
    pub retry: u32,
    /// EXPIRE, seconds.
    pub expire: u32,
    /// MINIMUM, seconds.
    pub minimum: u32,
    /// The TTL of the SOA rrset, seconds.
    pub ttl: u32,
    /// Who moves the serial.
    pub policy: SerialPolicy,
}

impl ZoneSoa {
    /// An SOA with these names and policy, serial 1, and the mock's own timers: refresh 7200,
    /// retry 3600, expire 1209600, minimum 300, TTL 3600 (invented, not a provider's).
    pub fn new(mname: &str, rname: &str, policy: SerialPolicy) -> ZoneSoa {
        ZoneSoa {
            mname: absolute(mname),
            rname: absolute(rname),
            serial: 1,
            refresh: 7200,
            retry: 3600,
            expire: 1_209_600,
            minimum: 300,
            ttl: 3600,
            policy,
        }
    }

    /// The zone's records changed: the serial moves where the policy says so.
    pub fn zone_changed(&mut self) {
        if self.policy == SerialPolicy::Advances {
            self.serial = self.serial.wrapping_add(1);
        }
    }

    /// A request changed fields of the SOA, and named the serial `requested` (or none): the
    /// serial is set or moved as the policy says. Call it after the other fields were set.
    pub fn updated(&mut self, requested: Option<u32>) {
        match (self.policy, requested) {
            (SerialPolicy::Advances | SerialPolicy::SetByRequest, Some(serial)) => {
                self.serial = serial;
            }
            (SerialPolicy::Advances, None) => self.serial = self.serial.wrapping_add(1),
            (SerialPolicy::Stays, _) | (SerialPolicy::SetByRequest, None) => {}
        }
    }

    /// The record in the canonical text of `zonewright`: `<mname> <rname> <serial> <refresh>
    /// <retry> <expire> <minimum>`.
    pub fn record_text(&self) -> String {
        format!(
            "{} {} {} {} {} {} {}",
            self.mname,
            self.rname,
            self.serial,
            self.refresh,
            self.retry,
            self.expire,
            self.minimum
        )
    }

    /// Adds the SOA rrset at the zone's own name to `published`.
    pub fn publish(&self, published: &mut Published, zone: &str) {
        published.rrset(zone, zone, "SOA", Some(self.ttl), vec![self.record_text()]);
    }
}

/// `name` with the trailing dot.
fn absolute(name: &str) -> String {
    if name.ends_with('.') {
        name.to_owned()
    } else {
        format!("{name}.")
    }
}

#[cfg(test)]
mod tests {
    use super::{SerialPolicy, ZoneSoa};
    use crate::changes::Published;

    #[test]
    fn the_serial_follows_the_policy() {
        let mut advances = ZoneSoa::new(
            "ns1.example.test",
            "hostmaster.example.test.",
            SerialPolicy::Advances,
        );
        advances.zone_changed();
        assert_eq!(advances.serial, 2);
        advances.updated(None);
        assert_eq!(advances.serial, 3);
        advances.updated(Some(10));
        assert_eq!(advances.serial, 10);
        advances.serial = u32::MAX;
        advances.zone_changed();
        assert_eq!(advances.serial, 0);

        let mut stays = ZoneSoa::new("ns1.example.test", "h.example.test", SerialPolicy::Stays);
        stays.zone_changed();
        stays.updated(Some(10));
        stays.updated(None);
        assert_eq!(stays.serial, 1);

        let mut set = ZoneSoa::new(
            "ns1.example.test",
            "h.example.test",
            SerialPolicy::SetByRequest,
        );
        set.zone_changed();
        set.updated(None);
        assert_eq!(set.serial, 1);
        set.updated(Some(7));
        assert_eq!(set.serial, 7);
    }

    #[test]
    fn the_record_is_published_at_the_zone_name() {
        let mut soa = ZoneSoa::new(
            "ns1.example.test",
            "hostmaster.example.test",
            SerialPolicy::Stays,
        );
        soa.minimum = 60;
        assert_eq!(
            soa.record_text(),
            "ns1.example.test. hostmaster.example.test. 1 7200 3600 1209600 60"
        );
        let mut published = Published::new();
        soa.publish(&mut published, "example.test");
        assert_eq!(published.zones, ["example.test"]);
        let change = &published.rrsets[0];
        assert_eq!(change.rtype, "SOA");
        assert_eq!(change.name, change.zone);
        let rrset = change.rrset.as_ref().unwrap();
        assert_eq!(rrset.ttl, Some(3600));
        assert_eq!(rrset.values, [soa.record_text()]);
    }
}
