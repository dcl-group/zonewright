//! TXT value operations: the `WholeSet` shape of the value layer over the rrset API.
//!
//! The rrset is the native unit and is replaced whole, without a condition the provider checks,
//! hence `ValueGuarantee::ReadThenWrite`. No source documents a call that adds or removes one
//! value: lego and dns-update both read the rrset and write it back whole (lego `AddRRSet`,
//! dns-update `add_to_rrset` and `remove_from_rrset`). The value layer takes the per-name lock,
//! reads, computes the new member list and calls [`WholeSet::write`] or [`WholeSet::delete`];
//! this file maps those onto the rrset primitives of the core, which the record layer shares:
//!
//! - read: the TXT rrset of the name (`GET …/{name}/TXT`);
//! - write without a prior set: a create (`POST`) with the configured or requested TTL;
//! - write over a prior set: a replacement (`PUT`) with the full record list and the TTL as read;
//! - delete: the last value is removed by deleting the rrset, as dns-update's
//!   `remove_from_rrset` does when no record remains.
//!
//! lego's cleanup deletes the whole TXT rrset at the name, values of other writers included
//! (`DeleteRRSet`); this client does not (hard rule 2).
//!
//! TXT dialect (design sections 4.4 and 11.2): a record's `content` is one string, read and
//! written by the rules of the provider's [`TxtForm`] (`content::read_txt` and
//! `content::write_txt`, the rules the record level uses too; `content.rs` gives them and their
//! sources). Content in any other form, or a string those rules do not settle, is never a value
//! of ours: an add puts the value next to it, a remove leaves it. Gcore's form (`Escaped`) writes
//! any value but the empty one, one with a NUL octet and one that is not UTF-8, which are refused
//! before any request ([`TxtBase::check_value`]); EdgeCenter's (`Plain`) takes only plain values
//! (`Capabilities::txt_plain_only`), the form of an ACME value: no source says how its API treats
//! a quote, a backslash or a non-ASCII byte inside the string, and the observations of Gcore's
//! API are not assumed to hold for it.
//!
//! A write or a delete whose outcome is unknown (an error with `maybe_applied`, such as a `5xx`;
//! no write is repeated) is settled by a new read: an add is done when the value is published
//! now, a replacement when the rrset holds exactly the records written, a delete when the rrset is
//! gone; otherwise the error stands. Observed against the live API of Gcore on 2026-12-07
//! (`live_gcore_assumptions`): two clients created one TXT rrset with the same value at once, one
//! `POST` was answered `200` and the other `500` ("internal server error"), and the rrset held the
//! value once afterwards. This is the client's own logic, not a form of one API, so EdgeCenter's
//! client, which shares it, settles such an error in the same way.
//!
//! Disabled records (design section 3.4): a disabled record is not published, so it never counts
//! as holding a value and is written back as it was; a value being added that a disabled record
//! already holds is enabled rather than duplicated.

use serde_json::Value;

use crate::error::Error;
use crate::id::ProviderId;
use crate::locks::NameLocks;
use crate::meta::Capabilities;
use crate::name::DomainName;
use crate::record::{RrsetTtl, Txt};
use crate::redact::Detail;
use crate::values::{Member, SetRead, SetState, TxtBase, TxtRecord, TxtSet, WholeSet, WriteTtl};

use super::api::{Record, Rrset, TXT};
use super::{Core, TxtForm, content, not_plain};

impl TxtBase for Core {
    fn provider(&self) -> ProviderId {
        self.flavor.provider
    }

    fn capabilities(&self) -> &Capabilities {
        self.flavor.capabilities
    }

    fn locks(&self) -> &NameLocks {
        &self.locks
    }

    /// A value the provider's form does not write is refused before any request.
    fn check_value(&self, value: &Txt) -> Result<(), Error> {
        match content::write_txt(self.flavor.txt, value) {
            Some(_) => Ok(()),
            None => Err(unwritable()),
        }
    }
}

impl WholeSet for Core {
    type Handle = Record;
    type Snapshot = Rrset;
    /// Nothing: the zone name is the key of every path.
    type Context = ();

    async fn read(&self, zone: &DomainName, name: &DomainName) -> SetRead<Record, Rrset, ()> {
        let rrset = self.read_rrset(zone, name, TXT).await?;
        if rrset.as_ref().is_some_and(|rrset| rrset.dynamic) {
            return Err(not_plain());
        }
        Ok(SetState {
            context: (),
            set: rrset.map(|rrset| txt_set(self.flavor.txt, rrset)),
        })
    }

    async fn write(
        &self,
        zone: &DomainName,
        name: &DomainName,
        _: &(),
        prior: Option<&Rrset>,
        members: &[Member<'_, Record>],
        ttl: WriteTtl,
    ) -> Result<(), Error> {
        let records = records(self.flavor.txt, members)?;
        let written = match prior {
            None => {
                let ttl = self.new_ttl(ttl);
                self.create_rrset(zone, name, TXT, &records, ttl).await
            }
            // An existing rrset keeps its TTL (design section 3.6); an answer without one gets
            // the setting, the only number the client has.
            Some(prior) => {
                let ttl = prior.ttl.unwrap_or(self.ttl);
                self.replace_rrset(zone, name, TXT, &records, ttl).await
            }
        };
        match written {
            Err(e) if e.maybe_applied() => {
                let added = members.iter().find_map(|member| match member {
                    Member::Added(value) => Some(*value),
                    Member::Kept(_) => None,
                });
                let settled = match self.read_rrset(zone, name, TXT).await {
                    Ok(Some(now)) if !now.dynamic => match added {
                        Some(value) => holds(self.flavor.txt, &now, value),
                        None => same_records(&now.records, &records),
                    },
                    _ => false,
                };
                if settled { Ok(()) } else { Err(e) }
            }
            other => other,
        }
    }

    async fn delete(
        &self,
        zone: &DomainName,
        name: &DomainName,
        _: &(),
        _: &Rrset,
    ) -> Result<(), Error> {
        match self.delete_rrset(zone, name, TXT).await {
            // A delete whose outcome is unknown is done when the rrset is gone.
            Err(e) if e.maybe_applied() => match self.read_rrset(zone, name, TXT).await {
                Ok(None) => Ok(()),
                _ => Err(e),
            },
            other => other,
        }
    }
}

impl Core {
    /// The TTL of a new rrset: the caller's, else the configured one.
    fn new_ttl(&self, ttl: WriteTtl) -> u32 {
        match ttl {
            WriteTtl::New(Some(RrsetTtl::Explicit(ttl)))
            | WriteTtl::Existing(Some(RrsetTtl::Explicit(ttl))) => ttl.as_secs(),
            // No default TTL a read shows: the layer never passes it, and the setting stands in.
            WriteTtl::New(None | Some(RrsetTtl::ProviderDefault))
            | WriteTtl::Existing(None | Some(RrsetTtl::ProviderDefault)) => self.ttl,
        }
    }
}

/// The value layer's view of an rrset.
fn txt_set(form: TxtForm, rrset: Rrset) -> TxtSet<Record, Rrset> {
    let ttl = rrset.ttl.and_then(|ttl| RrsetTtl::from_secs(ttl).ok());
    let records = rrset
        .records
        .iter()
        .map(|record| TxtRecord {
            value: decode(form, record),
            ttl,
            handle: record.clone(),
        })
        .collect();
    TxtSet {
        records,
        ttl,
        snapshot: rrset,
    }
}

/// The published value of a record: `None` for a disabled record and for content in another
/// form, which are kept as they are and never equal a value.
fn decode(form: TxtForm, record: &Record) -> Option<Txt> {
    if record.enabled {
        content::read_txt(form, &record.content)
    } else {
        None
    }
}

/// The records to write: those kept, unchanged, then the value added, unless a disabled record
/// holds it already, which is enabled instead.
fn records(form: TxtForm, members: &[Member<'_, Record>]) -> Result<Vec<Record>, Error> {
    let mut records: Vec<Record> = members
        .iter()
        .filter_map(|member| match member {
            Member::Kept(record) => Some(record.handle.clone()),
            Member::Added(_) => None,
        })
        .collect();
    for member in members {
        let Member::Added(value) = member else {
            continue;
        };
        let disabled_copy = records
            .iter_mut()
            .find(|r| !r.enabled && content::read_txt(form, &r.content).as_ref() == Some(*value));
        match disabled_copy {
            Some(record) => record.enabled = true,
            None => {
                let text = content::write_txt(form, value).ok_or_else(unwritable)?;
                records.push(Record::new(vec![Value::String(text)]));
            }
        }
    }
    Ok(records)
}

/// The rrset holds `value` in an enabled record.
fn holds(form: TxtForm, rrset: &Rrset, value: &Txt) -> bool {
    rrset
        .records
        .iter()
        .any(|record| decode(form, record).as_ref() == Some(value))
}

/// The two record lists hold the same records, by content and `enabled`, in any order.
fn same_records(now: &[Record], written: &[Record]) -> bool {
    let key = |records: &[Record]| {
        let mut keys: Vec<String> = records
            .iter()
            .map(|r| format!("{}{}", r.enabled, Value::Array(r.content.clone())))
            .collect();
        keys.sort();
        keys
    };
    key(now) == key(written)
}

/// A value the provider's form does not write.
fn unwritable() -> Error {
    Error::InvalidInput {
        detail: Detail::constant(
            "the provider's encoding of this TXT value is not established (at Gcore: an empty \
             value, a NUL octet or data that is not UTF-8)",
        ),
        code: None,
        maybe_applied: false,
    }
}
