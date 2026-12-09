//! TXT value operations: the `PerRecord` shape of the value layer over the record API.
//!
//! A record has no identifier. It is identified by its owner name, its type and its content, so
//! the handle of a record is its content exactly as the API returned it, and a removal names that
//! content (`zone/remove_record` with `content`; documentation 9.18). A request therefore names
//! only our value and a foreign value cannot be part of it (`ValueGuarantee::PerValue`). The
//! value layer takes the per-name lock, reads and decides; this file maps its calls onto the
//! API:
//!
//! - read: `zone/get_resource_records` for the whole zone, in one answer; the records of type TXT
//!   whose `subname` is the name asked for, compared as names (`@` is the zone itself) by the
//!   record level's comparison (`records::is_at`);
//! - create: `zone/add_txt`, sent once, with the name relative to the zone and the value, followed
//!   by a read of the zone. The API answers `success` for a text it does not store (below), so
//!   the answer does not prove that the value is in the zone: the read does. A value that is not
//!   listed afterwards is an error, never `Created` or `Appended`. The function has no TTL
//!   parameter (documentation 9.9), so the TTL the value layer chose is not sent and the
//!   capabilities say that a TTL cannot be set;
//! - delete: `zone/remove_record` with the content the read returned, sent once, followed by a
//!   read of the zone. The API answers `success` when it removed something and `RR_NOT_FOUND`
//!   when nothing matched (observed, `api::Api::remove_record`); neither is taken as proof. The
//!   read is: a record with that content still listed is `Error::Protocol`, and one that is gone
//!   is removed, by this call or by another writer that got there first. A writer outside the
//!   process that adds the same content again between the removal and the read also leads to
//!   `Error::Protocol`: nothing more is deleted, and the caller's repeat removes the value, which
//!   is one value however many records hold it.
//!
//! A removal deletes every record at the name with that content: two identical records are one
//! value to the value layer, which also counts them as one. (The API was not seen to store two;
//! see below.)
//!
//! # What the API takes as a text
//!
//! The documentation allows "only alphanumeric characters of the ASCII set" in `text` (9.9). The
//! API does not enforce that. Observed against the live API of reg.ru on 2026-12-06 (a probe of
//! plain calls; the name servers were asked five minutes after the last write):
//!
//! - `zone/add_txt` accepted, and the listing returned unchanged, `abc-def_ghi`, a 43-character
//!   base64url text with `-` and `_`, `two words`, `v=spf1 include:_spf.example.net ~all`,
//!   `semi;colon`, `quo"te`, `back\slash` and a text of 300 letters;
//! - both name servers served the first five as written, each as one string, and the text of 300
//!   letters as two strings of 255 and 45;
//! - a text of Cyrillic letters was refused: `TEXT_CONTAINS_INVALID_CHARACTERS`, "Text contains
//!   invalid characters".
//!
//! A second probe of the same day asked the name servers about the quote and the backslash:
//!
//! - `quo"te` was accepted, listed as `quo"te` and served by both name servers as the same text:
//!   a double quote inside a text arrives unchanged;
//! - `back\slash` was accepted and listed as `back\slash`, and both name servers served
//!   `backslash`: the backslash is lost between the listing and the name servers;
//! - `"quoted"`, a text that begins and ends with a double quote, was accepted and then listed
//!   and served as `quoted`: the quotes around a text are stripped when it is stored.
//!
//! A third probe, on 2026-12-07 (`zone/add_txt`, the listing, both name servers five minutes
//! later):
//!
//! - `"open quote` and `close quote"`, a quote at one end only, were listed and served as
//!   written; `"part one" "part two"` was listed and served as `part one" "part two`: only a pair
//!   of quotes around the whole text is stripped;
//! - ` lead space` and `trail space ` were listed and served as `lead space` and `trail space`:
//!   a space at either end is dropped; `two  spaces` kept both spaces;
//! - `tab<TAB>here` was listed and served as `tabhere`: a tab is dropped; `ctrl<0x01>char` was
//!   listed and served with the 0x01;
//! - an empty `text` was refused with `NO_PARAM`; texts of 255, 256, 512 and 1024 characters
//!   were accepted and served (in strings of 255), texts of 2048 and 4096 were refused with
//!   `TEXT_TOOLONG`.
//!
//! A fourth probe, on 2026-12-07 (`txt2` and `publish`):
//!
//! - the control characters 0x02, 0x1F, 0x7F and a carriage return were listed and served as
//!   sent; a line feed was dropped, like a tab;
//! - `café`, a CJK text and a text with an emoji were refused with
//!   `TEXT_CONTAINS_INVALID_CHARACTERS`;
//! - 1100 characters were refused with `TEXT_TOOLONG`: the limit is between 1025 and 1099;
//! - `back\qslash` was listed as sent and served as `backqslash`, `two\\back` was listed as sent
//!   and served as `two\back`: the name servers read the stored text as a zone file does, a
//!   backslash escaping the character after it.
//!
//! So a DNS-01 value, which has `-` and `_`, is added as it is. The client sends a value of at
//! least one octet whose octets are all printable ASCII (0x20 to 0x7E) or one of the control
//! characters seen stored and served (0x01, 0x02, 0x0D, 0x1F, 0x7F), with no space and no control
//! character at either end and not a `"` at both ends, of any length (`records::sendable_txt`),
//! each `\` doubled (`records::txt_text`); a `"` inside the value or at one end is sent, and the
//! capabilities do not say `txt_plain_only`. It refuses before any request:
//!
//! - a value that begins and ends with `"`, a value with a space at either end, and a value with
//!   a tab or a line feed: the API stores another text;
//! - a value with text outside ASCII, which the API refuses, with another control character, and
//!   with a control character at either end (each was seen only inside a text), which were not
//!   tried;
//! - an empty value, which the API refuses.
//!
//! A text longer than the API takes is sent, and the API's refusal (`TEXT_TOOLONG`) is
//! `Error::InvalidInput`.
//!
//! Reading follows the name servers: listed content is read with `\\` as `\` and `\` before a
//! letter as the letter (`records::txt_unescape`), which is what they serve. Content with a
//! backslash before anything else, and content with a backslash and a `"` at both ends (which
//! would be decoded a second time as presentation format), was not observed; it is not decoded
//! into a value, so such a record is a foreign value that never equals ours and is never removed
//! by the TXT value operations, and the record level carries it as non-canonical data.
//!
//! # A text the API does not store
//!
//! Observed against the live API of reg.ru on 2026-12-06 (probe): at one name, `zone/add_txt`
//! of `zwprobeab`, then `zwprobeabcd`, then `ZWPROBEAB`, then `zwprobeab` again were each
//! answered `success`; the listing then held `zwprobeab` and `zwprobeabcd` only. An add of a text
//! the name already holds, and of a text that equals a held one when the case of letters is
//! ignored, is answered `success` and stores nothing.
//!
//! Consequences: a name never holds two copies of one text through the API, so a repeated add is
//! harmless; and a value that differs from a value of the name only in case cannot be added while
//! the other is there. The value layer does not send an add for a value the name holds. For the
//! case twin, the read after the add finds the value missing and its twin listed, and the
//! operation fails with `Error::Rejected` saying so. The add was sent and changed nothing; the
//! error is produced after it because the value layer hands the create no view of the records it
//! read. A value missing after a `success` without a twin in the listing is `Error::Protocol`.
//!
//! # TXT dialect
//!
//! Design sections 4.4 and 11.2: read `Auto`, write `Raw`. lego sends the value itself in `text`,
//! unquoted (providers/dns/regru/regru.go lines 147 and 170 pass `info.Value`), and the listing
//! returned every observed text as it was written, without quotes or escapes (and without the
//! quotes that had surrounded one). `Auto` reads such content as the value itself. Content that
//! starts with a quote is read as presentation format: no such content was observed (the API
//! strips a pair of surrounding quotes), and the client writes none.

use std::collections::HashMap;
use std::sync::{MutexGuard, PoisonError};

use crate::error::Error;
use crate::id::ProviderId;
use crate::locks::NameLocks;
use crate::meta::Capabilities;
use crate::name::DomainName;
use crate::record::{RrsetTtl, Txt};
use crate::redact::Detail;
use crate::values::{PerRecord, PerRecordRead, TxtBase, TxtRecord, WriteTtl};

use super::api::TXT;
use super::client::Regru;
use super::records::{
    Kind, case_twin, check_removable, is_at, not_stored, removed_more, sendable_txt, shadows,
    txt_read, txt_text, txt_unescape,
};

/// The name relative to the zone as the API spells it: `@` for the zone itself.
// Source: the documentation, 9.11 (`subname`: "@ for the domain itself") and 9.18 (`subdomain`
// `@` in the request example).
pub(super) fn subdomain<'a>(zone: &DomainName, name: &'a DomainName) -> Result<&'a str, Error> {
    match name.relative_to(zone) {
        Some("") => Ok("@"),
        Some(relative) => Ok(relative),
        None => Err(Error::name_outside_zone(name.clone(), zone.clone())),
    }
}

impl TxtBase for Regru {
    fn provider(&self) -> ProviderId {
        ProviderId::Regru
    }

    fn capabilities(&self) -> &Capabilities {
        &super::meta::META.capabilities
    }

    fn locks(&self) -> &NameLocks {
        &self.locks
    }

    /// The values the client sends (module documentation, "What the API takes as a text").
    fn check_value(&self, value: &Txt) -> Result<(), Error> {
        if sendable_txt(value) {
            return Ok(());
        }
        Err(Error::InvalidInput {
            detail: Detail::constant(
                "the client sends this provider only TXT values of printable ASCII characters \
                 and a few observed control characters, without a space or a control character \
                 at either end and not between double quotes",
            ),
            code: None,
            maybe_applied: false,
        })
    }
}

/// Most names whose last read is kept; beyond it the memory is emptied, which only skips the
/// check after a removal for an operation that is between its read and its removal just then.
const SEEN_NAMES: usize = 256;

impl Regru {
    fn seen(&self) -> MutexGuard<'_, HashMap<DomainName, Vec<String>>> {
        self.txt_seen.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Keeps the contents a read found at `name`. Every removal of the TXT value operations
    /// follows a read of the same operation, under the name's lock, so what is kept is never
    /// older than the operation that uses it.
    fn remember(&self, name: &DomainName, records: &[TxtRecord<String>]) {
        let mut seen = self.seen();
        if seen.len() >= SEEN_NAMES && !seen.contains_key(name) {
            seen.clear();
        }
        seen.insert(
            name.clone(),
            records.iter().map(|record| record.handle.clone()).collect(),
        );
    }
}

impl PerRecord for Regru {
    /// The record's content exactly as the API returned it.
    type Handle = String;

    async fn read(
        &self,
        zone: &DomainName,
        name: &DomainName,
    ) -> Result<PerRecordRead<String>, Error> {
        let records: Vec<TxtRecord<String>> = self
            .api
            .records(zone)
            .await?
            .into_iter()
            // The record level's comparison, so that both levels place a record at one name.
            .filter(|rr| is_at(rr, zone, name, Kind::Txt))
            .map(|rr| {
                let content = rr.content.unwrap_or_default();
                TxtRecord {
                    // The text the name servers serve (`records::txt_unescape`); content with a
                    // backslash before anything but a backslash or a letter is not decoded, so
                    // it never equals a value of ours.
                    value: txt_unescape(&content).and_then(|text| txt_read(&text).read(&text)),
                    // No TTL is stated or settable: the provider's.
                    ttl: Some(RrsetTtl::ProviderDefault),
                    handle: content,
                }
            })
            .collect();
        self.remember(name, &records);
        Ok(PerRecordRead::Records(records))
    }

    async fn create(
        &self,
        zone: &DomainName,
        name: &DomainName,
        value: &Txt,
        _ttl: WriteTtl,
    ) -> Result<(), Error> {
        let sub = subdomain(zone, name)?;
        let text = txt_text(value).ok_or(Error::InvalidInput {
            detail: Detail::constant("the TXT value cannot be written in this dialect"),
            code: None,
            maybe_applied: false,
        })?;
        if let Err(e) = self.api.add_txt(zone, sub, &text).await {
            // An add whose answer was lost (a timeout, a dropped connection) may have been
            // applied: the zone is read, and a value listed now is the add done. Observed against
            // the live API of reg.ru on 2026-12-07 (`live_regru_assumptions`): a `zone/add_cname`
            // got no answer within the 30 s request timeout and its record was listed afterwards.
            if e.maybe_applied()
                && let Ok(PerRecordRead::Records(now)) = self.read(zone, name).await
                && now
                    .iter()
                    .any(|record| record.handle == text || record.value.as_ref() == Some(value))
            {
                return Ok(());
            }
            return Err(e);
        }
        // The API answers `success` for a text it does not store (module documentation), so the
        // zone is read again: the value has to be listed, or the add is not reported as done.
        let PerRecordRead::Records(now) = self.read(zone, name).await? else {
            return Err(not_stored());
        };
        if now
            .iter()
            .any(|record| record.handle == text || record.value.as_ref() == Some(value))
        {
            return Ok(());
        }
        if now.iter().any(|record| shadows(&record.handle, &text)) {
            return Err(case_twin());
        }
        Err(not_stored())
    }

    async fn delete(
        &self,
        zone: &DomainName,
        name: &DomainName,
        record: &TxtRecord<String>,
    ) -> Result<(), Error> {
        let sub = subdomain(zone, name)?;
        // A record without a content is refused before its removal is sent (see
        // `records::check_removable`). The value layer removes only records that hold the value
        // being removed, which is never blank, so this is a guard, not a path in use.
        check_removable(&record.handle)?;
        // What the read of this operation found at the name, before the removal.
        let before = self.seen().remove(name).unwrap_or_default();
        // No `priority`: a TXT record is listed with `prio` 0 and removed without it (observed,
        // `api::Api::remove_record`). Whatever the answer, `success` or "nothing found", the
        // read below decides.
        self.api
            .remove_record(zone, sub, TXT, &record.handle, None)
            .await?;
        // A record with the content just named that is still listed was not removed, whether
        // the API said `success` or found nothing to remove. The comparison is by content, not
        // by value: another record that holds the same value in another spelling (quoted, say)
        // is a record of its own, which the value layer removes with its own call.
        let PerRecordRead::Records(now) = self.read(zone, name).await? else {
            return Ok(());
        };
        // The other records that were listed at the name before the removal have to be listed
        // after it: how the API matches a content was observed for one case only
        // (`records::removed_more`, which also says what the check cannot tell). The loss is
        // looked for first, so that a removal that took another record and left the named one
        // is reported as the loss it is.
        let lost = before
            .iter()
            .filter(|content| **content != record.handle)
            .any(|content| !now.iter().any(|r| r.handle == *content));
        if lost {
            return Err(removed_more());
        }
        if now.iter().any(|r| r.handle == record.handle) {
            return Err(Error::Protocol {
                detail: Detail::constant(
                    "the provider did not remove the value: it is still in the zone",
                ),
                maybe_applied: false,
            });
        }
        Ok(())
    }
}
