//! Record-level operations: the `PerRecord` shape of the record layer (`crate::rrsets`) over the
//! record API, inside the zone protocol that staged changes require; the listing of a zone; and
//! the mapping between the API's record elements and `RecordData`.
//!
//! # Staged changes
//!
//! Every edit (`PUT …/records` with one record, `DELETE …/records/{id}`) is staged, and nothing is
//! published until a commit, which publishes every staged change of the zone at once (Docs 4.3.1,
//! 4.5.1, 4.5.3). The record layer decides which records to create and which to delete and calls
//! [`PerRecord::create`] and [`PerRecord::delete`] on a [`RecordOp`], which exists for one
//! operation and keeps the protocol of the TXT value operations (design section 11.3):
//!
//! - its read takes the zone lock (after the name lock the layer holds) and keeps it until the
//!   operation has ended, commit included; a zone with staged changes this process did not make,
//!   or cannot show to be its own (an unconfirmed mark, see `Mark`), is `Error::Rejected`;
//!   staged changes of this process left by an earlier operation under a confirmed mark are
//!   committed or rolled back first, as their mark says;
//! - before its first edit the zone is marked "staged changes of this process, to be rolled
//!   back": an operation that fails or is dropped part-way leaves a mark that makes the next
//!   operation discard its edits, never publish them;
//! - after the layer has returned with every edit staged ([`RecordOp::finish`]) the mark becomes
//!   "to be committed" and the zone is committed once for the whole operation (up to three
//!   attempts). The published rrset thus goes from the old set to the new one in one step: a
//!   replacement is never published half-applied. `atomic_rrset_write` stays false all the
//!   same, since it says whether a replacement is one request. A commit the provider refuses
//!   for what is staged is not repeated: the operation's edits are rolled back and the refusal
//!   is the result (`Nicru::commit_own`);
//! - after the layer has returned an error with edits possibly staged, the zone is listed again
//!   and rolled back (Docs 4.2) if it has staged changes; an edit that was certainly refused
//!   stages nothing and only clears the mark. A commit or rollback whose attempts all fail is
//!   followed by one more listing: a clean zone loses its mark, staged changes confirm it, and a
//!   failed listing leaves it unconfirmed. A mark confirmed after an attempt of unknown outcome
//!   is unsure, and nothing is rolled back under it (see `Mark`).
//!
//! The commit and the rollback happen after the record layer has released the name lock, which
//! `crate::rrsets` holds only inside its functions, but while the zone lock is still held: every
//! operation of this client in the zone, on any name, waits for that lock, so operations on one
//! name stay serialized.
//!
//! The API has no edit call, so a TTL change of a record that stays is staged as a new record
//! with the same value and the new TTL (none for the zone's default, which a record without
//! `<ttl>` takes, Docs 4.6) followed by the deletion of the old one (for a CNAME or
//! DNAME the deletion first, so that two records of the type are never staged at once), and a
//! CNAME or DNAME is replaced by a deletion and a creation (`updates_in_place` false); both are
//! published by the one commit.
//!
//! A TXT record re-created for a TTL change is sent with exactly the `string` elements the
//! listing showed for it, in either reading ([`relisted_strings`]), never with its value cut
//! again: the record of another writer keeps its strings (design section 3.5, "a write of the
//! joined reading never changes the strings of a record the provider holds and the set
//! keeps"). A listed element of more than 255 octets is sent again as that one element, which
//! the API took (one `string` of 300 and of 1000 octets, observed on 2026-12-07 and 2026-12-08,
//! note 3) and served in cuts of 255; the re-created record is thus the record as listed. A
//! listed record whose elements the client could not send as they are (an empty one, a
//! character [`writable_char`] refuses, a space at the end or two in a row, which the API would
//! rewrite, or more than [`VALUE_MAX`] octets in all) keeps its TTL: the change is
//! `Error::InvalidInput`, and nothing is published. The check runs record by record while the
//! change is staged, so a record handled before the refused one may already have its
//! re-creation staged; the operation rolls back the edits it staged and commits nothing.
//!
//! # Reads
//!
//! `get_rrset` and `list_rrsets` take the zone lock too, so they never see this process's edits
//! between staging and commit, and they first settle staged changes this process left behind
//! under a confirmed mark (commit or rollback, as the mark says), as a write does; under an
//! unconfirmed mark they refuse the zone, as a write does. The record listing shows the staged
//! state of the zone, not the published one. The documentation does not say so ("resource
//! records which are already created in the zone file", Docs 4.5.2). Observed against the live
//! API of nic.ru on 2026-12-06 (plain requests, in a zone left with one staged record): `GET
//! …/records` listed the record that was staged and never committed, with an identifier of its
//! own, next to the committed records, and both the listed `zone` element and the zone in `GET
//! /zones` had `has-changes="true"`; after a rollback the record was gone from the listing and
//! both attributes were `false`. A zone with other staged changes, by `GET /zones` or by the
//! `has-changes` attribute of the record listing itself, is therefore not read:
//! `Error::Rejected`.
//! The same check makes a write refuse a zone in which a foreign edit was staged between its zone
//! lookup and its record listing.
//!
//! # Elements per type
//!
//! Source of every row: Docs 4.6 and the type's subsection (`api::SHAPES`); "Docs" is the
//! provider's request description cited in `api.rs`, opened for this client on 2026-11-14 in the
//! Internet Archive copy.
//!
//! | Type  | Element and fields → canonical text                                   | Written |
//! | ----- | --------------------------------------------------------------------- | ------- |
//! | A     | `<a>IP</a>` (4.6.2)                                                   | yes     |
//! | AAAA  | `<aaaa>ipv6</aaaa>` (4.6.3)                                           | yes     |
//! | CNAME | `<cname><name>` (4.6.4) (1)                                           | yes     |
//! | NS    | `<ns><name>` (4.6.5) (1)                                              | yes (2) |
//! | MX    | `<mx><preference>`, `<exchange><name>` → `pref exchange` (4.6.6) (1)  | yes     |
//! | SRV   | `<srv>` `priority`, `weight`, `port`, `<target><name>` (4.6.7) (1)    | yes     |
//! | PTR   | `<ptr><name>` (4.6.8) (1)                                             | yes     |
//! | TXT   | `<txt>(<string>text</string>)+` (4.6.9) (3)                           | yes     |
//! | DNAME | `<dname><name>` (4.6.10) (1)                                          | yes     |
//! | SOA   | `<soa>` `mname/name`, `rname/name` and five numbers (4.6.1) (1)       | no      |
//! | CAA   | `<caa>` `flags`, `tag`, `value` → `flags tag "value"` (not documented) (5) | yes (5) |
//! | HINFO, NAPTR, RP | 4.6.11 to 4.6.13                                           | no (4)  |
//!
//! (1) Domain names. Every example of the documentation writes them absolute with the trailing
//! dot (4.5.1, 4.5.2 and each subsection), and 4.6.8 says the PTR host name is "absolute host
//! name (with the dot at the end of the name)". They are written so. A name whose canonical
//! text needs a backslash escape is not written: no source shows how the API takes one. The
//! root (`.`) is written as `<name>.</name>`, as the NAPTR example of 4.6.12 shows it.
//!
//! A name read with the trailing dot is absolute; one read without it is a name relative to
//! the zone and reads as the absolute name below the zone (`ns.label` in the zone
//! `example.org` as `ns.label.example.org.`). The documentation does not say so. Observed
//! against the live API of nic.ru on 2026-12-06 (`live_nicru_probes` and two probes of plain
//! requests): an NS, a CNAME and an MX record sent with the target `ns.<label>.<zone>.`,
//! absolute with the trailing dot as this client writes every name, were listed with the
//! target `ns.<label>`, in `name` and `idn-name` alike, in the answer to the `PUT`, in the
//! listing while they were staged and in the listing after the commit; a CNAME sent with the
//! target `target.example.net.` and the provider's own NS and MX records, whose targets are
//! outside the zone, were listed absolute with the trailing dot. So the provider states every
//! target inside the zone relative, whatever form it was sent in, and what is read equals
//! what was written and what the name servers answer. The rule is applied to every name the
//! client reads in a value: NS, CNAME and MX as observed, and SRV, PTR, DNAME and the two
//! names of SOA by inference. They are the same `name` element (4.6), the zone-file
//! convention the listing follows for owner names gives a dotless name no other meaning, and
//! a provider that turns an absolute name inside the zone into a relative one in three
//! elements would have to treat the others differently for the inference to be wrong; read
//! as non-canonical data instead, such a set could not be written back unchanged. Observed
//! against the live API of nic.ru on 2026-12-07 (a probe of plain requests, and
//! `live_nicru_assumptions`): a PTR and a DNAME target inside the zone were listed relative as
//! well, so the rule is observed for PTR and DNAME too (for SRV only through the client: the
//! live test's SRV sets with a target inside the zone read back equal on 2026-12-07, which the
//! relative reading explains; the raw listing was not seen); the letter case of a name is kept as sent (`HOST.label` listed so; the client compares names
//! without regard to case); and a CNAME, MX, PTR and DNAME target that is the zone itself,
//! sent as the zone's absolute name, was listed as `@`, and a CNAME, MX and PTR so listed were
//! served as the zone's name. `@` inside a value is therefore read as the zone itself, and the
//! client writes the zone's absolute name for it. An empty name inside a value was not
//! observed and is carried as non-canonical data.
//!
//! What the provider checks at the commit, observed on the same day: a DNAME target inside the
//! zone needs an address record there as an NS target does (a DNAME to the zone itself, which
//! had no address record at its apex, was refused with `409`, code 4019, "Address record for
//! host '@' not found in current zone"; a DNAME to a name with an A record was committed); an
//! AAAA record at the target's name satisfies the check of an NS target; a wildcard that covers
//! the name and a CNAME at it do not (both refused with code 4019); an MX and an SRV target
//! inside the zone at which nothing exists were committed. The client makes none of these
//! checks itself (see below); the refusal at the commit is answered by a rollback.
//!
//! SRV owner names, observed against the live API of nic.ru on 2026-12-07 (`live_nicru_assumptions`
//! and a probe of plain requests, each name staged with `PUT …/records`, the accepted ones
//! committed, listed and asked at every name server): the API took `label._sip._tcp` and
//! `_sip._tcp.label` (stored as sent; the first served by every name server, the second listed),
//! and refused at the `PUT`, with `409`, code 4315, "Invalid label for service name and protocol
//! '…' for SRV record. Use format 'Descriptive name'._service._protocol or _service._protocol RFC
//! 2782, 6763": `_svc._tcp.label`, `_x._tcp` and `label._x._udp` (`_svc` and `_x` a service no
//! registry lists), `label._1._2`, `label.sip._tcp` (no underscore) and `a.label._sip._tcp` (two
//! labels before the service). The client writes an SRV record whose relative name is
//! `_service._protocol` followed by any labels, or one label and then `_service._protocol`, the two
//! labels each beginning with `_`; any other SRV name is refused before any write
//! (`Error::InvalidInput`). Which service labels the API takes is its own list (it took `_sip` and
//! refused names no registry lists); the client does not keep a copy of it, and a name with a
//! service the API does not take is refused by the API at the `PUT`, before anything is staged
//! (`Error::Rejected`, code 4315).
//!
//! The same runs showed what the provider checks at the commit and not at the edit: an NS
//! record whose target `ns.<label>` had no address record in the zone was accepted by `PUT
//! …/records` and refused by every commit (`409`, code 4019, "Address record for host
//! `ns.<label>` not found in current zone. Add necessary record or enter absolute value").
//! Writing the target absolute is not a way around the check: an absolute name inside the
//! zone is the same host to the provider. With an A record at `ns.<label>` staged in the same
//! change, the NS record was committed (200). A CNAME record whose target is a name inside
//! the zone at which nothing exists was staged and committed (200) as well, so the check is
//! about NS (and DNAME, below) as far as observed. The client does not make this check itself
//! before it stages an NS record. What satisfies it was observed on 2026-12-07 (below: an AAAA
//! record does, a wildcard covering the name and a CNAME at it do not; MX and SRV targets are
//! not checked: each committed with a target inside the zone at which nothing exists); a check
//! of the client's own
//! that is stricter than the provider's would refuse writes the provider accepts (the committed
//! CNAME shows how easily a guess would be), and one that is looser changes nothing. The
//! provider's refusal at the commit is exact, and the client answers it by rolling its
//! staged edits back and returning the refusal (`Nicru::commit_own`), which costs a commit
//! and a rollback and leaves nothing behind (`live_nicru_assumptions` passed against the
//! live API on 2026-12-06: the refused commit was followed by one rollback answered 200,
//! and the zone took writes afterwards).
//! (2) Not at the zone apex (design section 3.4; refused by the record layer).
//! (3) TXT dialect `Raw` on read and write, as for the TXT value operations: the example of 4.6.9
//! carries `Location this machine: City` in a `string` element for the record
//! `IN TXT "Location this machine: City"`, so a string is the text itself, spaces included, and a
//! record holds one or more strings of "up to 255 bytes".
//!
//! Observed against the live API of nic.ru on 2026-12-07 (a probe of plain requests: one TXT
//! record per value staged with `PUT …/records`, one commit, the listing, and the answers of the
//! zone's name server): the text of each `string` element is taken literally as one
//! character-string, with no escape processing. `plain`, `two words`, `semi;colon k=v`, `a"b`
//! (sent XML-escaped as `a&quot;b`), `a\b`, `café` (raw UTF-8), `"quoted words"` (the quotes
//! part of the string), `a\\b` (two backslashes) and `caf\195\169` were each accepted (200),
//! listed after the commit exactly as sent, and served exactly so: `"a\"b"`, `"a\\b"`,
//! `"\"quoted words\""`, `"a\\\\b"`, `"caf\\195\\169"` (the literal text, not two octets) and
//! `"caf\195\169"` for the raw `café`. A record of two `string` elements was listed and served
//! as those two strings; one `string` of 300 `x` was accepted, listed whole and served as
//! strings of 255 and 45 octets.
//!
//! So a value is written as its text, XML-escaped (`api::add_request`), and read as the text of
//! its strings joined. A value longer than 255 octets is written as several strings of at most
//! 255 octets, as the documentation states the limit and as the observed two-string record
//! shows, rather than as one long string: the API accepted one of 300 octets, but no source
//! states how long one may be. The record model compares TXT data as the octets of all its
//! strings together, wherever the strings are cut (design section 4.4), so the value read and
//! the value served equal the value written either way. A cut falls between two characters
//! (an element's text is characters, not octets) and where neither side of the cut is a space.
//!
//! A second probe of plain requests on 2026-12-07 showed what the API does with white space and
//! other edges, each listed after the commit: a space at the end of a string is removed
//! (`trailing space ` listed as `trailing space`, and served so); two spaces in a row become one
//! (`two  spaces` listed and served as `two spaces`); a tab, a line feed and a carriage return
//! each become a space; a space at the start is kept in the listing (how it is served was not
//! seen: the name servers had not yet published the record when they were asked); U+007F is
//! kept and served as `\127`; an empty `string` is refused (`409`, code 4305, "One of text
//! blocks in TXT record is empty or longer than 65535 characters"); `&#1;` is refused as XML
//! that is not well formed (`400`, code 4008, "Invalid structure XML."); a `txt` element without
//! a `string` is stored as `_`; strings of 255 and 256 octets are taken.
//!
//! A third probe of plain requests on 2026-12-07 (each value staged with its own `PUT`, the
//! accepted ones committed and listed): `a&amp;b`, `a&lt;b`, `a&gt;b` and `a&apos;b` were listed
//! as `a&b`, `a<b`, `a>b` and `a'b`; ` leading space` and a second string ` second` after one of
//! 255 octets kept their leading space; U+0080 and U+009F were kept; `&#2;`, `&#31;`, `&#xFFFE;`
//! and `&#xFFFF;` were refused as XML that is not well formed (`400`, code 4008); one string of
//! 1000 and one of 65535 octets were taken, one of 65536 refused (`409`, code 4305). The name
//! servers served none of that probe's records within 15 minutes, its own leading-space record
//! included, so how a leading space, U+0080 and U+009F are served was not seen.
//!
//! Probes of plain requests on 2026-12-08, with every record committed and asked at every name
//! server: ` leading space` was served with its leading space; `a&b`, `a<b`, `a>b` and `a'b` as
//! that text; U+0080 and U+009F as their UTF-8 octets (`\194\128`, `\194\159`); one string of
//! 1000 octets as strings of 255, 255, 255 and 235; a string of exactly 255 octets followed by
//! the string ` second` as three strings, the 255 octets, an empty string and ` second` (the
//! value, all strings together, is unchanged; the record model compares it so). `&#2;`, `&#31;`,
//! `&#xFFFE;` and `&#xFFFF;` were refused again (`400`, code 4008). A record holding one string
//! of 65535 octets was taken and committed, and afterwards a record committed after it was not
//! served by any name server within 15 minutes: the zone was no longer published until the
//! record was deleted. The client therefore writes a value with a leading space and U+0080 to
//! U+009F. Values of 2000, 4000, 8000, 16000 and 32000 octets, written in strings of 255 octets,
//! were each committed and served in full by every name server (a further probe of 2026-12-08);
//! nothing between 32000 and 65535 octets was tried. The client refuses before any write a value
//! longer than 32000 octets, the longest seen published.
//!
//! Refused after the read and before any write (by the TXT value operations before any request),
//! as not established, not expressible, or changed by the API: an empty value (refused by the
//! API); a value that ends with a space or holds two spaces in a row
//! (the API changes it, so it would not read back as written); a value that starts with a space,
//! or that cannot be cut without a space at the edge of a string (not observed served); octets
//! that are not valid UTF-8 (XML text carries characters, and the API takes `\DDD` literally,
//! so no form for them is known); control characters (U+0000 to U+001F, U+007F to U+009F: tab,
//! line feed and carriage return become a space, U+0001, U+0002 and U+001F are refused as XML,
//! U+007F to U+009F were kept but their serving was not seen) and U+FFFE and U+FFFF, which are
//! not XML characters and which the API refuses. `&`, `<`, `>` and `'` go through the same XML
//! escaping as `"` (`&amp;`, `&lt;`, `&gt;`, `&apos;`), each observed to be stored as the
//! character.
//!
//! TXT strings kept (`TxtBoundaries::Kept`, design section 4.4), with limits. A kept write sends
//! each string of the record as one `string` element (two elements were listed and served as two
//! strings, observed on 2026-12-07). The API lists the elements as sent, but its name servers
//! serve a record whose elements come near 255 octets cut otherwise. Observed against the live
//! API of nic.ru on 2026-12-09 (a probe of plain requests: four records staged with one `PUT`
//! each, one commit, the listing, and every name server asked), each record listed as sent:
//! the elements 255, 255 and `x` were served as five strings, 255, an empty string, 252, `aaa`
//! and `x`; one element of 510 octets as 255 and 255; 254 and `x` as 254, a string of one space,
//! and `x`; `x` and 255 as `x`, 251 and 4. With the shape of 2026-12-08 (255 and ` second`
//! served as 255, an empty string and ` second`) and the elements `part one`, `part two` served
//! as listed (2026-12-07), every observation is what the name servers serve when the elements
//! are joined into one text with `" "` between two of them and that text is cut into pieces of
//! 255 octets, each piece then read as a quoted string (a `" "` left whole in a piece separates
//! two strings, one cut through separates them otherwise). So the elements appear to be served as
//! listed exactly when that text fits one piece; that is the rule's prediction, not an
//! observation for every length. The client counts the text ([`record_text_len`]: the elements,
//! a quote or a backslash in them twice, as it would be escaped, and three octets between two
//! elements) and offers the kept reading only for the forms seen served as listed
//! ([`kept_form_seen`], decision 149 (8)): one string whose text is at most [`RECORD_TEXT_MAX`]
//! (254) octets, the limit the client has for one string, and two strings whose text is at most
//! [`TWO_TEXT_MAX`] (19) octets, the record `part one`, `part two` of 2026-12-07 being the
//! longest seen. Not covered, and refused: two strings whose text is between 20 and 254 octets,
//! and three strings or more, which the rule says are served as listed but which were not tried.
//! How an element with a quote or a backslash, or one of more than 255 octets outside ASCII, is
//! cut was not observed.
//!
//! Refused with `Error::InvalidInput` after the read and before any write ([`kept_txt_strings`]),
//! besides the forms the joined reading refuses: a form not seen as above (among others any
//! string of 254 or 255 octets beside another, and two strings of 126 octets), an empty string
//! (refused by the API, `409`, code 4305), and a string that ends with a space or holds two
//! spaces in a row (the API rewrites them; tab, line feed and carriage return are control
//! characters, refused as above). A kept read ([`read_record_with`]) takes the `string`
//! elements of a record of a form seen as its strings; one element of more than 255 octets of
//! ASCII without a quote or a backslash as its cuts of 255, as served (300, 510 and 1000 octets,
//! observed); every other record, an empty element included, as non-canonical data preserving
//! the listed elements, since what the name servers serve for it is cut otherwise than listed
//! or was not seen.
//!
//! (4) The crate has no canonical text for these types (design section 4.7); a listing carries
//! them as non-canonical data and they are not among `record_types`. Observed against the live API
//! of nic.ru on 2026-12-07 (a probe of plain requests): HINFO, NAPTR and RP records in the shapes
//! of 4.6.11 to 4.6.13 were each taken, committed, listed in those shapes and served by every
//! name server (the NAPTR flags `S` served as `s`); a CAA record in the element
//! `<caa><flags>0</flags><tag>issue</tag><value>…</value></caa>`, which no source documents, was
//! taken by the `PUT` (it was rolled back, not committed). The client writes none of these
//! three, for the reason above.
//!
//! (5) CAA has no element in the documentation. Observed against the live API of nic.ru on
//! 2026-12-08 (a probe of plain requests): three CAA records at one name, `<caa>` with
//! `<flags>0</flags><tag>issue</tag><value>ca.example.net</value>`, flags 0 with tag `issuewild`
//! and value `;`, and flags 128 with tag `iodef` and value `mailto:security@example.net`, were
//! taken by one `PUT`, committed, listed in that element and served by every name server as
//! `0 issue "ca.example.net"`, `0 issuewild ";"` and `128 iodef "mailto:security@example.net"`.
//! The client writes a CAA record in that element when its value is printable ASCII without a
//! space, `"` or `\` (the forms seen); another value is not written, since how the API takes a
//! value that would need quoting or escaping was not seen. A listed CAA record is read as
//! `flags tag "value"` under the same condition, otherwise as non-canonical data.
//!
//! Owner names are written relative to the zone, `@` for the apex, as the TXT value operations
//! do (lego fixtures and Docs 4.5.1), in Punycode. A TTL is written in seconds; one read in BIND
//! form (Docs 4.6) is converted. The API documents no disabled records, comments or other
//! attributes the model does not carry.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

use crate::error::Error;
use crate::id::ProviderId;
use crate::locks::{NameGuard, NameLocks};
use crate::meta::Capabilities;
use crate::name::{DomainName, TargetName};
use crate::provider::{SkipReason, ZoneListing};
use crate::record::{
    Caa, CharacterStrings, Mx, RecordData, RecordType, RrsetTtl, Srv, Ttl, Txt, TxtBoundaries,
    TxtDialect, singleton,
};
use crate::redact::Detail;
use crate::rrsets::{
    self, Listing, Neighbors, PerRecord, RecordUpdate, RecordsRead, RrsetBase, SetTtl, Stored,
};
use crate::stop;

use super::Pending;
use super::api::{Content, EditError, Rr, Shape, TXT, shape};
use super::client::{Commit, Nicru, foreign, keep};
use super::txt::FOREIGN_CHANGES;

/// How TXT data is read: each `string` is the text itself (module documentation, note 3).
const TXT_READ: TxtDialect = TxtDialect::Raw;

/// How TXT data is written.
const TXT_WRITE: TxtDialect = TxtDialect::Raw;

/// The most bytes one `string` of a TXT record holds.
// Source: Docs 4.6.9 ("text — arbitrary binary data record, up to 255 bytes").
const STRING_MAX: usize = 255;

/// The longest TXT value the client writes, in octets: the longest seen published (module
/// documentation, note 3).
// Observed against the live API of nic.ru on 2026-12-08 (probes of plain requests): a value of
// 1000 octets in one `string` was taken, committed and served by every name server; one `string`
// of 65535 octets was taken and committed (`200`), after which no later commit of the zone was
// served by the name servers within 15 minutes, until the record was deleted. The probe `txtlen`
// of the same day wrote values of 2000, 4000, 8000, 16000 and 32000 octets, each as one record in
// strings of 255 octets as the client writes them: each was taken, committed and served in full by
// every name server within 50 to 150 s, and the zone stayed published. Lengths between 32000 and
// 65535 were not tried; the bound is the longest seen published.
const VALUE_MAX: usize = 32_000;

/// Why a zone with staged changes is not read.
pub(super) const STAGED_READ: &str = "the zone has staged changes that are not committed; its record \
     listing could show them as if they were published, so it is not read until they are \
     committed or rolled back";

// ---- Reading -------------------------------------------------------------------------------------

/// A value as the API listed it, for a record of type `rtype`: canonical where its fields parse,
/// non-canonical otherwise (design section 4.9).
pub(super) fn read_record(rtype: RecordType, rr: &Rr, zone: &DomainName) -> RecordData {
    match rtype {
        RecordType::TXT => read_txt(rr),
        RecordType::A | RecordType::AAAA => read_address(rtype, &rr.fields, zone),
        RecordType::CNAME | RecordType::NS | RecordType::PTR | RecordType::DNAME => {
            read_target(rtype, &rr.fields, zone)
        }
        RecordType::MX => read_mx(&rr.fields, zone),
        RecordType::SRV => read_srv(&rr.fields, zone),
        RecordType::SOA => read_soa(&rr.fields, zone),
        RecordType::CAA => read_caa(&rr.fields),
        _ => read_other(&rr.fields),
    }
}

/// The fields joined by spaces, a missing one as empty text: the text of non-canonical data.
fn composed(fields: &[Option<String>]) -> String {
    fields
        .iter()
        .map(|field| field.as_deref().unwrap_or_default())
        .collect::<Vec<_>>()
        .join(" ")
}

/// A domain name in a listed value, as an absolute name: one with the trailing dot as it is,
/// `@` as the zone itself, one without it as a name relative to `zone` (module documentation,
/// note 1). `None` for an empty name and for one that does not form a name below the zone.
fn listed_name(name: &str, zone: &DomainName) -> Option<String> {
    if name.ends_with('.') {
        return Some(name.to_owned());
    }
    if name == "@" {
        return Some(zone.as_str().to_owned());
    }
    if name.is_empty() {
        return None;
    }
    let absolute = TargetName::from_relative(name, zone).ok()?;
    Some(absolute.as_str().to_owned())
}

/// `fields` as presentation text of `rtype`, parsed strictly. Every field must be present, and
/// the fields at `names` must be domain names [`listed_name`] reads, which are made absolute;
/// otherwise, and when the text does not parse, the fields as listed are non-canonical data.
fn read_fields(
    rtype: RecordType,
    fields: &[Option<String>],
    names: &[usize],
    zone: &DomainName,
) -> RecordData {
    let listed = composed(fields);
    if fields.is_empty() || !fields.iter().all(Option::is_some) {
        return RecordData::non_canonical(&listed);
    }
    let mut parts = Vec::with_capacity(fields.len());
    for (index, field) in fields.iter().enumerate() {
        let field = field.as_deref().unwrap_or_default();
        if names.contains(&index) {
            match listed_name(field, zone) {
                Some(name) => parts.push(name),
                None => return RecordData::non_canonical(&listed),
            }
        } else {
            parts.push(field.to_owned());
        }
    }
    let data = RecordData::from_provider(rtype, &parts.join(" "), None, TXT_READ);
    if data.is_canonical() {
        data
    } else {
        // What the listing stated, not the text with the names completed.
        RecordData::non_canonical(&listed)
    }
}

/// A and AAAA: the address, the text of the type's element.
// Source: Docs 4.6.2 (`<a>IP</a>`), 4.6.3 (`<aaaa>ipv6</aaaa>`).
fn read_address(rtype: RecordType, fields: &[Option<String>], zone: &DomainName) -> RecordData {
    read_fields(rtype, fields, &[], zone)
}

/// CNAME, NS, PTR and DNAME: one name in the element's `name`, absolute or relative to the zone.
// Source: Docs 4.6.4 (`<cname><name>canonical</name></cname>`), 4.6.5 (`<ns><name>`), 4.6.8
// (`<ptr><name>`, "absolute host name (with the dot at the end of the name)"), 4.6.10
// (`<dname><name>`).
fn read_target(rtype: RecordType, fields: &[Option<String>], zone: &DomainName) -> RecordData {
    read_fields(rtype, fields, &[0], zone)
}

/// MX: `preference`, then the name in `exchange/name`.
// Source: Docs 4.6.6 (`<mx><preference>priority</preference><exchange><name>mail-relay</name>
// </exchange></mx>`).
fn read_mx(fields: &[Option<String>], zone: &DomainName) -> RecordData {
    read_fields(RecordType::MX, fields, &[1], zone)
}

/// SRV: `priority`, `weight`, `port`, then the name in `target/name`.
// Source: Docs 4.6.7 (`<srv><priority>`, `<weight>`, `<port>`, `<target><name>`).
fn read_srv(fields: &[Option<String>], zone: &DomainName) -> RecordData {
    read_fields(RecordType::SRV, fields, &[3], zone)
}

/// SOA: `mname/name`, `rname/name`, `serial`, `refresh`, `retry`, `expire`, `minimum`.
// Source: Docs 4.6.1 and the listing example of 4.5.2.
fn read_soa(fields: &[Option<String>], zone: &DomainName) -> RecordData {
    read_fields(RecordType::SOA, fields, &[0, 1], zone)
}

/// HINFO, NAPTR, RP and any other type: the crate has no canonical text for them (design section
/// 4.7), so their fields are carried as non-canonical data.
// Source: Docs 4.6.11 to 4.6.13 for the fields of HINFO, NAPTR and RP.
/// CAA: `flags`, `tag`, `value` as `flags tag "value"` (module documentation, note 5).
// Observed against the live API of nic.ru on 2026-12-08; no source documents the element.
fn read_caa(fields: &[Option<String>]) -> RecordData {
    match fields {
        [Some(flags), Some(tag), Some(value)] if caa_value_writable(value) => {
            RecordData::from_provider(
                RecordType::CAA,
                &format!("{flags} {tag} \"{value}\""),
                None,
                TXT_READ,
            )
        }
        _ => read_other(fields),
    }
}

/// A CAA value of the forms seen taken and served (module documentation, note 5): printable
/// ASCII without a space, `"` or `\`, not empty.
fn caa_value_writable(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\')
}

fn read_other(fields: &[Option<String>]) -> RecordData {
    RecordData::non_canonical(&composed(fields))
}

/// A value as the API listed it, in the TXT reading `txt`: [`read_record`] except for TXT in the
/// kept reading (module documentation, note 3, "TXT strings kept").
pub(super) fn read_record_with(
    rtype: RecordType,
    rr: &Rr,
    zone: &DomainName,
    txt: TxtBoundaries,
) -> RecordData {
    if rtype == RecordType::TXT && txt == TxtBoundaries::Kept {
        read_txt_kept(rr)
    } else {
        read_record(rtype, rr, zone)
    }
}

/// TXT in the kept reading (module documentation, note 3, "TXT strings kept"): the `string`
/// elements as listed where they are a form seen served so ([`kept_form_seen`]); one element of
/// more than 255 octets of ASCII without a quote or a backslash as its cuts of 255, as served;
/// non-canonical for every other record, an empty element included, since the name servers serve
/// it cut otherwise than listed or in a way not observed. Keep the listed elements distinct for
/// comparisons with a stored rrset.
// Observed against the live API of nic.ru on 2026-12-07, 2026-12-08 and 2026-12-09 (module
// documentation, note 3): `part one`, `part two` served as listed; one element of 300, 510 and
// 1000 octets served in cuts of 255; 255 followed by ` second`, 255, 255 and `x`, 254 and `x`,
// and `x` and 255 each served cut otherwise than listed.
fn read_txt_kept(rr: &Rr) -> RecordData {
    let opaque = || {
        // XML 1.0 cannot contain U+001E, so a previously stored opaque value using joined
        // XML text cannot match this representation even if its text looks like a JSON array.
        // When the listing has no string elements, both `rr.strings` and `rr.txt` are absent.
        let listed = serde_json::Value::from(rr.strings.clone());
        RecordData::non_canonical(&format!("\u{1e}{listed}"))
    };
    let Some(strings) = rr.strings.as_deref() else {
        return opaque();
    };
    if strings.is_empty() || strings.iter().any(String::is_empty) {
        return opaque();
    }
    if kept_form_seen(strings.iter().map(String::as_bytes)) {
        return CharacterStrings::new(strings.iter().map(|s| s.as_bytes().to_vec()))
            .ok()
            .and_then(|kept| kept.to_data().ok())
            .unwrap_or_else(opaque);
    }
    match strings {
        [one]
            if one.len() > STRING_MAX
                && one.bytes().all(|b| b.is_ascii() && b != b'"' && b != b'\\') =>
        {
            CharacterStrings::new(one.as_bytes().chunks(STRING_MAX).map(<[u8]>::to_vec))
                .ok()
                .and_then(|kept| kept.to_data().ok())
                .unwrap_or_else(opaque)
        }
        _ => opaque(),
    }
}

/// The longest record text ([`record_text_len`]) of a TXT record of one string that the client
/// writes and reads in the kept reading (module documentation, note 3, "TXT strings kept").
// 254 keeps the limit the client had for one string (a string of 255 octets alone was not seen
// served); 254 and `x` (258 octets) were served as 254, a space and `x` (observed on 2026-12-09).
const RECORD_TEXT_MAX: usize = 254;

/// The longest record text ([`record_text_len`]) of a TXT record of two strings that the client
/// writes and reads in the kept reading (module documentation, note 3, "TXT strings kept").
// Observed against the live API of nic.ru on 2026-12-07: the elements `part one`, `part two` (a
// record text of 19 octets) were listed and served as listed, the longest record of several
// strings seen so. Longer ones were not tried below 255 octets (decision 149 (8)).
const TWO_TEXT_MAX: usize = 19;

/// Whether the strings of a TXT record are a form seen served as listed (module documentation,
/// note 3, "TXT strings kept"): one string of a record text of at most [`RECORD_TEXT_MAX`]
/// octets, or two of at most [`TWO_TEXT_MAX`]. Three strings or more were not seen so.
fn kept_form_seen<'a>(strings: impl ExactSizeIterator<Item = &'a [u8]>) -> bool {
    let count = strings.len();
    let text = record_text_len(strings);
    match count {
        1 => text <= RECORD_TEXT_MAX,
        2 => text <= TWO_TEXT_MAX,
        _ => false,
    }
}

/// The length in octets of the text the name servers of nic.ru were seen to cut a TXT record's
/// `string` elements from (module documentation, note 3, "TXT strings kept"): the elements, a
/// quote or a backslash in them counted twice (escaped), with three octets between two of them
/// (`" "`).
fn record_text_len<'a>(strings: impl IntoIterator<Item = &'a [u8]>) -> usize {
    let mut len = 0usize;
    for (index, string) in strings.into_iter().enumerate() {
        if index > 0 {
            len += 3;
        }
        len += string.len() + string.iter().filter(|b| matches!(b, b'"' | b'\\')).count();
    }
    len
}

/// TXT: the `string` elements joined, read with the `Raw` rule.
// Source: Docs 4.6.9 (`<txt>(<string>text</string>)+</txt>`); module documentation, note 3.
fn read_txt(rr: &Rr) -> RecordData {
    match rr.txt.as_deref() {
        Some(text) => RecordData::from_provider(RecordType::TXT, text, None, TXT_READ),
        None => RecordData::non_canonical(""),
    }
}

// ---- Writing -------------------------------------------------------------------------------------

/// The content of a record to stage.
#[derive(Debug)]
pub(super) enum Encoded {
    /// The fields of a type in `api::SHAPES`.
    Fields(&'static Shape, Vec<String>),
    /// The strings of a TXT record.
    Strings(Vec<String>),
}

impl Encoded {
    fn content(&self) -> Content<'_> {
        match self {
            Encoded::Fields(shape, values) => Content::Fields(shape, values),
            Encoded::Strings(strings) => Content::Strings(strings),
        }
    }
}

/// The API's content for a canonical value of `rtype` in the TXT reading `txt`: [`encode`],
/// except that a TXT record of the kept reading is written string by string
/// ([`kept_txt_strings`]).
fn encode_with(rtype: RecordType, data: &RecordData, txt: TxtBoundaries) -> Option<Encoded> {
    if rtype == RecordType::TXT && txt == TxtBoundaries::Kept {
        if !data.is_canonical() {
            return None;
        }
        return kept_txt_strings(data).map(Encoded::Strings);
    }
    encode(rtype, data)
}

/// The API's content for a canonical value of `rtype`, or `None` when the client cannot send it
/// (module documentation).
pub(super) fn encode(rtype: RecordType, data: &RecordData) -> Option<Encoded> {
    if !data.is_canonical() {
        return None;
    }
    match rtype {
        RecordType::A | RecordType::AAAA => write_address(rtype, data),
        RecordType::CNAME | RecordType::NS | RecordType::PTR | RecordType::DNAME => {
            write_target(rtype, data)
        }
        RecordType::MX => write_mx(data),
        RecordType::SRV => write_srv(data),
        RecordType::TXT => write_txt(data),
        RecordType::CAA => write_caa(data),
        _ => None,
    }
}

/// The shape of `rtype` with `values`.
fn fields(rtype: RecordType, values: Vec<String>) -> Option<Encoded> {
    let shape = shape(&rtype.to_string())?;
    (shape.len() == values.len()).then_some(Encoded::Fields(shape, values))
}

/// A and AAAA: the canonical address as the element's text.
// Source: Docs 4.6.2 (`<a>192.168.0.1</a>`), 4.6.3 (`<aaaa>222:10:2521:1:210:4bff:fe10:d24</aaaa>`).
fn write_address(rtype: RecordType, data: &RecordData) -> Option<Encoded> {
    fields(rtype, vec![data.as_str().to_owned()])
}

/// CNAME, NS, PTR and DNAME: the absolute name with its trailing dot in the element's `name`.
// Source: Docs 4.6.4, 4.6.5, 4.6.8 and 4.6.10 (examples `test.ru.`, `ns3-l2.nic.ru.`,
// `www.test.ru.`).
fn write_target(rtype: RecordType, data: &RecordData) -> Option<Encoded> {
    let target = TargetName::parse(data.as_str()).ok()?;
    fields(rtype, vec![host(&target)?])
}

/// MX: the preference, then the exchange with its trailing dot.
// Source: Docs 4.6.6 (example `<preference>10</preference>`, `<name>mail.test.ru.</name>`).
fn write_mx(data: &RecordData) -> Option<Encoded> {
    let mx = Mx::from_data(data).ok()?;
    fields(
        RecordType::MX,
        vec![mx.preference.to_string(), host(&mx.exchange)?],
    )
}

/// SRV: priority, weight, port, then the target with its trailing dot.
// Source: Docs 4.6.7 (example `0`, `5`, `5060`, `sipserver.test.ru.`).
fn write_srv(data: &RecordData) -> Option<Encoded> {
    let srv = Srv::from_data(data).ok()?;
    fields(
        RecordType::SRV,
        vec![
            srv.priority.to_string(),
            srv.weight.to_string(),
            srv.port.to_string(),
            host(&srv.target)?,
        ],
    )
}

/// CAA: flags, tag and value in the element observed (module documentation, note 5).
// Observed against the live API of nic.ru on 2026-12-08; no source documents the element.
fn write_caa(data: &RecordData) -> Option<Encoded> {
    let caa = Caa::from_data(data).ok()?;
    let value = String::from_utf8(caa.value).ok()?;
    if !caa_value_writable(&value) {
        return None;
    }
    fields(RecordType::CAA, vec![caa.flags.to_string(), caa.tag, value])
}

/// TXT: the value itself, cut into strings (module documentation, note 3).
// Source: Docs 4.6.9.
fn write_txt(data: &RecordData) -> Option<Encoded> {
    let txt = Txt::from_data(data).ok()?;
    Some(Encoded::Strings(txt_strings(&txt)?))
}

/// The strings of a TXT record of the kept reading, each the literal text of one `string`
/// element; `None` for a record outside the forms established (module documentation, note 3,
/// "TXT strings kept"): a form not seen served as listed ([`kept_form_seen`]), text that is not
/// UTF-8, a character [`writable_char`] refuses, an empty string, or one that ends with a space
/// or holds two spaces in a row.
pub(super) fn kept_txt_strings(data: &RecordData) -> Option<Vec<String>> {
    let kept = CharacterStrings::from_data(data).ok()?;
    if !kept_form_seen(kept.strings().iter().map(Vec::as_slice)) {
        return None;
    }
    kept.strings()
        .iter()
        .map(|string| {
            let text = std::str::from_utf8(string).ok()?;
            let writable = !text.is_empty()
                && !text.ends_with(' ')
                && !text.contains("  ")
                && text.chars().all(writable_char);
            writable.then(|| text.to_owned())
        })
        .collect()
}

/// The `string` elements of a listed TXT record, to be sent again as they are when the record
/// is re-created for a TTL change (module documentation, "Staged changes"); `None` when the
/// listing did not show them or one of them could not be sent unchanged: an empty element, a
/// character [`writable_char`] refuses, a space at the end or two spaces in a row (which the
/// API rewrites), or more than [`VALUE_MAX`] octets in all.
fn relisted_strings(listed: Option<&[String]>) -> Option<Vec<String>> {
    let strings = listed.filter(|strings| !strings.is_empty())?;
    let total: usize = strings.iter().map(String::len).sum();
    let sendable = total <= VALUE_MAX
        && strings.iter().all(|text| {
            !text.is_empty()
                && !text.ends_with(' ')
                && !text.contains("  ")
                && text.chars().all(writable_char)
        });
    sendable.then(|| strings.to_vec())
}

/// Whether `c` can be written in a `string` element (module documentation, note 3): not a
/// C0 control character or DEL, and an XML 1.0 character. The C1 controls (U+0080 to U+009F)
/// were taken and served as their UTF-8 octets (observed on 2026-12-08).
fn writable_char(c: char) -> bool {
    !(c.is_control() && !('\u{80}'..='\u{9F}').contains(&c))
        && !matches!(c, '\u{FFFE}' | '\u{FFFF}')
}

/// The strings of a TXT value, each the literal text of one character-string: at most
/// [`STRING_MAX`] bytes each, cut between characters where neither side of the cut is a space.
/// `None` for a value outside what is established (module documentation, note 3), or one that
/// cannot be cut so.
pub(super) fn txt_strings(txt: &Txt) -> Option<Vec<String>> {
    // The value itself, in the `Raw` dialect: `None` for octets that are not valid UTF-8.
    let text = TXT_WRITE.write(txt)?;
    if text.is_empty()
        || text.len() > VALUE_MAX
        || text.ends_with(' ')
        || text.contains("  ")
        || !text.chars().all(writable_char)
    {
        return None;
    }
    let mut out = Vec::new();
    let mut rest = text.as_str();
    while rest.len() > STRING_MAX {
        let cut = (1..=STRING_MAX).rev().find(|&at| {
            rest.is_char_boundary(at)
                && rest.as_bytes().get(at - 1) != Some(&b' ')
                && rest.as_bytes().get(at) != Some(&b' ')
        })?;
        out.push(rest.get(..cut)?.to_owned());
        rest = rest.get(cut..)?;
    }
    out.push(rest.to_owned());
    Some(out)
}

/// A domain name as written: absolute with its trailing dot; `None` for a name whose canonical
/// text needs a backslash escape.
fn host(name: &TargetName) -> Option<String> {
    let text = name.as_str();
    (!text.contains('\\')).then(|| text.to_owned())
}

/// Whether `owner`, an owner name relative to the zone, has the form the API takes for an SRV
/// record: `_service._protocol` followed by any labels, or `name._service._protocol` (module
/// documentation, "SRV owner names").
// Observed against the live API of nic.ru on 2026-12-07 (a probe of plain requests):
// `_sip._tcp.label` and `label._sip._tcp` taken; `label.sip._tcp` and `a.label._sip._tcp` refused
// with code 4315. Again on 2026-12-08: the same two forms taken, `label._xmpp-client._tcp` and
// `label._sip._udp` taken, the same two refused, and a service label the API does not know
// (`_<random>._tcp`, `label._<random>._udp`, `label._1._2`) refused with code 4315 (status 409):
// the API keeps a list of services, which the client does not check.
fn srv_owner(owner: &str) -> bool {
    let labels: Vec<&str> = owner.split('.').collect();
    let underscored = |label: &&str| label.len() > 1 && label.starts_with('_');
    match labels.as_slice() {
        [service, protocol, ..] if underscored(service) && underscored(protocol) => true,
        [name, service, protocol] => {
            !name.is_empty() && underscored(service) && underscored(protocol)
        }
        _ => false,
    }
}

/// The owner name as written: relative to the zone, `@` for the apex.
fn owner<'n>(name: &'n DomainName, zone: &DomainName) -> Result<&'n str, Error> {
    match name.relative_to(zone) {
        Some("") => Ok("@"),
        Some(relative) => Ok(relative),
        None => Err(Error::name_outside_zone(name.clone(), zone.clone())),
    }
}

/// A record's TTL as listed: `ProviderDefault` for a record without `<ttl>`, which takes the
/// zone's default ("If ttl setting has not been set in the request, TTL default value will be
/// applied", Docs 4.6); `None` for a number outside the model's range.
pub(super) fn read_ttl(secs: Option<u32>) -> Option<RrsetTtl> {
    match secs {
        None => Some(RrsetTtl::ProviderDefault),
        Some(secs) => RrsetTtl::from_secs(secs).ok(),
    }
}

/// The `<ttl>` a staged record carries: the number, or none for the zone's default (and for a
/// TTL the read could not state, which a record added to such a set has always been given).
pub(super) fn api_ttl(ttl: Option<RrsetTtl>) -> Option<u32> {
    ttl.and_then(RrsetTtl::explicit).map(Ttl::as_secs)
}

/// The refusal of a TXT value [`txt_strings`] cannot write, by the TXT value operations.
pub(super) fn unwritable_txt() -> Error {
    Error::InvalidInput {
        detail: Detail::constant(
            "the provider's encoding of this TXT value is not established: it must be valid \
             UTF-8 text of at most 32000 octets without C0 control characters or DEL, not empty, \
             with no space at its end and no two spaces in a row",
        ),
        code: None,
        maybe_applied: false,
    }
}

fn not_sendable() -> Error {
    Error::InvalidInput {
        detail: Detail::constant("the provider's encoding of this record data is not established"),
        code: None,
        maybe_applied: false,
    }
}

// ---- One operation -------------------------------------------------------------------------------

/// A record as the record layer holds it: its identifier and, for TXT, its `string` elements as
/// listed, which a TTL change sends again unchanged (module documentation, "Staged changes").
#[derive(Debug)]
pub(super) struct Handle {
    /// The record's identifier.
    id: String,
    /// For TXT, the text of each `string` element as listed; `None` for other types and when
    /// the listing could not be read.
    strings: Option<Vec<String>>,
}

/// What the edits of one operation did so far.
#[derive(Clone, Copy, Debug, Default)]
struct Progress {
    /// Edits sent (or about to be sent).
    attempted: usize,
    /// Edits the API answered with success.
    staged: usize,
    /// An edit failed in a way that leaves open whether it was staged.
    unknown: bool,
}

/// One record-level operation: the client, the zone lock once the read has taken it, the zone's
/// service as the read found it, and what its edits did. A reading operation (`get_rrset`) only
/// reads.
pub(super) struct RecordOp<'a> {
    client: &'a Nicru,
    writing: bool,
    zone_guard: Mutex<Option<NameGuard>>,
    service: Mutex<Option<String>>,
    progress: Mutex<Progress>,
    /// The TXT reading of the operation's read, in which its writes encode TXT records.
    txt: Mutex<TxtBoundaries>,
}

impl<'a> RecordOp<'a> {
    fn new(client: &'a Nicru, writing: bool) -> RecordOp<'a> {
        RecordOp {
            client,
            writing,
            zone_guard: Mutex::new(None),
            service: Mutex::new(None),
            progress: Mutex::new(Progress::default()),
            txt: Mutex::new(TxtBoundaries::Joined),
        }
    }

    /// The TXT reading of the operation's read.
    fn txt_reading(&self) -> TxtBoundaries {
        *self.txt.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// [`encode_with`] in the reading of the operation's read.
    fn encode(&self, rtype: RecordType, data: &RecordData) -> Option<Encoded> {
        encode_with(rtype, data, self.txt_reading())
    }

    /// An operation that only reads.
    pub(super) fn reading(client: &'a Nicru) -> RecordOp<'a> {
        RecordOp::new(client, false)
    }

    /// An operation that writes; [`RecordOp::finish`] completes it.
    pub(super) fn writing(client: &'a Nicru) -> RecordOp<'a> {
        RecordOp::new(client, true)
    }

    /// Takes the zone lock unless this operation holds it already. The wait is a safe point
    /// (design section 3.9).
    async fn lock_zone(&self, zone: &DomainName) -> Result<(), Error> {
        let held = self
            .zone_guard
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some();
        if held {
            return Ok(());
        }
        let guard = self.client.state().zone_locks.lock(zone).await?;
        *self
            .zone_guard
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(guard);
        Ok(())
    }

    /// The zone's service, as this operation's read found it.
    fn service(&self) -> Result<String, Error> {
        self.service
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .ok_or(Error::Protocol {
                detail: Detail::constant("a write was attempted before the zone was read"),
                maybe_applied: false,
            })
    }

    fn progress(&self) -> Progress {
        *self.progress.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn update_progress(&self, change: impl FnOnce(&mut Progress)) {
        change(&mut self.progress.lock().unwrap_or_else(PoisonError::into_inner));
    }

    /// Sends one edit. The zone is marked for a rollback before the edit is sent (design
    /// section 3.2), so that an operation that fails or is dropped after it is never published
    /// half-applied. The mark and the edit are one settling section (design section 3.9): a
    /// stop between them would leave an unconfirmed mark.
    ///
    /// `edit` builds the request's future, after the mark is set; the future is held once,
    /// where it is awaited, rather than also as an argument of this future. `edit` only builds
    /// the future and sends nothing itself.
    async fn stage<F>(&self, zone: &DomainName, edit: impl FnOnce() -> F) -> Result<(), Error>
    where
        F: Future<Output = Result<(), EditError>>,
    {
        stop::settling(|| async {
            self.client.mark_for(zone, Pending::Rollback);
            self.update_progress(|p| p.attempted += 1);
            match edit().await {
                Ok(()) => {
                    self.update_progress(|p| p.staged += 1);
                    Ok(())
                }
                Err(failed) => {
                    if !failed.refused {
                        self.update_progress(|p| p.unknown = true);
                        // The edit may be applied whatever happens next.
                        keep();
                    }
                    Err(failed.error)
                }
            }
        })
        .await
    }

    /// Ends a writing operation after the record layer returned `result`, still under the zone
    /// lock (module documentation). Every edit staged: commit, and a failed commit is the
    /// result (`Error::Transient`; when a listing right after it still shows staged changes the
    /// zone stays marked for a commit, confirmed, so the next operation publishes this complete
    /// change). An error after edits that may have been staged: they are rolled back; if that
    /// fails, its error is the result and the zone stays marked for a rollback (confirmed or
    /// not, as for the commit). Nothing staged: the result as it is.
    ///
    /// The commit and the rollback are a settling section (design section 3.9): a call stopped
    /// between its edits ends here with its edits rolled back, and returns `Error::Stopped`;
    /// with every edit rolled back and nothing else of the call kept, its `maybe_applied` is
    /// false (`Nicru::discard_own`).
    pub(super) async fn finish<T>(
        &self,
        zone: &DomainName,
        result: Result<T, Error>,
    ) -> Result<T, Error> {
        let progress = self.progress();
        if progress.attempted == 0 {
            return result;
        }
        let service = match self.service() {
            Ok(service) => service,
            Err(e) => return Err(e),
        };
        stop::settling(|| async {
            match result {
                Ok(value) => {
                    // The layer stages every edit of its plan before it returns success: what
                    // is staged now is exactly this operation's complete change.
                    self.client.mark_for(zone, Pending::Commit);
                    self.client
                        .commit_own(zone, &service, Commit::Write)
                        .await?;
                    Ok(value)
                }
                Err(error) if progress.staged == 0 && !progress.unknown => {
                    // Every edit sent was refused by its answer: nothing is staged.
                    self.client.unmark(zone);
                    Err(error)
                }
                Err(error) => {
                    self.client.discard_own(zone, &service).await?;
                    Err(error)
                }
            }
        })
        .await
    }

    /// Stages the creation of one record with `encoded` at `name` (`PerRecord::create`, and the
    /// new record of a TTL change).
    async fn stage_create(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        encoded: &Encoded,
        ttl: SetTtl,
    ) -> Result<(), Error> {
        let owner = owner(name, zone)?;
        if rtype == RecordType::SRV && !srv_owner(owner) {
            return Err(Error::InvalidInput {
                detail: Detail::constant(
                    "the provider takes an SRV record only at `_service._protocol` (followed by \
                     any labels) or `name._service._protocol` below the zone",
                ),
                code: None,
                maybe_applied: false,
            });
        }
        // The provider's default, requested, configured or as read, is sent as no TTL: the
        // zone's default applies (Docs 4.6). So is a TTL the read could not state, as before.
        let ttl = api_ttl(ttl.resolve(self.client.ttl));
        let service = self.service()?;
        let type_name = rtype.to_string();
        self.stage(zone, || {
            self.client
                .api
                .add_record(&service, zone, owner, ttl, &type_name, encoded.content())
        })
        .await
    }
}

impl RrsetBase for RecordOp<'_> {
    fn provider(&self) -> ProviderId {
        ProviderId::Nicru
    }

    fn capabilities(&self) -> &Capabilities {
        &super::meta::META.capabilities
    }

    fn locks(&self) -> &NameLocks {
        &self.client.locks
    }

    fn can_send(&self, rtype: RecordType, data: &RecordData) -> bool {
        self.encode(rtype, data).is_some()
    }
}

impl PerRecord for RecordOp<'_> {
    /// The record's identifier and, for TXT, its `string` elements as listed.
    type Handle = Handle;
    /// The service is kept by the operation; the read lists the whole zone and carries what
    /// else is at the name.
    type Context = Neighbors;

    async fn read(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
    ) -> Result<RecordsRead<Handle, Neighbors>, Error> {
        self.read_with(zone, name, rtype, TxtBoundaries::Joined)
            .await
    }

    async fn read_with(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        txt: TxtBoundaries,
    ) -> Result<RecordsRead<Handle, Neighbors>, Error> {
        *self.txt.lock().unwrap_or_else(PoisonError::into_inner) = txt;
        self.lock_zone(zone).await?;
        let target = self.client.resolve_zone(zone).await?;
        self.client
            .settle_leftovers(zone, &target, !self.writing)
            .await?;
        *self.service.lock().unwrap_or_else(PoisonError::into_inner) = Some(target.service.clone());
        let listing = self.client.api.records(&target.service, zone).await?;
        if listing.has_changes == Some(true) {
            // Staged after the zone lookup: not by this process, which holds the zone lock and
            // has settled its own.
            return Err(foreign(if self.writing {
                FOREIGN_CHANGES
            } else {
                STAGED_READ
            }));
        }
        super::client::remember_published(&listing);
        let (records, others): (Vec<_>, Vec<_>) = listing
            .records
            .into_iter()
            .filter(|rr| rr.owner.as_ref() == Some(name))
            .partition(|rr| rr.rtype.parse::<RecordType>().ok() == Some(rtype));
        // The listing holds every record of the zone, and the API documents no disabled
        // records: the other records of the name are all the data there besides this type.
        let neighbors = Neighbors::of(
            rtype,
            others.iter().map(|rr| rr.rtype.parse::<RecordType>().ok()),
        );
        let records = records
            .into_iter()
            .map(|rr| Stored {
                data: read_record_with(rtype, &rr, zone, txt),
                // The API documents no disabled records.
                enabled: true,
                ttl: read_ttl(rr.ttl),
                handle: Handle {
                    id: rr.id,
                    strings: if rtype == RecordType::TXT {
                        rr.strings
                    } else {
                        None
                    },
                },
            })
            .collect();
        Ok(RecordsRead {
            context: neighbors,
            records,
        })
    }

    async fn create(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        _context: &Neighbors,
        data: &RecordData,
        ttl: SetTtl,
    ) -> Result<(), Error> {
        let encoded = self.encode(rtype, data).ok_or_else(not_sendable)?;
        self.stage_create(zone, name, rtype, &encoded, ttl).await
    }

    async fn update(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        context: &Neighbors,
        record: &Stored<Handle>,
        update: &RecordUpdate<'_>,
    ) -> Result<(), Error> {
        if update.enable || update.data.is_some() {
            // The records read are all enabled, and `updates_in_place` is false: the layer never
            // asks for this.
            return Err(Error::Protocol {
                detail: Detail::constant("the provider has no edit call for this change"),
                maybe_applied: false,
            });
        }
        let Some(ttl) = update.ttl else {
            return Ok(());
        };
        // No edit call: the same record with the new TTL, and the deletion of the old record.
        // Both are staged and published by the operation's one commit. For a singleton type
        // (CNAME, DNAME) the deletion is staged first, so that the zone never holds two staged
        // records of the type at the name (design section 3.4); for other types the new record
        // goes first, as the record layer orders a replacement. A TXT record is sent with its
        // `string` elements as listed, in either reading, so that its strings stay as they are
        // (module documentation, "Staged changes").
        let encoded = if rtype == RecordType::TXT {
            relisted_strings(record.handle.strings.as_deref()).map(Encoded::Strings)
        } else {
            self.encode(rtype, &record.data)
        };
        let Some(encoded) = encoded else {
            return Err(Error::InvalidInput {
                detail: Detail::constant(
                    "the TTL of a record whose value this client cannot write back unchanged \
                     cannot be changed",
                ),
                code: None,
                maybe_applied: false,
            });
        };
        let renewed = SetTtl::Requested(ttl);
        if singleton(rtype) {
            self.delete(zone, name, rtype, context, record).await?;
            return self
                .stage_create(zone, name, rtype, &encoded, renewed)
                .await;
        }
        self.stage_create(zone, name, rtype, &encoded, renewed)
            .await?;
        self.delete(zone, name, rtype, context, record).await
    }

    async fn delete(
        &self,
        zone: &DomainName,
        _name: &DomainName,
        _rtype: RecordType,
        _context: &Neighbors,
        record: &Stored<Handle>,
    ) -> Result<(), Error> {
        let service = self.service()?;
        self.stage(zone, || {
            self.client
                .api
                .delete_record(&service, zone, &record.handle.id)
        })
        .await
    }
    fn updates_in_place(&self) -> bool {
        false
    }

    fn holds_cname(&self, _rtype: RecordType, context: &Neighbors) -> Option<bool> {
        context.holds_cname()
    }

    fn holds_other_data(&self, _rtype: RecordType, context: &Neighbors) -> Option<bool> {
        context.holds_other_data()
    }
}

// ---- Listing -------------------------------------------------------------------------------------

/// The records of one owner name and type, as the listing gathers them.
struct Group {
    name: Option<DomainName>,
    type_name: String,
    rtype: Option<RecordType>,
    ttl: Option<RrsetTtl>,
    records: Vec<RecordData>,
}

/// The types whose records the client can represent: TXT and the types of `api::SHAPES`.
fn shown(rtype: RecordType) -> bool {
    let name = rtype.to_string();
    name == TXT || shape(&name).is_some()
}

impl Nicru {
    /// `list_rrsets` in the TXT reading `txt`: every record of the zone, grouped by owner name
    /// and type, under the zone lock and only while the zone has no staged changes (module
    /// documentation).
    pub(super) async fn list_zone(
        &self,
        zone: &DomainName,
        txt: TxtBoundaries,
    ) -> Result<ZoneListing, Error> {
        rrsets::check_list_with(&RecordOp::reading(self), zone, txt)?;
        let _zone_guard = self.state().zone_locks.lock(zone).await?;
        let target = self.resolve_zone(zone).await?;
        self.settle_leftovers(zone, &target, true).await?;
        let listing = self.api.records(&target.service, zone).await?;
        if listing.has_changes == Some(true) {
            return Err(foreign(STAGED_READ));
        }
        let mut groups: BTreeMap<(String, String), Group> = BTreeMap::new();
        for rr in &listing.records {
            let rtype = rr.rtype.parse::<RecordType>().ok();
            // Spellings of one name or type that mean the same land in one group; names that
            // are not valid share one group per type.
            let key = (
                rr.owner
                    .as_ref()
                    .map_or_else(|| "raw:".to_owned(), |n| n.as_str().to_owned()),
                rtype.map_or_else(|| format!("raw:{}", rr.rtype), |t| t.to_string()),
            );
            let ttl = read_ttl(rr.ttl);
            let group = groups.entry(key).or_insert_with(|| Group {
                name: rr.owner.clone(),
                type_name: rr.rtype.clone(),
                rtype,
                ttl: None,
                records: Vec::new(),
            });
            // The smallest TTL of the set (design section 3.6, `TtlSupport::PerRecord`).
            group.ttl = RrsetTtl::of_records([group.ttl, ttl]);
            if let Some(rtype) = rtype.filter(|&t| shown(t)) {
                group.records.push(read_record_with(rtype, rr, zone, txt));
            }
        }
        let mut out = Listing::new_with(zone, txt);
        for group in groups.into_values() {
            let type_name = group
                .rtype
                .map_or_else(|| group.type_name.clone(), |rtype| rtype.to_string());
            match group.rtype {
                Some(rtype) if shown(rtype) => {
                    out.push(group.name, &type_name, group.ttl, group.records);
                }
                // A type whose element no source shows, or no record type at all: reported,
                // never dropped. A name that is not valid, or not within the zone, is reported
                // under the zone's name, as `Listing::push` does.
                rtype => match group.name.filter(|n| n.is_within(zone)) {
                    None => out.skip(zone.clone(), &type_name, SkipReason::UnsupportedName),
                    Some(name) => {
                        let reason = match rtype {
                            Some(_) => SkipReason::NotPlainRecords,
                            None => SkipReason::UnknownType,
                        };
                        out.skip(name, &type_name, reason);
                    }
                },
            }
        }
        out.finish(ProviderId::Nicru)
    }
}

#[cfg(test)]
mod tests {
    use super::{EditError, RecordOp};
    use super::{Encoded, encode, read_record, txt_strings};
    use crate::context::{Context, ContextOptions};
    use crate::error::Error;
    use crate::name::DomainName;
    use crate::providers::nicru::api::{Rr, shape};
    use crate::providers::nicru::client::Nicru;
    use crate::providers::nicru::config::{NicruConfig, NicruCredentials};
    use crate::record::{RecordData, RecordType, Txt};
    use crate::redact::Detail;
    use secrecy::SecretString;

    fn rr(rtype: &str, fields: &[Option<&str>], txt: Option<&str>) -> Rr {
        Rr {
            id: "1".into(),
            owner: None,
            rtype: rtype.into(),
            ttl: None,
            txt: txt.map(str::to_owned),
            strings: txt.map(|t| vec![t.to_owned()]),
            fields: fields.iter().map(|f| f.map(str::to_owned)).collect(),
        }
    }

    fn data(rtype: RecordType, text: &str) -> RecordData {
        RecordData::parse(rtype, text).unwrap()
    }

    fn zone() -> DomainName {
        DomainName::parse("example.org").unwrap()
    }

    /// A name listed without the trailing dot is a name below the zone: the provider lists
    /// every target inside the zone so (observed on 2026-12-06 for NS, CNAME and MX, on
    /// 2026-12-07 for PTR and DNAME). An empty name inside a value was not observed and stays
    /// non-canonical data.
    #[test]
    fn names_listed_relative_are_names_below_the_zone() {
        for (rtype, fields, canonical) in [
            (
                RecordType::NS,
                vec![Some("ns.label")],
                "ns.label.example.org.",
            ),
            (RecordType::CNAME, vec![Some("www")], "www.example.org."),
            (RecordType::CNAME, vec![Some("WWW")], "www.example.org."),
            (
                RecordType::MX,
                vec![Some("10"), Some("ns.label")],
                "10 ns.label.example.org.",
            ),
            (RecordType::PTR, vec![Some("host")], "host.example.org."),
            (RecordType::DNAME, vec![Some("other")], "other.example.org."),
            (
                RecordType::SRV,
                vec![Some("0"), Some("5"), Some("5060"), Some("sip")],
                "0 5 5060 sip.example.org.",
            ),
            // Without the trailing dot a name is never read as absolute.
            (
                RecordType::MX,
                vec![Some("10"), Some("mail.example.org")],
                "10 mail.example.org.example.org.",
            ),
        ] {
            let got = read_record(rtype, &rr(&rtype.to_string(), &fields, None), &zone());
            assert!(got.is_canonical(), "{rtype} {fields:?}");
            assert_eq!(got.as_str(), canonical, "{rtype}");
            // What is read is what the client writes for that value, so a write of the value
            // read changes nothing.
            assert_eq!(got, data(rtype, canonical), "{rtype}");
        }
        for (rtype, fields, kept) in [
            (RecordType::NS, vec![Some("")], ""),
            (RecordType::MX, vec![Some("10"), Some("")], "10"),
            (RecordType::CNAME, vec![Some("bad name")], "bad name"),
        ] {
            let got = read_record(rtype, &rr(&rtype.to_string(), &fields, None), &zone());
            assert!(!got.is_canonical(), "{rtype} {fields:?}");
            assert_eq!(got.as_str(), kept, "{rtype}");
        }
    }

    /// `stage` holds the edit's future once, where it awaits it: it builds the future from the
    /// closure instead of taking it by value. The edit here holds 4 KiB across an await point.
    /// Measured on aarch64-apple-darwin with rustc 1.100.0 and 1.99.1, debug and release: the
    /// layer adds 32 bytes; taken by value, it added a copy of the edit.
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn staging_holds_the_edit_once() {
        /// Most bytes the layer may add: room over what was measured, below one copy.
        const LAYER: usize = 512;
        let credentials = NicruCredentials::new(
            SecretString::from("test-only-password".to_owned()),
            SecretString::from("test-only-id".to_owned()),
            SecretString::from("test-only-secret".to_owned()),
        );
        let ctx = Context::new(ContextOptions::default()).unwrap();
        let client = Nicru::new(
            NicruConfig::new("test-only-user".to_owned()),
            credentials,
            &ctx,
        )
        .unwrap();
        let op = RecordOp::writing(&client);
        let zone = DomainName::parse("example.org").unwrap();
        let edit = || async {
            let buffer = std::hint::black_box([0u8; 4096]);
            tokio::task::yield_now().await;
            if buffer.is_empty() {
                return Err(EditError {
                    error: Error::Transient {
                        detail: Detail::constant("no edit in the test"),
                        maybe_applied: false,
                    },
                    refused: false,
                    stated: false,
                });
            }
            Ok(())
        };
        let alone = size_of_val(&edit());
        let staged = size_of_val(&op.stage(&zone, edit));
        assert!(alone >= 4096, "{alone}");
        assert!(
            staged <= alone + LAYER,
            "{staged} bytes for an edit of {alone}"
        );
    }

    #[test]
    fn each_type_reads_into_canonical_text() {
        for (rtype, fields, canonical) in [
            (RecordType::A, vec![Some("192.0.2.1")], "192.0.2.1"),
            (RecordType::AAAA, vec![Some("2001:DB8:0::1")], "2001:db8::1"),
            (
                RecordType::CNAME,
                vec![Some("Target.example.net.")],
                "target.example.net.",
            ),
            (
                RecordType::NS,
                vec![Some("ns1.example.net.")],
                "ns1.example.net.",
            ),
            (
                RecordType::PTR,
                vec![Some("www.example.org.")],
                "www.example.org.",
            ),
            (
                RecordType::DNAME,
                vec![Some("example.net.")],
                "example.net.",
            ),
            (
                RecordType::MX,
                vec![Some("10"), Some("mail.example.org.")],
                "10 mail.example.org.",
            ),
            (
                RecordType::SRV,
                vec![Some("0"), Some("5"), Some("5060"), Some("sip.example.org.")],
                "0 5 5060 sip.example.org.",
            ),
            (
                RecordType::SOA,
                vec![
                    Some("ns3-l2.nic.ru."),
                    Some("dns.nic.ru."),
                    Some("2011112002"),
                    Some("1440"),
                    Some("3600"),
                    Some("2592000"),
                    Some("600"),
                ],
                "ns3-l2.nic.ru. dns.nic.ru. 2011112002 1440 3600 2592000 600",
            ),
        ] {
            let got = read_record(rtype, &rr(&rtype.to_string(), &fields, None), &zone());
            assert!(got.is_canonical(), "{rtype} {fields:?}");
            assert_eq!(got.as_str(), canonical, "{rtype}");
        }
        let txt = read_record(
            RecordType::TXT,
            &rr("TXT", &[], Some("Location this machine: City")),
            &zone(),
        );
        assert_eq!(txt.as_str(), "\"Location this machine: City\"");
    }

    #[test]
    fn fields_that_do_not_parse_are_non_canonical() {
        for (rtype, fields, kept) in [
            (
                RecordType::A,
                vec![Some("not an address")],
                "not an address",
            ),
            (RecordType::A, vec![None], ""),
            (RecordType::CNAME, vec![Some("")], ""),
            (
                RecordType::MX,
                vec![Some("70000"), Some("mail.example.org.")],
                "70000 mail.example.org.",
            ),
            (
                RecordType::SRV,
                vec![Some("0"), None, Some("5060"), Some("sip.example.org.")],
                "0  5060 sip.example.org.",
            ),
            (
                "HINFO".parse().unwrap(),
                vec![Some("PC-Intel-700mhz"), Some("RUEL 6.0")],
                "PC-Intel-700mhz RUEL 6.0",
            ),
        ] {
            let got = read_record(rtype, &rr(&rtype.to_string(), &fields, None), &zone());
            assert!(!got.is_canonical(), "{rtype} {fields:?}");
            assert_eq!(got.as_str(), kept, "{rtype}");
        }
    }

    #[test]
    fn each_type_writes_the_documented_fields() {
        for (rtype, text, expected) in [
            (RecordType::A, "192.0.2.1", vec!["192.0.2.1"]),
            (RecordType::AAAA, "2001:db8::1", vec!["2001:db8::1"]),
            (
                RecordType::CNAME,
                "target.example.net.",
                vec!["target.example.net."],
            ),
            (RecordType::NS, "ns1.example.net.", vec!["ns1.example.net."]),
            (
                RecordType::PTR,
                "www.example.org.",
                vec!["www.example.org."],
            ),
            (RecordType::DNAME, "example.net.", vec!["example.net."]),
            (
                RecordType::MX,
                "10 mail.example.org.",
                vec!["10", "mail.example.org."],
            ),
            (RecordType::MX, "0 .", vec!["0", "."]),
            (
                RecordType::SRV,
                "1 5 5060 sip.example.org.",
                vec!["1", "5", "5060", "sip.example.org."],
            ),
        ] {
            let Some(Encoded::Fields(got_shape, values)) = encode(rtype, &data(rtype, text)) else {
                panic!("{rtype} {text}");
            };
            assert_eq!(got_shape.rtype, shape(&rtype.to_string()).unwrap().rtype);
            assert_eq!(values, expected, "{rtype}");
            // Read back through the same fields, the value is the same.
            let fields: Vec<Option<&str>> = values.iter().map(|v| Some(v.as_str())).collect();
            let back = read_record(rtype, &rr(&rtype.to_string(), &fields, None), &zone());
            assert_eq!(back, data(rtype, text), "{rtype}");
        }
        let Some(Encoded::Strings(strings)) = encode(
            RecordType::TXT,
            &data(RecordType::TXT, "\"v=spf1 mx -all\""),
        ) else {
            panic!("TXT");
        };
        assert_eq!(strings, ["v=spf1 mx -all"]);
    }

    #[test]
    fn long_txt_values_are_cut_away_from_spaces() {
        let plain = "a".repeat(600);
        let strings = txt_strings(&Txt::new(plain.as_bytes()).unwrap()).unwrap();
        assert_eq!(
            strings.iter().map(String::len).collect::<Vec<_>>(),
            [255, 255, 90]
        );
        assert_eq!(strings.concat(), plain);
        // A space at byte 255 moves the cut back.
        let spaced = format!("{} {}", "b".repeat(255), "c".repeat(10));
        let strings = txt_strings(&Txt::new(spaced.as_bytes()).unwrap()).unwrap();
        assert_eq!(strings.concat(), spaced);
        assert!(
            strings
                .iter()
                .all(|s| s.len() <= 255 && !s.starts_with(' ') && !s.ends_with(' '))
        );
        // No cut possible: a run of spaces over a whole string.
        let blank = format!("x{}x", " ".repeat(300));
        assert!(txt_strings(&Txt::new(blank.as_bytes()).unwrap()).is_none());
    }

    /// Each form observed on 2026-12-07 is written as its literal text, one string, and reads
    /// back as the same value through the same string.
    #[test]
    fn observed_txt_values_are_written_literally() {
        for (text, string) in [
            ("\"plain\"", "plain"),
            ("\"two words\"", "two words"),
            ("\"semi;colon k=v\"", "semi;colon k=v"),
            ("\"a\\\"b\"", "a\"b"),
            ("\"a\\\\b\"", "a\\b"),
            ("\"caf\\195\\169\"", "café"),
            ("\"\\\"quoted words\\\"\"", "\"quoted words\""),
            ("\"a\\\\\\\\b\"", "a\\\\b"),
            ("\"caf\\\\195\\\\169\"", "caf\\195\\169"),
            ("\"<a & 'b'>\"", "<a & 'b'>"),
        ] {
            let value = data(RecordType::TXT, text);
            let Some(Encoded::Strings(strings)) = encode(RecordType::TXT, &value) else {
                panic!("{text}");
            };
            assert_eq!(strings, [string], "{text}");
            let back = read_record(RecordType::TXT, &rr("TXT", &[], Some(string)), &zone());
            assert_eq!(back, value, "{text}");
        }
    }

    /// A long value is cut between characters: never inside a multi-byte character.
    #[test]
    fn long_txt_values_are_cut_between_characters() {
        let text = format!("{}{}", "a".repeat(254), "é".repeat(10));
        let strings = txt_strings(&Txt::new(text.as_bytes()).unwrap()).unwrap();
        assert_eq!(
            strings.iter().map(String::len).collect::<Vec<_>>(),
            [254, 20]
        );
        assert_eq!(strings.concat(), text);
    }

    /// `@` inside a value is the zone itself (observed on 2026-12-07 for CNAME, MX, PTR and
    /// DNAME), and the zone itself is written as its absolute name.
    #[test]
    fn the_zone_itself_as_a_target_reads_back_equal() {
        for (rtype, fields, canonical) in [
            (RecordType::CNAME, vec![Some("@")], "example.org."),
            (RecordType::PTR, vec![Some("@")], "example.org."),
            (RecordType::DNAME, vec![Some("@")], "example.org."),
            (
                RecordType::MX,
                vec![Some("10"), Some("@")],
                "10 example.org.",
            ),
            (
                RecordType::SRV,
                vec![Some("0"), Some("5"), Some("5060"), Some("@")],
                "0 5 5060 example.org.",
            ),
        ] {
            let got = read_record(rtype, &rr(&rtype.to_string(), &fields, None), &zone());
            assert_eq!(got, data(rtype, canonical), "{rtype}");
        }
    }

    #[test]
    fn srv_owner_names_follow_the_observed_forms() {
        // `_svc._udp` and `_svc._tcp.label` have the form; the API refuses the service itself.
        for ok in [
            "_sip._tcp",
            "zw-live-1._sip._tcp",
            "_sip._tcp.label",
            "_svc._udp",
            "_svc._tcp.label",
        ] {
            assert!(super::srv_owner(ok), "{ok}");
        }
        for refused in ["@", "sip.tcp", "a.b._sip._tcp", "_._tcp", "label"] {
            assert!(!super::srv_owner(refused), "{refused}");
        }
    }

    /// The record text of the kept reading (module documentation, note 3, "TXT strings kept"):
    /// the forms observed served cut otherwise than listed are over the limit, those observed
    /// served as listed within it, and a kept write is refused exactly above it: one string up
    /// to 254 octets, two up to 19 (`part one`, `part two`), never three (decision 149 (8)).
    #[test]
    fn record_text_bounds_the_kept_forms() {
        use super::{RECORD_TEXT_MAX, TWO_TEXT_MAX, kept_txt_strings, record_text_len};
        use crate::record::CharacterStrings;
        let len = |strings: &[&[u8]]| record_text_len(strings.iter().copied());
        assert_eq!(len(&[b"part one", b"part two"]), 19);
        assert_eq!(len(&[b"a\"b"]), 4);
        assert_eq!(len(&[b"a\\b", b"c"]), 8);
        for over in [
            len(&[&[b'a'; 254], b"x"]),
            len(&[b"x", &[b'a'; 255]]),
            len(&[&[b'a'; 255], b" second"]),
            len(&[&[b'a'; 255], &[b'a'; 255], b"x"]),
        ] {
            assert!(over > RECORD_TEXT_MAX, "{over}");
        }
        let kept = |strings: &[&[u8]]| {
            kept_txt_strings(
                &CharacterStrings::new(strings.iter().map(|s| s.to_vec()))
                    .unwrap()
                    .to_data()
                    .unwrap(),
            )
        };
        assert_eq!(len(&[b"part one", b"part two"]), TWO_TEXT_MAX);
        assert!(kept(&[b"part one", b"part two"]).is_some());
        assert!(kept(&[b"part one", b"part two!"]).is_none());
        assert!(kept(&[b"a", b"b", b"c"]).is_none());
        assert!(kept(&[&[b'a'; 247], b"tail"]).is_none());
        assert!(kept(&[&[b'a'; 254]]).is_some());
        assert!(kept(&[&[b'a'; 255]]).is_none());
        assert!(kept(&[&[b'"'; 128]]).is_none());
        assert!(kept(&[&[b'"'; 127]]).is_some());
    }

    /// Forms observed taken and served on 2026-12-08 (module documentation, notes 3 and 5).
    #[test]
    fn values_observed_on_2026_12_08_are_written() {
        for text in [" leading space", "ctl\u{80}eighty", "ctl\u{9f}ninety-nine"] {
            let strings = txt_strings(&Txt::new(text.as_bytes()).unwrap()).unwrap();
            assert_eq!(strings, [text]);
        }
        let longest = "x".repeat(32_000);
        let strings = txt_strings(&Txt::new(longest.as_bytes()).unwrap()).unwrap();
        assert_eq!(strings.concat(), longest);
        for text in [
            "0 issue \"ca.example.net\"",
            "0 issuewild \";\"",
            "128 iodef \"mailto:security@example.net\"",
        ] {
            let Some(Encoded::Fields(_, fields)) =
                encode(RecordType::CAA, &data(RecordType::CAA, text))
            else {
                panic!("{text}");
            };
            let listed: Vec<Option<String>> = fields.into_iter().map(Some).collect();
            assert_eq!(
                super::read_caa(&listed),
                data(RecordType::CAA, text),
                "{text}"
            );
        }
    }

    #[test]
    fn values_without_an_established_encoding_are_not_sent() {
        let long = format!("\"{}\"", "x".repeat(32_001));
        for (rtype, text) in [
            (RecordType::CNAME, "a\\.b.example.net."),
            (RecordType::TXT, "\"trailing \""),
            (RecordType::TXT, "\"\""),
            // Changed by the API: two spaces become one.
            (RecordType::TXT, "\"two  spaces\""),
            // Not valid UTF-8.
            (RecordType::TXT, "\"caf\\233\""),
            // Control characters.
            (RecordType::TXT, "\"tab\\009here\""),
            (RecordType::TXT, "\"line\\010break\""),
            (RecordType::TXT, "\"nul\\000\""),
            (RecordType::TXT, "\"del\\127\""),
            // Longer than 32000 octets.
            (RecordType::TXT, long.as_str()),
            // U+FFFE, not an XML character.
            (RecordType::TXT, "\"x\\239\\191\\190\""),
            (RecordType::SOA, "a.example. b.example. 1 2 3 4 5"),
            // CAA values that need quoting or escaping, and one outside ASCII.
            (RecordType::CAA, "0 issue \"a b\""),
            (RecordType::CAA, "0 issue \"a\\\"b\""),
            (RecordType::CAA, "0 issue \"\""),
            (RecordType::TLSA, "3 1 1 0a1b"),
        ] {
            assert!(
                encode(rtype, &data(rtype, text)).is_none(),
                "{rtype} {text}"
            );
        }
        assert!(encode(RecordType::A, &RecordData::non_canonical("x")).is_none());
    }
}
