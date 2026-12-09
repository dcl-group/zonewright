//! Mock of the Yandex Cloud DNS API, the IAM token service and the Operation API.
//!
//! Its default behavior is what the live API was observed to do on 2026-12-06 where an
//! observation exists, the provider's documentation where it does not, and an invented answer
//! where both are silent. The three are listed separately below.
//!
//! # Documented
//!
//! Shapes follow the provider's documentation, the same sources the client cites:
//!
//! - IAM: <https://yandex.cloud/en/docs/iam/operations/iam-token/create-for-sa> and
//!   <https://yandex.cloud/en/docs/iam/api-ref/IamToken/create>: `POST /iam/v1/tokens` with
//!   `{"jwt"}` (at most 8000 characters); the JWT's header has `typ` `JWT`, `alg` `PS256` (the
//!   only algorithm) and `kid`, its claims `iss`, `aud` (the token URL), `iat` and `exp` with
//!   `exp - iat <= 3600`; the answer is `200` with `iamToken` and `expiresAt` (RFC 3339). The
//!   mock verifies the RSASSA-PSS SHA-256 signature with `aws-lc-rs` and the public half of a key
//!   pair generated at run time ([`test_key`]); it shares no code with the client.
//! - DNS: `DnsZone.list` (`folderId` required, at most 50 characters; `pageSize` at most 1000;
//!   `pageToken`; `{dnsZones, nextPageToken}`), `DnsZone.get`, `DnsZone.getRecordSet` (`name`
//!   and `type` required, `type` at most 10 characters), `DnsZone.listRecordSets` (`pageSize` at
//!   most 1000, `pageToken`; `{recordSets, nextPageToken}`), `DnsZone.updateRecordSets` (at most 1000
//!   deletions and 1000 additions; "Returns error when: Deleted record is not found; Found record
//!   with matched type and name but different TTL, value, or description; Attempted to add record
//!   with existing name and type"; deletions first; `200` with an `Operation`). A `RecordSet` has
//!   `name` (1 to 254 characters), `type` (1 to 20), `ttl` (an int64 as a string, 0 to
//!   2147483647), `data` (1 to 100 elements of 1 to 1024 characters) and `description`.
//! - Operation: `GET /operations/{id}` with `id`, `done`, and `error` or `response`. An
//!   operation may be unfinished when the call that started it answers; see
//!   [`Control::set_operation_polls`].
//! - Errors (<https://yandex.cloud/en/docs/api-design-guide/concepts/errors>): bodies are
//!   `{code, message, details}`.
//! - Proto3 JSON (<https://protobuf.dev/programming-guides/json/>): an int64 is a string on
//!   output and a string or a number on input; empty lists and empty tokens are omitted.
//! - Record data (<https://yandex.cloud/en/docs/dns/concepts/resource-record>): the types A,
//!   AAAA, ANAME, CAA, CNAME, HTTPS, MX, NS, PTR, SOA, SRV, SVCB and TXT, each in the form the
//!   page describes; "Uppercase letters in domain names in values aren't supported without
//!   quotation marks"; CAA tags `issue`, `issuewild`, `iodef`, `contactemail`, `contactphone`
//!   (and any other tag of letters and digits, observed) with the value in double quotes; SVCB and HTTPS parameters `mandatory`, `alpn`,
//!   `no-default-alpn`, `port`, `ipv4hint`, `ipv6hint`, `echconfig`, written unquoted as on the
//!   page; a CNAME "can't coexist with other records under the same name". Data written by a
//!   client are checked against these forms; data put in with [`Control::insert_rrset`] are not,
//!   so that a test can seed what the API might return, and neither is an element of an addition
//!   that the deletion of the same set in the same request carries (invented: the provider's own
//!   data written back unchanged).
//!
//! # Observed against the live API on 2026-12-06
//!
//! Plain requests with a service account's IAM token, the listing afterwards, and the answers of
//! the zone's two name servers. The mock answers in these shapes by default:
//!
//! - Errors: `{"code", "message", "details": [{"@type": ".../google.rpc.RequestInfo",
//!   "requestId"}]}` with the statuses and messages seen: a failed condition of
//!   `updateRecordSets` is `400` with code 9 and "Some of added RecordSets already exist: {name:
//!   N; type: T}", "Some of deleted RecordSets have been changed: {...}" or "Some of deleted
//!   RecordSets not found: {...}"; a missing record set is `404` with code 5 and "RecordSet not
//!   found: RecordSet.Id(dnsZoneId=DnsZone.Id(id=Z), name=N, rrType=T)"; an unknown zone
//!   identifier is `404` with code 5 and "Zone not found: Z"; a request without a live token is
//!   `401` with code 16 and "UNAUTHENTICATED: The token is invalid"; a folder that does not
//!   exist is `400` with code 9 and "Folder with id F not found"; an A value that is not an
//!   address is `400` with code 3 and "Incorrect format: Invalid address: V".
//! - Operations: an accepted `updateRecordSets` is answered with an operation that is `"done":
//!   true` in that answer, with `metadata` and, in `response`, the diff that was applied; a
//!   read right afterwards shows the new state, and the Operation API states the same operation
//!   done.
//! - Names: a record set name with the trailing dot is stored as sent; one without it is taken
//!   as relative to the zone even when it ends with the zone's name (`n.example.org` in
//!   `example.org.` becomes `n.example.org.example.org.`); a name with an uppercase letter is
//!   `400` with code 3 and "RecordSet.name is invalid: 'N'"; `@` is the zone itself; a name
//!   outside the zone is `400` with code 9 and "'N' does not belong to zone 'Z'". `getRecordSet`
//!   reads a name the same way (relative without the dot, `@` the zone) and answers an
//!   uppercase name with `404`. Answers state names absolute, with the trailing dot.
//! - Data: an element with a character outside ASCII is `400` with code 3 and "Non-ascii
//!   characters in record data are not allowed"; two equal elements in one addition are `400`
//!   with code 3, `Validation failed:\n  - additions[0].data: Elements must be unique` and a
//!   `google.rpc.BadRequest` detail; two TXT elements that spell one value differently (`same`
//!   and `"same"`) are `400` with code 3 and "RecordSet.data cannot have duplicates"; an element
//!   of more than 1024 characters is `400` with code 3 and `Validation failed:\n  -
//!   additions[0].data[0]: Length must be in the range of 1 to 1024`; `@` as the data of a CNAME
//!   is `400` with code 3 and `RecordSet.data[0] is invalid`. A TLSA record set is accepted, and
//!   so are a CAA value with an escaped quote and an HTTPS `alpn` quoted or unquoted, each
//!   stored as sent.
//! - TXT: an element is stored and listed as sent, quoted or not, with or without spaces, `;`
//!   and parentheses, except that a string longer than 255 octets is split: a quoted string of
//!   300 octets is stored as `"<255>" "<45>"` and an unquoted word of 300 octets as `<255>
//!   <45>`. The name servers serve the master-file reading: unquoted text is one string per
//!   word, `;` outside quotes starts a comment that is not served, parentheses outside quotes
//!   are not served, and a quoted string is served as the octets it denotes, with the escapes
//!   `\"`, `\\` and `\DDD` decoded. `""` is one empty string, `"a""b"` the two strings `"a"
//!   "b"`, and an escape outside quotes is decoded as inside them (`back\\slash` is served as
//!   `back\slash`). That is the published form of a TXT set (below).
//! - Names inside values: a CNAME target, an MX exchange, an SRV target and an HTTPS target
//!   without the trailing dot are stored as sent and served as absolute names (`www` as
//!   `www.`), which is the published form. An NS value without the dot is stored as sent; what
//!   is served for it was not seen.
//! - Paging: `pageSize` over 1000 is `400` with code 3 and `Validation failed:\n  - page_size:
//!   Value must be less than or equal to 1000`; `pageSize=0` applies the default; a token the
//!   API did not issue is `400` with code 3 and "Invalid page token"; a page smaller than the
//!   list comes with a `nextPageToken`.
//! - IAM: a JWT is accepted with `iat` up to 900 seconds ahead of the clock and up to 3000
//!   seconds behind it, and with `exp - iat` up to 3600; `exp - iat` of 3660 is `401` with code
//!   16 and "JWT should not be valid for longer than PT1H". The mock therefore sets no bound on
//!   `iat`.
//! - TTL: 0 and 2147483647 are accepted and read back. The standard probe of 2026-12-07
//!   (`ttl`): 1, 59 and 604801 are stored, listed and served as sent; 2147483648 and -1 are
//!   `400` with code 3, `Validation failed:\n  - additions[0].ttl: Value must be in the range
//!   of 0 to 2147483647` and a `google.rpc.BadRequest` detail; a record set sent without a TTL
//!   is stored with the TTL 0, and an answer omits the `ttl` of a set whose TTL is 0 (proto3
//!   JSON leaves out a zero), in `getRecordSet`, in the listing and in the operation's diff.
//! - Zones: the standard probe of 2026-12-07 (`zone`) asked for an identifier that never
//!   existed and for the identifier of a zone it had created and deleted: `DnsZone.get`,
//!   `getRecordSet`, `listRecordSets` and `updateRecordSets` answer both with `404`, code 5 and
//!   `Zone not found: <id>`.
//!
//! # Observed against the live API on 2026-12-07 (standard probes)
//!
//! - IAM: the texts of a refused JWT (`jwt_check`).
//! - `updateRecordSets`: more than 1000 additions are `400`, code 3, `Validation failed:\n  -
//!   additions: Number of elements must be less than or equal to 1000`; a change over the quota
//!   of record sets (1000 for the account) is `429`, code 8, "Quota limit dns.recordSets.count
//!   exceeded" with a `yandex.cloud.quota.QuotaFailure` detail, and writes nothing
//!   ([`Control::set_record_set_quota`]); a deletion whose data are the set's in another order
//!   matches, one with another TTL is "changed"; a CNAME next to an A is `400`, code 3, `CNAME
//!   record "N" can't be combined with other record types`; an AAAA value that is not an address
//!   is `400`, code 3, "Incorrect format: Invalid address: V"; TLSA data with bad hexadecimal
//!   digits are "Incorrect format: invalid hex encoding" and with two fields "Incorrect format:
//!   expected an integer" (code 3).
//! - Data: a CAA tag the page does not list (`tbs`) and a CAA value with an escaped backslash
//!   are accepted (the backslash is not served); `ech`, `echconfig` (served as `ech`) and
//!   `key65000=abc` (served `key65000="abc"`) are accepted in SVCB and HTTPS; a name with an
//!   escape and `@` as CNAME, ANAME, NS or PTR data are `400`, code 3, `RecordSet.data[0] is
//!   invalid`; `10 @` as MX data is `400`, code 3, "Null MX must have priority 0 and be the only
//!   MX record"; `@` as an SRV or SVCB target is accepted and served as the root, `.`; NS, PTR,
//!   SVCB and ANAME names without the trailing dot are served absolute.
//! - TXT: `"a"b` and `a"b"` are accepted and served as two strings; an unterminated quote is
//!   `400`, code 3, "Incorrect format: EOF in quoted string"; a quoted string of more than 255
//!   octets that holds an escape is "Incorrect format: text string too long" (code 3).
//! - Reads: `getRecordSet` of a name outside the zone is `404`, "RecordSet not found"; an
//!   unknown custom method is `404`, code 5, `Zone not found: <id>:<method>`; `listRecordSets`
//!   is ordered by name, then type, and takes `filter=name="N"`; without `pageSize` it returned
//!   all six sets of the zone and no token.
//!
//! # Observed against the live API on 2026-12-09 (probes of plain requests)
//!
//! - TXT: `"a" "" "b"` is stored, listed and served as sent (three strings, the middle one
//!   empty); one quoted string of exactly 255 octets is stored as sent; one quoted string of 256
//!   octets is stored cut, `"<255>" "<1>"` (the split above); `"ab"` and `"a" "b"` in one
//!   addition are both taken and listed in that order: the duplicate rule compares the strings
//!   of the elements, not their joined values.
//! - A new zone, in a throwaway zone that was never delegated: it holds an SOA set
//!   (`<primary server>. <mailbox>. 1 10800 900 604800 900`, TTL 3600) and an NS set of the
//!   provider's two name servers (TTL 3600), which [`Control::insert_apex`] gives a mock zone
//!   with the host names replaced. The SOA set is changed like any other set: every field, MNAME
//!   included, and its TTL were taken by a deletion of the set as read with an addition of the
//!   changed one, read back and served at once; a smaller serial was taken; an A set written
//!   below the apex left the serial as it was, so the mock never moves it; an addition of a
//!   second SOA set alone is refused with "Some of added RecordSets already exist" (the rule of
//!   every set). The apex NS set widened by a target, reduced to a target without the
//!   provider's servers, and put back were each taken: the mock refuses none of them.
//!
//! # Invented
//!
//! Answers this mock invents because neither the documentation nor an observation says, each
//! chosen so that a client cannot rely on a lenient reading. A test that depends on one of them
//! proves only how the client handles that answer, not that the provider gives it:
//!
//! - documented by the API, not observed on 2026-12-06: an operation that is not done when
//!   `updateRecordSets` answers. [`Control::set_operation_polls`] makes the answer `done: false`
//!   and the Operation API report it done after that many polls;
//! - not observed: a failed condition reported through the operation's error instead of the
//!   answer to the call ([`StrictFailure::Operation`]), and an operation that fails for another
//!   reason ([`Control::fail_next_operation`]);
//! - a deletion matches when the description is equal too; deletions are checked before
//!   additions, and the quota after both;
//! - the order in which a JWT's properties are checked, and the text for one that cannot be
//!   decoded;
//! - zone and operation identifiers are lowercase letters and digits; request identifiers are
//!   invented;
//! - data that break the other rules of the record types page and a type neither the page
//!   lists nor an observation covers are refused with `400` and code 3 (`INVALID_ARGUMENT`) and
//!   an invented text; so are TXT data that hold no string, and a numbered SVCB key or an
//!   `echconfig` with a quoted value;
//! - `0 @` as MX data (a null MX) is refused like `10 @`; `@` as an HTTPS target is accepted
//!   and served as the root, as observed for SRV and SVCB;
//! - `listRecordSets` with [`Control::set_listing_names`] states names relative to the zone, `@`
//!   for the apex (never observed in an answer); a `filter` other than `name="N"` is refused, as
//!   is any `filter` of `DnsZone.list`; its page token is an offset (the live token is opaque),
//!   and the default page size is the maximum;
//! - the quota of record sets counts the sets of all the mock's zones (the usage the live API
//!   stated counted more than the probe's zone held).
//!
//! # Published records
//!
//! The mock is a [`ChangeSource`]: it reports every change of its published records through
//! [`YandexCloudMock::changes`], and a `link::link` serves them over DNS. An
//! `updateRecordSets` is published when the mock applies it, which is when it is accepted (see
//! above): polling its operation changes nothing, and a call refused or set to fail publishes
//! nothing. Only public zones are published; a private zone is answered only inside the cloud
//! networks it is bound to, so it and its record sets are left out. Left out as well: ANAME
//! sets, which the provider answers with the addresses of their target, which the mock does not
//! resolve, and a set whose owner name is outside its zone (possible only through
//! [`Control::insert_rrset`]). The published form of a set: its absolute owner name; the TTL as
//! a number; a name inside a CNAME, NS, PTR, MX, SRV, SVCB or HTTPS value made absolute, `@` as
//! the root and a name without the trailing dot read as absolute and given the dot; an SVCB or
//! HTTPS `echconfig` as `ech` and a numbered key's value quoted; a CAA value without its escaped
//! backslashes; a TXT value
//! in the master-file reading described above, as quoted character-strings of at most 255
//! octets; any other value as stored. [`Control::reset`] returns the mock to its seed.

// Handlers return finished HTTP answers as their error values and hand them straight to axum;
// boxing them would only add noise.
#![allow(clippy::result_large_err)]

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::ops::Deref;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der};
use aws_lc_rs::rsa::{KeyPair, KeySize};
use aws_lc_rs::signature::{self, KeyPair as _, UnparsedPublicKey};
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde_json::{Value, json};

use crate::changes::{ChangeSource, Changes, Origin, Published};
use crate::{Faults, MockServer, RequestLog};

/// Path of the DNS API below the server's base URL.
pub const DNS_PATH: &str = "/dns/v1";

/// Path of the IAM token endpoint below the server's base URL.
pub const IAM_PATH: &str = "/iam/v1/tokens";

/// Path of the Operation API below the server's base URL.
pub const OPERATION_PATH: &str = "/operations";

/// Largest page of the zone listing.
const MAX_PAGE_SIZE: usize = 1000;

/// Longest folder ID.
const MAX_FOLDER_ID: usize = 50;

/// Largest number of deletions, and of additions, in one `updateRecordSets`.
const MAX_CHANGES: usize = 1000;

/// The quota of record sets the live API stated on 2026-12-07 (`dns.recordSets.count`, limit
/// 1000).
const RECORD_SET_QUOTA: usize = 1000;

/// Longest JWT the token endpoint accepts.
const MAX_JWT: usize = 8000;

/// The data of the SOA record set of a new zone ([`Control::insert_apex`]): the form observed
/// on 2026-12-09, `<primary server>. <mailbox>. 1 10800 900 604800 900`, with the provider's host
/// names replaced by names under `.test`.
pub const APEX_SOA: &str = "ns1.yandexcloud.test. mx.cloud.yandex.test. 1 10800 900 604800 900";

/// The data of the NS record set of a new zone ([`Control::insert_apex`]): the provider's two
/// name servers, as observed on 2026-12-09, with their names replaced by names under `.test`.
pub const APEX_NS: [&str; 2] = ["ns1.yandexcloud.test.", "ns2.yandexcloud.test."];

/// A synthetic RSA key pair, generated at run time and never stored.
pub struct TestKey {
    /// The private key as PKCS#8 PEM, after the warning line the provider's CLI writes.
    pub private_pem: String,
    /// The public key as RSAPublicKey DER.
    pub public_der: Vec<u8>,
}

impl std::fmt::Debug for TestKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TestKey").finish_non_exhaustive()
    }
}

fn generate_key() -> TestKey {
    let pair = KeyPair::generate(KeySize::Rsa2048).expect("RSA key generation");
    let pkcs8: Pkcs8V1Der<'static> = pair.as_der().expect("PKCS#8 encoding");
    TestKey {
        private_pem: pem(
            "PRIVATE KEY",
            pkcs8.as_ref(),
            "PLEASE DO NOT REMOVE THIS LINE! Synthetic test key, not a credential.\n",
        ),
        public_der: pair.public_key().as_ref().to_vec(),
    }
}

/// A PEM document with `label` around `der`, after `preamble`.
pub fn pem(label: &str, der: &[u8], preamble: &str) -> String {
    let body = STANDARD.encode(der);
    let mut out = format!("{preamble}-----BEGIN {label}-----\n");
    for line in body.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// The key pair of the standard seed, generated once per test process.
pub fn test_key() -> &'static TestKey {
    static KEY: OnceLock<TestKey> = OnceLock::new();
    KEY.get_or_init(generate_key)
}

/// A second key pair that no seed registers, for signatures the mock must refuse.
pub fn other_test_key() -> &'static TestKey {
    static KEY: OnceLock<TestKey> = OnceLock::new();
    KEY.get_or_init(generate_key)
}

/// An EC P-256 private key in PKCS#8 PEM, generated at run time: a key the client must refuse.
pub fn ec_private_key_pem() -> String {
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let pkcs8 =
        signature::EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .expect("EC key generation");
    pem("PRIVATE KEY", pkcs8.as_ref(), "")
}

/// How a failed condition of `updateRecordSets` is reported (see the module).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum StrictFailure {
    /// The call is refused with `400` and code 9: observed against the live API on 2026-12-06.
    Http,
    /// The call is accepted; its operation finishes with the error. Not observed.
    Operation,
}

/// How `listRecordSets` spells owner names (see the module).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ListingNames {
    /// Absolute, with the trailing dot: observed against the live API on 2026-12-06.
    Absolute,
    /// Relative to the zone, `@` for the apex. Not observed.
    Relative,
}

/// The state the mock starts from.
#[derive(Clone, Debug)]
pub struct Seed {
    /// The authorized key's ID: the `kid` the mock accepts.
    pub key_id: String,
    /// The service account: the `iss` the mock accepts.
    pub service_account_id: String,
    /// The public key that verifies the JWT, as RSAPublicKey DER.
    pub public_key: Vec<u8>,
    /// The folder the service account may list.
    pub folder_id: String,
    /// Zones, in listing order.
    pub zones: Vec<SeedZone>,
    /// Lifetime stated for issued tokens.
    pub token_ttl_s: u64,
}

/// A zone of the seed.
#[derive(Clone, Debug)]
pub struct SeedZone {
    /// The DNS suffix, with or without the trailing dot.
    pub zone: String,
    /// Publicly visible (else private).
    pub public: bool,
}

impl Seed {
    /// Key `ajetestkey0000000001` of service account `ajetestsa00000000001` with the key pair of
    /// [`test_key`], folder `b1gtestfolder000001` holding the private zone `example.org.` and
    /// the public zone `example.org.`, in that order. Tokens state a lifetime of 12 hours.
    pub fn standard() -> Self {
        Self {
            key_id: "ajetestkey0000000001".into(),
            service_account_id: "ajetestsa00000000001".into(),
            public_key: test_key().public_der.clone(),
            folder_id: "b1gtestfolder000001".into(),
            zones: vec![
                SeedZone {
                    zone: "example.org.".into(),
                    public: false,
                },
                SeedZone {
                    zone: "example.org.".into(),
                    public: true,
                },
            ],
            token_ttl_s: 12 * 60 * 60,
        }
    }

    /// The authorized key file of this seed with `private_pem` as its key, in the shape the
    /// provider's CLI writes, extra keys included.
    pub fn authorized_key(&self, private_pem: &str) -> Value {
        json!({
            "id": self.key_id,
            "service_account_id": self.service_account_id,
            "created_at": "2026-01-10T12:00:00Z",
            "key_algorithm": "RSA_2048",
            "public_key": "-----BEGIN PUBLIC KEY-----\nnot used\n-----END PUBLIC KEY-----\n",
            "private_key": private_pem,
        })
    }
}

/// A zone as the mock holds it.
#[derive(Clone, Debug)]
pub struct Zone {
    /// The zone's identifier.
    pub id: String,
    /// The DNS suffix, lowercase, with the trailing dot.
    pub zone: String,
    /// Publicly visible.
    pub public: bool,
}

/// A record set as the mock holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordSet {
    /// The zone's identifier.
    pub zone_id: String,
    /// The owner name, absolute, lowercase.
    pub name: String,
    /// The record type.
    pub rtype: String,
    /// TTL in seconds, as the API carries it.
    pub ttl: String,
    /// The data.
    pub data: Vec<String>,
    /// The description, if any.
    pub description: Option<String>,
}

impl RecordSet {
    fn to_json(&self) -> Value {
        let mut set = json!({
            "name": self.name,
            "type": self.rtype,
            "data": self.data,
        });
        // Observed on 2026-12-07: proto3 JSON leaves out a TTL of 0.
        if self.ttl != "0" {
            set["ttl"] = json!(self.ttl);
        }
        if let Some(description) = &self.description {
            set["description"] = json!(description);
        }
        set
    }

    fn matches(&self, other: &RecordSet) -> bool {
        let mut a = self.data.clone();
        let mut b = other.data.clone();
        a.sort();
        b.sort();
        self.ttl == other.ttl && self.description == other.description && a == b
    }
}

#[derive(Debug)]
struct Op {
    polls_left: u32,
    error: Option<(i64, String)>,
    /// The operation as `updateRecordSets` answers it once done, without `done` and its result.
    body: Value,
    /// The diff that was applied: the `response` of a successful operation.
    diff: Value,
}

#[derive(Debug)]
struct Inner {
    /// The seed the mock was started with, for [`Control::reset`].
    original: Seed,
    /// The seed in force; [`Control::set_token_ttl`] changes it.
    seed: Seed,
    changes: Changes,
    iam_url: String,
    zones: Vec<Zone>,
    rrsets: Vec<RecordSet>,
    tokens: HashMap<String, bool>,
    issued: Vec<String>,
    operations: HashMap<String, Op>,
    operation_polls: u32,
    fail_next_operation: Option<String>,
    strict_failure: StrictFailure,
    page_size: Option<usize>,
    record_page_size: Option<usize>,
    listing_names: ListingNames,
    /// The quota of record sets of all zones (`Control::set_record_set_quota`).
    record_set_quota: usize,
    next_id: u64,
}

impl Inner {
    /// The state of a mock started with `seed`; `iam_url` is the `aud` the token endpoint
    /// requires.
    fn new(seed: Seed, changes: Changes, iam_url: String) -> Inner {
        let mut inner = Inner {
            original: seed.clone(),
            seed: seed.clone(),
            changes,
            iam_url,
            zones: Vec::new(),
            rrsets: Vec::new(),
            tokens: HashMap::new(),
            issued: Vec::new(),
            operations: HashMap::new(),
            operation_polls: 0,
            fail_next_operation: None,
            strict_failure: StrictFailure::Http,
            page_size: None,
            record_page_size: None,
            listing_names: ListingNames::Absolute,
            record_set_quota: RECORD_SET_QUOTA,
            next_id: 0,
        };
        for zone in &seed.zones {
            let id = inner.new_id("dnszone");
            inner.zones.push(Zone {
                id,
                zone: fqdn(&zone.zone),
                public: zone.public,
            });
        }
        inner
    }

    /// What a DNS server for the mock's public zones would answer (module documentation).
    fn published(&self) -> Published {
        let mut out = Published::new();
        for zone in self.zones.iter().filter(|z| z.public) {
            out.zone(&zone.zone);
        }
        for set in &self.rrsets {
            let Some(zone) = self.zones.iter().find(|z| z.id == set.zone_id && z.public) else {
                continue;
            };
            let inside = set.name == zone.zone || set.name.ends_with(&format!(".{}", zone.zone));
            if !inside || set.rtype == "ANAME" {
                continue;
            }
            let values = set
                .data
                .iter()
                .map(|d| published_value(&set.rtype, d, &zone.zone))
                .collect();
            out.rrset(
                &zone.zone,
                &set.name,
                &set.rtype,
                set.ttl.parse::<u32>().ok(),
                values,
            );
        }
        out
    }

    /// Reports every published rrset that differs from `before`. Called with the state locked,
    /// after a change.
    fn report(&self, before: &Published, origin: Origin) {
        self.changes.emit_diff(before, &self.published(), origin);
    }

    fn new_id(&mut self, prefix: &str) -> String {
        self.next_id += 1;
        format!("{prefix}{:012}", self.next_id)
    }
}

/// A data element in zone-file text form (module documentation).
fn published_value(rtype: &str, data: &str, zone: &str) -> String {
    // Observed on 2026-12-07 (standard probe `foreign`): `@` as an SRV or SVCB target is served
    // as the root, `.`; the API refuses it in the other types that hold a name.
    let _ = zone;
    let host = |name: &str| {
        if name == "@" {
            ".".to_owned()
        } else if name.ends_with('.') {
            name.to_owned()
        } else {
            format!("{name}.")
        }
    };
    let fields: Vec<&str> = data.split(' ').collect();
    match (rtype, fields.as_slice()) {
        ("CNAME" | "NS" | "PTR", [target]) => host(target),
        ("MX", [preference, exchange]) => format!("{preference} {}", host(exchange)),
        ("SRV", [priority, weight, port, target]) => {
            format!("{priority} {weight} {port} {}", host(target))
        }
        ("SVCB" | "HTTPS", [priority, target, params @ ..]) => {
            let mut out = format!("{priority} {}", host(target));
            for param in params {
                out.push(' ');
                // Observed on 2026-12-07: `echconfig=V` is served as `ech=V`, and
                // `key65000=abc` as `key65000="abc"`.
                match param.split_once('=') {
                    Some(("echconfig", value)) => out.push_str(&format!("ech={value}")),
                    Some((key, value)) if key.starts_with("key") && !value.starts_with('"') => {
                        out.push_str(&format!("{key}=\"{value}\""));
                    }
                    _ => out.push_str(param),
                }
            }
            out
        }
        // Observed on 2026-12-07: `0 issue "ca\\example.net"` is served as `0 issue
        // "caexample.net"`, the escaped backslash dropped.
        ("CAA", _) => data.replace("\\\\", ""),
        ("TXT", _) => txt_value(data),
        _ => data.to_owned(),
    }
}

/// One character-string of a TXT data element in the master-file reading.
#[derive(Debug, PartialEq, Eq)]
struct TxtString {
    /// The string was in double quotes.
    quoted: bool,
    /// The octets the string denotes, escapes decoded.
    octets: Vec<u8>,
    /// The string as it stands in the element, quotes included.
    raw: String,
}

/// The character-strings of a TXT data element, read as a master file reads them (observed on
/// 2026-12-06 and 2026-12-07, see the module): strings separated by whitespace or by a quote,
/// quoted or not; outside quotes `;` starts a comment that runs to the end and parentheses are
/// skipped. The second value is true when the element holds a comment or a parenthesis. The
/// refusal of an unterminated quote is observed; the others are invented.
fn txt_strings(data: &str) -> Result<(Vec<TxtString>, bool), &'static str> {
    /// One escape after a backslash at `at`: the octet and the index after it.
    fn escape(bytes: &[u8], at: usize) -> Result<(u8, usize), &'static str> {
        match bytes.get(at + 1..at + 4) {
            Some(digits) if digits.iter().all(u8::is_ascii_digit) => {
                let value = digits
                    .iter()
                    .fold(0u32, |sum, d| sum * 10 + u32::from(d - b'0'));
                u8::try_from(value)
                    .map(|octet| (octet, at + 4))
                    .map_err(|_| "a decimal escape above 255")
            }
            _ => match bytes.get(at + 1) {
                Some(&octet) if !octet.is_ascii_digit() => Ok((octet, at + 2)),
                _ => Err("an incomplete escape"),
            },
        }
    }
    let bytes = data.as_bytes();
    let mut strings = Vec::new();
    let mut extra = false;
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        match byte {
            b' ' | b'\t' | b'\r' | b'\n' => at += 1,
            b'(' | b')' => {
                extra = true;
                at += 1;
            }
            b';' => {
                extra = true;
                break;
            }
            b'"' => {
                let start = at;
                let mut octets = Vec::new();
                at += 1;
                loop {
                    match bytes.get(at) {
                        // Observed on 2026-12-07 (`"abc`).
                        None => return Err("Incorrect format: EOF in quoted string"),
                        Some(b'"') => break,
                        Some(b'\\') => {
                            let (octet, next) = escape(bytes, at)?;
                            octets.push(octet);
                            at = next;
                        }
                        Some(&octet) => {
                            octets.push(octet);
                            at += 1;
                        }
                    }
                }
                at += 1;
                // Another string of either kind may follow at once: observed, `"a""b"` on
                // 2026-12-06 and `"a"b` on 2026-12-07, each served as two strings.
                strings.push(TxtString {
                    quoted: true,
                    octets,
                    raw: String::from_utf8_lossy(&bytes[start..at]).into_owned(),
                });
            }
            _ => {
                let start = at;
                let mut octets = Vec::new();
                while let Some(&octet) = bytes.get(at) {
                    match octet {
                        // A quote starts the next string: observed on 2026-12-07, `a"b"` is
                        // served as two strings.
                        b' ' | b'\t' | b'\r' | b'\n' | b';' | b'(' | b')' | b'"' => break,
                        b'\\' => {
                            let (octet, next) = escape(bytes, at)?;
                            octets.push(octet);
                            at = next;
                        }
                        _ => {
                            octets.push(octet);
                            at += 1;
                        }
                    }
                }
                strings.push(TxtString {
                    quoted: false,
                    octets,
                    raw: String::from_utf8_lossy(&bytes[start..at]).into_owned(),
                });
            }
        }
    }
    if strings.is_empty() {
        return Err("the data hold no string");
    }
    Ok((strings, extra))
}

/// A quoted string of more than 255 octets that holds an escape. Observed on 2026-12-07 (a
/// quoted string of 563 octets with `\"` and `\DDD`): `400`, code 3, "Incorrect format: text
/// string too long"; a quoted string of 300 letters without an escape was split on 2026-12-06.
/// Where between the two the bound lies is not known.
fn txt_too_long(data: &str) -> bool {
    txt_strings(data).is_ok_and(|(strings, _)| {
        strings
            .iter()
            .any(|s| s.quoted && s.octets.len() > 255 && s.raw.contains('\\'))
    })
}

/// `octets` as one quoted character-string with the escapes of the canonical text.
fn quoted(octets: &[u8]) -> String {
    let mut text = String::from("\"");
    for &byte in octets {
        match byte {
            b'"' | b'\\' => {
                text.push('\\');
                text.push(char::from(byte));
            }
            0x20..=0x7e => text.push(char::from(byte)),
            _ => text.push_str(&format!("\\{byte:03}")),
        }
    }
    text.push('"');
    text
}

/// A TXT data element as the API stores it: as sent, unless a string is longer than 255 octets;
/// then every such string is split into 255-octet chunks, quoted when the string was (observed
/// on 2026-12-06 for a quoted and for an unquoted string of 300 letters; see the module for
/// what is invented around that).
fn stored_txt(data: &str) -> String {
    // A quoted string of more than 255 octets that holds an escape is refused before this
    // (`txt_too_long`).
    let Ok((strings, _)) = txt_strings(data) else {
        return data.to_owned();
    };
    if strings.iter().all(|s| s.octets.len() <= 255) {
        return data.to_owned();
    }
    let mut out = Vec::new();
    for string in &strings {
        if string.octets.len() <= 255 {
            out.push(string.raw.clone());
            continue;
        }
        for chunk in string.octets.chunks(255) {
            match std::str::from_utf8(chunk) {
                Ok(text) if !string.quoted && string.raw.len() == string.octets.len() => {
                    out.push(text.to_owned());
                }
                _ => out.push(quoted(chunk)),
            }
        }
    }
    out.join(" ")
}

/// A TXT data element as the name servers serve it: the strings of its master-file reading,
/// each as quoted character-strings of at most 255 octets. Seeded data the reading refuses are
/// published as one string holding the text.
fn txt_value(data: &str) -> String {
    let octets: Vec<Vec<u8>> = match txt_strings(data) {
        Ok((strings, _)) => strings.into_iter().map(|s| s.octets).collect(),
        Err(_) => vec![data.as_bytes().to_vec()],
    };
    let mut out = Vec::new();
    for string in octets {
        if string.is_empty() {
            out.push("\"\"".to_owned());
        }
        for chunk in string.chunks(255) {
            out.push(quoted(chunk));
        }
    }
    out.join(" ")
}

type Shared = Arc<Mutex<Inner>>;

fn lock(state: &Shared) -> MutexGuard<'_, Inner> {
    // Every state of the mock is usable; a test that panicked elsewhere must not poison it.
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A running Yandex Cloud mock. Dereferences to its [`MockServer`] for the request log and the
/// fault queue; [`YandexCloudMock::control`] reads and changes the state.
#[derive(Debug)]
pub struct YandexCloudMock {
    server: MockServer,
    control: Control,
}

/// Reads and changes the state of a [`YandexCloudMock`]. Cheap to clone, so that a fault hook
/// can change the state between two requests of a client.
#[derive(Clone, Debug)]
pub struct Control {
    state: Shared,
    changes: Changes,
    log: RequestLog,
    faults: Faults,
}

impl Deref for YandexCloudMock {
    type Target = MockServer;

    fn deref(&self) -> &MockServer {
        &self.server
    }
}

impl YandexCloudMock {
    /// Starts the mock with `seed` on `127.0.0.1` with an ephemeral port.
    pub async fn start(seed: Seed) -> Self {
        Self::start_on(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), seed).await
    }

    /// Starts the mock with `seed` on `addr` ([`MockServer::start_on`]). On an address other than
    /// loopback, for an isolated test network only.
    pub async fn start_on(addr: SocketAddr, seed: Seed) -> Self {
        let changes = Changes::new();
        let state = Arc::new(Mutex::new(Inner::new(seed, changes.clone(), String::new())));
        let router = Router::new()
            .route(IAM_PATH, post(iam_token))
            .route("/dns/v1/zones", get(zones_list))
            .route("/dns/v1/zones/{zone}", get(zone_get).post(zone_post))
            .route("/operations/{id}", get(operation_get))
            .with_state(state.clone());
        let server = MockServer::start_on(addr, router).await;
        lock(&state).iam_url = server.url(IAM_PATH);
        let control = Control {
            state,
            changes,
            log: server.log().clone(),
            faults: server.faults().clone(),
        };
        Self { server, control }
    }

    /// The DNS API endpoint, for the client's `dns_url`.
    pub fn dns_url(&self) -> String {
        self.server.url(DNS_PATH)
    }

    /// The token endpoint, for the client's `iam_url`; also the `aud` the mock requires.
    pub fn iam_url(&self) -> String {
        self.server.url(IAM_PATH)
    }

    /// The Operation API endpoint, for the client's `operation_url`.
    pub fn operation_url(&self) -> String {
        self.server.url(OPERATION_PATH)
    }

    /// The state control.
    pub fn control(&self) -> &Control {
        &self.control
    }
}

impl ChangeSource for YandexCloudMock {
    fn changes(&self) -> &Changes {
        &self.control.changes
    }

    fn published(&self) -> Published {
        lock(&self.control.state).published()
    }
}

impl Control {
    /// Runs `f` on the locked state and reports what it changed, with [`Origin::Control`].
    fn change<R>(&self, f: impl FnOnce(&mut Inner) -> R) -> R {
        let mut inner = lock(&self.state);
        let before = inner.published();
        let out = f(&mut inner);
        inner.report(&before, Origin::Control);
        out
    }

    /// Returns the mock to the seed it was started with: its zones under their first
    /// identifiers, no record sets, no issued tokens, the token lifetime of the seed, no pending
    /// operations, operations done when the call answers, no pending operation failure, failed conditions
    /// refused over HTTP, no page sizes, absolute listing names, an empty request log and no
    /// pending faults. Reports the removal of every rrset that was published.
    pub fn reset(&self) {
        self.faults.clear();
        self.change(|inner| {
            let seed = inner.original.clone();
            let iam_url = inner.iam_url.clone();
            *inner = Inner::new(seed, inner.changes.clone(), iam_url);
        });
        self.log.clear();
    }

    /// Every zone.
    pub fn zones(&self) -> Vec<Zone> {
        lock(&self.state).zones.clone()
    }

    /// The identifier of the public zone `zone`.
    ///
    /// # Panics
    ///
    /// If there is no such zone.
    pub fn zone_id(&self, zone: &str) -> String {
        let zone = fqdn(zone);
        lock(&self.state)
            .zones
            .iter()
            .find(|z| z.zone == zone && z.public)
            .map(|z| z.id.clone())
            .unwrap_or_else(|| panic!("no public zone {zone}"))
    }

    /// Adds a zone to the folder; returns its identifier.
    pub fn insert_zone(&self, zone: &str, public: bool) -> String {
        self.change(|inner| {
            let id = inner.new_id("dnszone");
            inner.zones.push(Zone {
                id: id.clone(),
                zone: fqdn(zone),
                public,
            });
            id
        })
    }

    /// Deletes the public zone `zone` and creates it again under a new identifier, with the
    /// same record sets. Returns the new identifier.
    pub fn recreate_zone(&self, zone: &str) -> String {
        let old = self.zone_id(zone);
        self.change(|inner| {
            let new = inner.new_id("dnszone");
            for z in inner.zones.iter_mut().filter(|z| z.id == old) {
                z.id = new.clone();
            }
            for r in inner.rrsets.iter_mut().filter(|r| r.zone_id == old) {
                r.zone_id = new.clone();
            }
            new
        })
    }

    /// Every record set.
    pub fn rrsets(&self) -> Vec<RecordSet> {
        lock(&self.state).rrsets.clone()
    }

    /// The record set of `name` and `rtype` in the public zone `zone`, if any.
    pub fn rrset(&self, zone: &str, name: &str, rtype: &str) -> Option<RecordSet> {
        let zone_id = self.zone_id(zone);
        let name = fqdn(name);
        lock(&self.state)
            .rrsets
            .iter()
            .find(|r| r.zone_id == zone_id && r.name == name && r.rtype == rtype)
            .cloned()
    }

    /// The TXT data of `name` in the public zone `zone`, in order.
    pub fn txt(&self, zone: &str, name: &str) -> Vec<String> {
        self.rrset(zone, name, "TXT")
            .map(|r| r.data)
            .unwrap_or_default()
    }

    /// Creates a record set directly, as another writer would, replacing one of the same name
    /// and type.
    pub fn insert_rrset(&self, zone: &str, name: &str, rtype: &str, ttl: &str, data: &[&str]) {
        let zone_id = self.zone_id(zone);
        let name = fqdn(name);
        self.change(|inner| {
            inner
                .rrsets
                .retain(|r| !(r.zone_id == zone_id && r.name == name && r.rtype == rtype));
            inner.rrsets.push(RecordSet {
                zone_id,
                name,
                rtype: rtype.to_owned(),
                ttl: ttl.to_owned(),
                data: data.iter().map(|d| (*d).to_owned()).collect(),
                description: None,
            });
        });
    }

    /// Gives the public zone `zone` the SOA and NS record sets the provider creates with a zone,
    /// in the observed form with the provider's host names replaced (see the module, "Observed
    /// against the live API on 2026-12-09"): the SOA [`APEX_SOA`] and the NS set of
    /// [`APEX_NS`], each with the TTL 3600. The standard seed holds neither, so that a listing of
    /// its zone holds what a test wrote.
    pub fn insert_apex(&self, zone: &str) {
        let zone = fqdn(zone);
        self.insert_rrset(&zone, &zone, "SOA", "3600", &[APEX_SOA]);
        self.insert_rrset(&zone, &zone, "NS", "3600", &APEX_NS);
    }

    /// Appends `value` to the TXT data of `name`, creating the set with TTL 300 if needed: a
    /// change by another writer.
    pub fn append_txt(&self, zone: &str, name: &str, value: &str) {
        match self.rrset(zone, name, "TXT") {
            Some(mut set) => {
                set.data.push(value.to_owned());
                let data: Vec<&str> = set.data.iter().map(String::as_str).collect();
                let description = set.description.clone();
                self.insert_rrset(zone, name, "TXT", &set.ttl, &data);
                self.set_description(zone, name, "TXT", description.as_deref());
            }
            None => self.insert_rrset(zone, name, "TXT", "300", &[value]),
        }
    }

    /// Sets the description of a record set.
    pub fn set_description(&self, zone: &str, name: &str, rtype: &str, description: Option<&str>) {
        let zone_id = self.zone_id(zone);
        let name = fqdn(name);
        self.change(|inner| {
            for r in inner
                .rrsets
                .iter_mut()
                .filter(|r| r.zone_id == zone_id && r.name == name && r.rtype == rtype)
            {
                r.description = description.map(str::to_owned);
            }
        });
    }

    /// Sends `body` as an `updateRecordSets` request for the public zone `zone`, as another
    /// writer with a valid token would, without a request in the log: the status and the JSON
    /// body of the answer. Unlike [`Control::insert_rrset`], the request is checked, refused or
    /// stored exactly as one from a client.
    ///
    /// # Panics
    ///
    /// If there is no such zone.
    pub async fn update_record_sets(&self, zone: &str, body: &Value) -> (u16, Value) {
        let zone_id = self.zone_id(zone);
        let response = {
            let mut inner = lock(&self.state);
            let zone = inner
                .zones
                .iter()
                .find(|z| z.id == zone_id)
                .cloned()
                .unwrap_or_else(|| panic!("no zone {zone_id}"));
            update_record_sets(&mut inner, &zone, body.to_string().as_bytes())
        };
        let status = response.status().as_u16();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap_or_default();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    /// Deletes a record set directly, as another writer would.
    pub fn delete_rrset(&self, zone: &str, name: &str, rtype: &str) {
        let zone_id = self.zone_id(zone);
        let name = fqdn(name);
        self.change(|inner| {
            inner
                .rrsets
                .retain(|r| !(r.zone_id == zone_id && r.name == name && r.rtype == rtype));
        });
    }

    /// Revokes every token issued so far: requests with them answer `401`.
    pub fn revoke_tokens(&self) {
        for revoked in lock(&self.state).tokens.values_mut() {
            *revoked = true;
        }
    }

    /// Every token issued so far, in order.
    pub fn issued_tokens(&self) -> Vec<String> {
        lock(&self.state).issued.clone()
    }

    /// Number of tokens issued so far.
    pub fn tokens_issued(&self) -> usize {
        lock(&self.state).issued.len()
    }

    /// Lifetime stated for tokens issued from now on.
    pub fn set_token_ttl(&self, seconds: u64) {
        lock(&self.state).seed.token_ttl_s = seconds;
    }

    /// Number of polls an operation of `updateRecordSets` reports `done: false` for before it
    /// is done. `0`, the default, answers the call with a finished operation, which is what the
    /// live API was observed to do on 2026-12-06. An operation that is not done when the call
    /// answers is documented by the API, not observed on 2026-12-06.
    pub fn set_operation_polls(&self, polls: u32) {
        lock(&self.state).operation_polls = polls;
    }

    /// The next accepted `updateRecordSets` is not applied; its operation finishes with an
    /// error carrying `message`. Not observed against the live API.
    pub fn fail_next_operation(&self, message: &str) {
        lock(&self.state).fail_next_operation = Some(message.to_owned());
    }

    /// How a failed condition of `updateRecordSets` is reported. The default,
    /// [`StrictFailure::Http`], is the observed one.
    pub fn set_strict_failure(&self, mode: StrictFailure) {
        lock(&self.state).strict_failure = mode;
    }

    /// Page size of the zone listing, whatever the client asks for.
    pub fn set_page_size(&self, size: usize) {
        lock(&self.state).page_size = Some(size);
    }

    /// Page size of the record set listing, whatever the client asks for.
    pub fn set_record_page_size(&self, size: usize) {
        lock(&self.state).record_page_size = Some(size);
    }

    /// The quota of record sets over all zones: an `updateRecordSets` that would exceed it is
    /// answered `429` as observed (the default, 1000, is the limit the live API stated).
    pub fn set_record_set_quota(&self, limit: usize) {
        lock(&self.state).record_set_quota = limit;
    }

    /// How the record set listing spells owner names. The default, [`ListingNames::Absolute`],
    /// is the observed one.
    pub fn set_listing_names(&self, names: ListingNames) {
        lock(&self.state).listing_names = names;
    }
}

/// `name` lowercase with exactly one trailing dot.
fn fqdn(name: &str) -> String {
    let name = name.trim().to_lowercase();
    if name.ends_with('.') {
        name
    } else {
        format!("{name}.")
    }
}

/// The `details` element every error answer of the live API was seen to carry (2026-12-06); the
/// identifier is invented.
fn request_info() -> Value {
    json!({
        "@type": "type.googleapis.com/google.rpc.RequestInfo",
        "requestId": "00000000-0000-4000-8000-000000000000",
    })
}

/// An error answer in the observed shape: `{code, message, details}`.
fn error(status: StatusCode, code: i64, message: &str) -> Response {
    (
        status,
        axum::Json(json!({"code": code, "message": message, "details": [request_info()]})),
    )
        .into_response()
}

/// A `400` with code 3 for a field that fails validation, as observed on 2026-12-06 for equal
/// elements, an element over 1024 characters and a page size over 1000: the message names the
/// field and a `google.rpc.BadRequest` detail repeats it.
fn validation(field: &str, description: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        axum::Json(json!({
            "code": 3,
            "message": format!("Validation failed:\n  - {field}: {description}"),
            "details": [
                {
                    "@type": "type.googleapis.com/google.rpc.BadRequest",
                    "fieldViolations": [{"field": field, "description": description}],
                },
                request_info(),
            ],
        })),
    )
        .into_response()
}

/// The `404` of an unknown zone identifier, as observed on `listRecordSets` (2026-12-06).
fn zone_not_found(id: &str) -> Response {
    error(StatusCode::NOT_FOUND, 5, &format!("Zone not found: {id}"))
}

/// The answer to a change over the quota of record sets, in the observed shape (see
/// `update_record_sets`).
fn quota_exceeded(limit: usize, usage: usize, required: usize) -> Response {
    (
        StatusCode::TOO_MANY_REQUESTS,
        axum::Json(json!({
            "code": 8,
            "message": "Quota limit dns.recordSets.count exceeded",
            "details": [
                {
                    "@type": "type.googleapis.com/yandex.cloud.quota.QuotaFailure",
                    "violations": [{
                        "metric": {"name": "dns.recordSets.count", "limit": limit.to_string(), "usage": usage},
                        "required": required.to_string(),
                    }],
                },
                request_info(),
            ],
        })),
    )
        .into_response()
}

fn invalid(message: &str) -> Response {
    error(StatusCode::BAD_REQUEST, 3, message)
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// `seconds` since the Unix epoch as an RFC 3339 timestamp in UTC.
fn rfc3339(seconds: i64) -> String {
    let days = seconds.div_euclid(86_400);
    let rest = seconds.rem_euclid(86_400);
    // Civil date from days since 1970-01-01 (H. Hinnant, "chrono-Compatible Low-Level Date
    // Algorithms").
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.000000Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

fn b64_json(part: &str) -> Option<Value> {
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).ok()?).ok()
}

/// The text of the `401` for a JWT whose `exp - iat` is over an hour (observed on 2026-12-06).
const JWT_TOO_LONG: &str = "JWT should not be valid for longer than PT1H";

/// Checks a JWT as the documentation describes it, signature included; the error is the text of
/// the `401`.
///
/// Times: `exp - iat` at most 3600 (observed on 2026-12-06: 3600 accepted, 3660 refused with
/// [`JWT_TOO_LONG`]); no bound on `iat` (observed: 900 seconds ahead of the clock and 3000
/// behind it accepted); `exp` not in the past. The texts of the other refusals were observed on
/// 2026-12-07 (standard probe `jwt`, one property wrong at a time), each `401` with code 16: an
/// unknown `kid`, `Key '<kid>' was not found`; an unknown `iss`,
/// `Subject '<iss>' was not found`; another `aud`, "JWT audience is invalid"; an altered signature, "JWT signature
/// validation fails"; an `exp` an hour in the past, "JWT already expired". The order in which
/// the service checks them, and the text of a JWT that cannot be decoded, are invented.
fn jwt_check(inner: &Inner, jwt: &str) -> Result<(), String> {
    const INVALID: &str = "the JWT is not valid";
    let parts: Vec<&str> = jwt.split('.').collect();
    let [header, claims, sig] = parts.as_slice() else {
        return Err(INVALID.to_owned());
    };
    let (Some(h), Some(c), Ok(sig)) = (
        b64_json(header),
        b64_json(claims),
        URL_SAFE_NO_PAD.decode(sig),
    ) else {
        return Err(INVALID.to_owned());
    };
    let seed = &inner.seed;
    if !(h["typ"] == "JWT" && h["alg"] == "PS256") {
        return Err(INVALID.to_owned());
    }
    if h["kid"] != seed.key_id.as_str() {
        return Err(format!(
            "Key '{}' was not found",
            h["kid"].as_str().unwrap_or("")
        ));
    }
    if c["iss"] != seed.service_account_id.as_str() {
        return Err(format!(
            "Subject '{}' was not found",
            c["iss"].as_str().unwrap_or("")
        ));
    }
    if c["aud"] != inner.iam_url.as_str() {
        return Err("JWT audience is invalid".to_owned());
    }
    let message = format!("{header}.{claims}");
    let signature_ok =
        UnparsedPublicKey::new(&signature::RSA_PSS_2048_8192_SHA256, &seed.public_key)
            .verify(message.as_bytes(), &sig)
            .is_ok();
    if !signature_ok {
        return Err("JWT signature validation fails".to_owned());
    }
    match (c["iat"].as_i64(), c["exp"].as_i64()) {
        (Some(iat), Some(exp)) if exp.saturating_sub(iat) > 3600 => Err(JWT_TOO_LONG.to_owned()),
        (Some(_), Some(exp)) if exp <= now() => Err("JWT already expired".to_owned()),
        (Some(iat), Some(exp)) if exp > iat => Ok(()),
        _ => Err(INVALID.to_owned()),
    }
}

async fn iam_token(State(state): State<Shared>, body: Bytes) -> Response {
    let Ok(request) = serde_json::from_slice::<Value>(&body) else {
        return invalid("malformed request body");
    };
    let Some(jwt) = request["jwt"].as_str() else {
        return invalid("jwt is required");
    };
    if jwt.len() > MAX_JWT {
        return invalid("jwt is too long");
    }
    let mut inner = lock(&state);
    if let Err(message) = jwt_check(&inner, jwt) {
        return error(StatusCode::UNAUTHORIZED, 16, &message);
    }
    let token = format!("t1.mock-iam-token-{:04}.zz", inner.issued.len() + 1);
    inner.tokens.insert(token.clone(), false);
    inner.issued.push(token.clone());
    let ttl = i64::try_from(inner.seed.token_ttl_s).unwrap_or(i64::MAX);
    let expires_at = rfc3339(now().saturating_add(ttl));
    axum::Json(json!({"iamToken": token, "expiresAt": expires_at})).into_response()
}

/// The `401` answer unless the request carries a live token.
fn authorize(state: &Shared, headers: &HeaderMap) -> Result<(), Response> {
    let token = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    match lock(state).tokens.get(token) {
        Some(false) => Ok(()),
        _ => Err(error(
            StatusCode::UNAUTHORIZED,
            16,
            "UNAUTHENTICATED: The token is invalid",
        )),
    }
}

fn zone_json(folder: &str, zone: &Zone) -> Value {
    let mut out = json!({
        "id": zone.id,
        "folderId": folder,
        "createdAt": "2026-01-10T12:00:00Z",
        "name": format!("zone-{}", zone.id),
        "zone": zone.zone,
    });
    if zone.public {
        out["publicVisibility"] = json!({});
    } else {
        out["privateVisibility"] = json!({"networkIds": ["enpnetwork0001"]});
    }
    out
}

async fn zones_list(
    State(state): State<Shared>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if let Err(response) = authorize(&state, &headers) {
        return response;
    }
    if q.contains_key("filter") {
        return invalid("this mock does not implement filter");
    }
    let inner = lock(&state);
    let Some(folder) = q.get("folderId") else {
        return invalid("folderId is required");
    };
    if folder.len() > MAX_FOLDER_ID {
        return invalid("folderId is too long");
    }
    if *folder != inner.seed.folder_id {
        // Observed on 2026-12-06 for a folder identifier that does not exist.
        return error(
            StatusCode::BAD_REQUEST,
            9,
            &format!("Folder with id {folder} not found"),
        );
    }
    let asked = match page_size(&q) {
        Ok(size) => size,
        Err(response) => return response,
    };
    let size = inner.page_size.unwrap_or(asked);
    let offset = match q.get("pageToken").map(|s| s.parse::<usize>()) {
        None => 0,
        Some(Ok(offset)) => offset,
        Some(Err(_)) => return invalid("Invalid page token"),
    };
    let all: Vec<Value> = inner.zones.iter().map(|z| zone_json(folder, z)).collect();
    let page: Vec<Value> = all.iter().skip(offset).take(size).cloned().collect();
    // Proto3 JSON omits an empty list and an empty token.
    let mut out = json!({});
    if !page.is_empty() {
        out["dnsZones"] = json!(page);
    }
    if offset + size < all.len() {
        out["nextPageToken"] = json!((offset + size).to_string());
    }
    axum::Json(out).into_response()
}

/// The page size a listing request asks for. Observed on 2026-12-06 on `listRecordSets`: `0`
/// (like an absent parameter) applies the default, which returned the whole small zone, and a
/// value over 1000 is `400` with code 3. The default being the maximum is invented.
fn page_size(q: &HashMap<String, String>) -> Result<usize, Response> {
    match q.get("pageSize").map(|s| s.parse::<usize>()) {
        None | Some(Ok(0)) => Ok(MAX_PAGE_SIZE),
        Some(Ok(size)) if size <= MAX_PAGE_SIZE => Ok(size),
        Some(Ok(_)) => Err(validation(
            "page_size",
            "Value must be less than or equal to 1000",
        )),
        Some(Err(_)) => Err(invalid("pageSize is not a number")),
    }
}

/// Splits `{zone}` into the zone identifier and the custom method after `:`.
fn split_method(segment: &str) -> (&str, &str) {
    segment.split_once(':').unwrap_or((segment, ""))
}

async fn zone_get(
    State(state): State<Shared>,
    headers: HeaderMap,
    Path(segment): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if let Err(response) = authorize(&state, &headers) {
        return response;
    }
    let (zone_id, method) = split_method(&segment);
    let inner = lock(&state);
    let Some(zone) = inner.zones.iter().find(|z| z.id == zone_id).cloned() else {
        return zone_not_found(zone_id);
    };
    match method {
        "" => axum::Json(zone_json(&inner.seed.folder_id, &zone)).into_response(),
        "getRecordSet" => {
            let (Some(name), Some(rtype)) = (q.get("name"), q.get("type")) else {
                return invalid("name and type are required");
            };
            if rtype.is_empty() || rtype.len() > 10 || name.is_empty() || name.len() > 255 {
                return invalid("invalid name or type");
            }
            // Observed on 2026-12-06: the name is read as in `updateRecordSets` (relative
            // without the trailing dot, `@` the zone), and an uppercase name is not found. A
            // name outside the zone is not found either (invented).
            let name = if name.bytes().any(|b| b.is_ascii_uppercase()) {
                name.clone()
            } else {
                match absolute(name, &zone.zone) {
                    Ok(full) => full,
                    Err(_) if name.ends_with('.') => name.clone(),
                    Err(_) => format!("{name}.{}", zone.zone),
                }
            };
            match inner
                .rrsets
                .iter()
                .find(|r| r.zone_id == zone.id && r.name == name && r.rtype == *rtype)
            {
                Some(set) => axum::Json(set.to_json()).into_response(),
                None => error(
                    StatusCode::NOT_FOUND,
                    5,
                    &format!(
                        "RecordSet not found: RecordSet.Id(dnsZoneId=DnsZone.Id(id={}), \
                         name={name}, rrType={rtype})",
                        zone.id
                    ),
                ),
            }
        }
        "listRecordSets" => list_record_sets(&inner, &zone, &q),
        // Observed on 2026-12-07 (`:fooBar`): the whole segment is taken for a zone identifier.
        _ => zone_not_found(&segment),
    }
}

fn list_record_sets(inner: &Inner, zone: &Zone, q: &HashMap<String, String>) -> Response {
    // Observed on 2026-12-07: `filter=name="<absolute name>"` lists the record sets of that
    // name. Other filters are refused: the mock implements only this one (invented).
    let only = match q.get("filter") {
        None => None,
        Some(filter) => match filter
            .strip_prefix("name=\"")
            .and_then(|rest| rest.strip_suffix('"'))
        {
            Some(name) => Some(name.to_owned()),
            None => return invalid("this mock implements only the filter name=\"...\""),
        },
    };
    let asked = match page_size(q) {
        Ok(size) => size,
        Err(response) => return response,
    };
    let size = inner.record_page_size.unwrap_or(asked);
    let offset = match q.get("pageToken").map(|s| s.parse::<usize>()) {
        None => 0,
        Some(Ok(offset)) => offset,
        Some(Err(_)) => return invalid("Invalid page token"),
    };
    // Observed on 2026-12-07: the listing is ordered by name, then type, not by creation.
    let mut sets: Vec<&RecordSet> = inner
        .rrsets
        .iter()
        .filter(|r| r.zone_id == zone.id)
        .filter(|r| only.as_ref().is_none_or(|name| *name == r.name))
        .collect();
    sets.sort_by(|a, b| (&a.name, &a.rtype).cmp(&(&b.name, &b.rtype)));
    let all: Vec<Value> = sets
        .into_iter()
        .map(|r| {
            let mut set = r.to_json();
            if inner.listing_names == ListingNames::Relative {
                let relative = if r.name == zone.zone {
                    "@".to_owned()
                } else {
                    r.name
                        .strip_suffix(&format!(".{}", zone.zone))
                        .unwrap_or(&r.name)
                        .to_owned()
                };
                set["name"] = json!(relative);
            }
            set
        })
        .collect();
    let page: Vec<Value> = all.iter().skip(offset).take(size).cloned().collect();
    let mut out = json!({});
    if !page.is_empty() {
        out["recordSets"] = json!(page);
    }
    if offset + size < all.len() {
        out["nextPageToken"] = json!((offset + size).to_string());
    }
    axum::Json(out).into_response()
}

/// A record set name of a request as the absolute name it denotes, or the gRPC code and the
/// message of the `400` that `updateRecordSets` answers.
///
/// Observed on 2026-12-06: a name with the trailing dot is absolute; one without it is relative
/// to the zone, even when it ends with the zone's name; `@` is the zone itself; a name with an
/// uppercase letter is refused with code 3; a name outside the zone with code 9.
fn absolute(name: &str, zone: &str) -> Result<String, (i64, String)> {
    if name.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err((3, format!("RecordSet.name is invalid: '{name}'")));
    }
    let full = if name == "@" {
        zone.to_owned()
    } else if name.ends_with('.') {
        name.to_owned()
    } else {
        format!("{name}.{zone}")
    };
    if full == zone || full.ends_with(&format!(".{zone}")) {
        Ok(full)
    } else {
        Err((9, format!("'{full}' does not belong to zone '{zone}'")))
    }
}

/// A record set of a request, validated against the documented limits.
fn parse_set(value: &Value, zone: &Zone, field: &str) -> Result<RecordSet, Response> {
    let name = value["name"].as_str().unwrap_or("");
    if name.is_empty() || name.chars().count() > 254 {
        return Err(invalid("name must be 1 to 254 characters"));
    }
    let name = absolute(name, &zone.zone)
        .map_err(|(code, message)| error(StatusCode::BAD_REQUEST, code, &message))?;
    let rtype = value["type"].as_str().unwrap_or("");
    if rtype.is_empty() || rtype.len() > 20 {
        return Err(invalid("type must be 1 to 20 characters"));
    }
    // Proto3 JSON: an int64 is a string or a number on input; omitted is zero.
    let ttl = match &value["ttl"] {
        Value::Null => Some(0),
        Value::String(text) => text.parse::<i64>().ok(),
        Value::Number(number) => number.as_i64(),
        _ => None,
    };
    let ttl = match ttl {
        Some(ttl) if (0..=2_147_483_647).contains(&ttl) => ttl.to_string(),
        // Observed on 2026-12-07 for 2147483648 and -1.
        Some(_) => {
            return Err(validation(
                &format!("{field}.ttl"),
                "Value must be in the range of 0 to 2147483647",
            ));
        }
        None => return Err(invalid("ttl must be an integer")),
    };
    let Some(data) = value["data"].as_array() else {
        return Err(invalid("data is required"));
    };
    if data.is_empty() || data.len() > 100 {
        return Err(invalid("data must hold 1 to 100 elements"));
    }
    let mut out = Vec::with_capacity(data.len());
    for (index, element) in data.iter().enumerate() {
        match element.as_str() {
            Some(text) if !text.is_empty() && text.chars().count() <= 1024 => {
                out.push(text.to_owned());
            }
            // Observed on 2026-12-06 for an element of more than 1024 characters.
            _ => {
                return Err(validation(
                    &format!("{field}.data[{index}]"),
                    "Length must be in the range of 1 to 1024",
                ));
            }
        }
    }
    let description = match &value["description"] {
        Value::Null => None,
        Value::String(text) if text.is_empty() => None,
        Value::String(text) => Some(text.clone()),
        _ => return Err(invalid("description must be a string")),
    };
    Ok(RecordSet {
        zone_id: zone.id.clone(),
        name,
        rtype: rtype.to_owned(),
        ttl,
        data: out,
        description,
    })
}

async fn zone_post(
    State(state): State<Shared>,
    headers: HeaderMap,
    Path(segment): Path<String>,
    body: Bytes,
) -> Response {
    if let Err(response) = authorize(&state, &headers) {
        return response;
    }
    let (zone_id, method) = split_method(&segment);
    if method != "updateRecordSets" {
        return error(StatusCode::NOT_FOUND, 5, "no such method");
    }
    let mut inner = lock(&state);
    let Some(zone) = inner.zones.iter().find(|z| z.id == zone_id).cloned() else {
        return zone_not_found(zone_id);
    };
    update_record_sets(&mut inner, &zone, &body)
}

/// `updateRecordSets` on `zone` with the request body `body`: the answer, with the change
/// applied and reported when it is accepted.
fn update_record_sets(inner: &mut Inner, zone: &Zone, body: &[u8]) -> Response {
    let Ok(Value::Object(request)) = serde_json::from_slice::<Value>(body) else {
        return invalid("malformed request body");
    };
    if request
        .keys()
        .any(|k| !matches!(k.as_str(), "deletions" | "additions"))
    {
        return invalid("unknown field");
    }
    let list = |key: &str| -> Result<Vec<RecordSet>, Response> {
        match request.get(key) {
            None => Ok(Vec::new()),
            Some(Value::Array(items)) if items.len() <= MAX_CHANGES => items
                .iter()
                .enumerate()
                .map(|(index, v)| parse_set(v, zone, &format!("{key}[{index}]")))
                .collect(),
            // Observed on 2026-12-07 for 1001 additions; the same bound for deletions is
            // invented.
            Some(Value::Array(_)) => Err(validation(
                key,
                "Number of elements must be less than or equal to 1000",
            )),
            Some(_) => Err(invalid("deletions and additions are lists")),
        }
    };
    let (deletions, additions) = match (list("deletions"), list("additions")) {
        (Ok(d), Ok(a)) => (d, a),
        (Err(response), _) | (_, Err(response)) => return response,
    };
    // Observed on 2026-12-06: no element outside ASCII, and no two equal elements in one
    // addition.
    for (index, addition) in additions.iter().enumerate() {
        if addition.data.iter().any(|text| !text.is_ascii()) {
            return invalid("Non-ascii characters in record data are not allowed");
        }
        let mut seen = std::collections::HashSet::new();
        if !addition.data.iter().all(|text| seen.insert(text)) {
            return validation(
                &format!("additions[{index}].data"),
                "Elements must be unique",
            );
        }
        // Two elements that spell one value differently (observed for TXT: `same` and
        // `"same"`). Elements of one joined value in other cuts are not duplicates (observed on
        // 2026-12-09: `"ab"` and `"a" "b"` taken together): the strings are compared.
        if addition.rtype == "TXT" {
            let mut values = std::collections::HashSet::new();
            let distinct = addition.data.iter().all(|text| match txt_strings(text) {
                Ok((strings, _)) => {
                    values.insert(strings.into_iter().map(|s| s.octets).collect::<Vec<_>>())
                }
                Err(_) => true,
            });
            if !distinct {
                return invalid("RecordSet.data cannot have duplicates");
            }
        }
    }
    // Data of an addition are checked against the documented forms, except an element that the
    // deletion of the same set in this request carries: it is the provider's own data, written
    // back.
    for addition in &additions {
        let kept: Vec<&String> = deletions
            .iter()
            .filter(|d| d.name == addition.name && d.rtype == addition.rtype)
            .flat_map(|d| d.data.iter())
            .collect();
        for (index, text) in addition.data.iter().enumerate() {
            if kept.contains(&text) {
                continue;
            }
            // Observed on 2026-12-06 and 2026-12-07: a CNAME, ANAME, NS or PTR whose data are
            // `@`, or a name with an escape (`a\.b.example.net.`), is refused with these words;
            // an MX `10 @` is taken for a null MX and refused; `@` as an SRV, SVCB or HTTPS
            // target is accepted (and served as the root).
            let single = matches!(addition.rtype.as_str(), "CNAME" | "ANAME" | "NS" | "PTR");
            if single && (text == "@" || text.contains('\\')) {
                return invalid(&format!("RecordSet.data[{index}] is invalid"));
            }
            if addition.rtype == "MX" && text.split(' ').nth(1) == Some("@") {
                return invalid("Null MX must have priority 0 and be the only MX record");
            }
            if addition.rtype == "TXT" && txt_too_long(text) {
                return invalid("Incorrect format: text string too long");
            }
            if let Err(message) = check_data(&addition.rtype, text) {
                return invalid(&message);
            }
        }
    }
    // The messages of the three failed conditions as observed on 2026-12-06, each `400` with
    // code 9.
    let describe = |what: &str, set: &RecordSet| {
        format!("{what}: {{name: {}; type: {}}}", set.name, set.rtype)
    };
    let mut next = inner.rrsets.clone();
    let mut failure: Option<String> = None;
    for deletion in &deletions {
        let position = next.iter().position(|r| {
            r.zone_id == deletion.zone_id && r.name == deletion.name && r.rtype == deletion.rtype
        });
        match position {
            None => {
                failure = Some(describe("Some of deleted RecordSets not found", deletion));
                break;
            }
            Some(p) if !next[p].matches(deletion) => {
                failure = Some(describe(
                    "Some of deleted RecordSets have been changed",
                    deletion,
                ));
                break;
            }
            Some(p) => {
                next.remove(p);
            }
        }
    }
    let mut applied = Vec::with_capacity(additions.len());
    if failure.is_none() {
        for addition in &additions {
            if next.iter().any(|r| {
                r.zone_id == addition.zone_id
                    && r.name == addition.name
                    && r.rtype == addition.rtype
            }) {
                failure = Some(describe("Some of added RecordSets already exist", addition));
                break;
            }
            let cname_clash = next.iter().any(|r| {
                r.zone_id == addition.zone_id
                    && r.name == addition.name
                    && (r.rtype == "CNAME") != (addition.rtype == "CNAME")
            });
            // Observed on 2026-12-07 (a CNAME added next to an A).
            if cname_clash {
                return invalid(&format!(
                    "CNAME record \"{}\" can't be combined with other record types",
                    addition.name
                ));
            }
            // Stored as sent, except that long TXT strings are split (observed).
            let mut stored = addition.clone();
            if stored.rtype == "TXT" {
                stored.data = stored.data.iter().map(|text| stored_txt(text)).collect();
            }
            next.push(stored.clone());
            applied.push(stored);
        }
    }
    // The quota of record sets. Observed on 2026-12-07 (standard probe `page`): an addition of
    // 500 record sets that would have brought the account's count over 1000 was answered `429`,
    // code 8, "Quota limit dns.recordSets.count exceeded", with a
    // `yandex.cloud.quota.QuotaFailure` detail (the metric, its limit, the usage and the count
    // required), and wrote nothing; an addition of one set within the quota was accepted at
    // once. The mock counts the record sets of all its zones, as the usage there counted more
    // than the zone held.
    if failure.is_none() && next.len() > inner.record_set_quota {
        return quota_exceeded(inner.record_set_quota, inner.rrsets.len(), next.len());
    }
    let mut error_of_operation = inner.fail_next_operation.take().map(|m| (9, m));
    if let Some(message) = failure {
        if inner.strict_failure == StrictFailure::Http {
            return error(StatusCode::BAD_REQUEST, 9, &message);
        }
        error_of_operation = Some((9, message));
    }
    if error_of_operation.is_none() {
        let before = inner.published();
        inner.rrsets = next;
        inner.report(&before, Origin::Api);
    }
    // The operation as observed on 2026-12-06: `metadata`, and in `response` the diff applied.
    let id = inner.new_id("dnsop");
    let polls = inner.operation_polls;
    let done = polls == 0;
    let body = json!({
        "id": id,
        "description": "Update DNS RecordSets",
        "createdAt": "2026-01-10T12:00:00.000000000Z",
        "createdBy": inner.seed.service_account_id,
        "modifiedAt": "2026-01-10T12:00:00.000000000Z",
        "metadata": {
            "@type": "type.googleapis.com/yandex.cloud.dns.v1.UpdateRecordSetsMetadata",
        },
    });
    let mut diff = json!({"@type": "type.googleapis.com/yandex.cloud.dns.v1.RecordSetDiff"});
    if !applied.is_empty() {
        diff["additions"] = applied.iter().map(RecordSet::to_json).collect();
    }
    if !deletions.is_empty() {
        diff["deletions"] = deletions.iter().map(RecordSet::to_json).collect();
    }
    let op = Op {
        polls_left: polls,
        error: error_of_operation,
        body,
        diff,
    };
    let out = op.to_json(done);
    inner.operations.insert(id, op);
    axum::Json(out).into_response()
}

impl Op {
    /// The operation as the API states it: unfinished, or done with its error or its response.
    fn to_json(&self, done: bool) -> Value {
        let mut out = self.body.clone();
        out["done"] = json!(done);
        if done {
            match &self.error {
                Some((code, message)) => {
                    out["error"] =
                        json!({"code": code, "message": message, "details": [request_info()]});
                }
                None => out["response"] = self.diff.clone(),
            }
        }
        out
    }
}

/// Checks one data element of type `rtype` against the record types page (see the module).
fn check_data(rtype: &str, text: &str) -> Result<(), String> {
    let fail = |what: &str| Err(format!("{rtype} data: {what}"));
    if !text.is_ascii() {
        // Observed on 2026-12-06 (the caller checks whole additions first).
        return Err("Non-ascii characters in record data are not allowed".to_owned());
    }
    // Observed on 2026-12-06 for A and on 2026-12-07 for AAAA.
    let address = match rtype {
        "A" => Some(text.parse::<std::net::Ipv4Addr>().is_ok()),
        "AAAA" => Some(text.parse::<std::net::Ipv6Addr>().is_ok()),
        _ => None,
    };
    if address == Some(false) {
        return Err(format!("Incorrect format: Invalid address: {text}"));
    }
    let fields: Vec<&str> = text.split(' ').collect();
    if rtype != "TXT" && rtype != "CAA" && fields.iter().any(|f| f.is_empty()) {
        return fail("fields are separated by one space");
    }
    let host = |name: &str| {
        !name.is_empty()
            && name != "."
            && name.bytes().all(|b| {
                b.is_ascii_lowercase()
                    || b.is_ascii_digit()
                    || matches!(b, b'.' | b'-' | b'_' | b'*')
            })
            && !name.contains("..")
    };
    // `@` as a target: accepted for SRV and SVCB on 2026-12-07 (served as the root); an MX with
    // it is refused by the caller.
    let target = |name: &str| name == "." || name == "@" || host(name);
    let number = |field: &str| field.parse::<u16>().is_ok();
    let ok = match (rtype, fields.as_slice()) {
        ("A", [address]) => address.parse::<std::net::Ipv4Addr>().is_ok(),
        ("AAAA", [address]) => address.parse::<std::net::Ipv6Addr>().is_ok(),
        ("CNAME" | "ANAME" | "NS" | "PTR", [name]) => host(name),
        ("MX", [preference, exchange]) => number(preference) && target(exchange),
        ("SRV", [priority, weight, port, name]) => {
            number(priority) && number(weight) && number(port) && target(name)
        }
        ("SOA", [mname, rname, rest @ ..]) => {
            host(mname)
                && host(rname)
                && rest.len() == 5
                && rest.iter().all(|f| f.parse::<u32>().is_ok())
        }
        // A tag the page does not list (`tbs`) and a backslash in the value were accepted on
        // 2026-12-07; the tag's letters and digits are the form of RFC 8659.
        ("CAA", [flag, tag, value @ ..]) => {
            let value = value.join(" ");
            flag.parse::<u8>().is_ok()
                && !tag.is_empty()
                && tag.bytes().all(|b| b.is_ascii_alphanumeric())
                && value.len() >= 2
                && value.starts_with('"')
                && value.ends_with('"')
                // An escaped quote inside the value is accepted (observed on 2026-12-06).
                && !value[1..value.len() - 1].replace("\\\"", "").contains('"')
        }
        ("SVCB" | "HTTPS", [priority, name, params @ ..]) => {
            number(priority)
                && target(name)
                && params.iter().all(|param| {
                    let (key, value) = param.split_once('=').unwrap_or((param, ""));
                    // `alpn` is accepted quoted and unquoted and stored as sent (observed on
                    // 2026-12-06: `alpn="h2,h3"` and `alpn=h2`).
                    let value = match (key, value.strip_prefix('"')) {
                        ("alpn", Some(rest)) => rest.strip_suffix('"').unwrap_or("\""),
                        _ => value,
                    };
                    // `ech`, `echconfig` and `key65000` were accepted on 2026-12-07, unquoted.
                    let numbered = key
                        .strip_prefix("key")
                        .is_some_and(|n| n.parse::<u16>().is_ok());
                    !value.contains('"')
                        && match key {
                            "no-default-alpn" => value.is_empty(),
                            "mandatory" | "alpn" | "port" | "ipv4hint" | "ipv6hint" | "ech"
                            | "echconfig" => !value.is_empty(),
                            _ => numbered && !value.is_empty(),
                        }
                })
        }
        // Accepted by the live API on 2026-12-06 (`3 1 1` and 64 hexadecimal digits); the page
        // does not list the type. The form checked is that of RFC 6698 section 2.2.
        ("TLSA", [usage, selector, matching, data]) => {
            if !(!data.is_empty()
                && data.len() % 2 == 0
                && data.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                // Observed on 2026-12-07 for `3 1 1 xyz`.
                return Err("Incorrect format: invalid hex encoding".to_owned());
            }
            [usage, selector, matching]
                .iter()
                .all(|field| field.parse::<u8>().is_ok())
        }
        // Observed on 2026-12-07 for `3 1`.
        ("TLSA", _) => return Err("Incorrect format: expected an integer".to_owned()),
        ("TXT", _) => {
            return txt_strings(text)
                .map(|_| ())
                .map_err(|what| format!("TXT data: {what}"));
        }
        ("A" | "AAAA" | "CNAME" | "ANAME" | "NS" | "PTR" | "MX" | "SRV" | "SOA" | "CAA", _)
        | ("SVCB" | "HTTPS", _) => false,
        _ => return fail("the record type is not supported"),
    };
    if ok {
        Ok(())
    } else {
        fail("not in the documented form")
    }
}

async fn operation_get(
    State(state): State<Shared>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if let Err(response) = authorize(&state, &headers) {
        return response;
    }
    let mut inner = lock(&state);
    let Some(op) = inner.operations.get_mut(&id) else {
        return error(StatusCode::NOT_FOUND, 5, "operation not found");
    };
    op.polls_left = op.polls_left.saturating_sub(1);
    let done = op.polls_left == 0;
    axum::Json(op.to_json(done)).into_response()
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use axum::extract::{Query, State};
    use axum::http::{HeaderMap, HeaderValue, StatusCode};

    use super::{
        Inner, Seed, absolute, check_data, published_value, rfc3339, stored_txt, zones_list,
    };
    use crate::changes::Changes;

    #[test]
    fn data_follow_the_record_types_page() {
        for (rtype, text) in [
            ("A", "192.0.2.1"),
            ("AAAA", "2001:db8::1"),
            ("CNAME", "host.example.com."),
            ("ANAME", "example.com.website.yandexcloud.test"),
            ("MX", "10 mx-primary.example.com."),
            ("SRV", "10 70 8080 host.example.com."),
            ("SRV", "0 0 0 ."),
            ("CAA", "0 issue \";\""),
            ("CAA", "0 iodef \"mailto:security@example.com\""),
            (
                "SVCB",
                "1 . alpn=h3,h3-29,h2 ipv4hint=10.0.0.1 ipv6hint=::1",
            ),
            ("HTTPS", "0 svc4.example.net."),
            ("TXT", "\"v=spf1 ip4=192.0.2.0 -all\""),
            ("TXT", "\"a\" \"b\""),
            ("TXT", "plain"),
            // Observed on 2026-12-06: accepted as sent.
            ("TXT", "two words"),
            ("TXT", "a;b"),
            ("TXT", "(paren)"),
            ("TXT", "\"in\\\"ner\""),
            ("TXT", "\"caf\\195\\169\""),
            ("TXT", "\"\""),
            ("TXT", "\"a\"\"b\""),
            ("TXT", "back\\\\slash"),
            ("CAA", "0 issue \"ca.example.net; account=\\\"x\\\"\""),
            ("NS", "ns.example.net"),
            ("SRV", "10 20 5060 sip.example.net"),
            ("HTTPS", "1 svc.example.net alpn=h2"),
            ("HTTPS", "1 . alpn=\"h2,h3\" port=8443"),
            // Observed on 2026-12-07: accepted as sent.
            ("CAA", "0 tbs \"x\""),
            ("CAA", "0 issue \"ca\\\\example.net\""),
            ("HTTPS", "1 . ech=AAAA"),
            ("SVCB", "1 . echconfig=AAAA"),
            ("SVCB", "1 . key65000=abc"),
            ("SVCB", "1 @ alpn=h2"),
            ("SRV", "10 20 5060 @"),
            ("TXT", "\"a\"b"),
            ("TXT", "a\"b\""),
            (
                "TLSA",
                "3 1 1 0000000000000000000000000000000000000000000000000000000000000000",
            ),
            (
                "SOA",
                "ns1.yandexcloud.test. mx.cloud.yandex.test. 1 10800 900 604800 86400",
            ),
        ] {
            assert_eq!(check_data(rtype, text), Ok(()), "{rtype} {text}");
        }
        for (rtype, text) in [
            ("A", "192.0.2.256"),
            ("CNAME", "Host.example.com."),
            ("MX", "10  mx.example.com."),
            ("CAA", "0 issue ca.example.net"),
            ("SVCB", "1 . port=\"8443\""),
            ("TXT", "\"open"),
            ("TXT", ";only a comment"),
            ("TLSA", "3 1 1 xyz"),
            ("DNAME", "target.example.net."),
            ("A", "café"),
        ] {
            assert!(check_data(rtype, text).is_err(), "{rtype} {text}");
        }
        assert_eq!(
            check_data("A", "not-an-address"),
            Err("Incorrect format: Invalid address: not-an-address".to_owned())
        );
        assert_eq!(
            check_data("TXT", "\"юникод\""),
            Err("Non-ascii characters in record data are not allowed".to_owned())
        );
    }

    /// The stored and the served form of TXT data, as observed on 2026-12-06.
    #[test]
    fn txt_is_stored_as_sent_and_served_in_the_master_file_reading() {
        let a255 = "a".repeat(255);
        let a45 = "a".repeat(45);
        let split = format!("\"{a255}\" \"{a45}\"");
        for (sent, stored, served) in [
            ("hello", "hello", "\"hello\""),
            ("two words", "two words", "\"two\" \"words\""),
            ("a;b", "a;b", "\"a\""),
            (
                "v=DKIM1; k=rsa; p=abc",
                "v=DKIM1; k=rsa; p=abc",
                "\"v=DKIM1\"",
            ),
            ("(paren)", "(paren)", "\"paren\""),
            ("\"two words\"", "\"two words\"", "\"two words\""),
            ("\"a;b\"", "\"a;b\"", "\"a;b\""),
            ("\"\"", "\"\"", "\"\""),
            ("\"a\"\"b\"", "\"a\"\"b\"", "\"a\" \"b\""),
            ("back\\\\slash", "back\\\\slash", "\"back\\\\slash\""),
            ("\"a\" \"b\"", "\"a\" \"b\"", "\"a\" \"b\""),
            ("\"in\\\"ner\"", "\"in\\\"ner\"", "\"in\\\"ner\""),
            (
                "\"back\\\\slash\"",
                "\"back\\\\slash\"",
                "\"back\\\\slash\"",
            ),
            (
                "\"caf\\195\\169\"",
                "\"caf\\195\\169\"",
                "\"caf\\195\\169\"",
            ),
            (
                format!("\"{}\"", "a".repeat(300)).as_str(),
                split.as_str(),
                split.as_str(),
            ),
            (
                "a".repeat(300).as_str(),
                format!("{a255} {a45}").as_str(),
                split.as_str(),
            ),
            (split.as_str(), split.as_str(), split.as_str()),
        ] {
            assert_eq!(stored_txt(sent), stored, "{sent}");
            assert_eq!(
                published_value("TXT", &stored_txt(sent), "example.org."),
                served,
                "{sent}"
            );
        }
    }

    /// Names inside values are served absolute, with or without the trailing dot (observed on
    /// 2026-12-06 for CNAME, MX, SRV and HTTPS).
    #[test]
    fn dotless_names_inside_values_are_served_absolute() {
        let zone = "example.org.";
        for (rtype, data, served) in [
            ("CNAME", "target.example.net.", "target.example.net."),
            ("CNAME", "target.example.net", "target.example.net."),
            ("CNAME", "www", "www."),
            ("MX", "10 mx.example.net", "10 mx.example.net."),
            (
                "SRV",
                "10 20 5060 sip.example.net",
                "10 20 5060 sip.example.net.",
            ),
            (
                "HTTPS",
                "1 svc.example.net alpn=h2",
                "1 svc.example.net. alpn=h2",
            ),
        ] {
            assert_eq!(published_value(rtype, data, zone), served, "{rtype} {data}");
        }
    }

    #[test]
    fn timestamps_are_rfc3339() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00.000000Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00.000000Z");
    }

    #[test]
    fn names_are_made_absolute() {
        let zone = "example.org.";
        let absolute = |name: &str| absolute(name, zone).map_err(|(_, message)| message);
        assert_eq!(absolute("@").as_deref(), Ok("example.org."));
        assert_eq!(absolute("_a").as_deref(), Ok("_a.example.org."));
        assert_eq!(
            absolute("_a.example.org.").as_deref(),
            Ok("_a.example.org.")
        );
        // Observed on 2026-12-06: without the trailing dot a name is relative, even when it ends
        // with the zone's name; an uppercase letter is refused; so is a name outside the zone.
        assert_eq!(
            absolute("n.example.org").as_deref(),
            Ok("n.example.org.example.org.")
        );
        assert_eq!(
            absolute("N-UPPER.example.org."),
            Err("RecordSet.name is invalid: 'N-UPPER.example.org.'".to_owned())
        );
        assert_eq!(
            absolute("out.example.net."),
            Err("'out.example.net.' does not belong to zone 'example.org.'".to_owned())
        );
    }

    /// The answers of `updateRecordSets` as observed against the live API on 2026-12-06, with
    /// invented names and identifiers.
    #[tokio::test]
    async fn update_record_sets_answers_as_observed() {
        let mock = super::YandexCloudMock::start(Seed::standard()).await;
        let control = mock.control();
        let zone = "example.org";
        let add = |name: &str, rtype: &str, data: serde_json::Value| {
            serde_json::json!({"additions": [
                {"name": name, "type": rtype, "ttl": "60", "data": data}
            ]})
        };
        let del = |name: &str, rtype: &str, data: serde_json::Value| {
            serde_json::json!({"deletions": [
                {"name": name, "type": rtype, "ttl": "60", "data": data}
            ]})
        };

        // Accepted: the operation is done in the answer and carries the diff.
        let (status, body) = control
            .update_record_sets(
                zone,
                &add("t.example.org.", "TXT", serde_json::json!(["\"hello\""])),
            )
            .await;
        assert_eq!(status, 200);
        assert_eq!(body["done"], true);
        assert_eq!(body["description"], "Update DNS RecordSets");
        assert_eq!(
            body["metadata"]["@type"],
            "type.googleapis.com/yandex.cloud.dns.v1.UpdateRecordSetsMetadata"
        );
        assert_eq!(
            body["response"],
            serde_json::json!({
                "@type": "type.googleapis.com/yandex.cloud.dns.v1.RecordSetDiff",
                "additions": [{
                    "name": "t.example.org.",
                    "type": "TXT",
                    "ttl": "60",
                    "data": ["\"hello\""],
                }],
            })
        );

        // The three failed conditions: `400`, code 9, three messages.
        for (request, message) in [
            (
                add("t.example.org.", "TXT", serde_json::json!(["\"again\""])),
                "Some of added RecordSets already exist: {name: t.example.org.; type: TXT}",
            ),
            (
                del(
                    "t.example.org.",
                    "TXT",
                    serde_json::json!(["\"not what is there\""]),
                ),
                "Some of deleted RecordSets have been changed: {name: t.example.org.; type: TXT}",
            ),
            (
                del("nosuch.example.org.", "TXT", serde_json::json!(["\"x\""])),
                "Some of deleted RecordSets not found: {name: nosuch.example.org.; type: TXT}",
            ),
        ] {
            let (status, body) = control.update_record_sets(zone, &request).await;
            assert_eq!(status, 400, "{message}");
            assert_eq!(body["code"], 9, "{message}");
            assert_eq!(body["message"], message);
            assert_eq!(
                body["details"][0]["@type"],
                "type.googleapis.com/google.rpc.RequestInfo"
            );
        }

        // Invalid input: `400`, code 3.
        for (request, message) in [
            (
                add("e.example.org.", "A", serde_json::json!(["not-an-address"])),
                "Incorrect format: Invalid address: not-an-address",
            ),
            (
                add("u.example.org.", "TXT", serde_json::json!(["\"юникод\""])),
                "Non-ascii characters in record data are not allowed",
            ),
            (
                add("u.example.org.", "TXT", serde_json::json!(["юникод"])),
                "Non-ascii characters in record data are not allowed",
            ),
            (
                add(
                    "d.example.org.",
                    "TXT",
                    serde_json::json!(["\"same\"", "\"same\""]),
                ),
                "Validation failed:\n  - additions[0].data: Elements must be unique",
            ),
            (
                add(
                    "N-UPPER.example.org.",
                    "A",
                    serde_json::json!(["192.0.2.3"]),
                ),
                "RecordSet.name is invalid: 'N-UPPER.example.org.'",
            ),
        ] {
            let (status, body) = control.update_record_sets(zone, &request).await;
            assert_eq!(status, 400, "{message}");
            assert_eq!(body["code"], 3, "{message}");
            assert_eq!(body["message"], message);
        }
        let (_, body) = control
            .update_record_sets(
                zone,
                &add(
                    "d.example.org.",
                    "TXT",
                    serde_json::json!(["\"same\"", "\"same\""]),
                ),
            )
            .await;
        assert_eq!(
            body["details"][0],
            serde_json::json!({
                "@type": "type.googleapis.com/google.rpc.BadRequest",
                "fieldViolations": [
                    {"field": "additions[0].data", "description": "Elements must be unique"}
                ],
            })
        );

        // The second probe of the day: a name outside the zone (code 9), `@` as a CNAME value,
        // one value in two spellings, an element over 1024 characters.
        for (request, code, message) in [
            (
                add("out.example.net.", "A", serde_json::json!(["192.0.2.50"])),
                9,
                "'out.example.net.' does not belong to zone 'example.org.'".to_owned(),
            ),
            (
                add("c-at.example.org.", "CNAME", serde_json::json!(["@"])),
                3,
                "RecordSet.data[0] is invalid".to_owned(),
            ),
            (
                add(
                    "v.example.org.",
                    "TXT",
                    serde_json::json!(["same", "\"same\""]),
                ),
                3,
                "RecordSet.data cannot have duplicates".to_owned(),
            ),
            (
                add(
                    "l.example.org.",
                    "TXT",
                    serde_json::json!([format!("\"{}\"", "a".repeat(1023))]),
                ),
                3,
                "Validation failed:\n  - additions[0].data[0]: Length must be in the range of 1 \
                 to 1024"
                    .to_owned(),
            ),
        ] {
            let (status, body) = control.update_record_sets(zone, &request).await;
            assert_eq!(status, 400, "{message}");
            assert_eq!(body["code"], code, "{message}");
            assert_eq!(body["message"], message.as_str());
        }
        // `@` as a record set name is the zone itself.
        let (status, body) = control
            .update_record_sets(zone, &add("@", "TXT", serde_json::json!(["\"at\""])))
            .await;
        assert_eq!(status, 200);
        assert_eq!(body["response"]["additions"][0]["name"], "example.org.");

        // Names: without the trailing dot relative to the zone, also when the name ends with
        // the zone's; stored absolute.
        for (sent, stored) in [
            ("n-nodot.example.org", "n-nodot.example.org.example.org."),
            ("n-rel.label", "n-rel.label.example.org."),
        ] {
            let (status, body) = control
                .update_record_sets(zone, &add(sent, "A", serde_json::json!(["192.0.2.1"])))
                .await;
            assert_eq!(status, 200, "{sent}");
            assert_eq!(body["response"]["additions"][0]["name"], stored);
            assert!(control.rrset(zone, stored, "A").is_some(), "{sent}");
        }

        // TLSA is accepted and stored as sent; long TXT strings are split.
        let tlsa = "3 1 1 0000000000000000000000000000000000000000000000000000000000000000";
        let (status, _) = control
            .update_record_sets(
                zone,
                &add("_25._tcp.example.org.", "TLSA", serde_json::json!([tlsa])),
            )
            .await;
        assert_eq!(status, 200);
        assert_eq!(
            control
                .rrset(zone, "_25._tcp.example.org", "TLSA")
                .unwrap()
                .data,
            [tlsa]
        );
        let (status, body) = control
            .update_record_sets(
                zone,
                &add(
                    "long.example.org.",
                    "TXT",
                    serde_json::json!([format!("\"{}\"", "a".repeat(300))]),
                ),
            )
            .await;
        assert_eq!(status, 200);
        let split = format!("\"{}\" \"{}\"", "a".repeat(255), "a".repeat(45));
        assert_eq!(body["response"]["additions"][0]["data"][0], split.as_str());
        assert_eq!(control.txt(zone, "long.example.org"), [split]);
    }

    /// The zone listing refuses `filter`, as the record set listing does.
    #[tokio::test]
    async fn the_zone_listing_refuses_a_filter() {
        let seed = Seed::standard();
        let folder = seed.folder_id.clone();
        let mut inner = Inner::new(seed, Changes::new(), "http://127.0.0.1/iam".into());
        inner.tokens.insert("t".into(), false);
        let state = Arc::new(Mutex::new(inner));
        let mut headers = HeaderMap::new();
        headers.insert("authorization", HeaderValue::from_static("Bearer t"));
        let list = |extra: Option<(&str, &str)>| {
            let mut q = HashMap::from([("folderId".to_owned(), folder.clone())]);
            if let Some((k, v)) = extra {
                q.insert(k.to_owned(), v.to_owned());
            }
            zones_list(State(state.clone()), headers.clone(), Query(q))
        };
        assert_eq!(list(None).await.status(), StatusCode::OK);
        assert_eq!(
            list(Some(("filter", "zone=\"example.org.\"")))
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
    }

    /// The answers observed on 2026-12-09: the kept TXT forms of the probe; the SOA and the apex
    /// NS set of a new zone changed like any other set (every SOA field, a smaller serial, the
    /// apex NS set without the provider's servers); a second SOA set added alone refused.
    #[tokio::test]
    async fn the_kept_forms_and_the_apex_answer_as_observed() {
        use serde_json::json;
        let mock = super::YandexCloudMock::start(Seed::standard()).await;
        let control = mock.control();
        let zone = "example.org";
        let a255 = "a".repeat(255);
        for (name, data, stored) in [
            (
                "k1.example.org.",
                json!(["\"a\" \"\" \"b\""]),
                vec!["\"a\" \"\" \"b\"".to_owned()],
            ),
            (
                "k2.example.org.",
                json!([format!("\"{a255}\"")]),
                vec![format!("\"{a255}\"")],
            ),
            (
                "k3.example.org.",
                json!([format!("\"{a255}b\"")]),
                vec![format!("\"{a255}\" \"b\"")],
            ),
            (
                "k4.example.org.",
                json!(["\"ab\"", "\"a\" \"b\""]),
                vec!["\"ab\"".to_owned(), "\"a\" \"b\"".to_owned()],
            ),
        ] {
            let request = json!({"additions": [
                {"name": name, "type": "TXT", "ttl": "60", "data": data}
            ]});
            let (status, body) = control.update_record_sets(zone, &request).await;
            assert_eq!(status, 200, "{name}: {body}");
            assert_eq!(control.txt(zone, name), stored, "{name}");
        }

        control.insert_apex(zone);
        let soa = control.rrset(zone, zone, "SOA").unwrap();
        assert_eq!(
            (soa.ttl.as_str(), soa.data.as_slice()),
            ("3600", &[super::APEX_SOA.to_owned()][..])
        );
        let replace = |rtype: &str, old: &super::RecordSet, ttl: &str, data: &[&str]| {
            json!({
                "deletions": [{"name": "example.org.", "type": rtype, "ttl": old.ttl, "data": old.data}],
                "additions": [{"name": "example.org.", "type": rtype, "ttl": ttl, "data": data}],
            })
        };
        for (ttl, data) in [
            (
                "3600",
                "ns-zw-1.example.org. zw-1.example.org. 2 14400 4500 608400 4500",
            ),
            (
                "7200",
                "ns-zw-1.example.org. zw-1.example.org. 2 14400 4500 608400 4500",
            ),
            // A smaller serial is taken: no serial arithmetic.
            (
                "7200",
                "ns-zw-1.example.org. zw-1.example.org. 1 14400 4500 608400 4500",
            ),
        ] {
            let old = control.rrset(zone, zone, "SOA").unwrap();
            let (status, body) = control
                .update_record_sets(zone, &replace("SOA", &old, ttl, &[data]))
                .await;
            assert_eq!(status, 200, "{body}");
            let now = control.rrset(zone, zone, "SOA").unwrap();
            assert_eq!(
                (now.ttl.as_str(), now.data.as_slice()),
                (ttl, &[data.to_owned()][..])
            );
        }
        // A record set below the apex leaves the serial as it is.
        let before = control.rrset(zone, zone, "SOA").unwrap();
        let (status, _) = control
            .update_record_sets(
                zone,
                &json!({"additions": [{"name": "s.example.org.", "type": "A", "ttl": "60", "data": ["192.0.2.1"]}]}),
            )
            .await;
        assert_eq!(status, 200);
        assert_eq!(control.rrset(zone, zone, "SOA").unwrap(), before);
        // A second SOA set added alone.
        let (status, body) = control
            .update_record_sets(
                zone,
                &json!({"additions": [{"name": "example.org.", "type": "SOA", "ttl": "3600", "data": [super::APEX_SOA]}]}),
            )
            .await;
        assert_eq!(status, 400);
        assert_eq!(body["code"], 9);
        assert_eq!(
            body["message"],
            "Some of added RecordSets already exist: {name: example.org.; type: SOA}"
        );

        // The apex NS set: widened, a target alone without the provider's servers, put back.
        for data in [
            vec![
                "ns1.yandexcloud.test.",
                "ns2.yandexcloud.test.",
                "ns-zw-1.example.org.",
            ],
            vec!["ns-zw-1.example.org."],
            super::APEX_NS.to_vec(),
        ] {
            let old = control.rrset(zone, zone, "NS").unwrap();
            let (status, body) = control
                .update_record_sets(zone, &replace("NS", &old, "3600", &data))
                .await;
            assert_eq!(status, 200, "{body}");
            assert_eq!(control.rrset(zone, zone, "NS").unwrap().data, data);
        }
    }
}
