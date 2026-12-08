//! The query transport (design section 8.4): one question to one server over UDP, sent a second
//! time without EDNS when no answer has come by half of the query timeout or when the server
//! answers `FORMERR`, and repeated over TCP on truncation.
//!
//! `hickory-proto` is used only to encode the query and to decode the answer. Everything that
//! makes the observation exact is done here: a new socket per question, acceptance of a
//! datagram only from the queried address with the ID of a query that is out and its question,
//! the size limits, and the conversion of the answer into a [`Reply`] that holds this crate's
//! own values.
//!
//! The transport sits behind the private [`Transport`] trait, so that discovery,
//! classification, quorum and the wait loop can be unit-tested with a table-driven
//! implementation and tokio's paused clock. The sockets sit behind the private [`Wire`] trait
//! in turn, so that the rules of this module (when a datagram is sent again, which answers
//! count) are unit-tested with scripted datagrams on the same clock.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{DNSClass, Name, RData, RecordType as WireType};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::Instant;

use super::answer::convert_record;
use crate::record::RecordData;
use crate::redact::Detail;

/// The EDNS payload size advertised in queries (DNS flag day 2020).
pub(crate) const EDNS_PAYLOAD: u16 = 1232;

/// The largest UDP answer accepted, in octets.
pub(crate) const MAX_UDP_MESSAGE: usize = 4096;

/// The part of the query timeout a question waits for the answer to its first datagram before
/// it is sent again: one half. The second datagram then has the other half for its answer.
pub(crate) const RESEND_AFTER_DIVISOR: u32 = 2;

/// One question as the transport sends it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Ask {
    /// The question name in uncompressed wire form, ASCII letters lowercased.
    pub(crate) name: Vec<u8>,
    /// The type code.
    pub(crate) rtype: u16,
    /// Recursion desired: true for a resolver, false for a name server.
    pub(crate) recursion: bool,
}

/// What a server answered, reduced to what classification needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Reply {
    /// The response code, extended bits included.
    pub(crate) rcode: u16,
    /// The AA flag.
    pub(crate) authoritative: bool,
    /// The records of the answer section of class IN, in the order received.
    pub(crate) records: Vec<ReplyRecord>,
    /// The shape of a referral: the answer section is empty, and the authority section holds
    /// NS records of class IN and no SOA record of class IN (RFC 2308 sections 2.1 and 2.2.1).
    /// Read for an answer without AA, from a resolver or from a name server when AA is not
    /// required.
    pub(crate) referral: bool,
    /// The NS records of class IN in the authority section: owner and target, both in
    /// uncompressed wire form with ASCII letters lowercased. Read only by discovery from the
    /// root, and only when `referral` is set.
    pub(crate) delegation: Vec<(Vec<u8>, Vec<u8>)>,
    /// The A and AAAA records of class IN in the additional section: owner in wire form, and
    /// the address. Read only by discovery from the root, as the glue of a referral.
    pub(crate) glue: Vec<(Vec<u8>, IpAddr)>,
    /// The smallest TTL of the NS records of class IN in the authority section and of the A and
    /// AAAA records of class IN in the additional section; 0 when there are none. Read only by
    /// discovery from the root, as the time a referral may be remembered for (design section
    /// 8.12): the smallest of all of them, so that nothing a remembered cut holds outlives its
    /// own record.
    pub(crate) referral_ttl: u32,
    /// The owners of the SOA records of class IN in the authority section, in uncompressed
    /// wire form with ASCII letters lowercased. Read only to find the zone a name belongs to:
    /// the SOA of a negative answer is owned by the apex of the zone that gave it (RFC 2308
    /// section 3).
    pub(crate) soa: Vec<Vec<u8>>,
}

/// One record of the answer section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReplyRecord {
    /// The owner in uncompressed wire form, ASCII letters lowercased.
    pub(crate) owner: Vec<u8>,
    /// The type code.
    pub(crate) rtype: u16,
    /// The TTL in seconds as received.
    pub(crate) ttl: u32,
    /// The value, or why the RDATA is malformed for its type. Conversion errors are kept per
    /// record so that a malformed record that classification does not look at fails nothing.
    pub(crate) data: Result<RecordData, String>,
    /// For a TXT record, the length of each character-string of its RDATA, in order
    /// ([`character_strings`]). Empty for every other type and for RDATA that cannot be read
    /// that way, whose `data` is then an error.
    pub(crate) txt_strings: Vec<usize>,
}

/// The type code of TXT.
pub(crate) const TYPE_TXT: u16 = 16;

/// The lengths of the character-strings of TXT RDATA, in order (RFC 1035 section 3.3.14: one or
/// more character-strings, each a length octet and that many octets). `None` when the RDATA is
/// empty or its last string runs past its end.
pub(crate) fn character_strings(rdata: &[u8]) -> Option<Vec<usize>> {
    let mut lengths = Vec::new();
    let mut rest = rdata;
    while let Some((&len, tail)) = rest.split_first() {
        let len = usize::from(len);
        rest = tail.get(len..)?;
        lengths.push(len);
    }
    if lengths.is_empty() {
        return None;
    }
    Some(lengths)
}

/// Why no answer was obtained.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    /// No acceptable answer arrived in time.
    Timeout,
    /// A socket operation failed: unreachable, refused, no route.
    Network(String),
    /// The question could not be sent at all: the socket for the server's address family could
    /// not be opened because the host does not support the family, or connecting it or sending
    /// its first datagram failed because the host has no route to the network or the host of
    /// the server ([`unsendable`]). Nothing left the host, so the server was not asked. The text
    /// is the one [`Failure::Network`] would carry.
    ///
    /// An error after the first datagram left (on a repeat, on a receive, over TCP) is
    /// [`Failure::Network`]: the server may have been asked.
    Unsendable(String),
    /// The answer to the question arrived and cannot be read: a message from the queried
    /// address with the ID of a query that is out, or the message on the TCP connection of
    /// the query, that does not decode, is larger than a UDP answer may be, or whose answer
    /// section is not what its header announces.
    ///
    /// Kept apart from the other failures for the CNAME lookup, which ends on such an answer
    /// instead of passing the resolver over (design section 8.7). What the transport ignores
    /// (a datagram from another address, with another ID or another question) or asks again
    /// for (a truncated UDP answer) never becomes this.
    Unreadable(String),
    /// Anything else that leaves the question without an answer: a TCP answer that is
    /// truncated or does not carry the ID and the question of its query, a question that
    /// cannot be encoded as a query.
    Other(String),
}

impl Failure {
    fn network(what: &str, err: &std::io::Error) -> Failure {
        Failure::Network(bounded(&format!("{what}: {}", err.kind())))
    }

    /// The failure of a step that comes before anything is sent: [`Failure::Unsendable`] when
    /// [`unsendable`] says the error means that nothing can be sent to the address, otherwise
    /// [`Failure::network`]. The text is the same either way.
    fn before_sending(what: &str, err: &std::io::Error) -> Failure {
        match Failure::network(what, err) {
            Failure::Network(detail) if unsendable(err) => Failure::Unsendable(detail),
            other => other,
        }
    }

    /// This failure, for a step after the first datagram of the question left: the server may
    /// have been asked, so it is never [`Failure::Unsendable`].
    fn after_sending(self) -> Failure {
        match self {
            Failure::Unsendable(detail) => Failure::Network(detail),
            other => other,
        }
    }

    fn unreadable(what: &str) -> Failure {
        Failure::Unreadable(bounded(what))
    }

    fn other(what: &str) -> Failure {
        Failure::Other(bounded(what))
    }
}

/// Text cut to 512 bytes without control characters.
pub(crate) fn bounded(text: &str) -> String {
    Detail::new(text).as_str().to_owned()
}

/// True when a socket error before the first datagram of a question means that the host cannot
/// send anything to the address (design section 8.4): no route to the network
/// (`ENETUNREACH`, [`ErrorKind::NetworkUnreachable`]), no route to the host (`EHOSTUNREACH`,
/// [`ErrorKind::HostUnreachable`]), the network is down (`ENETDOWN`,
/// [`ErrorKind::NetworkDown`]), or the address family is not supported (`EAFNOSUPPORT`, which
/// the standard library does not give an [`ErrorKind`] of its own, so it is recognized by its
/// number, [`EAFNOSUPPORT`]).
///
/// [`ErrorKind`]: std::io::ErrorKind
/// [`ErrorKind::NetworkUnreachable`]: std::io::ErrorKind::NetworkUnreachable
/// [`ErrorKind::HostUnreachable`]: std::io::ErrorKind::HostUnreachable
/// [`ErrorKind::NetworkDown`]: std::io::ErrorKind::NetworkDown
pub(crate) fn unsendable(err: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    matches!(
        err.kind(),
        ErrorKind::NetworkUnreachable | ErrorKind::HostUnreachable | ErrorKind::NetworkDown
    ) || EAFNOSUPPORT.is_some_and(|code| err.raw_os_error() == Some(code))
}

/// The number of `EAFNOSUPPORT` ("address family not supported by protocol") on the target,
/// where it is known; the values are those of the `libc` crate 0.2.191 (Linux in
/// `src/unix/linux_like/linux/*/`, Android in `src/unix/linux_like/android/mod.rs`, the BSDs and
/// Apple in `src/unix/bsd/`) and of the standard library for Windows (`WSAEAFNOSUPPORT` in
/// `std/src/sys/pal/windows/c/windows_sys.rs`). Elsewhere `None`: an unsupported family is then
/// an ordinary network failure.
#[cfg(any(
    target_os = "android",
    target_os = "fuchsia",
    all(
        target_os = "linux",
        not(any(
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "mips32r6",
            target_arch = "mips64r6",
            target_arch = "sparc",
            target_arch = "sparc64"
        ))
    )
))]
const EAFNOSUPPORT: Option<i32> = Some(97);
#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "mips",
        target_arch = "mips64",
        target_arch = "mips32r6",
        target_arch = "mips64r6"
    )
))]
const EAFNOSUPPORT: Option<i32> = Some(124);
#[cfg(any(
    all(
        target_os = "linux",
        any(target_arch = "sparc", target_arch = "sparc64")
    ),
    target_vendor = "apple",
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "netbsd",
    target_os = "openbsd"
))]
const EAFNOSUPPORT: Option<i32> = Some(47);
#[cfg(windows)]
const EAFNOSUPPORT: Option<i32> = Some(10047);
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "fuchsia",
    target_vendor = "apple",
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "netbsd",
    target_os = "openbsd",
    windows
)))]
const EAFNOSUPPORT: Option<i32> = None;

/// Sends one question to one server and returns its answer.
///
/// The caller bounds the call with the query timeout; dropping the future closes every socket
/// it opened.
pub(crate) trait Transport: Send + Sync {
    /// One question to `server`, the second datagram and the TCP retry included.
    fn exchange(
        &self,
        server: SocketAddr,
        ask: &Ask,
    ) -> impl Future<Output = Result<Reply, Failure>> + Send;
}

/// What the transport sends its octets over: sockets, or a script in the unit tests.
pub(crate) trait Wire: Send + Sync {
    /// A UDP socket for one question.
    type Socket: Datagrams;

    /// A new UDP socket for datagrams to `server`.
    fn udp(&self, server: SocketAddr)
    -> impl Future<Output = Result<Self::Socket, Failure>> + Send;

    /// One query over a new TCP connection to `server`: the octets of the answer, without the
    /// length prefix.
    fn tcp(
        &self,
        server: SocketAddr,
        query: &[u8],
    ) -> impl Future<Output = Result<Vec<u8>, Failure>> + Send;
}

/// The UDP socket of one question.
pub(crate) trait Datagrams: Send + Sync {
    /// Sends one datagram to the server.
    fn transmit(&self, octets: &[u8]) -> impl Future<Output = Result<(), Failure>> + Send;

    /// The next datagram that arrives: its length in `buffer` and its source. The future can
    /// be dropped at any point without losing a datagram: it is raced against the moment the
    /// question is sent again.
    fn receive(
        &self,
        buffer: &mut [u8],
    ) -> impl Future<Output = Result<(usize, SocketAddr), Failure>> + Send;
}

/// The transport over UDP and TCP: the rules of design section 8.4, over real sockets unless a
/// test gives another [`Wire`].
#[derive(Clone, Copy, Debug)]
pub(crate) struct NetTransport<W = Sockets> {
    wire: W,
    /// How long the first datagram of a question waits for its answer before the question is
    /// sent again.
    resend_after: Duration,
}

impl NetTransport {
    /// The transport over real sockets, for questions the caller bounds with `query_timeout`.
    pub(crate) fn new(query_timeout: Duration) -> NetTransport {
        NetTransport::over(Sockets, query_timeout)
    }
}

impl<W: Wire> NetTransport<W> {
    /// The transport over `wire`, for questions the caller bounds with `query_timeout`.
    pub(crate) fn over(wire: W, query_timeout: Duration) -> NetTransport<W> {
        NetTransport {
            wire,
            resend_after: query_timeout / RESEND_AFTER_DIVISOR,
        }
    }

    /// The UDP part of one question, over one socket that is closed when this returns: the
    /// answer and the query it answers.
    ///
    /// The question is sent with EDNS. It is sent a second time, without EDNS and with an ID
    /// of its own, when the server answers the first datagram with `FORMERR` or when
    /// `resend_after` has passed without an answer, whichever comes first; there is no third
    /// datagram. An answer to either datagram is the answer, with one exception: a `FORMERR`
    /// to the first one only says that the server does not take EDNS, so the answer to the
    /// second one is waited for, and nothing more is accepted for the first.
    ///
    /// A datagram counts only from the queried address, with the ID of a query that is out
    /// and with the question; everything else is ignored, and the caller's timeout ends the
    /// wait.
    async fn udp(
        &self,
        server: SocketAddr,
        name: &Name,
        ask: &Ask,
    ) -> Result<(Udp, Sent), Failure> {
        // A failure up to and including the first datagram can mean that nothing can be sent
        // to the address (`Failure::Unsendable`); after it, the server may have been asked.
        let socket = self.wire.udp(server).await?;
        let first = encode_query(name, ask, true, None)?;
        socket.transmit(&first.octets).await?;
        let sent = |failure: Failure| failure.after_sending();
        // An instant that cannot be represented is one the query timeout ends first.
        let resend_at = Instant::now().checked_add(self.resend_after);
        // False once the first datagram is answered with FORMERR.
        let mut first_open = true;
        let mut second: Option<Sent> = None;
        // One octet more than accepted, so that an oversized datagram is recognized as such.
        let mut buffer = vec![0u8; MAX_UDP_MESSAGE + 1];
        loop {
            let arrived = match (&second, resend_at) {
                (None, Some(at)) => tokio::time::timeout_at(at, socket.receive(&mut buffer))
                    .await
                    .ok(),
                _ => Some(socket.receive(&mut buffer).await),
            };
            let Some(arrived) = arrived else {
                // No answer in the first part of the time: a lost datagram, or a server or
                // a path that drops queries with EDNS without a word.
                let query = encode_query(name, ask, false, Some(first.id))?;
                socket.transmit(&query.octets).await.map_err(sent)?;
                second = Some(query);
                continue;
            };
            let (len, from) = arrived.map_err(sent)?;
            if from != server {
                continue;
            }
            let octets = buffer.get(..len).unwrap_or_default();
            let id = raw_id(octets);
            let to_second = second.as_ref().is_some_and(|query| id == Some(query.id));
            let to_first = !to_second && first_open && id == Some(first.id);
            if !to_first && !to_second {
                continue;
            }
            if len > MAX_UDP_MESSAGE {
                return Err(Failure::unreadable(
                    "the UDP answer is larger than 4096 octets",
                ));
            }
            let outcome = match Message::from_vec(octets) {
                Ok(message) if !answers(&message, ask) => continue,
                Ok(message)
                    if to_first && message.metadata.response_code == ResponseCode::FormErr =>
                {
                    first_open = false;
                    if second.is_none() {
                        let query = encode_query(name, ask, false, Some(first.id))?;
                        socket.transmit(&query.octets).await.map_err(sent)?;
                        second = Some(query);
                    }
                    continue;
                }
                Ok(message) => Udp::Answer(Received {
                    message,
                    raw: octets.to_vec(),
                }),
                Err(_)
                    if octets
                        .get(2)
                        .is_some_and(|f| f & (FLAG_QR | FLAG_TC) == FLAG_QR | FLAG_TC) =>
                {
                    Udp::Truncated
                }
                Err(_) => return Err(Failure::unreadable("the answer could not be decoded")),
            };
            let query = match second {
                Some(second) if to_second => second,
                _ => first,
            };
            return Ok((outcome, query));
        }
    }

    /// The question over a new TCP connection, with the query whose UDP answer was truncated
    /// (RFC 1035 section 4.2.2: two-octet length prefix).
    async fn tcp(&self, server: SocketAddr, query: &Sent, ask: &Ask) -> Result<Received, Failure> {
        let raw = self.wire.tcp(server, &query.octets).await?;
        let message = Message::from_vec(&raw)
            .map_err(|_| Failure::unreadable("the answer could not be decoded"))?;
        if message.metadata.id != query.id || !answers(&message, ask) {
            return Err(Failure::other("the TCP answer does not match the question"));
        }
        // There is no larger transport to retry on: a truncated TCP answer is incomplete, and
        // an incomplete rrset must not be read as the whole one.
        if message.metadata.truncation {
            return Err(Failure::other("the TCP answer is truncated"));
        }
        Ok(Received { message, raw })
    }
}

impl<W: Wire> Transport for NetTransport<W> {
    async fn exchange(&self, server: SocketAddr, ask: &Ask) -> Result<Reply, Failure> {
        let name = wire_to_name(&ask.name)?;
        let (answer, query) = self.udp(server, &name, ask).await?;
        let answer = match answer {
            Udp::Answer(received) if !received.message.metadata.truncation => received,
            // A truncated answer to the datagram without EDNS is cut at 512 octets; TCP has
            // room for the whole rrset either way, and the server is asked there in the form
            // it answered.
            Udp::Answer(_) | Udp::Truncated => self
                .tcp(server, &query, ask)
                .await
                .map_err(Failure::after_sending)?,
        };
        reply_from(&answer)
    }
}

/// Real UDP and TCP sockets.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Sockets;

impl Wire for Sockets {
    type Socket = UdpSocket;

    /// A new socket bound to the wildcard address, with a port the operating system chooses,
    /// and connected to `server`.
    async fn udp(&self, server: SocketAddr) -> Result<UdpSocket, Failure> {
        let bind: SocketAddr = if server.is_ipv4() {
            (Ipv4Addr::UNSPECIFIED, 0).into()
        } else {
            (Ipv6Addr::UNSPECIFIED, 0).into()
        };
        let socket = UdpSocket::bind(bind)
            .await
            .map_err(|err| Failure::before_sending("UDP bind failed", &err))?;
        socket
            .connect(server)
            .await
            .map_err(|err| Failure::before_sending("UDP connect failed", &err))?;
        Ok(socket)
    }

    async fn tcp(&self, server: SocketAddr, query: &[u8]) -> Result<Vec<u8>, Failure> {
        let len =
            u16::try_from(query.len()).map_err(|_| Failure::other("the query is too long"))?;
        let mut out = Vec::with_capacity(query.len() + 2);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(query);
        let mut stream = TcpStream::connect(server)
            .await
            .map_err(|err| Failure::network("TCP connect failed", &err))?;
        stream
            .write_all(&out)
            .await
            .map_err(|err| Failure::network("TCP send failed", &err))?;
        let mut prefix = [0u8; 2];
        stream
            .read_exact(&mut prefix)
            .await
            .map_err(|err| Failure::network("TCP receive failed", &err))?;
        let mut raw = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
        stream
            .read_exact(&mut raw)
            .await
            .map_err(|err| Failure::network("TCP receive failed", &err))?;
        Ok(raw)
    }
}

impl Datagrams for UdpSocket {
    async fn transmit(&self, octets: &[u8]) -> Result<(), Failure> {
        // The transport makes this `Failure::Network` for every datagram after the first.
        self.send(octets)
            .await
            .map(|_| ())
            .map_err(|err| Failure::before_sending("UDP send failed", &err))
    }

    async fn receive(&self, buffer: &mut [u8]) -> Result<(usize, SocketAddr), Failure> {
        self.recv_from(buffer)
            .await
            .map_err(|err| Failure::network("UDP receive failed", &err))
    }
}

/// One query as it was sent.
struct Sent {
    octets: Vec<u8>,
    id: u16,
}

/// A decoded answer and the octets it was decoded from.
struct Received {
    message: Message,
    raw: Vec<u8>,
}

/// What the UDP part of a question produced.
enum Udp {
    /// An answer to the question.
    Answer(Received),
    /// A response with a query's ID and the TC flag that could not be decoded: a server may
    /// cut a message anywhere when it truncates (RFC 2181 section 9). The question goes to TCP,
    /// where the answer is checked in full.
    Truncated,
}

/// The QR and TC flags in the third octet of a message header.
const FLAG_QR: u8 = 0x80;
const FLAG_TC: u8 = 0x02;

/// Builds the query message.
///
/// The ID is the one `Message::query` assigns: 16 bits from the `rand` crate's thread-local
/// generator, which is a cryptographically strong generator seeded from the operating system.
/// `other` is the ID of the question's earlier query, from which this one has to differ: the
/// two are out on one socket, and the ID is what tells their answers apart.
fn encode_query(name: &Name, ask: &Ask, edns: bool, other: Option<u16>) -> Result<Sent, Failure> {
    let mut message = Message::query();
    message.metadata.id = distinct_id(message.metadata.id, other);
    message.metadata.recursion_desired = ask.recursion;
    message.add_query(Query::query(name.clone(), WireType::from(ask.rtype)));
    if edns {
        let mut opt = Edns::new();
        opt.set_max_payload(EDNS_PAYLOAD);
        message.set_edns(opt);
    }
    let id = message.metadata.id;
    let octets = message
        .to_vec()
        .map_err(|_| Failure::other("the query could not be encoded"))?;
    Ok(Sent { octets, id })
}

/// `drawn`, or its complement when `drawn` is the ID `other` already uses (one draw in 65536).
fn distinct_id(drawn: u16, other: Option<u16>) -> u16 {
    if other == Some(drawn) { !drawn } else { drawn }
}

/// A `hickory` name from uncompressed wire form.
fn wire_to_name(wire: &[u8]) -> Result<Name, Failure> {
    let mut labels: Vec<&[u8]> = Vec::new();
    let mut pos = 0usize;
    loop {
        let len = usize::from(
            *wire
                .get(pos)
                .ok_or_else(|| Failure::other("the question name is truncated"))?,
        );
        pos += 1;
        if len == 0 {
            break;
        }
        let label = wire
            .get(pos..pos + len)
            .ok_or_else(|| Failure::other("the question name is truncated"))?;
        labels.push(label);
        pos += len;
    }
    if labels.is_empty() {
        return Ok(Name::root());
    }
    Name::from_labels(labels).map_err(|_| Failure::other("the question name is invalid"))
}

/// The uncompressed wire form of a `hickory` name, ASCII letters lowercased.
pub(crate) fn name_to_wire(name: &Name) -> Vec<u8> {
    let mut out = Vec::with_capacity(name.len() + 2);
    for label in name.iter() {
        // A label from a decoded message is 1 to 63 octets; the cast cannot truncate.
        out.push(u8::try_from(label.len()).unwrap_or(u8::MAX));
        out.extend(label.iter().map(u8::to_ascii_lowercase));
    }
    out.push(0);
    out
}

/// The ID in the first two octets of a message, if it has them.
fn raw_id(octets: &[u8]) -> Option<u16> {
    match octets {
        [a, b, ..] => Some(u16::from_be_bytes([*a, *b])),
        _ => None,
    }
}

/// True when the message answers the question: a response to a standard query with the
/// question (name compared case-insensitively, type, class IN). The caller has matched the ID
/// with a query that is out. An error answer without a question section is accepted too: some
/// servers answer `FORMERR` and `REFUSED` that way, and such an answer carries no data that
/// could be mistaken for the zone's. So is a truncated answer without a question section: a
/// server may cut a message anywhere when it truncates (RFC 2181 section 9), and over UDP it
/// only sends the question to TCP, where the answer is checked in full; over TCP a truncated
/// answer fails the question anyway.
fn answers(message: &Message, ask: &Ask) -> bool {
    let headless_allowed = message.metadata.truncation
        || !matches!(
            message.metadata.response_code,
            ResponseCode::NoError | ResponseCode::NXDomain
        );
    message.metadata.message_type == MessageType::Response
        && message.metadata.op_code == OpCode::Query
        && match message.queries.as_slice() {
            [query] => {
                u16::from(query.query_type) == ask.rtype
                    && query.query_class == DNSClass::IN
                    && name_to_wire(&query.name) == ask.name
            }
            [] => headless_allowed,
            _ => false,
        }
}

/// Converts a decoded answer into a [`Reply`].
fn reply_from(received: &Received) -> Result<Reply, Failure> {
    let rdata = answer_rdata(&received.raw)
        .ok_or_else(|| Failure::unreadable("the answer section could not be read"))?;
    let answers = &received.message.answers;
    if rdata.len() != answers.len() {
        return Err(Failure::unreadable("the answer section could not be read"));
    }
    let mut records = Vec::with_capacity(answers.len());
    for (record, (wire_type, raw)) in answers.iter().zip(rdata) {
        let rtype = u16::from(record.record_type());
        if rtype != wire_type {
            return Err(Failure::unreadable("the answer section could not be read"));
        }
        if record.dns_class != DNSClass::IN {
            continue;
        }
        records.push(ReplyRecord {
            owner: name_to_wire(&record.name),
            rtype,
            ttl: record.ttl,
            data: convert_record(&record.data, rtype, raw),
            txt_strings: if rtype == TYPE_TXT {
                character_strings(raw).unwrap_or_default()
            } else {
                Vec::new()
            },
        });
    }
    let authority_has = |rtype: WireType| {
        received
            .message
            .authorities
            .iter()
            .any(|record| record.dns_class == DNSClass::IN && record.record_type() == rtype)
    };
    let referral =
        answers.is_empty() && authority_has(WireType::NS) && !authority_has(WireType::SOA);
    let mut delegation = Vec::new();
    let mut referral_ttl: Option<u32> = None;
    let mut shortest = |ttl: u32| referral_ttl = Some(referral_ttl.map_or(ttl, |was| was.min(ttl)));
    for record in &received.message.authorities {
        if record.dns_class == DNSClass::IN
            && let RData::NS(target) = &record.data
        {
            delegation.push((name_to_wire(&record.name), name_to_wire(&target.0)));
            shortest(record.ttl);
        }
    }
    let mut glue = Vec::new();
    for record in &received.message.additionals {
        if record.dns_class != DNSClass::IN {
            continue;
        }
        let ip = match &record.data {
            RData::A(address) => IpAddr::V4(address.0),
            RData::AAAA(address) => IpAddr::V6(address.0),
            _ => continue,
        };
        glue.push((name_to_wire(&record.name), ip));
        shortest(record.ttl);
    }
    let soa = received
        .message
        .authorities
        .iter()
        .filter(|record| record.dns_class == DNSClass::IN && record.record_type() == WireType::SOA)
        .map(|record| name_to_wire(&record.name))
        .collect();
    Ok(Reply {
        rcode: u16::from(received.message.metadata.response_code),
        authoritative: received.message.metadata.authoritative,
        records,
        referral,
        delegation,
        glue,
        referral_ttl: referral_ttl.unwrap_or(0),
        soa,
    })
}

/// The type and the raw RDATA of every record of the answer section, read from the message
/// octets. `None` when the message does not have the shape its header announces.
///
/// `hickory-proto` keeps no raw RDATA for the types it knows, and its own parsed forms are not
/// this crate's canonical forms; the raw octets go through `RecordData::from_wire` instead.
fn answer_rdata(message: &[u8]) -> Option<Vec<(u16, &[u8])>> {
    let count = |at: usize| -> Option<usize> {
        let octets = message.get(at..at + 2)?;
        Some(usize::from(u16::from_be_bytes([
            *octets.first()?,
            *octets.get(1)?,
        ])))
    };
    let questions = count(4)?;
    let answers = count(6)?;
    let mut pos = 12usize;
    for _ in 0..questions {
        pos = skip_name(message, pos)?;
        pos += 4;
    }
    let mut out = Vec::with_capacity(answers.min(64));
    for _ in 0..answers {
        pos = skip_name(message, pos)?;
        let rtype = count(pos)?;
        let rdlength = count(pos + 8)?;
        let start = pos + 10;
        let rdata = message.get(start..start + rdlength)?;
        let rtype = u16::try_from(rtype).ok()?;
        out.push((rtype, rdata));
        pos = start + rdlength;
    }
    Some(out)
}

/// The position after the name starting at `pos`; a compression pointer ends the name.
fn skip_name(message: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let len = *message.get(pos)?;
        match len {
            0 => return Some(pos + 1),
            1..=63 => pos += 1 + usize::from(len),
            0xc0..=0xff => {
                message.get(pos + 1)?;
                return Some(pos + 2);
            }
            _ => return None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use hickory_proto::rr::rdata::TXT;
    use hickory_proto::rr::{RData, Record};

    use super::*;
    use crate::inspector::answer::Mode;
    use crate::inspector::testing::{addr, wire};
    use crate::inspector::{Answer, Engine, InspectorConfig, NameServer, NsDiscovery};

    /// A datagram on its way to the client: how long after the query that caused it, its
    /// octets and its source.
    type Back = (Duration, Vec<u8>, SocketAddr);

    /// One message the scripted server received.
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct Seen {
        /// When, from the start of the script.
        at: Duration,
        tcp: bool,
        id: u16,
        edns: bool,
    }

    /// What the scripted server sends back for a datagram: called with every query of the
    /// socket so far, the new one last.
    type OnDatagram = Box<dyn Fn(&[Message]) -> Vec<Back> + Send + Sync>;

    /// The octets the scripted server answers a query with over TCP.
    type OnStream = Box<dyn Fn(&Message) -> Vec<u8> + Send + Sync>;

    /// A scripted server behind the [`Wire`], on tokio's clock.
    struct Script {
        udp: OnDatagram,
        tcp: OnStream,
        started: Instant,
        seen: Mutex<Vec<Seen>>,
    }

    impl Script {
        fn new(udp: impl Fn(&[Message]) -> Vec<Back> + Send + Sync + 'static) -> Arc<Script> {
            Script::with_tcp(udp, |query| records(query, "tcp"))
        }

        fn with_tcp(
            udp: impl Fn(&[Message]) -> Vec<Back> + Send + Sync + 'static,
            tcp: impl Fn(&Message) -> Vec<u8> + Send + Sync + 'static,
        ) -> Arc<Script> {
            Arc::new(Script {
                udp: Box::new(udp),
                tcp: Box::new(tcp),
                started: Instant::now(),
                seen: Mutex::new(Vec::new()),
            })
        }

        fn note(&self, query: &Message, tcp: bool) {
            self.seen.lock().unwrap().push(Seen {
                at: self.started.elapsed(),
                tcp,
                id: query.metadata.id,
                edns: query.edns.is_some(),
            });
        }

        fn seen(&self) -> Vec<Seen> {
            self.seen.lock().unwrap().clone()
        }

        /// When each message arrived, whether over TCP and whether with EDNS.
        fn trace(&self) -> Vec<(Duration, bool, bool)> {
            self.seen()
                .iter()
                .map(|seen| (seen.at, seen.tcp, seen.edns))
                .collect()
        }
    }

    struct ScriptedSocket {
        script: Arc<Script>,
        queries: Mutex<Vec<Message>>,
        inbox: Mutex<Vec<(Instant, Vec<u8>, SocketAddr)>>,
    }

    impl Wire for Arc<Script> {
        type Socket = ScriptedSocket;

        async fn udp(&self, _server: SocketAddr) -> Result<ScriptedSocket, Failure> {
            Ok(ScriptedSocket {
                script: Arc::clone(self),
                queries: Mutex::new(Vec::new()),
                inbox: Mutex::new(Vec::new()),
            })
        }

        async fn tcp(&self, _server: SocketAddr, query: &[u8]) -> Result<Vec<u8>, Failure> {
            let query = Message::from_vec(query).unwrap();
            self.note(&query, true);
            Ok((self.tcp)(&query))
        }
    }

    impl Datagrams for ScriptedSocket {
        async fn transmit(&self, octets: &[u8]) -> Result<(), Failure> {
            let query = Message::from_vec(octets).unwrap();
            self.script.note(&query, false);
            let mut queries = self.queries.lock().unwrap();
            queries.push(query);
            let now = Instant::now();
            let mut inbox = self.inbox.lock().unwrap();
            for (after, octets, from) in (self.script.udp)(&queries) {
                inbox.push((now + after, octets, from));
            }
            Ok(())
        }

        async fn receive(&self, buffer: &mut [u8]) -> Result<(usize, SocketAddr), Failure> {
            loop {
                let next = self.inbox.lock().unwrap().iter().map(|(at, ..)| *at).min();
                let Some(at) = next else {
                    return std::future::pending().await;
                };
                // Dropped here, nothing is lost: the datagram is taken only once it is due.
                tokio::time::sleep_until(at).await;
                let mut inbox = self.inbox.lock().unwrap();
                if let Some(position) = inbox.iter().position(|(due, ..)| *due == at) {
                    let (_, octets, from) = inbox.remove(position);
                    let len = octets.len().min(buffer.len());
                    buffer[..len].copy_from_slice(&octets[..len]);
                    return Ok((len, from));
                }
            }
        }
    }

    const NAME: &str = "_acme-challenge.example.org";
    const TIMEOUT: Duration = Duration::from_secs(3);
    const HALF: Duration = Duration::from_millis(1500);

    fn ms(millis: u64) -> Duration {
        Duration::from_millis(millis)
    }

    fn server() -> SocketAddr {
        addr(53)
    }

    /// A response to `query` with its ID and question.
    fn response(query: &Message, rcode: ResponseCode) -> Message {
        let mut message = Message::response(query.metadata.id, OpCode::Query);
        message.metadata.authoritative = true;
        message.metadata.response_code = rcode;
        message.add_queries(query.queries.clone());
        message
    }

    /// An authoritative answer to `query` with one TXT record holding `value`.
    // `TXT::new` is deprecated since `hickory-proto` 0.26.4 in favor of `try_new`, which 0.26.3,
    // the lower bound of the requirement, does not have.
    #[allow(deprecated)]
    fn records(query: &Message, value: &str) -> Vec<u8> {
        let mut message = response(query, ResponseCode::NoError);
        message.add_answer(Record::from_rdata(
            query.queries[0].name.clone(),
            60,
            RData::TXT(TXT::new(vec![value.to_owned()])),
        ));
        message.to_vec().unwrap()
    }

    /// A `FORMERR` to `query` without a question section, as a server without EDNS sends it.
    fn formerr(query: &Message) -> Vec<u8> {
        Message::error_msg(query.metadata.id, OpCode::Query, ResponseCode::FormErr)
            .to_vec()
            .unwrap()
    }

    /// An empty answer to `query` with the TC flag.
    fn truncated(query: &Message) -> Vec<u8> {
        let mut message = response(query, ResponseCode::NoError);
        message.metadata.truncation = true;
        message.to_vec().unwrap()
    }

    fn back(after: Duration, octets: Vec<u8>) -> Back {
        (after, octets, server())
    }

    /// One question through an engine over the script, as `query_server` asks it: the answer
    /// and how long it took.
    async fn ask(script: &Arc<Script>) -> (Answer, Duration) {
        let config = InspectorConfig {
            discovery: NsDiscovery::Static(vec![NameServer::new(None, server())]),
            query_timeout: TIMEOUT,
            ..InspectorConfig::default()
        };
        let transport = NetTransport::over(Arc::clone(script), config.query_timeout);
        let engine = Engine::new(config, transport).unwrap();
        let ask = Ask {
            name: wire(NAME),
            rtype: 16,
            recursion: false,
        };
        let started = Instant::now();
        let answer = engine
            .ask(server(), &ask, Mode::Server { require_aa: true }, None)
            .await;
        (answer, started.elapsed())
    }

    fn values(answer: &Answer) -> Vec<String> {
        match answer {
            Answer::Records { records, .. } => records
                .iter()
                .map(|data| data.as_str().to_owned())
                .collect(),
            other => panic!("expected records, got {other:?}"),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_answer_in_the_first_half_of_the_timeout_takes_one_datagram() {
        let script = Script::new(|queries| vec![back(ms(1499), records(&queries[0], "v"))]);
        let (answer, elapsed) = ask(&script).await;
        assert_eq!(values(&answer), ["\"v\""]);
        assert_eq!(elapsed, ms(1499));
        assert_eq!(script.trace(), [(ms(0), false, true)]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_question_without_an_answer_is_sent_again_without_edns_at_half_of_the_timeout() {
        // A server, or a path to it, that drops queries with EDNS without a word; a first
        // datagram that is lost looks the same from here.
        let script = Script::new(|queries| match queries.last() {
            Some(query) if query.edns.is_none() => vec![back(ms(100), records(query, "v"))],
            _ => Vec::new(),
        });
        let (answer, elapsed) = ask(&script).await;
        assert_eq!(values(&answer), ["\"v\""]);
        assert_eq!(elapsed, HALF + ms(100));
        assert_eq!(script.trace(), [(ms(0), false, true), (HALF, false, false)]);
        let seen = script.seen();
        assert_ne!(seen[0].id, seen[1].id, "each datagram has an ID of its own");
    }

    #[tokio::test(start_paused = true)]
    async fn a_late_answer_to_the_first_datagram_still_counts() {
        let script = Script::new(|queries| match queries {
            [first] => vec![back(ms(2000), records(first, "late"))],
            _ => Vec::new(),
        });
        let (answer, elapsed) = ask(&script).await;
        assert_eq!(values(&answer), ["\"late\""]);
        assert_eq!(elapsed, ms(2000));
        assert_eq!(script.trace(), [(ms(0), false, true), (HALF, false, false)]);

        // Whichever answer arrives first is the answer.
        let script = Script::new(|queries| match queries {
            [first] => vec![back(ms(2000), records(first, "first"))],
            [.., second] => vec![back(ms(100), records(second, "second"))],
            [] => Vec::new(),
        });
        let (answer, elapsed) = ask(&script).await;
        assert_eq!(values(&answer), ["\"second\""]);
        assert_eq!(elapsed, HALF + ms(100));
    }

    #[tokio::test(start_paused = true)]
    async fn two_datagrams_without_an_answer_are_a_timeout_and_there_is_no_third() {
        let script = Script::new(|_| Vec::new());
        let (answer, elapsed) = ask(&script).await;
        assert_eq!(answer, Answer::Timeout);
        assert_eq!(elapsed, TIMEOUT);
        assert_eq!(script.trace(), [(ms(0), false, true), (HALF, false, false)]);
    }

    #[tokio::test(start_paused = true)]
    async fn formerr_sends_the_second_datagram_at_once_and_half_time_sends_no_third() {
        let script = Script::new(|queries| match queries {
            [first] => vec![back(ms(100), formerr(first))],
            // Answered well after half of the timeout.
            [.., second] => vec![back(ms(2500), records(second, "v"))],
            [] => Vec::new(),
        });
        let (answer, elapsed) = ask(&script).await;
        assert_eq!(values(&answer), ["\"v\""]);
        assert_eq!(elapsed, ms(2600));
        assert_eq!(
            script.trace(),
            [(ms(0), false, true), (ms(100), false, false)]
        );

        // A server that answers FORMERR also without EDNS: that is the answer.
        let script =
            Script::new(|queries| vec![back(ms(100), formerr(&queries[queries.len() - 1]))]);
        let (answer, elapsed) = ask(&script).await;
        assert_eq!(answer, Answer::Failed("response code 1".to_owned()));
        assert_eq!(elapsed, ms(200));
        assert_eq!(script.seen().len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_formerr_to_the_first_datagram_after_the_second_is_out_is_not_the_answer() {
        // The FORMERR arrives at 2.0 s, the answer to the second datagram at 2.5 s. Between
        // them something answers with the ID of the first datagram, which is closed by then.
        let script = Script::new(|queries| match queries {
            [first] => vec![
                back(ms(2000), formerr(first)),
                back(ms(2200), records(first, "not-accepted")),
            ],
            [.., second] => vec![back(ms(1000), records(second, "v"))],
            [] => Vec::new(),
        });
        let (answer, elapsed) = ask(&script).await;
        assert_eq!(values(&answer), ["\"v\""]);
        assert_eq!(elapsed, ms(2500));
        assert_eq!(script.trace(), [(ms(0), false, true), (HALF, false, false)]);

        // Without an answer to the second datagram the question times out: the FORMERR to
        // the first one said only that the server does not take EDNS.
        let script = Script::new(|queries| match queries {
            [first] => vec![back(ms(2000), formerr(first))],
            _ => Vec::new(),
        });
        let (answer, elapsed) = ask(&script).await;
        assert_eq!(answer, Answer::Timeout);
        assert_eq!(elapsed, TIMEOUT);
        assert_eq!(script.seen().len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_truncated_answer_goes_to_tcp_with_the_query_it_answered() {
        // To the first datagram: the query with EDNS goes to TCP.
        let script = Script::new(|queries| vec![back(ms(100), truncated(&queries[0]))]);
        let (answer, elapsed) = ask(&script).await;
        assert_eq!(values(&answer), ["\"tcp\""]);
        assert_eq!(elapsed, ms(100));
        let seen = script.seen();
        assert_eq!(
            script.trace(),
            [(ms(0), false, true), (ms(100), true, true)]
        );
        assert_eq!(seen[0].id, seen[1].id);

        // To the second datagram, whose answer is cut at 512 octets for want of EDNS: the
        // query without EDNS goes to TCP, with the ID of the second datagram.
        let script = Script::new(|queries| match queries {
            [_, second] => vec![back(ms(100), truncated(second))],
            _ => Vec::new(),
        });
        let (answer, elapsed) = ask(&script).await;
        assert_eq!(values(&answer), ["\"tcp\""]);
        assert_eq!(elapsed, HALF + ms(100));
        let seen = script.seen();
        assert_eq!(
            script.trace(),
            [
                (ms(0), false, true),
                (HALF, false, false),
                (HALF + ms(100), true, false)
            ]
        );
        assert_ne!(seen[0].id, seen[1].id);
        assert_eq!(seen[1].id, seen[2].id);

        // A truncated message that does not decode, with the ID of the second datagram.
        let script = Script::new(|queries| match queries {
            [_, second] => {
                let mut octets = truncated(second);
                octets.truncate(14);
                vec![back(ms(100), octets)]
            }
            _ => Vec::new(),
        });
        let (answer, _) = ask(&script).await;
        assert_eq!(values(&answer), ["\"tcp\""]);
        assert_eq!(script.seen()[2].id, script.seen()[1].id);
    }

    #[tokio::test(start_paused = true)]
    async fn a_tcp_answer_must_carry_the_id_and_the_question_of_its_query() {
        let script = Script::with_tcp(
            |queries| vec![back(ms(100), truncated(&queries[0]))],
            |query| {
                let mut other = query.clone();
                other.metadata.id = !query.metadata.id;
                records(&other, "other-id")
            },
        );
        let (answer, _) = ask(&script).await;
        assert_eq!(
            answer,
            Answer::Failed("the TCP answer does not match the question".to_owned())
        );
    }

    #[tokio::test(start_paused = true)]
    async fn datagrams_that_answer_neither_query_are_ignored() {
        let other_question = |query: &Message| {
            let mut other = query.clone();
            other.queries[0].name = Name::from_ascii("other.example.org.").unwrap();
            records(&other, "other-question")
        };
        let other_id = |queries: &[Message]| {
            // An ID that neither datagram of the question has.
            let mut other = queries[queries.len() - 1].clone();
            other.metadata.id = (0..=u16::MAX)
                .find(|id| queries.iter().all(|query| query.metadata.id != *id))
                .unwrap();
            records(&other, "other-id")
        };
        let junk = move |queries: &[Message]| {
            let query = &queries[queries.len() - 1];
            vec![
                (ms(100), records(query, "other-source"), addr(54)),
                back(ms(200), other_question(query)),
                back(ms(300), other_id(queries)),
            ]
        };
        // Nothing but such datagrams, after either query: a timeout, after two datagrams.
        let script = Script::new(junk);
        let (answer, elapsed) = ask(&script).await;
        assert_eq!(answer, Answer::Timeout);
        assert_eq!(elapsed, TIMEOUT);
        assert_eq!(script.seen().len(), 2);

        // The answer that follows them is taken.
        let script = Script::new(move |queries| {
            let mut sent = junk(queries);
            if let [_, second] = queries {
                sent.push(back(ms(400), records(second, "v")));
            }
            sent
        });
        let (answer, elapsed) = ask(&script).await;
        assert_eq!(values(&answer), ["\"v\""]);
        assert_eq!(elapsed, HALF + ms(400));
    }

    #[tokio::test(start_paused = true)]
    async fn a_broken_datagram_with_the_id_of_either_query_fails_the_question() {
        let broken = |query: &Message| {
            let mut octets = records(query, "v");
            octets.truncate(20);
            octets
        };
        let oversized = |query: &Message| {
            let mut octets = records(query, "v");
            octets.resize(MAX_UDP_MESSAGE + 400, 0);
            octets
        };
        // (which query the datagram names, the datagram, the failure)
        type Case = (usize, fn(&Message) -> Vec<u8>, &'static str);
        let cases: [Case; 4] = [
            (0, broken, "the answer could not be decoded"),
            (1, broken, "the answer could not be decoded"),
            (0, oversized, "the UDP answer is larger than 4096 octets"),
            (1, oversized, "the UDP answer is larger than 4096 octets"),
        ];
        for (which, datagram, failure) in cases {
            // Sent when the second datagram arrives, so that both queries are out.
            let script = Script::new(move |queries| match queries {
                [_, _] => vec![back(ms(100), datagram(&queries[which]))],
                _ => Vec::new(),
            });
            let (answer, elapsed) = ask(&script).await;
            assert_eq!(answer, Answer::Failed(failure.to_owned()), "query {which}");
            assert_eq!(elapsed, HALF + ms(100));
        }
    }

    /// The failure of one exchange over the script, as the engine receives it.
    async fn failure(script: &Arc<Script>) -> Failure {
        let transport = NetTransport::over(Arc::clone(script), TIMEOUT);
        let ask = Ask {
            name: wire(NAME),
            rtype: 16,
            recursion: false,
        };
        tokio::time::timeout(TIMEOUT, transport.exchange(server(), &ask))
            .await
            .expect("an outcome before the query timeout")
            .expect_err("a failure")
    }

    /// An answer that arrived and cannot be read is told apart from every other failure: the
    /// CNAME lookup ends on the first and passes the resolver over on the second.
    #[tokio::test(start_paused = true)]
    async fn an_answer_that_cannot_be_read_is_a_failure_of_its_own() {
        let cut = |mut octets: Vec<u8>| {
            octets.truncate(20);
            octets
        };
        // Over UDP: a datagram with the query's ID that does not decode, and one that is too
        // large to be read.
        let script = Script::new(move |queries| vec![back(ms(10), cut(records(&queries[0], "v")))]);
        assert_eq!(
            failure(&script).await,
            Failure::Unreadable("the answer could not be decoded".to_owned())
        );
        let script = Script::new(|queries| {
            let mut octets = records(&queries[0], "v");
            octets.resize(MAX_UDP_MESSAGE + 400, 0);
            vec![back(ms(10), octets)]
        });
        assert_eq!(
            failure(&script).await,
            Failure::Unreadable("the UDP answer is larger than 4096 octets".to_owned())
        );
        // Over TCP: the message on the connection of the query does not decode.
        let to_tcp = |queries: &[Message]| vec![back(ms(10), truncated(&queries[0]))];
        let script = Script::with_tcp(to_tcp, move |query| cut(records(query, "v")));
        assert_eq!(
            failure(&script).await,
            Failure::Unreadable("the answer could not be decoded".to_owned())
        );

        // Not an answer to the question, or not the whole of it: a failure like any other.
        let script = Script::with_tcp(to_tcp, |query| {
            let mut other = query.clone();
            other.queries[0].name = Name::from_ascii("other.example.org.").unwrap();
            records(&other, "v")
        });
        assert_eq!(
            failure(&script).await,
            Failure::Other("the TCP answer does not match the question".to_owned())
        );
        let script = Script::with_tcp(to_tcp, truncated);
        assert_eq!(
            failure(&script).await,
            Failure::Other("the TCP answer is truncated".to_owned())
        );
    }

    #[test]
    fn the_second_query_never_has_the_id_of_the_first() {
        assert_eq!(distinct_id(7, None), 7);
        assert_eq!(distinct_id(7, Some(8)), 7);
        assert_eq!(distinct_id(7, Some(7)), !7);
        assert_eq!(distinct_id(0, Some(0)), u16::MAX);
        let name = Name::from_ascii("example.org.").unwrap();
        let ask = Ask {
            name: wire("example.org"),
            rtype: 16,
            recursion: false,
        };
        for _ in 0..2000 {
            let first = encode_query(&name, &ask, true, None).unwrap();
            let second = encode_query(&name, &ask, false, Some(first.id)).unwrap();
            assert_ne!(first.id, second.id);
            assert_eq!(raw_id(&second.octets), Some(second.id));
            assert!(Message::from_vec(&first.octets).unwrap().edns.is_some());
            assert!(Message::from_vec(&second.octets).unwrap().edns.is_none());
        }
    }

    #[test]
    fn the_second_datagram_goes_out_at_half_of_the_query_timeout() {
        assert_eq!(RESEND_AFTER_DIVISOR, 2);
        let transport = NetTransport::new(Duration::from_secs(3));
        assert_eq!(transport.resend_after, Duration::from_millis(1500));
        let transport = NetTransport::new(Duration::MAX);
        assert_eq!(transport.resend_after, Duration::MAX / 2);
    }

    #[test]
    fn names_convert_both_ways_and_lowercase() {
        let name = Name::from_ascii("WWW.Example.ORG.").unwrap();
        let wire = name_to_wire(&name);
        assert_eq!(wire, b"\x03www\x07example\x03org\x00");
        let back = wire_to_name(&wire).unwrap();
        assert!(back.eq_case(&Name::from_ascii("www.example.org.").unwrap()));
        assert_eq!(name_to_wire(&Name::root()), vec![0]);
        assert!(wire_to_name(&[0]).unwrap().is_root());
        assert!(wire_to_name(b"\x03ww").is_err());
    }

    #[test]
    fn the_answer_walker_follows_the_header_and_stops_on_bad_shapes() {
        // Header: ID 1, QDCOUNT 1, ANCOUNT 1; question "a." A IN; answer with a pointer owner.
        let mut message = vec![0, 1, 0x84, 0, 0, 1, 0, 1, 0, 0, 0, 0];
        message.extend_from_slice(b"\x01a\x00\x00\x01\x00\x01");
        message.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
        let rdata = answer_rdata(&message).unwrap();
        assert_eq!(rdata, vec![(1u16, &[192u8, 0, 2, 1][..])]);
        // RDLENGTH beyond the end.
        let mut short = message.clone();
        short.truncate(short.len() - 1);
        assert!(answer_rdata(&short).is_none());
        // A reserved label type.
        let mut bad = message.clone();
        bad[12] = 0x40;
        assert!(answer_rdata(&bad).is_none());
    }

    #[test]
    fn the_character_strings_of_txt_rdata_are_read_in_order() {
        assert_eq!(character_strings(b"\x02ab\x01c"), Some(vec![2, 1]));
        assert_eq!(character_strings(b"\x00"), Some(vec![0]));
        let mut long = vec![255u8];
        long.extend_from_slice(&[b'a'; 255]);
        long.extend_from_slice(b"\x02bc");
        assert_eq!(character_strings(&long), Some(vec![255, 2]));
        assert_eq!(character_strings(b""), None);
        assert_eq!(character_strings(b"\x03ab"), None);
    }

    /// Design section 8.4: the errors that mean nothing can be sent to an address, and only
    /// those. The text is that of a network failure either way.
    #[test]
    fn only_a_missing_route_or_family_means_nothing_can_be_sent() {
        use std::io::{Error, ErrorKind};
        for kind in [
            ErrorKind::NetworkUnreachable,
            ErrorKind::HostUnreachable,
            ErrorKind::NetworkDown,
        ] {
            assert!(unsendable(&Error::from(kind)), "{kind:?}");
        }
        if let Some(code) = EAFNOSUPPORT {
            assert!(unsendable(&Error::from_raw_os_error(code)));
        }
        for kind in [
            ErrorKind::ConnectionRefused,
            ErrorKind::TimedOut,
            ErrorKind::AddrNotAvailable,
            ErrorKind::PermissionDenied,
            ErrorKind::Other,
        ] {
            assert!(!unsendable(&Error::from(kind)), "{kind:?}");
        }
        let err = Error::from(ErrorKind::NetworkUnreachable);
        assert_eq!(
            Failure::before_sending("UDP connect failed", &err),
            Failure::Unsendable("UDP connect failed: network unreachable".to_owned())
        );
        assert_eq!(
            Failure::network("UDP connect failed", &err),
            Failure::Network("UDP connect failed: network unreachable".to_owned())
        );
        assert_eq!(
            Failure::before_sending("UDP send failed", &Error::from(ErrorKind::TimedOut)),
            Failure::network("UDP send failed", &Error::from(ErrorKind::TimedOut))
        );
    }

    /// A wire whose socket cannot send: from the first datagram on (`from` 0), or from the
    /// second; nothing ever arrives.
    struct Unroutable {
        from: usize,
    }

    struct UnroutableSocket {
        from: usize,
        sent: Mutex<usize>,
    }

    impl Wire for Unroutable {
        type Socket = UnroutableSocket;

        async fn udp(&self, _server: SocketAddr) -> Result<UnroutableSocket, Failure> {
            Ok(UnroutableSocket {
                from: self.from,
                sent: Mutex::new(0),
            })
        }

        async fn tcp(&self, _server: SocketAddr, _query: &[u8]) -> Result<Vec<u8>, Failure> {
            Err(Failure::other("no TCP in this test"))
        }
    }

    impl Datagrams for UnroutableSocket {
        async fn transmit(&self, _octets: &[u8]) -> Result<(), Failure> {
            let mut sent = self.sent.lock().unwrap();
            if *sent >= self.from {
                return Err(Failure::Unsendable(
                    "UDP send failed: network unreachable".to_owned(),
                ));
            }
            *sent += 1;
            Ok(())
        }

        async fn receive(&self, _buffer: &mut [u8]) -> Result<(usize, SocketAddr), Failure> {
            std::future::pending().await
        }
    }

    /// Only a failure before the first datagram left says that the server was not asked; the
    /// same error on the repeat is a network failure, since the first datagram may have
    /// reached the server.
    #[tokio::test(start_paused = true)]
    async fn a_question_is_unsendable_only_when_its_first_datagram_could_not_leave() {
        let ask = Ask {
            name: wire("example.org"),
            rtype: 16,
            recursion: false,
        };
        let text = "UDP send failed: network unreachable".to_owned();
        let first = NetTransport::over(Unroutable { from: 0 }, Duration::from_secs(2));
        assert_eq!(
            first.exchange(addr(53), &ask).await,
            Err(Failure::Unsendable(text.clone()))
        );
        let repeat = NetTransport::over(Unroutable { from: 1 }, Duration::from_secs(2));
        let started = Instant::now();
        assert_eq!(
            repeat.exchange(addr(53), &ask).await,
            Err(Failure::Network(text))
        );
        // The repeat went out at half of the query timeout.
        assert_eq!(started.elapsed(), Duration::from_secs(1));
    }

    /// The time a referral may be remembered for, read from a message as it arrives: the
    /// smallest TTL of the NS records of the authority section and of the A and AAAA records
    /// of the additional section. The answer section, SOA records, other types and other
    /// classes do not count; without any such record it is zero.
    #[test]
    fn the_ttl_of_a_referral_is_read_from_the_message() {
        use hickory_proto::rr::Record;
        use hickory_proto::rr::rdata::{A, AAAA, NS, SOA, TXT};
        let name = |text: &str| Name::from_ascii(text).unwrap();
        let read = |message: Message| {
            let raw = message.to_vec().unwrap();
            let message = Message::from_vec(&raw).unwrap();
            reply_from(&Received { message, raw }).unwrap()
        };
        let mut message = Message::response(7, OpCode::Query);
        message.add_queries(vec![Query::query(name("www.example.org."), WireType::A)]);
        for (ns, ttl) in [("ns1.example.org.", 3600), ("ns2.example.org.", 900)] {
            message.authorities.push(Record::from_rdata(
                name("example.org."),
                ttl,
                RData::NS(NS(name(ns))),
            ));
        }
        message.additionals.push(Record::from_rdata(
            name("ns1.example.org."),
            1200,
            RData::A(A(Ipv4Addr::new(203, 0, 113, 1))),
        ));
        message.additionals.push(Record::from_rdata(
            name("ns2.example.org."),
            1000,
            RData::AAAA(AAAA(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2))),
        ));
        let reply = read(message.clone());
        assert!(reply.referral);
        assert_eq!(reply.referral_ttl, 900);

        // A shorter address record counts; other types, other classes and the answer section
        // do not.
        let mut shorter = message.clone();
        shorter.additionals.push(Record::from_rdata(
            name("ns2.example.org."),
            30,
            RData::A(A(Ipv4Addr::new(203, 0, 113, 2))),
        ));
        assert_eq!(read(shorter).referral_ttl, 30);
        #[allow(deprecated)]
        let txt = RData::TXT(TXT::new(vec!["x".to_owned()]));
        let mut ignored = message.clone();
        ignored
            .additionals
            .push(Record::from_rdata(name("ns1.example.org."), 5, txt));
        let mut chaos = Record::from_rdata(
            name("ns1.example.org."),
            5,
            RData::A(A(Ipv4Addr::new(203, 0, 113, 3))),
        );
        chaos.dns_class = DNSClass::CH;
        ignored.additionals.push(chaos);
        assert_eq!(read(ignored).referral_ttl, 900);

        // A negative answer: its SOA is not a delegation, and without NS or address records
        // the time is zero.
        let mut negative = Message::response(7, OpCode::Query);
        negative.add_queries(vec![Query::query(name("www.example.org."), WireType::A)]);
        negative.authorities.push(Record::from_rdata(
            name("example.org."),
            5,
            RData::SOA(SOA::new(
                name("ns1.example.org."),
                name("hostmaster.example.org."),
                1,
                7200,
                3600,
                1_209_600,
                300,
            )),
        ));
        let reply = read(negative);
        assert!(!reply.referral);
        assert_eq!(reply.referral_ttl, 0);
    }
}
