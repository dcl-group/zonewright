//! DNS over TCP with TSIG: one signed exchange per attempt, with bounded repeats.
//!
//! - Framing: a two-octet length before each message (RFC 1035 section 4.2.2; RFC 7766 section
//!   8). One new connection per attempt; the connection is closed after the answer.
//! - Timeouts (design section 11.3): `ContextOptions::connect_timeout` covers name resolution and
//!   the TCP connect. When the server's name resolves to several addresses they are tried in
//!   order, each within the time left divided by the addresses not yet tried, so one address
//!   that does not answer cannot use up the time of the others. `ContextOptions::request_timeout`
//!   covers one exchange from sending the request to having read the whole answer. A length prefix below the size of a DNS header is refused;
//!   the framing itself bounds an answer at 65535 octets.
//! - Every request is signed, and every answer must carry a TSIG of the key that verifies
//!   against the request MAC (RFC 8945 sections 5.1 and 5.4); its ID, QR bit, opcode and
//!   question or zone section must match the request. An answer that does not verify is
//!   `Error::Protocol` whatever its RCODE, so a forged answer can neither report success nor
//!   turn a removal into "not present". The exceptions are a NOTAUTH answer with TSIG error
//!   BADKEY or BADSIG and an empty MAC, which RFC 8945 (sections 5.2.1, 5.2.2, 5.3.2) requires to
//!   be unsigned, and a NOTAUTH or REFUSED answer without a TSIG record, which Knot DNS and
//!   PowerDNS send for the requests they do not accept ([`verdict_error`]): they are
//!   `Error::Auth` unverified, so someone who can inject into the
//!   connection can make an applied update look refused. The error of an update answered this
//!   way therefore says that the update may have been applied (`Error::maybe_applied`); a TSIG
//!   error whose MAC verifies is the server's refusal. Other TSIG errors (BADTIME, BADTRUNC) are
//!   `Error::Auth` only when their MAC verifies. The client does not wait for a further answer
//!   after one that fails verification (section 5.4): the connection carries one exchange and is
//!   closed (section 5.3.1).
//! - Repeats (design sections 5.3 and 11.3): [`Transport::exchange`] is for the messages that
//!   are idempotent at the server — a query, an empty update with a prerequisite, the addition
//!   of one RR (a duplicate "will be silently ignored", RFC 2136 section 2.5.1) and the deletion
//!   of one RR ("If no such RRs exist, then this Update RR will be silently ignored", section
//!   2.5.4). For them a connection failure, a timeout, an answer cut short and SERVFAIL are
//!   repeated, up to 3 attempts with the back-off of section 5.3 and a new message ID and
//!   signature each time (RFC 8945 section 5.4.2 suggests a new ID for a repeat). Everything
//!   else is not repeated. [`Transport::send_once`] is for the conditional updates of the
//!   record-level operations: a repeat of one that was applied but whose answer was lost would
//!   fail its own prerequisite and misreport the outcome, so they are sent exactly once.
//! - Stop (design section 3.9): under a `Stoppable` a fired stop ends the exchange before each
//!   attempt and during the back-off before a repeat. A message that changes nothing (a query,
//!   the update of `check`, the probe of `Rfc2136::stored_at`) is a read and is abandoned in flight, the connect included; an
//!   update that changes the zone is never abandoned once its attempt has started, and its
//!   answer is read and decides the result.
//! - Tracing: one `DEBUG` event per attempt, target `zonewright::rfc2136`, with the operation,
//!   the attempt, the RCODE when an answer was read, and the duration. No message content, no
//!   key, no MAC.

use std::io::ErrorKind as IoErrorKind;
use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout, timeout_at};

use crate::context::Context;
use crate::error::Error;
use crate::redact::Detail;
use crate::stop;

use super::config::Server;
use super::tsig::{self, Key, Verdict};
use super::wire::{self, HEADER_LEN, OPCODE_UPDATE, Request, Response, rcode};

/// Target of the client's `tracing` events.
pub(super) const TARGET: &str = "zonewright::rfc2136";

/// Attempts per message, counting the first (design section 5.3).
pub(super) const MAX_ATTEMPTS: u32 = 3;

/// Back-off step before attempt `n + 1`: `500 ms × n`, plus up to 25 % (design section 5.3).
const BACKOFF_STEP_MS: u64 = 500;

/// `Error::Transient` with `text`. Whether an update is among what failed is known where the
/// operation returns: [`Transport::exchange_once`] reports an update that may have been applied.
pub(super) fn transient(text: &'static str) -> Error {
    Error::Transient {
        detail: Detail::constant(text),
        maybe_applied: false,
    }
}

pub(super) fn protocol(text: &'static str) -> Error {
    Error::Protocol {
        detail: Detail::constant(text),
        maybe_applied: false,
    }
}

/// A verified answer.
#[derive(Debug)]
pub(super) struct Answer {
    /// The parsed answer.
    pub(super) response: Response,
    /// The answer as received; record RDATA ranges point into it.
    pub(super) buf: Vec<u8>,
}

impl Answer {
    pub(super) fn rcode(&self) -> u8 {
        self.response.rcode()
    }

    /// The RDATA of `record`.
    pub(super) fn rdata(&self, record: &wire::Record) -> Option<&[u8]> {
        self.buf.get(record.rdata.clone())
    }
}

/// The connection settings and the key.
#[derive(Debug)]
pub(super) struct Transport {
    server: Server,
    key: Key,
    connect_timeout: Duration,
    request_timeout: Duration,
}

impl Transport {
    pub(super) fn new(server: Server, key: Key, ctx: &Context) -> Transport {
        let options = ctx.options();
        Transport {
            server,
            key,
            connect_timeout: options.connect_timeout,
            request_timeout: options.request_timeout,
        }
    }

    /// Sends `request`, which changes nothing at the server (a query, or the update of `check`
    /// that holds a prerequisite and no change), and returns the verified answer, repeating as
    /// the module documentation describes. `op` names the operation in the `tracing` event. A
    /// final SERVFAIL is returned as an answer; the caller maps it.
    pub(super) async fn exchange(
        &self,
        request: &Request,
        op: &'static str,
    ) -> Result<Answer, Error> {
        self.exchange_with(request, op, MAX_ATTEMPTS, false).await
    }

    /// [`Transport::exchange`] for an update that changes the zone and is safe to repeat. An
    /// attempt that may have been applied is reported to the call (`crate::applied`).
    pub(super) async fn update(
        &self,
        request: &Request,
        op: &'static str,
    ) -> Result<Answer, Error> {
        self.exchange_with(request, op, MAX_ATTEMPTS, true).await
    }

    /// Sends `request`, an update that changes the zone, once and returns the verified answer;
    /// nothing is repeated. A SERVFAIL is returned as an answer; the caller maps it. An update
    /// that may have been applied is reported to the call (`crate::applied`).
    pub(super) async fn send_once(
        &self,
        request: &Request,
        op: &'static str,
    ) -> Result<Answer, Error> {
        self.exchange_with(request, op, 1, true).await
    }

    async fn exchange_with(
        &self,
        request: &Request,
        op: &'static str,
        max_attempts: u32,
        changes: bool,
    ) -> Result<Answer, Error> {
        let mut attempt = 1;
        loop {
            // A safe point before every attempt (design section 3.9, rules 3 and 6). An update
            // whose earlier attempt may have been applied has noted it (`crate::applied`), and
            // the call's `maybe_applied` says so.
            stop::before_request()?;
            let started = Instant::now();
            let mut sent = Sent::default();
            // A message that changes nothing (a query, the update of `check` that holds only a
            // prerequisite) is a read: outside a settling section it is abandoned, connect
            // included, when the stop fires. An update that changes the zone is never abandoned
            // in flight (rule 1).
            let result = if !changes && stop::cuts_reads() {
                let exchange = std::pin::pin!(self.exchange_once(request, &mut sent));
                match stop::interruptible(stop::at::READ, exchange).await {
                    Ok(result) => result,
                    Err(stopped) => {
                        let elapsed_ms =
                            u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                        tracing::debug!(target: TARGET, op, attempt, elapsed_ms, "provider request");
                        return Err(stopped);
                    }
                }
            } else {
                self.exchange_once(request, &mut sent).await
            };
            if changes && sent.connected && (sent.unverified || may_have_been_applied(&result)) {
                crate::applied::note();
            }
            let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            match &result {
                Ok(answer) => tracing::debug!(
                    target: TARGET,
                    op,
                    attempt,
                    rcode = answer.rcode(),
                    elapsed_ms,
                    "provider request"
                ),
                Err(_) => {
                    tracing::debug!(target: TARGET, op, attempt, elapsed_ms, "provider request")
                }
            }
            // Only a transient failure or SERVFAIL is repeated; any other error, `Stopped`
            // included, is returned as it is.
            let repeat = match &result {
                Err(Error::Transient { .. }) => true,
                Ok(answer) => answer.rcode() == rcode::SERVFAIL,
                Err(_) => false,
            };
            if !repeat || attempt >= max_attempts {
                return result;
            }
            stop::pause(stop::at::REPEAT, backoff(attempt)).await?;
            attempt += 1;
        }
    }

    /// One exchange. `sent` says what the result alone does not (see [`Sent`]).
    async fn exchange_once(&self, request: &Request, sent: &mut Sent) -> Result<Answer, Error> {
        let id = fastrand::u16(..);
        let mut message = request.with_id(id);
        let request_mac = tsig::sign(&mut message, &self.key, unix_now()?)?;
        let buf = self.round_trip(&message, &mut sent.connected).await?;
        let response = wire::parse(&buf)
            .map_err(|_| protocol("the answer is not a well-formed DNS message"))?;
        if response.id != id || !response.is_response() || response.opcode() != request.opcode {
            return Err(protocol("the answer does not match the request"));
        }
        let verdict = tsig::verify(&buf, &response, &request_mac, &self.key, unix_now()?);
        sent.unverified = unverified_refusal(verdict, response.rcode());
        if let Some(error) = verdict_error(verdict, response.rcode()) {
            return Err(error);
        }
        if response.truncated() {
            return Err(protocol(
                "the answer is marked truncated, which TCP does not allow",
            ));
        }
        // The question or zone section must repeat the request's. An UPDATE answer may leave it
        // empty (RFC 2136 section 3.8: the server may place zeros in the count fields).
        let echoed = match response.questions.as_slice() {
            [] => request.opcode == OPCODE_UPDATE,
            [question] => *question == request.question,
            _ => false,
        };
        if !echoed {
            return Err(protocol(
                "the answer does not repeat the question of the request",
            ));
        }
        Ok(Answer { response, buf })
    }

    /// The TSIG key.
    pub(super) fn key(&self) -> &Key {
        &self.key
    }

    /// The bound of one exchange, and of each message read after the first of a multi-message
    /// answer (`ContextOptions::request_timeout`).
    pub(super) fn request_timeout(&self) -> Duration {
        self.request_timeout
    }

    /// Resolves the server's name and connects, within `ContextOptions::connect_timeout`. The
    /// addresses a name resolves to are tried in the order the resolver gave them, each within
    /// its share of the time that is left ([`connect_any`]).
    ///
    /// `connect_timeout` has no upper bound (`ContextOptions::connect_timeout`), and an
    /// application may spell "no timeout" as `Duration::MAX`. A timeout that ends later than
    /// the clock can say is therefore no deadline at all, and never an addition that
    /// overflows.
    pub(super) async fn open(&self) -> Result<TcpStream, Error> {
        let Some(deadline) = Instant::now().checked_add(self.connect_timeout) else {
            return self.connect(None).await;
        };
        match timeout_at(deadline, self.connect(Some(deadline))).await {
            Ok(result) => result,
            Err(_) => Err(timed_out()),
        }
    }

    /// Connects, writes the framed message and reads the framed answer. `connected` becomes
    /// true once the connection stands.
    async fn round_trip(&self, message: &[u8], connected: &mut bool) -> Result<Vec<u8>, Error> {
        // Nothing of the message is sent before the connection stands: the connect is a safe
        // point of a stop for an update too (the review of 2026-12-08, N7), and the bound of
        // an attempt in flight starts when it is made.
        // Pinned here, so that the wait holds the connect once (`tests/future_size.rs`).
        let open = std::pin::pin!(self.open());
        let mut stream = stop::interruptible(stop::at::REQUEST, open).await??;
        *connected = true;
        let exchange = async {
            stream
                .write_all(&framed(message)?)
                .await
                .map_err(io_error)?;
            let len = usize::from(stream.read_u16().await.map_err(io_error)?);
            if len < HEADER_LEN {
                return Err(protocol("the answer is shorter than a DNS header"));
            }
            let mut buf = vec![0u8; len];
            stream.read_exact(&mut buf).await.map_err(io_error)?;
            Ok(buf)
        };
        match timeout(self.request_timeout, exchange).await {
            Ok(result) => result,
            Err(_) => Err(transient("the DNS server did not answer in time")),
        }
    }

    /// Connects before `deadline`, which [`Transport::open`] also enforces around the whole
    /// of this function, name resolution included. `None` is no deadline.
    async fn connect(&self, deadline: Option<Instant>) -> Result<TcpStream, Error> {
        let failed = || transient("could not connect to the DNS server");
        match &self.server {
            Server::Addr(addr) => TcpStream::connect(addr).await.map_err(|_| failed()),
            Server::Host { host, port } => {
                let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), *port))
                    .await
                    .map_err(|_| transient("could not resolve the DNS server's name"))?
                    .collect();
                match connect_any(addrs, deadline, TcpStream::connect).await {
                    Ok(stream) => Ok(stream),
                    Err(NotConnected::Refused) => Err(failed()),
                    Err(NotConnected::TimedOut) => Err(timed_out()),
                }
            }
        }
    }
}

fn timed_out() -> Error {
    transient("connecting to the DNS server timed out")
}

/// Why none of the addresses gave a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NotConnected {
    /// Every attempt failed by itself (refused, unreachable), or there was no address.
    Refused,
    /// At least one attempt was ended by its time share: that address may be reachable, and a
    /// longer `connect_timeout` may connect.
    TimedOut,
}

/// Tries `addrs` in order with `connect` and returns the first connection.
///
/// Every attempt is bounded: an address gets the time left until `deadline` divided by the
/// number of addresses not yet tried, so the last one gets all that remains. An address that
/// silently drops the connection attempt therefore costs its share and not the whole budget,
/// and the addresses behind it are still tried; what an attempt does not use (a refusal comes
/// back at once) is left to the later ones. The price is that the first of `n` addresses has
/// `1/n` of the budget where it had all of it when attempts were unbounded: a server whose
/// name has several addresses and that takes longer than its share to accept needs a longer
/// `connect_timeout`. No attempt runs past `deadline`.
///
/// Without a deadline (`None`: the timeout ends later than the clock can say) the time left is
/// the longest a [`Duration`] holds, and so is in practice every share of it: the attempts are
/// then bounded by the operating system alone, which is what such a timeout asks for.
///
/// `connect` is a parameter so that the schedule can be tested without a network.
async fn connect_any<A, S, F, Fut>(
    addrs: Vec<A>,
    deadline: Option<Instant>,
    mut connect: F,
) -> Result<S, NotConnected>
where
    F: FnMut(A) -> Fut,
    Fut: Future<Output = std::io::Result<S>>,
{
    let mut failure = NotConnected::Refused;
    let mut left = u32::try_from(addrs.len()).unwrap_or(u32::MAX);
    for addr in addrs {
        let remaining = deadline.map_or(Duration::MAX, |deadline| {
            deadline.saturating_duration_since(Instant::now())
        });
        // `left` is at least 1 here: it counts this address.
        let share = remaining.checked_div(left).unwrap_or(remaining);
        left = left.saturating_sub(1);
        match timeout(share, connect(addr)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(_)) => {}
            Err(_) => failure = NotConnected::TimedOut,
        }
    }
    Err(failure)
}

/// What one exchange did, beside its result.
#[derive(Default)]
struct Sent {
    /// The connection stood: before that nothing of the request can have reached the server.
    connected: bool,
    /// The answer reports BADKEY or BADSIG with an empty MAC ([`Verdict::UnverifiedError`]), or
    /// is an unsigned NOTAUTH or REFUSED ([`verdict_error`]). It is honored as `Error::Auth`,
    /// but it is no proof that the server refused the request: whoever can
    /// write into the connection can send it in front of the server's answer.
    unverified: bool,
}

/// True when the server may have carried out the update of an exchange that got as far as a
/// connection: the answer accepts it (NOERROR), or nothing says that it was refused (SERVFAIL,
/// no answer, an answer that cannot be read or verified). A verified answer with any other
/// RCODE is the server's refusal, as the client's own mapping of the RCODEs of RFC 2136 section
/// 2.2 has it, and so is a TSIG error in an answer whose MAC verifies (`Error::Auth`). The
/// caller sets apart the one `Error::Auth` that is not verified ([`Sent::unverified`]).
fn may_have_been_applied(result: &Result<Answer, Error>) -> bool {
    match result {
        Ok(answer) => matches!(answer.rcode(), rcode::NOERROR | rcode::SERVFAIL),
        Err(Error::Auth { .. }) => false,
        Err(_) => true,
    }
}

/// `message` with its two-octet length prefix (RFC 1035 section 4.2.2).
pub(super) fn framed(message: &[u8]) -> Result<Vec<u8>, Error> {
    let len = u16::try_from(message.len()).map_err(|_| Error::InvalidInput {
        code: None,
        detail: Detail::constant("the signed DNS message would exceed 65535 octets"),
        maybe_applied: false,
    })?;
    let mut framed = Vec::with_capacity(message.len() + 2);
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(message);
    Ok(framed)
}

/// True when an answer with `verdict` and RCODE `code` is honored as the server's refusal
/// although nothing shows that the server sent it: BADKEY or BADSIG with an empty MAC, or an
/// unsigned NOTAUTH or REFUSED ([`verdict_error`]).
fn unverified_refusal(verdict: Verdict, code: u8) -> bool {
    match verdict {
        Verdict::UnverifiedError(_) => true,
        Verdict::Unsigned => matches!(code, rcode::NOTAUTH | rcode::REFUSED),
        Verdict::Ok | Verdict::ServerError(_) | Verdict::Invalid(_) => false,
    }
}

/// The error of an unsigned NOTAUTH answer to a signed request.
pub(super) const UNSIGNED_NOTAUTH: &str = "the server refused the request without signing its answer \
     (NOTAUTH, no TSIG record): it does not know the key name with this algorithm, the secret \
     differs, the clocks of this host and the server differ by more than 300 s, the key may not \
     use the zone, or the server does not serve the zone";

/// The error of an unsigned REFUSED answer to a signed request.
pub(super) const UNSIGNED_REFUSED: &str = "the server refused the request without signing its \
     answer (REFUSED, no TSIG record): it does not accept the key (its name, algorithm or secret, \
     or the clocks of this host and the server differ by more than 300 s), the key may not make \
     the request, or the server does not serve the zone";

/// The error for a TSIG verdict on an answer whose RCODE is `code`; `None` for `Verdict::Ok`.
///
/// An unsigned answer is refused (`Error::Protocol`, RFC 8945 section 5.4), except NOTAUTH and
/// REFUSED. RFC 8945 sections 5.2.1 and 5.2.2 have a server answer an unknown key or a wrong
/// MAC with a TSIG record that names the error, but servers answer a request they do not
/// accept without one (observed on 2026-12-08, `tests/rfc2136_servers.rs`):
///
/// - Knot DNS 3.4.6: NOTAUTH for an unknown key name, a key of another algorithm, a key its ACL
///   does not list for the zone, a transfer that key may not make and an update of a zone it
///   does not serve; REFUSED for a query of a zone it does not serve, whatever the key.
/// - PowerDNS 4.9.20: NOTAUTH for a query or a transfer whose TSIG fails (an unknown key name,
///   another algorithm, a wrong secret, BADTIME) and for a transfer its metadata does not allow;
///   REFUSED for an update whose TSIG fails.
///
/// Neither RCODE tells a key the server does not accept from a request it does not serve, so
/// both are `Error::Auth`, with a text that names every cause. They are honored as the unsigned
/// BADKEY and BADSIG answers are: they cannot be verified, so someone who can write into the
/// connection can make a request look refused, and an update answered so says that it may have
/// been applied (`Sent::unverified`). Neither can turn into a success or into "not present", and
/// a refused read does not take the blind path, which only a signed REFUSED starts.
pub(super) fn verdict_error(verdict: Verdict, code: u8) -> Option<Error> {
    match verdict {
        Verdict::Ok => None,
        Verdict::Unsigned if code == rcode::NOTAUTH => Some(Error::Auth {
            detail: Detail::constant(UNSIGNED_NOTAUTH),
            maybe_applied: false,
        }),
        Verdict::Unsigned if code == rcode::REFUSED => Some(Error::Auth {
            detail: Detail::constant(UNSIGNED_REFUSED),
            maybe_applied: false,
        }),
        Verdict::Unsigned => Some(protocol(
            "the answer to a signed request is not signed (RFC 8945 section 5.4)",
        )),
        Verdict::Invalid(why) => Some(protocol(why)),
        // RFC 8945 section 5.2: every TSIG error is answered with RCODE NOTAUTH.
        Verdict::ServerError(error) | Verdict::UnverifiedError(error) if code == rcode::NOTAUTH => {
            Some(Error::Auth {
                detail: Detail::constant(tsig::error_text(error)),
                maybe_applied: false,
            })
        }
        Verdict::ServerError(_) | Verdict::UnverifiedError(_) => Some(protocol(
            "the answer reports a TSIG error with an RCODE other than NOTAUTH",
        )),
    }
}

pub(super) fn io_error(e: std::io::Error) -> Error {
    if e.kind() == IoErrorKind::UnexpectedEof {
        transient("the DNS server closed the connection before the answer was complete")
    } else {
        transient("the connection to the DNS server failed")
    }
}

/// The Unix time in seconds (RFC 8945 section 4.2: "seconds since 00:00 on 1970-01-01 UTC,
/// ignoring leap seconds").
pub(super) fn unix_now() -> Result<u64, Error> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| protocol("the system clock is set before 1970"))
}

pub(super) fn backoff(attempt: u32) -> Duration {
    let base = BACKOFF_STEP_MS.saturating_mul(u64::from(attempt));
    Duration::from_millis(base.saturating_add(fastrand::u64(0..=base / 4)))
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::sync::Mutex;

    use super::*;

    /// What a scripted address does when it is connected to.
    #[derive(Clone, Copy)]
    enum Peer {
        /// Never answers: the connection attempt stays pending.
        Silent,
        /// Refuses at once.
        Refuses,
        /// Accepts after this long.
        Accepts(Duration),
    }

    /// Runs `connect_any` over `peers` with `budget` and returns its result (the index of the
    /// peer connected to), the time it took, and when each attempt started.
    async fn run(
        peers: &[Peer],
        budget: Duration,
    ) -> (Result<usize, NotConnected>, Duration, Vec<Duration>) {
        let started = Instant::now();
        let attempts = Mutex::new(Vec::new());
        let result = connect_any(
            (0..peers.len()).collect(),
            started.checked_add(budget),
            |index: usize| {
                attempts.lock().unwrap().push(started.elapsed());
                let peer = peers[index];
                async move {
                    match peer {
                        Peer::Silent => std::future::pending().await,
                        Peer::Refuses => Err(io::Error::from(io::ErrorKind::ConnectionRefused)),
                        Peer::Accepts(after) => {
                            tokio::time::sleep(after).await;
                            Ok(index)
                        }
                    }
                }
            },
        )
        .await;
        (result, started.elapsed(), attempts.into_inner().unwrap())
    }

    const fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    /// An address that never answers costs its share of the budget, not all of it: the next
    /// address is tried and connects.
    #[tokio::test(start_paused = true)]
    async fn a_silent_address_costs_its_share_only() {
        let peers = [Peer::Silent, Peer::Accepts(secs(1)), Peer::Silent];
        let (result, took, attempts) = run(&peers, secs(9)).await;
        assert_eq!(result, Ok(1));
        // A third of nine seconds for the first, then one second to connect to the second.
        assert_eq!(took, secs(4));
        assert_eq!(attempts, [secs(0), secs(3)]);
    }

    /// The share is the time left divided by the addresses left: what a refusal does not use
    /// goes to the later addresses, and the last one gets all that remains.
    #[tokio::test(start_paused = true)]
    async fn unused_time_is_left_to_the_later_addresses() {
        let peers = [Peer::Refuses, Peer::Silent, Peer::Refuses, Peer::Silent];
        let (result, took, attempts) = run(&peers, secs(12)).await;
        assert_eq!(result, Err(NotConnected::TimedOut));
        // 0 s: refused. 12 s left for three: 4 s. At 4 s refused. 8 s left for one.
        assert_eq!(attempts, [secs(0), secs(0), secs(4), secs(4)]);
        assert_eq!(took, secs(12));

        let peers = [Peer::Refuses, Peer::Accepts(secs(9))];
        let (result, took, _) = run(&peers, secs(10)).await;
        assert_eq!(result, Ok(1));
        assert_eq!(took, secs(9));
    }

    /// The price of the share: with several addresses the first one no longer has the whole
    /// budget. One that needs longer than its share is given up, and the result says that
    /// time ran out, not that the server refused.
    #[tokio::test(start_paused = true)]
    async fn an_address_slower_than_its_share_is_given_up() {
        let peers = [Peer::Accepts(secs(6)), Peer::Refuses];
        let (result, took, attempts) = run(&peers, secs(10)).await;
        assert_eq!(result, Err(NotConnected::TimedOut));
        assert_eq!(attempts, [secs(0), secs(5)]);
        assert_eq!(took, secs(5));
        // Alone, the same address has the whole budget.
        let (result, took, _) = run(&[Peer::Accepts(secs(6))], secs(10)).await;
        assert_eq!(result, Ok(0));
        assert_eq!(took, secs(6));
    }

    /// Refusals alone are reported as such and take no time; so is an empty address list.
    #[tokio::test(start_paused = true)]
    async fn refusals_are_not_a_timeout() {
        let (result, took, attempts) = run(&[Peer::Refuses, Peer::Refuses], secs(10)).await;
        assert_eq!(result, Err(NotConnected::Refused));
        assert_eq!(took, secs(0));
        assert_eq!(attempts.len(), 2);
        let (result, took, attempts) = run(&[], secs(10)).await;
        assert_eq!(result, Err(NotConnected::Refused));
        assert_eq!(took, secs(0));
        assert!(attempts.is_empty());
    }

    /// A timeout that ends later than the clock can say is no deadline: nothing overflows, a
    /// refusal is still a refusal, an address that accepts is connected to however long it
    /// takes, and the addresses are tried in order.
    #[tokio::test(start_paused = true)]
    async fn a_timeout_beyond_the_clock_is_no_deadline() {
        let year = secs(365 * 24 * 3600);
        assert_eq!(Instant::now().checked_add(Duration::MAX), None);
        let (result, took, attempts) = run(&[Peer::Refuses, Peer::Refuses], Duration::MAX).await;
        assert_eq!(result, Err(NotConnected::Refused));
        assert_eq!(took, secs(0));
        assert_eq!(attempts.len(), 2);
        let peers = [Peer::Refuses, Peer::Accepts(year)];
        let (result, took, attempts) = run(&peers, Duration::MAX).await;
        assert_eq!(result, Ok(1));
        assert_eq!(took, year);
        assert_eq!(attempts, [secs(0), secs(0)]);
    }

    /// `Transport::open` with `connect_timeout = Duration::MAX`, the usual spelling of "no
    /// timeout": a server that refuses the connection is an error value, for an address and
    /// for a host name alike. Port zero cannot host a TCP listener: a bind requesting zero
    /// allocates an ephemeral port. This holds for every address returned for localhost.
    #[tokio::test]
    async fn the_longest_connect_timeout_is_an_error_value_at_a_closed_port() {
        let addr = SocketAddr::from(([127, 0, 0, 1], 0));
        let servers = [
            Server::Addr(addr),
            Server::Host {
                host: "localhost".to_owned(),
                port: addr.port(),
            },
        ];
        for server in servers {
            let transport = Transport {
                server,
                key: Key::new(
                    "key.example.org".parse().unwrap(),
                    tsig::Algorithm::HmacSha256,
                    vec![0u8; 32].into(),
                ),
                connect_timeout: Duration::MAX,
                request_timeout: Duration::MAX,
            };
            let err = transport.open().await.unwrap_err();
            assert!(matches!(err, Error::Transient { .. }), "{err:?}");
            assert_eq!(
                err.to_string(),
                transient("could not connect to the DNS server").to_string()
            );
        }
    }

    /// No attempt runs past the deadline: with no time left every address is still tried
    /// once, which only an attempt that completes at once can win.
    #[tokio::test(start_paused = true)]
    async fn nothing_runs_past_the_deadline() {
        let peers = [Peer::Silent, Peer::Accepts(secs(1)), Peer::Silent];
        let (result, took, attempts) = run(&peers, secs(0)).await;
        assert_eq!(result, Err(NotConnected::TimedOut));
        assert_eq!(took, secs(0));
        assert_eq!(attempts.len(), 3);
        let (result, took, _) = run(&[Peer::Silent, Peer::Accepts(secs(0))], secs(0)).await;
        assert_eq!(result, Ok(1));
        assert_eq!(took, secs(0));
        // Many addresses and a small budget: the sum of the shares is the budget.
        let peers = [Peer::Silent; 7];
        let (result, took, attempts) = run(&peers, Duration::from_millis(10)).await;
        assert_eq!(result, Err(NotConnected::TimedOut));
        assert_eq!(took, Duration::from_millis(10));
        assert_eq!(attempts.len(), 7);
    }
}
