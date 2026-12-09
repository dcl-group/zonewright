//! The error type of provider operations (design section 2.9).

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use crate::id::ProviderId;
use crate::name::DomainName;
use crate::record::{RecordType, SoaField};
use crate::redact::Detail;
use crate::staged::Rejection;

/// An error of a provider operation, of building a client, or of building a [`Context`].
///
/// `Error` is `Clone + Send + Sync + 'static` and has no `source()`: the errors of the HTTP
/// stack are not exposed, because their text can contain a URL with a query string. Every text it
/// carries is a [`Detail`]: at most 512 bytes, no control characters, and inside the crate built
/// either from a constant or by a scrubber that removed the client's secrets. The one exception
/// is a [`ProviderCode`], which is narrower still.
///
/// [`ErrorKind`] is what an application switches on and maps to its own codes.
///
/// [`Context`]: crate::Context
#[derive(Clone, Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// Settings or credentials are malformed, the context could not be built, or it cannot do
    /// what is asked of it (no CA certificates to verify an HTTPS endpoint with).
    #[error("invalid provider configuration: {detail}")]
    #[non_exhaustive]
    Config {
        /// What is wrong. Never quotes a configured value.
        detail: Detail,
        /// Whether the call may have changed the provider's state: what
        /// [`Error::maybe_applied`] returns, which also states the rule. Every variant a call
        /// can return has this field.
        maybe_applied: bool,
    },

    /// The provider's cargo feature is not enabled in this build. Returned when a client is
    /// built, never by a call of one, so it is the one kind without `maybe_applied`.
    #[error("provider {provider} is not compiled into this build")]
    #[non_exhaustive]
    NotCompiled {
        /// The provider.
        provider: ProviderId,
    },

    /// The provider's client does not offer this operation (its capability flag is false), or
    /// does not offer a part of it that the request asks for (`part`).
    #[error("provider {provider} does not support {}", unsupported_what(*operation, *part))]
    #[non_exhaustive]
    Unsupported {
        /// The provider.
        provider: ProviderId,
        /// The operation.
        operation: Operation,
        /// The part of an otherwise offered operation that the provider does not support;
        /// `None` when the operation itself is not offered. What
        /// [`Error::unsupported_part`] returns.
        part: Option<OperationPart>,
        /// Whether the call may have changed the provider's state: what
        /// [`Error::maybe_applied`] returns, which also states the rule.
        maybe_applied: bool,
    },

    /// The record type is outside the provider's `record_types`, or a write was asked for a
    /// read-only type.
    #[error("provider {provider} does not support record type {rtype}")]
    #[non_exhaustive]
    UnsupportedRecordType {
        /// The provider.
        provider: ProviderId,
        /// The record type.
        rtype: RecordType,
        /// Whether the call may have changed the provider's state: what
        /// [`Error::maybe_applied`] returns, which also states the rule.
        maybe_applied: bool,
    },

    /// The request cannot be sent as given: a value the provider's encoding cannot carry, a TTL
    /// outside the provider's range, a wildcard zone, an rrset over the provider's size limit.
    #[error("invalid request: {detail}")]
    #[non_exhaustive]
    InvalidInput {
        /// What is wrong.
        detail: Detail,
        /// The provider's own code for the refusal, when it gave one.
        code: Option<ProviderCode>,
        /// Whether the call may have changed the provider's state: what
        /// [`Error::maybe_applied`] returns, which also states the rule.
        maybe_applied: bool,
    },

    /// The owner name is not the zone or below it.
    #[error("name {name} is outside zone {zone}")]
    #[non_exhaustive]
    NameOutsideZone {
        /// The owner name.
        name: DomainName,
        /// The zone.
        zone: DomainName,
        /// Whether the call may have changed the provider's state: what
        /// [`Error::maybe_applied`] returns, which also states the rule.
        maybe_applied: bool,
    },

    /// The zone does not exist at the provider or is not visible to these credentials.
    #[error("zone {zone} not found at the provider")]
    #[non_exhaustive]
    ZoneNotFound {
        /// The zone.
        zone: DomainName,
        /// Whether the call may have changed the provider's state: what
        /// [`Error::maybe_applied`] returns, which also states the rule.
        maybe_applied: bool,
    },

    /// The proxy of the context ([`ContextOptions::proxy`]) refused the proxy credentials, or
    /// demanded credentials that were not configured: an HTTP proxy answered `407`, or a SOCKS5
    /// proxy refused the username and password (RFC 1929) or the authentication method offered.
    /// The credentials belong to the configuration of the context, not to the provider, so this
    /// is never [`Error::Auth`]. Not retryable; the text is fixed and names neither the proxy nor
    /// a credential.
    ///
    /// [`ContextOptions::proxy`]: crate::ContextOptions::proxy
    #[error("the proxy refused the proxy credentials; check proxy.username and proxy.password")]
    #[non_exhaustive]
    ProxyAuth {
        /// Whether the call may have changed the provider's state: what
        /// [`Error::maybe_applied`] returns, which also states the rule.
        maybe_applied: bool,
    },

    /// The provider did not accept the credentials.
    #[error("provider authentication failed: {detail}")]
    #[non_exhaustive]
    Auth {
        /// The provider's reason, scrubbed.
        detail: Detail,
        /// Whether the call may have changed the provider's state: what
        /// [`Error::maybe_applied`] returns, which also states the rule.
        maybe_applied: bool,
    },

    /// The credentials are valid but lack a permission.
    #[error("provider denied access: {detail}")]
    #[non_exhaustive]
    Forbidden {
        /// The provider's reason, scrubbed.
        detail: Detail,
        /// Whether the call may have changed the provider's state: what
        /// [`Error::maybe_applied`] returns, which also states the rule.
        maybe_applied: bool,
    },

    /// The provider's rate limit was reached. `retry_after` is how long to wait, counted from
    /// the moment the error was returned.
    #[error("provider rate limit reached")]
    #[non_exhaustive]
    RateLimited {
        /// How long to wait, when the provider said.
        retry_after: Option<Duration>,
        /// The provider's code for the refusal, when it gave one: what
        /// [`Error::provider_code`] returns. Some providers have several limits and name the
        /// one that was reached (reg.ru: by IP address or by account).
        code: Option<ProviderCode>,
        /// Whether the call may have changed the provider's state: what
        /// [`Error::maybe_applied`] returns, which also states the rule.
        maybe_applied: bool,
    },

    /// The caller's `Expect` does not hold for the rrset as it is at the provider. Repeating the
    /// same call gives the same answer until someone changes the rrset or the expectation.
    #[error("precondition failed: {detail}")]
    #[non_exhaustive]
    PreconditionFailed {
        /// What did not hold.
        detail: Detail,
        /// Whether the call may have changed the provider's state: what
        /// [`Error::maybe_applied`] returns, which also states the rule.
        maybe_applied: bool,
    },

    /// The provider detected that the rrset changed between this operation's read and its
    /// write, and refused the write. Repeating the call reads the new state.
    #[error("concurrent change: {detail}")]
    #[non_exhaustive]
    Conflict {
        /// What changed.
        detail: Detail,
        /// Whether the call may have changed the provider's state: what
        /// [`Error::maybe_applied`] returns, which also states the rule.
        maybe_applied: bool,
    },

    /// Network failure, timeout, a 5xx answer, or a provider-side operation still running.
    /// The outcome of a write may be unknown; `maybe_applied` says whether it is.
    #[error("transient provider error: {detail}")]
    #[non_exhaustive]
    Transient {
        /// What failed.
        detail: Detail,
        /// Whether the call may have changed the provider's state: what
        /// [`Error::maybe_applied`] returns, which also states the rule.
        maybe_applied: bool,
    },

    /// The provider understood the request and refused it. `status` is the HTTP status when the
    /// refusal was an HTTP-level one.
    #[error("provider rejected the request: {detail}")]
    #[non_exhaustive]
    Rejected {
        /// The HTTP status, when there was one.
        status: Option<u16>,
        /// The provider's reason, scrubbed.
        detail: Detail,
        /// The provider's own code for the refusal, when it gave one.
        code: Option<ProviderCode>,
        /// Whether the call may have changed the provider's state: what
        /// [`Error::maybe_applied`] returns, which also states the rule.
        maybe_applied: bool,
        /// Why the client refused, where the crate can tell more than the kind says: what
        /// [`Error::rejection`] returns. `None` for an ordinary refusal.
        reason: Option<Rejection>,
    },

    /// The provider answered with something the client cannot interpret. When that was the
    /// answer to a write, or to a request after one, the outcome of the write is unknown;
    /// `maybe_applied` says whether it is.
    #[error("unexpected provider response: {detail}")]
    #[non_exhaustive]
    Protocol {
        /// What was unexpected.
        detail: Detail,
        /// Whether the call may have changed the provider's state: what
        /// [`Error::maybe_applied`] returns, which also states the rule.
        maybe_applied: bool,
    },

    /// The call was ended by its [`StopSignal`](crate::StopSignal) at a safe point (design
    /// section 3.9): it did not complete what was asked. Repeating the call later converges, as
    /// after any other error (design section 3.2). What the application may assume is stated at
    /// [`Stoppable`](crate::Stoppable).
    #[error("call stopped ({cause}): {detail}")]
    #[non_exhaustive]
    Stopped {
        /// What ended the call.
        cause: StopCause,
        /// The zone holds changes that the provider has not published and that were neither
        /// committed nor discarded: at nic.ru staged edits of this call, at OVHcloud stored
        /// record changes of this client that still owe a zone refresh (this call's or an
        /// earlier operation's of the client in the zone). True only when settling them was cut
        /// by the grace period of the stop
        /// ([`StopSignal::with_grace`](crate::StopSignal::with_grace)) or failed; always false
        /// at every other provider. What follows is stated at [`Stoppable`](crate::Stoppable).
        unsettled: bool,
        /// Where the call stopped: a constant text, or the scrubbed text of the failure that
        /// ended the settling when `unsettled` is true or the call had already failed.
        detail: Detail,
        /// Whether the call may have changed the provider's state: what
        /// [`Error::maybe_applied`] returns, which also states the rule.
        maybe_applied: bool,
    },
}

/// What ended a call that returned [`Error::Stopped`].
///
/// # Unknown variants
///
/// A later version may add a cause; an application reads an unknown one as
/// [`StopCause::Signal`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum StopCause {
    /// [`StopSignal::stop`](crate::StopSignal::stop) was called before the deadline passed.
    Signal,
    /// The deadline of the signal passed before it was stopped.
    Deadline,
}

impl StopCause {
    /// Stable snake_case identifier: `"signal"` or `"deadline"`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            StopCause::Signal => "signal",
            StopCause::Deadline => "deadline",
        }
    }
}

impl fmt::Display for StopCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Error {
    /// The kind of this error.
    #[must_use]
    pub fn kind(&self) -> ErrorKind {
        match self {
            Error::Config { .. } => ErrorKind::Config,
            Error::NotCompiled { .. } => ErrorKind::NotCompiled,
            Error::Unsupported { .. } => ErrorKind::Unsupported,
            Error::UnsupportedRecordType { .. } => ErrorKind::UnsupportedRecordType,
            Error::InvalidInput { .. } => ErrorKind::InvalidInput,
            Error::NameOutsideZone { .. } => ErrorKind::NameOutsideZone,
            Error::ZoneNotFound { .. } => ErrorKind::ZoneNotFound,
            Error::ProxyAuth { .. } => ErrorKind::ProxyAuth,
            Error::Auth { .. } => ErrorKind::Auth,
            Error::Forbidden { .. } => ErrorKind::Forbidden,
            Error::RateLimited { .. } => ErrorKind::RateLimited,
            Error::PreconditionFailed { .. } => ErrorKind::PreconditionFailed,
            Error::Conflict { .. } => ErrorKind::Conflict,
            Error::Transient { .. } => ErrorKind::Transient,
            Error::Rejected { .. } => ErrorKind::Rejected,
            Error::Protocol { .. } => ErrorKind::Protocol,
            Error::Stopped { .. } => ErrorKind::Stopped,
        }
    }

    /// True for `RateLimited`, `Conflict`, `Transient` and `Stopped`: repeating the same
    /// operation later can succeed without anyone changing anything.
    #[must_use]
    pub fn is_retryable(&self) -> bool {
        matches!(
            self.kind(),
            ErrorKind::RateLimited
                | ErrorKind::Conflict
                | ErrorKind::Transient
                | ErrorKind::Stopped
        )
    }

    /// The cause of an [`Error::Stopped`]; `None` for every other error.
    #[must_use]
    pub fn stop_cause(&self) -> Option<StopCause> {
        match self {
            Error::Stopped { cause, .. } => Some(*cause),
            _ => None,
        }
    }

    /// The part of an operation an [`Error::Unsupported`] is about ([`OperationPart`]); `None` for
    /// an operation that is not offered at all and for every other error.
    #[must_use]
    pub fn unsupported_part(&self) -> Option<OperationPart> {
        match self {
            Error::Unsupported { part, .. } => *part,
            _ => None,
        }
    }

    /// The wait the provider asked for, for `RateLimited`; `None` otherwise.
    #[must_use]
    pub fn retry_after(&self) -> Option<Duration> {
        match self {
            Error::RateLimited { retry_after, .. } => *retry_after,
            _ => None,
        }
    }

    /// Whether the call that returned this error may have changed the provider's state. The
    /// answer belongs to the call, not to the kind of the error: every kind a call can end with
    /// carries it, a refusal included.
    ///
    /// - `false`: the call certainly changed nothing. No request of it that changes the
    ///   provider's state can have been carried out. The error was decided before any such
    ///   request (the checks made before anything is sent, the read the operation starts with,
    ///   an `Expect` that does not hold), or the request was certainly not sent (no connection
    ///   could be established, a connect timeout included), or the provider answered it with a
    ///   refusal, and no request before it in the same call may have been applied. A failure of
    ///   an operation that only reads (`check`, `list_zones`, `list_rrsets`, `get_rrset`) is of
    ///   this kind, with two exceptions. nic.ru's reads first commit or roll back what an
    ///   unfinished write of this process left staged, and OVHcloud's `get_rrset` and
    ///   `list_rrsets` first send the zone refresh that an earlier write of this client still
    ///   owes. That request is judged like any other: a read whose refresh the provider refused
    ///   answers `false`, and one whose refresh may have been carried out answers `true`.
    /// - `true`: unknown. A request that changes the provider's state may have been carried
    ///   out, by this failure or before it in the same call: a timeout or a broken connection
    ///   after the connection was established, a 5xx answer, a redirect in answer to a write,
    ///   an answer to a write that cannot be read or contradicts it, a provider-side operation
    ///   that was still running at the last look, could not be looked at or was reported as
    ///   failed after the provider had accepted the write, and any error whatever after an
    ///   earlier request of the same call was applied or may have been, also when the request
    ///   that failed only reads, was never sent or was refused. The state is the old one, the
    ///   new one or, for a write of several requests, a mixture.
    ///
    /// So a refusal (`Rejected`, `Auth`, `Forbidden`, `RateLimited`, `Conflict`,
    /// `ZoneNotFound`, an `InvalidInput` the provider decided) answers `false` when it is the
    /// answer to the first request of the call that changes state, and `true` in the two cases
    /// in which something went before it: a call that takes several such requests (a
    /// record-level write where [`Capabilities::atomic_rrset_write`] is false, the removal of
    /// a value that several records hold, a write that a second request publishes) and is
    /// refused part-way, and a request the client repeats (a delete by identifier) whose first
    /// attempt got no answer and whose repeat is refused. The same holds for an error that
    /// stops a call on this side after such a request: a certificate that is refused, the
    /// proxy's refusal of its credentials.
    ///
    /// A refusal is recognized by the status of the answer (the 4xx class), or by the RCODE of a
    /// DNS update. Beget, reg.ru and nic.ru answer a refused write with status 200 and state the
    /// error in the body; a refusal of a write at these three therefore answers `true`, unknown,
    /// like every other error their body states. One answer of nic.ru is an exception: a commit
    /// refused for what was staged is answered with a 4xx status (observed on 2026-12-06: `409`),
    /// and when the client then discarded its own staged changes, the refusal answers `false`. So
    /// does any error of a nic.ru record-level write after a rollback that discarded every edit of
    /// the call, a stop ([`Error::Stopped`]) included, when a record listing after the rollback
    /// shows the published zone as the call read it before its first edit; otherwise, as when
    /// another writer committed in between, it answers `true`. At nic.ru `true` can also stand for
    /// a call that rolled back or committed what an earlier operation of this process left staged:
    /// that changes the provider's staged state. An RFC 2136 update answered with the TSIG
    /// error BADKEY or BADSIG and an empty MAC answers `true` as well: RFC 8945 requires that
    /// answer to be unsigned, so nothing verifies that the server sent it, and an applied update
    /// can be made to look refused by whoever can write into the connection. A TSIG error in an
    /// answer whose MAC verifies is a refusal.
    ///
    /// Whatever the answer, repeating the call is safe: it reads the state first and converges
    /// on the same result. The flag is for an application that has to know whether a failed
    /// call can have left something behind: a TXT value to remove, a change to look for.
    ///
    /// The flag is all the crate says about a write whose outcome is open. It does not say,
    /// and nothing else in the crate says, whether such a write is still in flight at the
    /// provider, or whether a call that was dropped is: the crate keeps no state of a call
    /// after it ended, in this process or for another one. The application reads the rrset or
    /// repeats the call to find out (see "Dropped calls and writes in flight" at
    /// [`Provider`](crate::Provider)).
    ///
    /// [`Error::NotCompiled`] is returned when a client is built, never by a call, and answers
    /// `false`. So does every error of building a client or a [`Context`](crate::Context).
    ///
    /// An error built outside the crate with [`Error::transient`] or [`Error::protocol`] has
    /// the flag set, which claims nothing; one built with another constructor has it unset,
    /// as an error that was decided before a request or is the refusal of one.
    /// [`Error::with_maybe_applied`] changes it.
    ///
    /// [`Capabilities::atomic_rrset_write`]: crate::Capabilities::atomic_rrset_write
    #[must_use]
    pub fn maybe_applied(&self) -> bool {
        match self {
            Error::NotCompiled { .. } => false,
            Error::Config { maybe_applied, .. }
            | Error::Unsupported { maybe_applied, .. }
            | Error::UnsupportedRecordType { maybe_applied, .. }
            | Error::InvalidInput { maybe_applied, .. }
            | Error::NameOutsideZone { maybe_applied, .. }
            | Error::ZoneNotFound { maybe_applied, .. }
            | Error::ProxyAuth { maybe_applied }
            | Error::Auth { maybe_applied, .. }
            | Error::Forbidden { maybe_applied, .. }
            | Error::RateLimited { maybe_applied, .. }
            | Error::PreconditionFailed { maybe_applied, .. }
            | Error::Conflict { maybe_applied, .. }
            | Error::Transient { maybe_applied, .. }
            | Error::Rejected { maybe_applied, .. }
            | Error::Protocol { maybe_applied, .. }
            | Error::Stopped { maybe_applied, .. } => *maybe_applied,
        }
    }

    /// This error with [`Error::maybe_applied`] as given; [`Error::NotCompiled`], which no call
    /// returns, is returned unchanged. For an implementation of
    /// [`Provider`](crate::Provider) outside the crate, which knows what its call sent; the
    /// clients of the crate set the flag themselves.
    #[must_use]
    pub fn with_maybe_applied(mut self, maybe_applied: bool) -> Error {
        match &mut self {
            Error::NotCompiled { .. } => {}
            Error::Config {
                maybe_applied: flag,
                ..
            }
            | Error::Unsupported {
                maybe_applied: flag,
                ..
            }
            | Error::UnsupportedRecordType {
                maybe_applied: flag,
                ..
            }
            | Error::InvalidInput {
                maybe_applied: flag,
                ..
            }
            | Error::NameOutsideZone {
                maybe_applied: flag,
                ..
            }
            | Error::ZoneNotFound {
                maybe_applied: flag,
                ..
            }
            | Error::ProxyAuth {
                maybe_applied: flag,
            }
            | Error::Auth {
                maybe_applied: flag,
                ..
            }
            | Error::Forbidden {
                maybe_applied: flag,
                ..
            }
            | Error::RateLimited {
                maybe_applied: flag,
                ..
            }
            | Error::PreconditionFailed {
                maybe_applied: flag,
                ..
            }
            | Error::Conflict {
                maybe_applied: flag,
                ..
            }
            | Error::Transient {
                maybe_applied: flag,
                ..
            }
            | Error::Rejected {
                maybe_applied: flag,
                ..
            }
            | Error::Protocol {
                maybe_applied: flag,
                ..
            }
            | Error::Stopped {
                maybe_applied: flag,
                ..
            } => *flag = maybe_applied,
        }
        self
    }

    /// Why an `Error::Rejected` was refused, where the crate can tell more than
    /// [`ErrorKind::Rejected`] says: staged changes of a zone that this context holds no mark
    /// for ([`Rejection::ForeignStagedChanges`]), staged changes of this context whose outcome
    /// is unknown ([`Rejection::OwnStagedChangesUnknown`]), or a conditional commit whose
    /// expectation did not hold ([`Rejection::StagedChangesNotAsExpected`]). `None` for an
    /// ordinary refusal and for every other error.
    #[must_use]
    pub fn rejection(&self) -> Option<Rejection> {
        match self {
            Error::Rejected { reason, .. } => *reason,
            _ => None,
        }
    }

    /// The provider's own code for the refusal, for `Rejected`, `InvalidInput` and
    /// `RateLimited` when the provider gave one; `None` otherwise. See [`ProviderCode`].
    #[must_use]
    pub fn provider_code(&self) -> Option<&ProviderCode> {
        match self {
            Error::Rejected { code, .. }
            | Error::InvalidInput { code, .. }
            | Error::RateLimited { code, .. } => code.as_ref(),
            _ => None,
        }
    }

    /// The text this error carries besides its fixed wording: what is wrong, or the provider's
    /// reason. `Some` for the kinds that have a `detail` field (`Config`, `InvalidInput`,
    /// `Auth`, `Forbidden`, `PreconditionFailed`, `Conflict`, `Transient`, `Rejected` and
    /// `Protocol`), `None` for the others, whose `Display` text is made of the error's other
    /// fields alone. `Stopped` has one too: where the call stopped, or the failure that ended
    /// its settling.
    ///
    /// For an application that stores or shows the reason without the prefix `Display` puts in
    /// front of it, and without matching every variant: a variant with a detail that a later
    /// version adds is covered by this method.
    ///
    /// What the text is: a [`Detail`], at most 512 bytes without control characters. In an
    /// error of a client of this crate it is a text fixed in the crate, or the provider's
    /// answer after the client's scrubber removed every secret the client holds, in the
    /// spellings the scrubber knows. What it is not: a stable identifier (the wording can
    /// change with any version, and a provider's text is the provider's;
    /// [`Error::kind`] and [`Error::provider_code`] are what an application switches on), a
    /// text free of everything an application may consider private (it can name a zone, a
    /// record or an account as the provider's message did), or a scrubbed text when the error
    /// was built outside the crate, where the caller of the constructor answers for its
    /// content.
    #[must_use]
    pub fn detail(&self) -> Option<&Detail> {
        // No wildcard arm: a new variant does not compile until it is placed here.
        match self {
            Error::Config { detail, .. }
            | Error::InvalidInput { detail, .. }
            | Error::Auth { detail, .. }
            | Error::Forbidden { detail, .. }
            | Error::PreconditionFailed { detail, .. }
            | Error::Conflict { detail, .. }
            | Error::Transient { detail, .. }
            | Error::Rejected { detail, .. }
            | Error::Protocol { detail, .. }
            | Error::Stopped { detail, .. } => Some(detail),
            Error::NotCompiled { .. }
            | Error::Unsupported { .. }
            | Error::UnsupportedRecordType { .. }
            | Error::NameOutsideZone { .. }
            | Error::ZoneNotFound { .. }
            | Error::ProxyAuth { .. }
            | Error::RateLimited { .. } => None,
        }
    }

    /// This error with `code` as its provider code, for `Rejected`, `InvalidInput` and
    /// `RateLimited`; any other error is returned unchanged.
    #[cfg_attr(not(feature = "cloud_ru"), allow(dead_code))]
    pub(crate) fn with_code(mut self, code: Option<ProviderCode>) -> Error {
        if let Error::Rejected { code: slot, .. }
        | Error::InvalidInput { code: slot, .. }
        | Error::RateLimited { code: slot, .. } = &mut self
        {
            *slot = code;
        }
        self
    }

    // Constructors for implementations of `Provider` outside the crate. Text arguments become a
    // `Detail` through `Detail::new`, which bounds and cleans the text and knows no secret.
    // Provider clients inside the crate never call the ones that take text (a conformance test
    // scans for it); they build their `Detail` through a scrubber or from a constant.
    //
    // `Error::maybe_applied` is unset in what they build, except for `transient` and `protocol`:
    // the other kinds are decided before a request or are the refusal of one, and an
    // implementation whose call had changed something before says so with
    // `Error::with_maybe_applied`.

    /// `Error::Config`. The caller keeps secrets out of `detail`.
    #[must_use]
    pub fn config(detail: &str) -> Error {
        Error::Config {
            detail: Detail::new(detail),
            maybe_applied: false,
        }
    }

    /// `Error::NotCompiled`.
    #[must_use]
    pub fn not_compiled(provider: ProviderId) -> Error {
        Error::NotCompiled { provider }
    }

    /// `Error::Unsupported`: the operation is not offered.
    #[must_use]
    pub fn unsupported(provider: ProviderId, operation: Operation) -> Error {
        Error::Unsupported {
            provider,
            operation,
            part: None,
            maybe_applied: false,
        }
    }

    /// `Error::Unsupported` for a part of an operation: `part`, or with `None` the operation
    /// itself (as [`Error::unsupported`]).
    #[must_use]
    pub fn unsupported_for(
        provider: ProviderId,
        operation: Operation,
        part: Option<OperationPart>,
    ) -> Error {
        Error::Unsupported {
            provider,
            operation,
            part,
            maybe_applied: false,
        }
    }

    /// `Error::UnsupportedRecordType`.
    #[must_use]
    pub fn unsupported_record_type(provider: ProviderId, rtype: RecordType) -> Error {
        Error::UnsupportedRecordType {
            provider,
            rtype,
            maybe_applied: false,
        }
    }

    /// `Error::InvalidInput`. The caller keeps secrets out of `detail`.
    #[must_use]
    pub fn invalid_input(detail: &str) -> Error {
        Error::InvalidInput {
            detail: Detail::new(detail),
            code: None,
            maybe_applied: false,
        }
    }

    /// `Error::NameOutsideZone`.
    #[must_use]
    pub fn name_outside_zone(name: DomainName, zone: DomainName) -> Error {
        Error::NameOutsideZone {
            name,
            zone,
            maybe_applied: false,
        }
    }

    /// `Error::ZoneNotFound`.
    #[must_use]
    pub fn zone_not_found(zone: DomainName) -> Error {
        Error::ZoneNotFound {
            zone,
            maybe_applied: false,
        }
    }

    /// `Error::ProxyAuth`.
    #[must_use]
    pub fn proxy_auth() -> Error {
        Error::ProxyAuth {
            maybe_applied: false,
        }
    }

    /// `Error::Auth`. The caller keeps secrets out of `detail`.
    #[must_use]
    pub fn auth(detail: &str) -> Error {
        Error::Auth {
            detail: Detail::new(detail),
            maybe_applied: false,
        }
    }

    /// `Error::Forbidden`. The caller keeps secrets out of `detail`.
    #[must_use]
    pub fn forbidden(detail: &str) -> Error {
        Error::Forbidden {
            detail: Detail::new(detail),
            maybe_applied: false,
        }
    }

    /// `Error::RateLimited`.
    #[must_use]
    pub fn rate_limited(retry_after: Option<Duration>) -> Error {
        Error::RateLimited {
            retry_after,
            code: None,
            maybe_applied: false,
        }
    }

    /// `Error::PreconditionFailed`. The caller keeps secrets out of `detail`.
    #[must_use]
    pub fn precondition_failed(detail: &str) -> Error {
        Error::PreconditionFailed {
            detail: Detail::new(detail),
            maybe_applied: false,
        }
    }

    /// `Error::Conflict`. The caller keeps secrets out of `detail`.
    #[must_use]
    pub fn conflict(detail: &str) -> Error {
        Error::Conflict {
            detail: Detail::new(detail),
            maybe_applied: false,
        }
    }

    /// `Error::Transient` with [`Error::maybe_applied`] set: the constructor knows nothing about
    /// the call, and "unknown" claims nothing. An implementation that knows its call changed
    /// nothing says so with [`Error::with_maybe_applied`]. The caller keeps secrets out of
    /// `detail`.
    #[must_use]
    pub fn transient(detail: &str) -> Error {
        Error::Transient {
            detail: Detail::new(detail),
            maybe_applied: true,
        }
    }

    /// `Error::Rejected`. The caller keeps secrets out of `detail`.
    #[must_use]
    pub fn rejected(status: Option<u16>, detail: &str) -> Error {
        Error::Rejected {
            status,
            detail: Detail::new(detail),
            code: None,
            maybe_applied: false,
            reason: None,
        }
    }

    /// This error with `reason` as its [`Error::rejection`], for `Rejected`; any other error is
    /// returned unchanged. For an implementation outside the crate (a test double) that refuses
    /// as a client of a provider that stages changes does.
    ///
    /// ```
    /// use zonewright::{Error, Rejection};
    ///
    /// let error = Error::rejected(None, "the zone holds staged changes")
    ///     .with_rejection(Rejection::ForeignStagedChanges);
    /// assert_eq!(error.rejection(), Some(Rejection::ForeignStagedChanges));
    /// let other = Error::conflict("c").with_rejection(Rejection::ForeignStagedChanges);
    /// assert_eq!(other.rejection(), None);
    /// ```
    #[must_use]
    pub fn with_rejection(mut self, reason: Rejection) -> Error {
        if let Error::Rejected { reason: slot, .. } = &mut self {
            *slot = Some(reason);
        }
        self
    }

    /// `Error::Protocol` with [`Error::maybe_applied`] set, as for [`Error::transient`]. The
    /// caller keeps secrets out of `detail`.
    #[must_use]
    pub fn protocol(detail: &str) -> Error {
        Error::Protocol {
            detail: Detail::new(detail),
            maybe_applied: true,
        }
    }

    /// `Error::Stopped`, for an implementation outside the crate (a test double). Its
    /// [`Error::maybe_applied`] is unset, as for every constructor of an error decided on this
    /// side; [`Error::with_maybe_applied`] changes it. The caller keeps secrets out of `detail`.
    #[must_use]
    pub fn stopped(cause: StopCause, unsettled: bool, detail: &str) -> Error {
        Error::Stopped {
            cause,
            unsettled,
            detail: Detail::new(detail),
            maybe_applied: false,
        }
    }

    /// The `Config` error for a settings object that does not deserialize, for the parser of
    /// stored configuration (`providers/stored.rs`).
    ///
    /// The text is built from the position only. The deserializer's own message is not used: it
    /// can quote the input.
    #[cfg(feature = "__provider")]
    pub(crate) fn settings_syntax(line: usize, column: usize) -> Error {
        Error::Config {
            detail: Detail::new(&format!(
                "the settings are not a valid settings object (line {line}, column {column}); \
                 unknown keys are refused"
            )),
            maybe_applied: false,
        }
    }

    /// The `Config` error for a settings object without the required key `key`, for the same
    /// parser. The key is a constant of the crate, never text from the input.
    #[cfg(feature = "__provider")]
    pub(crate) fn settings_missing_key(key: &'static str) -> Error {
        Error::Config {
            detail: Detail::new(&format!("the settings lack the required key {key}")),
            maybe_applied: false,
        }
    }
}

/// Longest [`ProviderCode`] in bytes.
const PROVIDER_CODE_MAX_BYTES: usize = 64;

/// A provider's own machine-readable code for a refusal, carried by [`Error::Rejected`],
/// [`Error::InvalidInput`] and [`Error::RateLimited`], and returned by [`Error::provider_code`].
///
/// The value is the provider's, as its API sent it: for example reg.ru's
/// `TEXT_CONTAINS_INVALID_CHARACTERS` or a Route 53 `InvalidChangeBatch`; a numeric code, such as
/// Cloudflare's, is carried in decimal. It is stable only as far as the provider keeps it stable,
/// and the same text can mean different things at different providers, so an application matches
/// on the pair of [`ProviderId`] and code. Absence means the provider gave no code, or the crate
/// does not read one for that provider; a refusal the client decides itself, before sending,
/// has none.
///
/// A code is 1 to 64 bytes of ASCII letters, digits and `_ - . :`. The crate takes it only from
/// the field the provider defines as its error code, and carries it whole or not at all, never
/// cut or altered. A text outside these rules is not carried. Nor, for the HTTP clients, is a
/// text that contains a secret of the client (a credential, or a token or signed assertion it
/// obtained and still remembers) in one of these spellings, compared in any ASCII case: the
/// secret itself; the hexadecimal spelling of its UTF-8 bytes; its base64 spelling in the
/// standard or the URL-safe alphabet, with or without padding. A code that holds only part of a
/// secret, or a secret in another spelling, is not detected.
///
/// The RFC 2136 client does not read a code from the server: its code is the crate's own
/// mnemonic of the answer's RCODE.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ProviderCode(Arc<str>);

impl ProviderCode {
    /// A code from the provider's text; `None` when it is empty, longer than 64 bytes, or holds
    /// a character outside the alphabet.
    #[cfg_attr(not(feature = "__http"), allow(dead_code))]
    pub(crate) fn new(text: &str) -> Option<ProviderCode> {
        let valid = !text.is_empty()
            && text.len() <= PROVIDER_CODE_MAX_BYTES
            && text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'));
        valid.then(|| ProviderCode(Arc::from(text)))
    }

    /// The code.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ProviderCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for ProviderCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&*self.0, f)
    }
}

/// The kind of an [`Error`], with a stable identifier for each.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorKind {
    /// [`Error::Config`].
    Config,
    /// [`Error::NotCompiled`].
    NotCompiled,
    /// [`Error::Unsupported`].
    Unsupported,
    /// [`Error::UnsupportedRecordType`].
    UnsupportedRecordType,
    /// [`Error::InvalidInput`].
    InvalidInput,
    /// [`Error::NameOutsideZone`].
    NameOutsideZone,
    /// [`Error::ZoneNotFound`].
    ZoneNotFound,
    /// [`Error::ProxyAuth`].
    ProxyAuth,
    /// [`Error::Auth`].
    Auth,
    /// [`Error::Forbidden`].
    Forbidden,
    /// [`Error::RateLimited`].
    RateLimited,
    /// [`Error::PreconditionFailed`].
    PreconditionFailed,
    /// [`Error::Conflict`].
    Conflict,
    /// [`Error::Transient`].
    Transient,
    /// [`Error::Rejected`].
    Rejected,
    /// [`Error::Protocol`].
    Protocol,
    /// [`Error::Stopped`].
    Stopped,
}

impl ErrorKind {
    /// Every kind this version of the crate knows, each once, in declaration order.
    ///
    /// An application that maps kinds to its own error codes can walk this list in a test to
    /// notice a kind added by a newer version of the crate, which a `match` with a wildcard arm
    /// (required, since the enum is `#[non_exhaustive]`) would otherwise absorb silently. The
    /// list grows when a kind is added; that is not a breaking change.
    pub const ALL: &'static [ErrorKind] = &[
        ErrorKind::Config,
        ErrorKind::NotCompiled,
        ErrorKind::Unsupported,
        ErrorKind::UnsupportedRecordType,
        ErrorKind::InvalidInput,
        ErrorKind::NameOutsideZone,
        ErrorKind::ZoneNotFound,
        ErrorKind::ProxyAuth,
        ErrorKind::Auth,
        ErrorKind::Forbidden,
        ErrorKind::RateLimited,
        ErrorKind::PreconditionFailed,
        ErrorKind::Conflict,
        ErrorKind::Transient,
        ErrorKind::Rejected,
        ErrorKind::Protocol,
        ErrorKind::Stopped,
    ];

    /// Stable snake_case identifier: `"config"`, `"not_compiled"`, ..., `"protocol"`,
    /// `"stopped"`. Part of the public API: applications map these to their own error codes.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            ErrorKind::Config => "config",
            ErrorKind::NotCompiled => "not_compiled",
            ErrorKind::Unsupported => "unsupported",
            ErrorKind::UnsupportedRecordType => "unsupported_record_type",
            ErrorKind::InvalidInput => "invalid_input",
            ErrorKind::NameOutsideZone => "name_outside_zone",
            ErrorKind::ZoneNotFound => "zone_not_found",
            ErrorKind::ProxyAuth => "proxy_auth",
            ErrorKind::Auth => "auth",
            ErrorKind::Forbidden => "forbidden",
            ErrorKind::RateLimited => "rate_limited",
            ErrorKind::PreconditionFailed => "precondition_failed",
            ErrorKind::Conflict => "conflict",
            ErrorKind::Transient => "transient",
            ErrorKind::Rejected => "rejected",
            ErrorKind::Protocol => "protocol",
            ErrorKind::Stopped => "stopped",
        }
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A provider operation: the methods of [`Provider`](crate::Provider).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Operation {
    /// [`Provider::check`](crate::Provider::check).
    Check,
    /// [`Provider::list_zones`](crate::Provider::list_zones).
    ListZones,
    /// [`Provider::list_rrsets`](crate::Provider::list_rrsets).
    ListRrsets,
    /// [`Provider::get_rrset`](crate::Provider::get_rrset).
    GetRrset,
    /// [`Provider::set_rrset`](crate::Provider::set_rrset).
    SetRrset,
    /// [`Provider::delete_rrset`](crate::Provider::delete_rrset).
    DeleteRrset,
    /// [`Provider::add_txt_value`](crate::Provider::add_txt_value).
    AddTxtValue,
    /// [`Provider::remove_txt_value`](crate::Provider::remove_txt_value).
    RemoveTxtValue,
    /// [`Provider::staged_state`](crate::Provider::staged_state).
    StagedState,
    /// [`Provider::settle_staged`](crate::Provider::settle_staged).
    SettleStaged,
    /// [`Provider::get_soa`](crate::Provider::get_soa).
    GetSoa,
    /// [`Provider::update_soa`](crate::Provider::update_soa).
    UpdateSoa,
}

impl Operation {
    /// Stable snake_case identifier, the same as `Display`: `"check"`, `"list_zones"`, ...
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Operation::Check => "check",
            Operation::ListZones => "list_zones",
            Operation::ListRrsets => "list_rrsets",
            Operation::GetRrset => "get_rrset",
            Operation::SetRrset => "set_rrset",
            Operation::DeleteRrset => "delete_rrset",
            Operation::AddTxtValue => "add_txt_value",
            Operation::RemoveTxtValue => "remove_txt_value",
            Operation::StagedState => "staged_state",
            Operation::SettleStaged => "settle_staged",
            Operation::GetSoa => "get_soa",
            Operation::UpdateSoa => "update_soa",
        }
    }
}

impl fmt::Display for Operation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What part of an otherwise offered operation a provider does not support
/// ([`Error::Unsupported`], field `part`). Not a cargo feature: a provider whose cargo feature is
/// off is [`Error::NotCompiled`].
///
/// # Unknown variants
///
/// `#[non_exhaustive]`; an application reads an unknown variant as "this request cannot be made
/// here".
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum OperationPart {
    /// [`TxtBoundaries::Kept`](crate::TxtBoundaries::Kept)
    /// ([`Capabilities::txt_boundaries`](crate::Capabilities::txt_boundaries)).
    TxtBoundariesKept,
    /// A write of the NS rrset at the zone apex
    /// ([`Capabilities::apex_ns`](crate::Capabilities::apex_ns)).
    ApexNs,
    /// A field of [`Provider::update_soa`](crate::Provider::update_soa)
    /// ([`Capabilities::soa_fields`](crate::Capabilities::soa_fields)).
    SoaField(SoaField),
}

impl OperationPart {
    /// Stable snake_case identifier, for an application that maps or logs the refusal:
    /// `"txt_boundaries_kept"`, `"apex_ns"`, and `"soa_field:<field>"` with the field's
    /// [`SoaField::as_str`] (`"soa_field:mname"`, ..., `"soa_field:ttl"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            OperationPart::TxtBoundariesKept => "txt_boundaries_kept",
            OperationPart::ApexNs => "apex_ns",
            OperationPart::SoaField(field) => match field {
                SoaField::Mname => "soa_field:mname",
                SoaField::Rname => "soa_field:rname",
                SoaField::Serial => "soa_field:serial",
                SoaField::Refresh => "soa_field:refresh",
                SoaField::Retry => "soa_field:retry",
                SoaField::Expire => "soa_field:expire",
                SoaField::Minimum => "soa_field:minimum",
                SoaField::Ttl => "soa_field:ttl",
            },
        }
    }
}

impl fmt::Display for OperationPart {
    /// Prose for a message, not an identifier ([`OperationPart::as_str`] is one): `kept TXT
    /// boundaries`, `apex NS writes`, `the SOA field <field>`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OperationPart::TxtBoundariesKept => f.write_str("kept TXT boundaries"),
            OperationPart::ApexNs => f.write_str("apex NS writes"),
            OperationPart::SoaField(field) => write!(f, "the SOA field {field}"),
        }
    }
}

/// What `Error::Unsupported` names: the operation, or the part of it.
fn unsupported_what(operation: Operation, part: Option<OperationPart>) -> String {
    match part {
        None => operation.to_string(),
        Some(part) => format!("{part} in {operation}"),
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, ErrorKind, ProviderCode};
    use crate::redact::Detail;
    use std::time::Duration;

    #[test]
    fn provider_code_accepts_the_alphabet() {
        for text in [
            "TEXT_CONTAINS_INVALID_CHARACTERS",
            "81057",
            "-1",
            "InvalidChangeBatch",
            "a.b:c-d_e",
            "x",
        ] {
            let code = ProviderCode::new(text).expect(text);
            assert_eq!(code.as_str(), text);
            assert_eq!(code.to_string(), text);
            assert_eq!(format!("{code:?}"), format!("{text:?}"));
            assert_eq!(code.clone(), code);
        }
    }

    #[test]
    fn provider_code_refuses_other_texts() {
        for text in [
            "",
            " ",
            "a b",
            "a/b",
            "a\nb",
            "a\u{0}",
            "код",
            "a\"b",
            "a=b",
            "a+b",
            "a%2F",
            "[redacted]",
        ] {
            assert!(ProviderCode::new(text).is_none(), "{text:?}");
        }
    }

    #[test]
    fn provider_code_length_boundary() {
        assert!(ProviderCode::new(&"a".repeat(64)).is_some());
        assert!(ProviderCode::new(&"a".repeat(65)).is_none());
    }

    #[test]
    fn provider_code_only_for_rejected_invalid_input_and_rate_limited() {
        let code = ProviderCode::new("E1");
        let rejected = Error::rejected(Some(400), "r").with_code(code.clone());
        assert_eq!(rejected.provider_code(), code.as_ref());
        assert_eq!(rejected.kind(), ErrorKind::Rejected);
        assert_eq!(rejected.to_string(), "provider rejected the request: r");
        let invalid = Error::invalid_input("i").with_code(code.clone());
        assert_eq!(invalid.provider_code(), code.as_ref());
        assert_eq!(invalid.to_string(), "invalid request: i");
        assert_eq!(Error::rejected(None, "r").provider_code(), None);
        assert_eq!(Error::invalid_input("i").provider_code(), None);
        let limited = Error::rate_limited(None).with_code(code.clone());
        assert_eq!(limited.provider_code(), code.as_ref());
        assert_eq!(limited.kind(), ErrorKind::RateLimited);
        assert_eq!(limited.to_string(), "provider rate limit reached");
        let others = [
            Error::config("c"),
            Error::not_compiled(crate::ProviderId::Cloudflare),
            Error::unsupported(crate::ProviderId::Cloudflare, super::Operation::Check),
            Error::proxy_auth(),
            Error::auth("a"),
            Error::forbidden("f"),
            Error::precondition_failed("p"),
            Error::conflict("c"),
            Error::transient("t"),
            Error::protocol("p"),
            Error::Protocol {
                detail: Detail::constant("p"),
                maybe_applied: false,
            },
        ];
        for error in others {
            assert_eq!(
                error.clone().with_code(code.clone()).provider_code(),
                None,
                "{error}"
            );
        }
    }

    #[test]
    fn error_is_send_sync_static_clone() {
        fn assert_traits<T: Send + Sync + Clone + 'static + std::error::Error>() {}
        assert_traits::<Error>();
    }

    #[test]
    fn error_has_no_source() {
        use std::error::Error as _;
        assert!(Error::transient("x").source().is_none());
    }

    #[test]
    fn retryability_follows_the_kind() {
        assert!(Error::rate_limited(None).is_retryable());
        assert!(Error::conflict("c").is_retryable());
        assert!(Error::transient("t").is_retryable());
        assert!(!Error::precondition_failed("p").is_retryable());
        assert!(!Error::rejected(Some(400), "r").is_retryable());
        assert!(!Error::proxy_auth().is_retryable());
        assert_eq!(Error::proxy_auth().retry_after(), None);
        assert_eq!(Error::proxy_auth().kind(), ErrorKind::ProxyAuth);
        assert_eq!(
            Error::rate_limited(Some(Duration::from_secs(3))).retry_after(),
            Some(Duration::from_secs(3))
        );
        assert_eq!(Error::transient("t").retry_after(), None);
    }

    #[test]
    fn a_stopped_call_is_retryable_and_names_its_cause() {
        use super::StopCause;
        for (cause, text) in [
            (StopCause::Signal, "signal"),
            (StopCause::Deadline, "deadline"),
        ] {
            let error = Error::stopped(cause, false, "before the write");
            assert_eq!(error.kind(), ErrorKind::Stopped);
            assert_eq!(error.kind().as_str(), "stopped");
            assert!(error.is_retryable());
            assert!(!error.maybe_applied());
            assert_eq!(error.stop_cause(), Some(cause));
            assert_eq!(cause.to_string(), text);
            assert_eq!(
                error.to_string(),
                format!("call stopped ({text}): before the write")
            );
            assert!(error.clone().with_maybe_applied(true).maybe_applied());
        }
        assert_eq!(Error::transient("t").stop_cause(), None);
        let unsettled = Error::stopped(StopCause::Deadline, true, "d");
        assert!(matches!(
            unsettled,
            Error::Stopped {
                unsettled: true,
                ..
            }
        ));
    }

    #[test]
    fn every_kind_a_call_returns_says_whether_a_write_may_have_been_applied() {
        // The public constructors of the two kinds that leave an outcome open know nothing
        // about the call: unknown.
        for error in [Error::transient("t"), Error::protocol("p")] {
            assert!(error.maybe_applied(), "{error}");
            let certain = error.clone().with_maybe_applied(false);
            assert!(!certain.maybe_applied(), "{error}");
            assert_eq!(certain.kind(), error.kind());
            assert_eq!(certain.to_string(), error.to_string());
            assert!(certain.with_maybe_applied(true).maybe_applied());
        }
        assert!(
            !Error::Transient {
                detail: Detail::constant("t"),
                maybe_applied: false,
            }
            .maybe_applied()
        );
        // The other constructors build a decision made before a request, or the refusal of
        // one: unset, and the setter sets it and leaves the rest of the error as it is.
        let code = ProviderCode::new("E1");
        let zone = crate::DomainName::parse("example.org").unwrap();
        let others = [
            Error::config("c"),
            Error::unsupported(crate::ProviderId::Cloudflare, super::Operation::Check),
            Error::unsupported_record_type(crate::ProviderId::Cloudflare, crate::RecordType::TXT),
            Error::invalid_input("i"),
            Error::name_outside_zone(zone.clone(), zone.clone()),
            Error::zone_not_found(zone),
            Error::proxy_auth(),
            Error::auth("a"),
            Error::forbidden("f"),
            Error::rate_limited(Some(Duration::from_secs(3))),
            Error::precondition_failed("p"),
            Error::conflict("c"),
            Error::rejected(Some(400), "r").with_code(code.clone()),
            Error::stopped(super::StopCause::Signal, false, "s"),
        ];
        for error in others {
            assert!(!error.maybe_applied(), "{error}");
            let set = error.clone().with_maybe_applied(true);
            assert!(set.maybe_applied(), "{error}");
            assert_eq!(set.kind(), error.kind());
            assert_eq!(set.to_string(), error.to_string());
            assert_eq!(set.retry_after(), error.retry_after());
            assert_eq!(set.provider_code(), error.provider_code());
            let unset = set.with_maybe_applied(false);
            assert_eq!(format!("{unset:?}"), format!("{error:?}"));
        }
        // `NotCompiled` is the error of building a client, never of a call: it has no flag.
        let not_compiled = Error::not_compiled(crate::ProviderId::Cloudflare);
        assert!(!not_compiled.maybe_applied());
        let set = not_compiled.clone().with_maybe_applied(true);
        assert!(!set.maybe_applied());
        assert_eq!(format!("{set:?}"), format!("{not_compiled:?}"));
    }

    /// One error of every variant.
    fn one_of_each() -> Vec<Error> {
        let zone = crate::DomainName::parse("example.org").unwrap();
        vec![
            Error::config("config detail"),
            Error::not_compiled(crate::ProviderId::Cloudflare),
            Error::unsupported(crate::ProviderId::Cloudflare, super::Operation::Check),
            Error::unsupported_record_type(crate::ProviderId::Cloudflare, crate::RecordType::TXT),
            Error::invalid_input("invalid_input detail"),
            Error::name_outside_zone(zone.clone(), zone.clone()),
            Error::zone_not_found(zone),
            Error::proxy_auth(),
            Error::auth("auth detail"),
            Error::forbidden("forbidden detail"),
            Error::rate_limited(None),
            Error::precondition_failed("precondition_failed detail"),
            Error::conflict("conflict detail"),
            Error::transient("transient detail"),
            Error::rejected(Some(400), "rejected detail"),
            Error::protocol("protocol detail"),
            Error::stopped(super::StopCause::Signal, false, "stopped detail"),
        ]
    }

    #[test]
    fn detail_covers_every_variant_that_carries_one() {
        // The fields of every variant are written out, with no `..` and no wildcard arm: a new
        // variant, and a field added to an existing one, do not compile here until someone has
        // decided whether it is a detail, and then the assertions below hold `Error::detail`
        // to that decision.
        fn carried(error: &Error) -> Option<&Detail> {
            match error {
                Error::Config {
                    detail,
                    maybe_applied: _,
                } => Some(detail),
                Error::NotCompiled { provider: _ } => None,
                Error::Unsupported {
                    provider: _,
                    operation: _,
                    part: _,
                    maybe_applied: _,
                } => None,
                Error::UnsupportedRecordType {
                    provider: _,
                    rtype: _,
                    maybe_applied: _,
                } => None,
                Error::InvalidInput {
                    detail,
                    code: _,
                    maybe_applied: _,
                } => Some(detail),
                Error::NameOutsideZone {
                    name: _,
                    zone: _,
                    maybe_applied: _,
                } => None,
                Error::ZoneNotFound {
                    zone: _,
                    maybe_applied: _,
                } => None,
                Error::ProxyAuth { maybe_applied: _ } => None,
                Error::Auth {
                    detail,
                    maybe_applied: _,
                } => Some(detail),
                Error::Forbidden {
                    detail,
                    maybe_applied: _,
                } => Some(detail),
                Error::RateLimited {
                    retry_after: _,
                    code: _,
                    maybe_applied: _,
                } => None,
                Error::PreconditionFailed {
                    detail,
                    maybe_applied: _,
                } => Some(detail),
                Error::Conflict {
                    detail,
                    maybe_applied: _,
                } => Some(detail),
                Error::Transient {
                    detail,
                    maybe_applied: _,
                } => Some(detail),
                Error::Rejected {
                    status: _,
                    detail,
                    code: _,
                    maybe_applied: _,
                    reason: _,
                } => Some(detail),
                Error::Protocol {
                    detail,
                    maybe_applied: _,
                } => Some(detail),
                Error::Stopped {
                    cause: _,
                    unsettled: _,
                    detail,
                    maybe_applied: _,
                } => Some(detail),
            }
        }
        let errors = one_of_each();
        // The list holds every kind once, so no variant escapes the comparison.
        let kinds: Vec<ErrorKind> = errors.iter().map(Error::kind).collect();
        assert_eq!(kinds, ErrorKind::ALL);
        for error in &errors {
            assert_eq!(error.detail(), carried(error), "{error:?}");
            match error.detail() {
                // The detail is the text the constructor was given, and `Display` ends with it.
                Some(detail) => {
                    assert_eq!(
                        detail.as_str(),
                        format!("{} detail", error.kind().as_str()),
                        "{error:?}"
                    );
                    assert!(error.to_string().ends_with(detail.as_str()), "{error}");
                }
                None => assert!(!error.to_string().contains("detail"), "{error}"),
            }
        }
        // The flag and the code are not part of it.
        let error = Error::rejected(None, "r")
            .with_maybe_applied(true)
            .with_code(ProviderCode::new("E1"));
        assert_eq!(error.detail().map(Detail::as_str), Some("r"));
    }

    #[test]
    fn all_lists_every_kind_once() {
        // No wildcard arm: a new kind does not compile until it is given the next position
        // here, and then the assertions fail until it is added to `ALL` at that position.
        fn position(kind: ErrorKind) -> usize {
            match kind {
                ErrorKind::Config => 0,
                ErrorKind::NotCompiled => 1,
                ErrorKind::Unsupported => 2,
                ErrorKind::UnsupportedRecordType => 3,
                ErrorKind::InvalidInput => 4,
                ErrorKind::NameOutsideZone => 5,
                ErrorKind::ZoneNotFound => 6,
                ErrorKind::ProxyAuth => 7,
                ErrorKind::Auth => 8,
                ErrorKind::Forbidden => 9,
                ErrorKind::RateLimited => 10,
                ErrorKind::PreconditionFailed => 11,
                ErrorKind::Conflict => 12,
                ErrorKind::Transient => 13,
                ErrorKind::Rejected => 14,
                ErrorKind::Protocol => 15,
                ErrorKind::Stopped => 16,
            }
        }
        const COUNT: usize = 17;
        assert_eq!(ErrorKind::ALL.len(), COUNT);
        for (i, kind) in ErrorKind::ALL.iter().enumerate() {
            assert_eq!(position(*kind), i, "{kind}");
        }
        let mut names: Vec<&str> = ErrorKind::ALL.iter().map(|k| k.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), COUNT);
    }

    #[test]
    fn an_unsupported_part_is_named() {
        use super::{Operation, OperationPart};
        use crate::record::SoaField;
        let plain = Error::unsupported(crate::ProviderId::Cloudflare, Operation::GetSoa);
        assert_eq!(plain.unsupported_part(), None);
        assert_eq!(
            plain.to_string(),
            "provider cloudflare does not support get_soa"
        );
        for (part, text) in [
            (
                OperationPart::TxtBoundariesKept,
                "provider cloudflare does not support kept TXT boundaries in get_rrset",
            ),
            (
                OperationPart::ApexNs,
                "provider cloudflare does not support apex NS writes in get_rrset",
            ),
            (
                OperationPart::SoaField(SoaField::Mname),
                "provider cloudflare does not support the SOA field mname in get_rrset",
            ),
        ] {
            let error = Error::unsupported_for(
                crate::ProviderId::Cloudflare,
                Operation::GetRrset,
                Some(part),
            );
            assert_eq!(error.kind(), ErrorKind::Unsupported);
            assert_eq!(error.unsupported_part(), Some(part));
            assert_eq!(error.to_string(), text);
            assert!(!error.maybe_applied());
        }
        assert_eq!(Error::transient("t").unsupported_part(), None);
        assert_eq!(OperationPart::ApexNs.as_str(), "apex_ns");
        assert_eq!(
            OperationPart::TxtBoundariesKept.as_str(),
            "txt_boundaries_kept"
        );
        let mut ids: Vec<&str> = SoaField::ALL
            .iter()
            .map(|field| OperationPart::SoaField(*field).as_str())
            .collect();
        for (id, field) in ids.iter().zip(SoaField::ALL) {
            assert_eq!(*id, format!("soa_field:{}", field.as_str()));
        }
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), SoaField::ALL.len());
        assert_eq!(Operation::GetSoa.as_str(), "get_soa");
        assert_eq!(Operation::UpdateSoa.to_string(), "update_soa");
    }

    #[test]
    fn constructors_bound_the_text() {
        let long = "a\nb".repeat(400);
        let Error::Protocol { detail, .. } = Error::protocol(&long) else {
            panic!("wrong variant");
        };
        assert!(detail.as_str().len() <= 512);
        assert!(!detail.as_str().contains('\n'));
        assert_eq!(Error::protocol("x").kind(), ErrorKind::Protocol);
    }
}
