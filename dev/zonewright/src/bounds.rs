//! The time bounds of one call in isolation (design section 3.7): the primitives every client's
//! chains are built from, read from the constants the transport uses, so that a change to a
//! retry rule changes the bound. Compiled for tests only: the bounds are published as a table in
//! the design document, which a test renders from here and compares (`providers/nicru/bounds.rs`
//! for nic.ru); no public calculator exists (decision of 2026-12-08 on question 5).
//!
//! The terms, in seconds, as design section 3.7 names them:
//!
//! - `a = P + T`: one attempt with its pacing wait (`P`, 0 for an unpaced client) and the
//!   context's `request_timeout` (`T`), in isolation;
//! - `w`: the waits between the attempts of a request the transport repeats: the longest
//!   back-off of each, or, when the provider states waits, the longest stated wait the transport
//!   sleeps through ([`MAX_INLINE_WAIT`]);
//! - `A = MAX_ATTEMPTS × a + w`: a request the transport repeats, with a static credential;
//! - `F = A`: a token exchange, which is such a request.

// The chains of a client use what they need; with only some providers enabled, part is unused.
#![cfg_attr(not(feature = "nicru"), allow(dead_code))]

use std::time::Duration;

use crate::http::retry::{MAX_ATTEMPTS, MAX_INLINE_WAIT, backoff_bound};

/// The settings a bound is computed for.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Settings {
    /// The context's `request_timeout`.
    pub(crate) request_timeout: Duration,
    /// The client's request pacing; zero for an unpaced client.
    pub(crate) pacing: Duration,
    /// Every repeat waits the longest wait a provider can state and the transport sleeps
    /// through, instead of the back-off.
    pub(crate) stated_waits: bool,
}

/// The primitives of design section 3.7 for one [`Settings`], in seconds.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Terms {
    /// `a`: one attempt with its pacing wait.
    pub(crate) attempt: f64,
    /// `w`: the waits between the attempts of a repeated request.
    pub(crate) waits: f64,
}

impl Terms {
    pub(crate) fn new(settings: Settings) -> Terms {
        let attempt = (settings.pacing + settings.request_timeout).as_secs_f64();
        let waits = (1..MAX_ATTEMPTS)
            .map(|n| {
                let backoff = backoff_bound(n);
                if settings.stated_waits {
                    backoff.max(MAX_INLINE_WAIT)
                } else {
                    backoff
                }
                .as_secs_f64()
            })
            .sum();
        Terms { attempt, waits }
    }

    /// `A`: a request the transport repeats, with a static credential.
    pub(crate) fn repeated(&self) -> f64 {
        f64::from(MAX_ATTEMPTS) * self.attempt + self.waits
    }

    /// `F`: a token exchange.
    pub(crate) fn exchange(&self) -> f64 {
        self.repeated()
    }
}

/// Seconds as the table prints them: one decimal, and minutes and seconds from a minute on.
pub(crate) fn seconds(value: f64) -> String {
    let tenths = (value * 10.0).round();
    let text = format!("{:.1} s", tenths / 10.0);
    if value < 60.0 {
        return text;
    }
    let whole = (tenths / 10.0).round();
    let minutes = (whole / 60.0).floor();
    let rest = whole - minutes * 60.0;
    format!("{text} ({minutes:.0} min {rest:.0} s)")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_primitives_follow_the_transport() {
        let terms = Terms::new(Settings {
            request_timeout: Duration::from_secs(30),
            pacing: Duration::from_millis(500),
            stated_waits: false,
        });
        assert!((terms.attempt - 30.5).abs() < 1e-9);
        // 625 ms and 1250 ms.
        assert!((terms.waits - 1.875).abs() < 1e-9);
        assert!((terms.repeated() - 93.375).abs() < 1e-9);
        let stated = Terms::new(Settings {
            stated_waits: true,
            ..Settings {
                request_timeout: Duration::from_secs(30),
                pacing: Duration::from_millis(500),
                stated_waits: false,
            }
        });
        assert!((stated.repeated() - 151.5).abs() < 1e-9);
        assert_eq!(seconds(680.25), "680.3 s (11 min 20 s)");
        assert_eq!(seconds(14.14), "14.1 s");
    }
}
