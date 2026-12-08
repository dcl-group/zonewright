//! A cache for a token obtained by an exchange (design section 5.7).
//!
//! The token is renewed ahead of time, at the expiry minus `max(10 min, 5 % of the lifetime)`
//! but at most half the lifetime, optionally capped by a maximum age; a token without a stated
//! lifetime is assumed to live one hour. A token whose lifetime is under two minutes (a clock
//! that runs ahead makes a stated expiry look close) is still cached for half of it, and one
//! `WARN` event says so, without the token or the answer. Every token is cached for at least
//! [`MIN_CACHE_TIME`], whatever lifetime is stated for it, zero included. Single flight: the
//! fetch runs inside the first caller's future while it holds the source's async lock, and the
//! others wait for the lock. If that future is dropped mid-fetch,
//! the lock is released with nothing stored and the next waiter fetches; there is no detached
//! task and no state a canceled fetch can leave half-written. Every token has a generation
//! number, and invalidation names the generation, so a late 401 for an old token does not
//! discard a fresh one.
//!
//! A connection check forces a new exchange ([`TokenSource::renew`]). The token cached before
//! it is replaced when the exchange succeeds and discarded when the exchange refuses the
//! credentials; an exchange that fails in any other way, or is canceled, leaves it in place, so
//! a check made while the identity service cannot be reached does not take a valid token away
//! from the operations that use the same client.
//!
//! Time is `tokio::time`, so tests run the cache under a paused clock. Expiry timestamps are
//! parsed with the private `jiff` dependency and turned into a lifetime immediately.

use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use secrecy::SecretString;
use tokio::sync::Mutex;
use tokio::time::Instant;

use crate::error::{Error, ErrorKind};
use crate::redact::SecretSlot;

/// Lifetime assumed for a token whose answer states none.
pub(crate) const DEFAULT_LIFETIME: Duration = Duration::from_secs(60 * 60);

/// Lifetimes below this are implausibly short and logged.
const SHORT_LIFETIME: Duration = Duration::from_secs(2 * 60);

/// Smallest renewal margin before the expiry.
const MIN_MARGIN: Duration = Duration::from_secs(10 * 60);

/// Shortest time a token is kept before the next call fetches another, whatever lifetime is
/// stated for it.
///
/// Without it a token whose stated lifetime is zero, or a few seconds, is never served from the
/// cache: every call runs the exchange, one caller at a time under the source's lock, for as
/// long as the condition lasts. The usual cause is not a short-lived token but a host clock
/// that runs ahead of the provider's by more than the token lives, which makes the stated
/// expiry look past; the token itself is good for its full life at the provider.
///
/// What the floor trades: a token that really is about to expire is used for up to this long
/// after its stated expiry. The provider then refuses it, and the refusal invalidates it at
/// once ([`TokenSource::invalidate`], the transport's rule for a `401`): a request the
/// transport may repeat is repeated with a new token, and any other fails once with
/// `Error::Transient`, whose repeat by the caller obtains one. That is at most one refused
/// request per token, against an exchange before every request.
pub(crate) const MIN_CACHE_TIME: Duration = Duration::from_secs(30);

/// Longest lifetime the cache believes. A provider's answer could state any number; the
/// tokens of the providers in scope live hours, and a longer stated lifetime only delays
/// renewal.
const MAX_LIFETIME: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// A token as an exchange returns it.
pub(crate) struct Token {
    secret: SecretString,
    lifetime: Option<Duration>,
}

impl std::fmt::Debug for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Token")
            .field("lifetime", &self.lifetime)
            .finish_non_exhaustive()
    }
}

impl Token {
    /// A token valid for `lifetime` from now; `None` when the answer states no expiry.
    pub(crate) fn new(secret: SecretString, lifetime: Option<Duration>) -> Token {
        Token { secret, lifetime }
    }
}

/// The time from now until the RFC 3339 timestamp `expires_at`, zero if it has passed. `None`
/// when the text is not an RFC 3339 timestamp; the caller then states no lifetime.
pub(crate) fn lifetime_until(expires_at: &str) -> Option<Duration> {
    let expires: jiff::Timestamp = expires_at.trim().parse().ok()?;
    let left = expires.duration_since(jiff::Timestamp::now());
    Some(Duration::try_from(left).unwrap_or(Duration::ZERO))
}

/// A token handed out by [`TokenSource::get`].
pub(crate) struct Lease {
    /// The token.
    pub(crate) token: SecretString,
    /// Its generation, for [`TokenSource::invalidate`].
    pub(crate) generation: u64,
    /// True when this call fetched the token, false when it came from the cache.
    pub(crate) fresh: bool,
}

impl std::fmt::Debug for Lease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Lease")
            .field("generation", &self.generation)
            .field("fresh", &self.fresh)
            .finish_non_exhaustive()
    }
}

struct Cached {
    token: SecretString,
    refresh_at: Instant,
    generation: u64,
}

/// A cached token with single-flight renewal.
pub(crate) struct TokenSource {
    slot: Mutex<Option<Cached>>,
    generations: AtomicU64,
    max_age: Option<Duration>,
    secrets: SecretSlot,
}

impl std::fmt::Debug for TokenSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenSource")
            .field("max_age", &self.max_age)
            .finish_non_exhaustive()
    }
}

impl TokenSource {
    /// An empty source. `max_age` caps how long a token is used, whatever its lifetime (50 min
    /// for Yandex Cloud).
    pub(crate) fn new(max_age: Option<Duration>) -> TokenSource {
        TokenSource {
            slot: Mutex::new(None),
            generations: AtomicU64::new(0),
            max_age,
            secrets: SecretSlot::new(),
        }
    }

    /// The cached token, or a new one from `fetch` when there is none or it is due for renewal.
    /// Concurrent callers wait for one fetch. A failed fetch stores nothing and its error is
    /// returned to the caller that ran it; the next caller fetches again.
    pub(crate) async fn get<F, Fut>(&self, fetch: F) -> Result<Lease, Error>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<Token, Error>>,
    {
        let mut slot = self.wait_for_slot().await?;
        if let Some(cached) = slot.as_ref()
            && Instant::now() < cached.refresh_at
        {
            return Ok(Lease {
                token: cached.token.clone(),
                generation: cached.generation,
                fresh: false,
            });
        }
        // Dropping this future here releases the lock and leaves the slot as it was.
        let token = fetch().await?;
        Ok(self.store(&mut slot, token))
    }

    /// A new token from `fetch`, even when a valid one is cached: for a connection check, which
    /// must prove that the credentials are accepted now. The result is that of the fetch alone;
    /// the cached token never answers for it.
    ///
    /// What becomes of the token cached before:
    ///
    /// - the fetch succeeds: the new token replaces it;
    /// - the fetch fails with [`Error::Auth`] or [`Error::Forbidden`]: it is discarded, because
    ///   the credentials it was issued for are no longer accepted, and the next caller fetches;
    /// - the fetch fails in any other way (the identity service cannot be reached, answers with
    ///   an error of its own or with something unreadable) or this future is dropped: it stays.
    ///   Such a failure says nothing about the credentials, and discarding a valid token for it
    ///   would make every operation on the client depend on an exchange that is failing right
    ///   now. The token is used as if the check had not been made, until it is due for renewal.
    ///
    /// Concurrent callers of [`TokenSource::get`] wait for this fetch and use the token it
    /// leaves in the source.
    pub(crate) async fn renew<F, Fut>(&self, fetch: F) -> Result<Lease, Error>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<Token, Error>>,
    {
        let mut slot = self.wait_for_slot().await?;
        // Dropping this future here releases the lock and leaves the slot as it was.
        match fetch().await {
            Ok(token) => Ok(self.store(&mut slot, token)),
            Err(e) => {
                if matches!(e.kind(), ErrorKind::Auth | ErrorKind::Forbidden) {
                    *slot = None;
                }
                Err(e)
            }
        }
    }

    /// Stores a token just fetched under a new generation and returns its lease.
    fn store(&self, slot: &mut Option<Cached>, token: Token) -> Lease {
        let Token { secret, lifetime } = token;
        let lifetime = lifetime.unwrap_or(DEFAULT_LIFETIME);
        if lifetime < SHORT_LIFETIME {
            tracing::warn!(
                target: "zonewright::http",
                lifetime_s = lifetime.as_secs(),
                "the provider issued a token with an implausibly short lifetime; is the system clock right?"
            );
        }
        let now = Instant::now();
        let generation = self.generations.fetch_add(1, Ordering::Relaxed) + 1;
        *slot = Some(Cached {
            token: secret.clone(),
            refresh_at: now + self.renew_after(lifetime),
            generation,
        });
        Lease {
            token: secret,
            generation,
            fresh: true,
        }
    }

    /// The scrubber slot of this source's tokens: the transport registers each token it uses
    /// here, so the current and the previous token of every source stay registered.
    pub(crate) fn secret_slot(&self) -> &SecretSlot {
        &self.secrets
    }

    /// Discards the cached token if it is still of `generation`. A call stopped while it waits
    /// for the slot leaves the token cached: the next request that carries it is answered 401
    /// and discards it then.
    pub(crate) async fn invalidate(&self, generation: u64) -> Result<(), Error> {
        let mut slot = self.wait_for_slot().await?;
        if slot.as_ref().is_some_and(|c| c.generation == generation) {
            *slot = None;
        }
        Ok(())
    }

    /// The slot's lock. Another call can hold it for a whole token exchange, so the wait is a
    /// safe point of a stop (design section 3.9): outside a settling section the stop ends it,
    /// inside one the grace period does. That exchange is not this call's request; dropping the
    /// wait leaves the slot as it is.
    async fn wait_for_slot(&self) -> Result<tokio::sync::MutexGuard<'_, Option<Cached>>, Error> {
        crate::stop::interruptible(crate::stop::at::TOKEN, self.slot.lock()).await
    }

    /// Discards the cached token if it is still the one `response` answered: for a provider that
    /// rejects a token with an answer the transport passes on (not a 401). `response` comes from
    /// [`Http::send_with_token`](super::Http::send_with_token) with this source; for any other
    /// response nothing happens. A token another call has fetched meanwhile is kept.
    pub(crate) async fn discard_rejected(&self, response: &super::Response) -> Result<(), Error> {
        match response.token_generation {
            Some(generation) => self.invalidate(generation).await,
            None => Ok(()),
        }
    }

    /// How long after it was obtained a token of `lifetime` is renewed: ahead of its expiry
    /// by the margin, not later than the source's maximum age, and not sooner than
    /// [`MIN_CACHE_TIME`].
    fn renew_after(&self, lifetime: Duration) -> Duration {
        let lifetime = lifetime.min(MAX_LIFETIME);
        let margin = MIN_MARGIN.max(lifetime / 20).min(lifetime / 2);
        let after = lifetime.saturating_sub(margin);
        let after = match self.max_age {
            Some(max) => after.min(max),
            None => after,
        };
        after.max(MIN_CACHE_TIME)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;

    use secrecy::ExposeSecret;

    use super::*;

    fn token(text: &str, lifetime: Option<Duration>) -> Token {
        Token::new(SecretString::from(text), lifetime)
    }

    /// A fetch that counts its calls, takes a second, and issues `tok-<n>`.
    fn counting(
        count: &Arc<AtomicUsize>,
        lifetime: Option<Duration>,
    ) -> impl Future<Output = Result<Token, Error>> + use<> {
        let count = count.clone();
        async move {
            let n = count.fetch_add(1, Ordering::SeqCst) + 1;
            tokio::time::sleep(Duration::from_secs(1)).await;
            Ok(token(&format!("tok-{n}"), lifetime))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn concurrent_callers_share_one_fetch() {
        let source = Arc::new(TokenSource::new(None));
        let count = Arc::new(AtomicUsize::new(0));
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..16 {
            let source = source.clone();
            let count = count.clone();
            tasks.spawn(async move { source.get(|| counting(&count, None)).await.unwrap() });
        }
        let mut fresh = 0;
        while let Some(lease) = tasks.join_next().await {
            let lease = lease.unwrap();
            assert_eq!(lease.token.expose_secret(), "tok-1");
            assert_eq!(lease.generation, 1);
            fresh += usize::from(lease.fresh);
        }
        assert_eq!(count.load(Ordering::SeqCst), 1);
        assert_eq!(fresh, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn renew_fetches_even_when_a_token_is_cached() {
        let count = Arc::new(AtomicUsize::new(0));
        let source = TokenSource::new(None);
        let first = source.get(|| counting(&count, None)).await.unwrap();
        assert_eq!(first.token.expose_secret(), "tok-1");
        let renewed = source.renew(|| counting(&count, None)).await.unwrap();
        assert!(renewed.fresh);
        assert_eq!(renewed.token.expose_secret(), "tok-2");
        assert_eq!(renewed.generation, 2);
        // The new token replaced the cached one.
        let cached = source.get(|| counting(&count, None)).await.unwrap();
        assert!(!cached.fresh);
        assert_eq!(cached.token.expose_secret(), "tok-2");
        assert_eq!(count.load(Ordering::SeqCst), 2);
        // A late invalidation of the old generation keeps the new token.
        source.invalidate(first.generation).await.unwrap();
        assert!(!source.get(|| counting(&count, None)).await.unwrap().fresh);
        // With an empty source, renew is one fetch.
        let empty = TokenSource::new(None);
        assert!(empty.renew(|| counting(&count, None)).await.unwrap().fresh);
        assert_eq!(count.load(Ordering::SeqCst), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn a_renew_that_refuses_the_credentials_empties_the_source() {
        for refusal in [Error::auth("refused"), Error::forbidden("refused")] {
            let kind = refusal.kind();
            let count = Arc::new(AtomicUsize::new(0));
            let source = TokenSource::new(None);
            source.get(|| counting(&count, None)).await.unwrap();
            let e = source
                .renew(|| async { Err::<Token, _>(refusal) })
                .await
                .unwrap_err();
            assert_eq!(e.kind(), kind);
            // The token cached before was issued for credentials that are refused now: the
            // next caller fetches.
            let lease = source.get(|| counting(&count, None)).await.unwrap();
            assert!(lease.fresh, "{kind:?}");
            assert_eq!(lease.token.expose_secret(), "tok-2");
            assert_eq!(lease.generation, 2);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_renew_that_fails_otherwise_keeps_the_cached_token() {
        for failure in [
            Error::transient("the identity service did not answer"),
            Error::rate_limited(None),
            Error::rejected(Some(400), "refused for another reason"),
            Error::protocol("an answer that is not a token"),
            Error::config("the certificate was refused"),
        ] {
            let kind = failure.kind();
            let count = Arc::new(AtomicUsize::new(0));
            let source = TokenSource::new(None);
            source.get(|| counting(&count, None)).await.unwrap();
            // The check itself fails with the error of the exchange.
            let e = source
                .renew(|| async { Err::<Token, _>(failure) })
                .await
                .unwrap_err();
            assert_eq!(e.kind(), kind);
            // The failure says nothing about the credentials: the valid token stays in use.
            let lease = source.get(|| counting(&count, None)).await.unwrap();
            assert!(!lease.fresh, "{kind:?}");
            assert_eq!(lease.token.expose_secret(), "tok-1");
            assert_eq!(lease.generation, 1);
            assert_eq!(count.load(Ordering::SeqCst), 1);
            // It is still renewed when it is due.
            tokio::time::advance(Duration::from_secs(50 * 60 + 1)).await;
            let lease = source.get(|| counting(&count, None)).await.unwrap();
            assert!(lease.fresh);
            assert_eq!(lease.token.expose_secret(), "tok-2");
        }
        // A token that is due for renewal is not made any younger by a failed renew.
        let count = Arc::new(AtomicUsize::new(0));
        let source = TokenSource::new(None);
        source.get(|| counting(&count, None)).await.unwrap();
        tokio::time::advance(Duration::from_secs(50 * 60 + 1)).await;
        source
            .renew(|| async { Err::<Token, _>(Error::transient("no answer")) })
            .await
            .unwrap_err();
        assert!(source.get(|| counting(&count, None)).await.unwrap().fresh);
        // With an empty source there is nothing to keep.
        let empty = TokenSource::new(None);
        empty
            .renew(|| async { Err::<Token, _>(Error::transient("no answer")) })
            .await
            .unwrap_err();
        assert!(empty.get(|| counting(&count, None)).await.unwrap().fresh);
    }

    #[tokio::test(start_paused = true)]
    async fn a_cancelled_renew_keeps_the_cached_token() {
        let count = Arc::new(AtomicUsize::new(0));
        let source = TokenSource::new(None);
        source.get(|| counting(&count, None)).await.unwrap();
        // The renew is dropped while its fetch, already started, waits for the answer.
        let renew = source.renew(|| counting(&count, None));
        assert!(
            tokio::time::timeout(Duration::from_millis(10), renew)
                .await
                .is_err()
        );
        assert_eq!(count.load(Ordering::SeqCst), 2);
        // Nothing was stored and nothing was discarded; the lock is free.
        let lease = source.get(|| counting(&count, None)).await.unwrap();
        assert!(!lease.fresh);
        assert_eq!(lease.token.expose_secret(), "tok-1");
        assert_eq!(lease.generation, 1);
        assert_eq!(count.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn callers_wait_for_a_renew_and_use_its_token() {
        let count = Arc::new(AtomicUsize::new(0));
        let source = Arc::new(TokenSource::new(None));
        source.get(|| counting(&count, None)).await.unwrap();
        let renewing = {
            let source = source.clone();
            let count = count.clone();
            tokio::spawn(async move { source.renew(|| counting(&count, None)).await.unwrap() })
        };
        tokio::task::yield_now().await;
        let waiting = source.get(|| counting(&count, None)).await.unwrap();
        let renewed = renewing.await.unwrap();
        assert_eq!(renewed.token.expose_secret(), "tok-2");
        assert_eq!(waiting.token.expose_secret(), "tok-2");
        assert!(!waiting.fresh);
        assert_eq!(count.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn renewal_happens_before_the_expiry_with_the_margin() {
        let count = Arc::new(AtomicUsize::new(0));
        // One hour: the margin is the 10-minute floor, so renewal after 50 minutes (counted
        // from the end of the fetch).
        let source = TokenSource::new(None);
        let hour = Some(Duration::from_secs(3600));
        assert!(source.get(|| counting(&count, hour)).await.unwrap().fresh);
        tokio::time::advance(Duration::from_secs(50 * 60 - 1)).await;
        assert!(!source.get(|| counting(&count, hour)).await.unwrap().fresh);
        tokio::time::advance(Duration::from_secs(2)).await;
        let lease = source.get(|| counting(&count, hour)).await.unwrap();
        assert!(lease.fresh);
        assert_eq!(lease.generation, 2);

        // 24 hours: the margin is 5 % (72 minutes).
        let source = TokenSource::new(None);
        let day = Some(Duration::from_secs(24 * 3600));
        source.get(|| counting(&count, day)).await.unwrap();
        tokio::time::advance(Duration::from_secs(24 * 3600 - 72 * 60 - 1)).await;
        assert!(!source.get(|| counting(&count, day)).await.unwrap().fresh);
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(source.get(|| counting(&count, day)).await.unwrap().fresh);

        // A maximum age caps the use of a long-lived token.
        let source = TokenSource::new(Some(Duration::from_secs(50 * 60)));
        source.get(|| counting(&count, day)).await.unwrap();
        tokio::time::advance(Duration::from_secs(50 * 60 - 1)).await;
        assert!(!source.get(|| counting(&count, day)).await.unwrap().fresh);
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(source.get(|| counting(&count, day)).await.unwrap().fresh);

        // No stated lifetime: one hour is assumed.
        let source = TokenSource::new(None);
        source.get(|| counting(&count, None)).await.unwrap();
        tokio::time::advance(Duration::from_secs(50 * 60 - 1)).await;
        assert!(!source.get(|| counting(&count, None)).await.unwrap().fresh);
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(source.get(|| counting(&count, None)).await.unwrap().fresh);

        // Ten minutes: the margin is at most half the lifetime, so renewal after five.
        let source = TokenSource::new(None);
        let ten = Some(Duration::from_secs(600));
        source.get(|| counting(&count, ten)).await.unwrap();
        tokio::time::advance(Duration::from_secs(5 * 60 - 1)).await;
        assert!(!source.get(|| counting(&count, ten)).await.unwrap().fresh);
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(source.get(|| counting(&count, ten)).await.unwrap().fresh);

        // An implausibly short lifetime is still cached for half of it.
        let source = TokenSource::new(None);
        let short = Some(Duration::from_secs(100));
        source.get(|| counting(&count, short)).await.unwrap();
        tokio::time::advance(Duration::from_secs(49)).await;
        assert!(!source.get(|| counting(&count, short)).await.unwrap().fresh);
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(source.get(|| counting(&count, short)).await.unwrap().fresh);
    }

    /// A stated lifetime of zero (an expiry already past on the local clock) or of a few
    /// seconds does not make every call fetch: the token is kept for [`MIN_CACHE_TIME`].
    #[tokio::test(start_paused = true)]
    async fn a_token_is_kept_for_the_floor_whatever_its_stated_lifetime() {
        for stated in [0, 1, 20, 59] {
            let lifetime = Some(Duration::from_secs(stated));
            let count = Arc::new(AtomicUsize::new(0));
            let source = TokenSource::new(None);
            let first = source.get(|| counting(&count, lifetime)).await.unwrap();
            assert!(first.fresh);
            // Call after call within the floor: the same token, no exchange.
            for _ in 0..5 {
                tokio::time::advance(Duration::from_secs(5)).await;
                let lease = source.get(|| counting(&count, lifetime)).await.unwrap();
                assert!(!lease.fresh, "stated {stated} s");
                assert_eq!(lease.generation, first.generation);
                assert_eq!(lease.token.expose_secret(), "tok-1");
            }
            assert_eq!(count.load(Ordering::SeqCst), 1, "stated {stated} s");
            // One second before the floor ends, and one second after.
            tokio::time::advance(Duration::from_secs(4)).await;
            assert!(
                !source
                    .get(|| counting(&count, lifetime))
                    .await
                    .unwrap()
                    .fresh
            );
            tokio::time::advance(Duration::from_secs(2)).await;
            let renewed = source.get(|| counting(&count, lifetime)).await.unwrap();
            assert!(renewed.fresh, "stated {stated} s");
            assert_eq!(renewed.token.expose_secret(), "tok-2");
        }
        // The floor is a floor: a lifetime whose half is longer is cached for its half.
        let count = Arc::new(AtomicUsize::new(0));
        let source = TokenSource::new(None);
        let lifetime = Some(Duration::from_secs(90));
        source.get(|| counting(&count, lifetime)).await.unwrap();
        tokio::time::advance(Duration::from_secs(44)).await;
        assert!(
            !source
                .get(|| counting(&count, lifetime))
                .await
                .unwrap()
                .fresh
        );
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(
            source
                .get(|| counting(&count, lifetime))
                .await
                .unwrap()
                .fresh
        );
        // It also holds under a maximum age shorter than it.
        let source = TokenSource::new(Some(Duration::from_secs(10)));
        source.get(|| counting(&count, None)).await.unwrap();
        tokio::time::advance(Duration::from_secs(29)).await;
        assert!(!source.get(|| counting(&count, None)).await.unwrap().fresh);
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(source.get(|| counting(&count, None)).await.unwrap().fresh);
    }

    /// Callers that arrive together while the stated lifetime is zero share one exchange, and
    /// so do the callers after them.
    #[tokio::test(start_paused = true)]
    async fn callers_are_not_serialized_on_the_exchange_of_a_token_stated_expired() {
        let source = Arc::new(TokenSource::new(None));
        let count = Arc::new(AtomicUsize::new(0));
        let expired = Some(Duration::ZERO);
        for _round in 0..3 {
            let mut tasks = tokio::task::JoinSet::new();
            for _ in 0..16 {
                let source = source.clone();
                let count = count.clone();
                tasks.spawn(async move { source.get(|| counting(&count, expired)).await.unwrap() });
            }
            while let Some(lease) = tasks.join_next().await {
                assert_eq!(lease.unwrap().token.expose_secret(), "tok-1");
            }
        }
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }

    /// The floor keeps a token the provider may refuse; the refusal still discards it at once.
    #[tokio::test(start_paused = true)]
    async fn a_refused_token_is_discarded_within_the_floor() {
        let count = Arc::new(AtomicUsize::new(0));
        let source = TokenSource::new(None);
        let expired = Some(Duration::ZERO);
        let first = source.get(|| counting(&count, expired)).await.unwrap();
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(
            !source
                .get(|| counting(&count, expired))
                .await
                .unwrap()
                .fresh
        );
        // The provider answers the token with a refusal: the transport invalidates it.
        source.invalidate(first.generation).await.unwrap();
        let second = source.get(|| counting(&count, expired)).await.unwrap();
        assert!(second.fresh);
        assert_eq!(second.token.expose_secret(), "tok-2");
        assert_eq!(count.load(Ordering::SeqCst), 2);
        // A connection check that the identity service refuses discards it as well.
        let e = source
            .renew(|| async { Err::<Token, _>(Error::auth("refused")) })
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Auth);
        assert!(
            source
                .get(|| counting(&count, expired))
                .await
                .unwrap()
                .fresh
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_dropped_fetch_leaves_nothing_behind() {
        let source = Arc::new(TokenSource::new(None));
        let started = Arc::new(AtomicUsize::new(0));
        // The first caller's fetch never finishes; its future is dropped by the timeout.
        let first = {
            let started = started.clone();
            source.get(move || async move {
                started.fetch_add(1, Ordering::SeqCst);
                std::future::pending::<Result<Token, Error>>().await
            })
        };
        // A second caller is already waiting for the lock when the first is dropped.
        let waiter = {
            let source = source.clone();
            tokio::spawn(async move {
                source
                    .get(|| async { Ok(token("tok-after-cancel", None)) })
                    .await
                    .unwrap()
            })
        };
        assert!(
            tokio::time::timeout(Duration::from_secs(5), first)
                .await
                .is_err()
        );
        assert_eq!(started.load(Ordering::SeqCst), 1);
        let lease = waiter.await.unwrap();
        assert!(lease.fresh);
        assert_eq!(lease.token.expose_secret(), "tok-after-cancel");
        // The source works normally afterwards.
        let again = source
            .get(|| async { Ok(token("unused", None)) })
            .await
            .unwrap();
        assert!(!again.fresh);
        assert_eq!(again.token.expose_secret(), "tok-after-cancel");
    }

    #[tokio::test(start_paused = true)]
    async fn a_stop_ends_every_wait_for_another_calls_token_exchange() {
        // Another call renews the token, and its exchange takes a minute. Every wait of a
        // stopped call for the slot ends at the stop (design section 3.9): `get`, `renew`,
        // `invalidate` and `discard_rejected`.
        let source = Arc::new(TokenSource::new(None));
        let slow = {
            let source = Arc::clone(&source);
            tokio::spawn(async move {
                source
                    .renew(|| async {
                        tokio::time::sleep(Duration::from_secs(60)).await;
                        Ok(token("slow", None))
                    })
                    .await
                    .unwrap();
            })
        };
        tokio::task::yield_now().await;
        let start = Instant::now();
        let waits = 4;
        for which in 0..waits {
            let stop = crate::StopSignal::new();
            let fire = stop.clone();
            let source = &source;
            let (result, ()) = tokio::join!(
                crate::stop::run(&stop, || async move {
                    match which {
                        0 => source
                            .get(|| async { Ok(token("never", None)) })
                            .await
                            .map(drop),
                        1 => source
                            .renew(|| async { Ok(token("never", None)) })
                            .await
                            .map(drop),
                        2 => source.invalidate(1).await,
                        _ => {
                            let response = super::super::Response {
                                status: 200,
                                headers: reqwest::header::HeaderMap::new(),
                                body: bytes::Bytes::new(),
                                token_generation: Some(1),
                            };
                            source.discard_rejected(&response).await
                        }
                    }
                }),
                async {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    fire.stop();
                }
            );
            let e = result.unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Stopped, "wait {which}");
            assert_eq!(
                e.detail().unwrap().as_str(),
                crate::stop::at::TOKEN,
                "wait {which}"
            );
        }
        // Each stopped wait took the second until its stop, not the other call's minute.
        assert_eq!(start.elapsed(), Duration::from_secs(waits));
        slow.await.unwrap();
        // A grace period inside a settling section ends the wait as well.
        let stop = crate::StopSignal::new().with_grace(Duration::from_secs(2));
        let holder = {
            let source = Arc::clone(&source);
            tokio::spawn(async move {
                source
                    .renew(|| async {
                        tokio::time::sleep(Duration::from_secs(60)).await;
                        Ok(token("slow", None))
                    })
                    .await
                    .unwrap();
            })
        };
        tokio::task::yield_now().await;
        let start = Instant::now();
        let e = crate::stop::run(&stop, || async {
            stop.stop();
            crate::stop::settling(|| source.invalidate(1)).await
        })
        .await
        .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Stopped);
        assert_eq!(start.elapsed(), Duration::from_secs(2));
        holder.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_fetch_stores_nothing() {
        let source = TokenSource::new(None);
        let e = source
            .get(|| async { Err(Error::auth("refused")) })
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Auth);
        let lease = source
            .get(|| async { Ok(token("tok", None)) })
            .await
            .unwrap();
        assert!(lease.fresh);
        assert_eq!(lease.generation, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn invalidation_names_the_generation() {
        let source = TokenSource::new(None);
        let count = Arc::new(AtomicUsize::new(0));
        let first = source.get(|| counting(&count, None)).await.unwrap();
        source.invalidate(first.generation).await.unwrap();
        let second = source.get(|| counting(&count, None)).await.unwrap();
        assert!(second.fresh);
        assert_eq!(second.token.expose_secret(), "tok-2");
        // A late 401 for the first token does not discard the second.
        source.invalidate(first.generation).await.unwrap();
        let third = source.get(|| counting(&count, None)).await.unwrap();
        assert!(!third.fresh);
        assert_eq!(third.generation, second.generation);
        assert_eq!(count.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn an_implausibly_short_lifetime_is_logged_without_the_token() {
        let (capture, _guard) = crate::http::testing::echo::LogCapture::install();
        let source = TokenSource::new(None);
        let short = Some(Duration::from_secs(30));
        source
            .get(|| async { Ok(token("tok-short-canary", short)) })
            .await
            .unwrap();
        let normal = TokenSource::new(None);
        normal
            .get(|| async { Ok(token("tok-normal-canary", None)) })
            .await
            .unwrap();
        let warnings: Vec<_> = capture
            .entries()
            .into_iter()
            .filter(|e| e.level == tracing::Level::WARN)
            .collect();
        assert_eq!(warnings.len(), 1, "{}", capture.text());
        assert_eq!(warnings[0].field("lifetime_s"), Some("30"));
        assert!(!capture.text().contains("canary"), "{}", capture.text());
        // A stated lifetime of zero is logged once for the token, not once for every call that
        // uses it while it is kept.
        let expired = TokenSource::new(None);
        for _ in 0..3 {
            expired
                .get(|| async { Ok(token("tok-expired-canary", Some(Duration::ZERO))) })
                .await
                .unwrap();
        }
        let warnings: Vec<_> = capture
            .entries()
            .into_iter()
            .filter(|e| e.level == tracing::Level::WARN)
            .collect();
        assert_eq!(warnings.len(), 2, "{}", capture.text());
        assert_eq!(warnings[1].field("lifetime_s"), Some("0"));
        assert!(!capture.text().contains("canary"), "{}", capture.text());
    }

    #[test]
    fn lifetimes_from_timestamps() {
        let future = jiff::Timestamp::now()
            .checked_add(jiff::SignedDuration::from_secs(3600))
            .unwrap()
            .to_string();
        let left = lifetime_until(&future).unwrap();
        assert!(left > Duration::from_secs(3590) && left <= Duration::from_secs(3600));
        assert_eq!(lifetime_until("2000-01-01T00:00:00Z"), Some(Duration::ZERO));
        assert_eq!(
            lifetime_until("2099-01-01T00:00:00.123456+03:00").map(|d| d > Duration::ZERO),
            Some(true)
        );
        assert_eq!(lifetime_until("tomorrow"), None);
        assert!(!format!("{:?}", token("tok-canary", None)).contains("canary"));
    }
}
