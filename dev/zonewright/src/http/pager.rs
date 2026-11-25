//! The page loop, with hard limits on pages and on input (design section 5.4).
//!
//! A listing follows cursors, page numbers and tokens only; a URL returned by the provider is
//! never requested. A listing that would need more than [`MAX_PAGES`] pages, that reads more
//! than [`MAX_LISTING_BYTES`] of answers, or whose next cursor is one it has already read from,
//! fails with `Error::Protocol` instead of being returned in part.
//!
//! The loop sees items, not answers, so it cannot measure what it reads; the transport can. It
//! reports every response body it reads to the listing whose page is being fetched
//! ([`count`]), through a value the fetch's future carries (`crate::scoped`), and the loop adds
//! up what its fetches report.

use std::cell::Cell;
use std::future::Future;

use crate::error::Error;
use crate::redact::Detail;
use crate::scoped;

/// Most pages one listing reads.
pub(crate) const MAX_PAGES: u32 = 1000;

/// Most bytes of response bodies one listing reads, over all its pages: 64 MiB.
///
/// The page limit alone bounds a listing at [`MAX_PAGES`] answers of up to 4 MiB each, about
/// 4 GiB of input held as items, which a provider that keeps naming a next page could make the
/// client read. No listing of a real zone is near this limit: at 200 bytes for a record it is
/// more than 300 000 records. The limit is checked after each page, so a listing can pass it by
/// at most what one page fetch reads before it fails: the bodies of its attempts (at most three)
/// and of the token exchanges among them (at most two, of up to three attempts each), each body
/// at most 4 MiB.
pub(crate) const MAX_LISTING_BYTES: u64 = 64 * 1024 * 1024;

thread_local! {
    /// The bytes of response bodies read for the page being fetched.
    static READ: Cell<Option<u64>> = const { Cell::new(None) };
}

/// Reports a response body of `bytes` to the listing whose page is being fetched; called by the
/// transport for every body it reads. Outside a listing nothing happens.
pub(crate) fn count(bytes: usize) {
    count_bytes(u64::try_from(bytes).unwrap_or(u64::MAX));
}

fn count_bytes(bytes: u64) {
    scoped::update(&READ, |read| read.saturating_add(bytes));
}

/// One page of a listing: its items and the cursor of the next page, `None` on the last page.
#[derive(Debug)]
pub(crate) struct Page<T, C> {
    /// The items of this page.
    pub(crate) items: Vec<T>,
    /// The cursor of the next page.
    pub(crate) next: Option<C>,
}

/// Reads every page of a listing, starting at `first`, and returns all items in order.
///
/// `fetch` reads the page at a cursor. The cursor type is the provider's: a page number, an
/// offset, a token, or a compound (Route 53's next name and type). The helpers below compute the
/// next cursor for the styles in use.
///
/// A next cursor equal to the current one is a provider that does not advance, and one equal to
/// any cursor read from before, `first` included, is a provider that goes in a circle: both are
/// `Error::Protocol` as soon as the cursor is seen, before the page is read a second time. The
/// cursors of a sound listing never repeat: a page number or an offset grows, and a token names
/// one position. The cursors read from are kept for the comparison, at most [`MAX_PAGES`] of
/// them.
///
/// The response bodies the transport reads while `fetch` runs are added up, whatever requests
/// the fetch makes, and a listing that has read more than [`MAX_LISTING_BYTES`] is
/// `Error::Protocol` after the page that passed the limit. A listing read inside the fetch of
/// another one counts toward both.
pub(crate) async fn collect<T, C, F, Fut>(first: C, mut fetch: F) -> Result<Vec<T>, Error>
where
    C: Clone + PartialEq,
    F: FnMut(C) -> Fut,
    Fut: Future<Output = Result<Page<T, C>, Error>>,
{
    let mut items = Vec::new();
    let mut cursor = first;
    // The cursors of the pages read before the current one.
    let mut earlier: Vec<C> = Vec::new();
    let mut read: u64 = 0;
    for _ in 0..MAX_PAGES {
        // The scope's future holds the clone, not a reference to `cursor`: the listing then
        // needs `C: Send` to be `Send`, not `C: Sync`.
        let at = cursor.clone();
        let (page, bytes) = scoped::run(&READ, 0, || fetch(at)).await;
        // To the listing this one is a page fetch of, if any.
        count_bytes(bytes);
        let page = page?;
        read = read.saturating_add(bytes);
        if read > MAX_LISTING_BYTES {
            return Err(Error::Protocol {
                detail: Detail::constant(
                    "the listing is larger than 64 MiB, the limit of the client",
                ),
                maybe_applied: false,
            });
        }
        items.extend(page.items);
        match page.next {
            None => return Ok(items),
            Some(next) if next == cursor => {
                return Err(Error::Protocol {
                    detail: Detail::constant("the provider's pagination did not advance"),
                    maybe_applied: false,
                });
            }
            Some(next) if earlier.contains(&next) => {
                return Err(Error::Protocol {
                    detail: Detail::constant(
                        "the provider's pagination returned to a page already read",
                    ),
                    maybe_applied: false,
                });
            }
            Some(next) => earlier.push(std::mem::replace(&mut cursor, next)),
        }
    }
    Err(Error::Protocol {
        detail: Detail::constant("the listing has more than 1000 pages, the limit of the client"),
        maybe_applied: false,
    })
}

/// Page number with a total page count (pages counted from 1): the next page, if any.
pub(crate) fn next_page_of_total(page: u32, total_pages: u32) -> Option<u32> {
    (page < total_pages).then(|| page.saturating_add(1))
}

/// A page token, where an absent or empty token means the last page.
pub(crate) fn next_token(token: Option<String>) -> Option<String> {
    token.filter(|t| !t.is_empty())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;
    use crate::error::ErrorKind;

    #[tokio::test]
    async fn pages_are_read_until_the_last() {
        let calls = AtomicU32::new(0);
        let items = collect(1u32, |page| {
            calls.fetch_add(1, Ordering::SeqCst);
            async move {
                Ok(Page {
                    items: vec![page * 10, page * 10 + 1],
                    next: next_page_of_total(page, 3),
                })
            }
        })
        .await
        .unwrap();
        assert_eq!(items, [10, 11, 20, 21, 30, 31]);
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    /// A listing holds the future of its page fetch once: the scope that counts the bytes a
    /// fetch reads builds the fetch's future itself instead of taking it by value. The fetch
    /// here holds 4 KiB across an await point. Measured on aarch64-apple-darwin with rustc
    /// 1.100.0 and 1.99.1, debug and release: the listing adds 160 bytes; in 0.3.0 it added a copy
    /// of the fetch.
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn a_listing_holds_its_fetch_once() {
        /// Most bytes the listing may add to its fetch: room over the 160 measured.
        const LISTING: usize = 512;
        let fetch = |page: u32| async move {
            let buffer = std::hint::black_box([0u8; 4096]);
            tokio::task::yield_now().await;
            Ok(Page {
                items: vec![buffer.len()],
                next: next_page_of_total(page, 1),
            })
        };
        let alone = size_of_val(&fetch(1));
        let listing = size_of_val(&collect(1u32, fetch));
        assert!(alone >= 4096, "{alone}");
        assert!(
            listing <= alone + LISTING,
            "{listing} bytes for a listing whose fetch is {alone} bytes"
        );
    }

    #[tokio::test]
    async fn the_page_limit_is_an_error() {
        let calls = AtomicU32::new(0);
        let e = collect(0u64, |offset| {
            calls.fetch_add(1, Ordering::SeqCst);
            async move {
                Ok(Page {
                    items: vec![offset],
                    next: Some(offset + 1),
                })
            }
        })
        .await
        .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol);
        assert!(e.to_string().contains("1000 pages"), "{e}");
        assert_eq!(calls.load(Ordering::SeqCst), MAX_PAGES);
    }

    #[tokio::test]
    async fn a_cursor_that_does_not_advance_is_an_error() {
        let e = collect("t".to_owned(), |token| async move {
            Ok(Page::<u8, String> {
                items: Vec::new(),
                next: Some(token),
            })
        })
        .await
        .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol);
        let e = collect(1u32, |page| async move {
            Err::<Page<u8, u32>, _>(Error::transient(&format!("page {page}")))
        })
        .await
        .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Transient);
    }

    /// The cursors each fetch was called with, and the error of a listing whose page at a cursor
    /// names the next one by `next`.
    async fn walk(first: &str, next: fn(&str) -> &'static str) -> (Vec<String>, Error) {
        let calls = std::sync::Mutex::new(Vec::new());
        let e = collect(first.to_owned(), |cursor| {
            calls.lock().unwrap().push(cursor.clone());
            async move {
                Ok(Page {
                    items: vec![cursor.clone()],
                    next: Some(next(&cursor).to_owned()),
                })
            }
        })
        .await
        .unwrap_err();
        (calls.into_inner().unwrap(), e)
    }

    #[tokio::test]
    async fn a_cursor_that_repeats_an_earlier_one_is_an_error() {
        // A, B, then A again: the second page is the last one read.
        let (calls, e) = walk("A", |cursor| if cursor == "A" { "B" } else { "A" }).await;
        assert_eq!(e.kind(), ErrorKind::Protocol);
        assert!(e.to_string().contains("already read"), "{e}");
        assert_eq!(calls, ["A", "B"]);
        // A circle that does not include the first page: A, B, C, D, then B again.
        let (calls, e) = walk("A", |cursor| match cursor {
            "A" => "B",
            "B" => "C",
            "C" => "D",
            _ => "B",
        })
        .await;
        assert_eq!(e.kind(), ErrorKind::Protocol);
        assert!(e.to_string().contains("already read"), "{e}");
        assert_eq!(calls, ["A", "B", "C", "D"]);
        // A token listing starts without a token; an answer that names no token as the next
        // cursor leads back to the first page.
        let calls = AtomicU32::new(0);
        let e = collect(None::<String>, |token| {
            calls.fetch_add(1, Ordering::SeqCst);
            async move {
                Ok(Page::<u8, Option<String>> {
                    items: Vec::new(),
                    next: Some(token.is_none().then(|| "t".to_owned())),
                })
            }
        })
        .await
        .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    /// One mebibyte.
    const MIB: usize = 1024 * 1024;

    /// A listing of `pages` pages (0 for one that never ends) whose every fetch reads one
    /// answer of `page_bytes`: the result and the number of fetches.
    async fn listing(pages: u32, page_bytes: usize) -> (Result<Vec<u32>, Error>, u32) {
        let calls = AtomicU32::new(0);
        let result = collect(1u32, |page| {
            calls.fetch_add(1, Ordering::SeqCst);
            async move {
                // What the transport does when it has read the body of an answer.
                count(page_bytes);
                Ok(Page {
                    items: vec![page],
                    next: (page != pages).then(|| page + 1),
                })
            }
        })
        .await;
        (result, calls.load(Ordering::SeqCst))
    }

    #[tokio::test]
    async fn the_input_of_a_listing_is_bounded() {
        // A listing that never ends, one mebibyte a page: the page that passes 64 MiB fails it,
        // long before the page limit.
        let (result, calls) = listing(0, MIB).await;
        let e = result.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol);
        assert!(e.to_string().contains("larger than 64 MiB"), "{e}");
        assert_eq!(calls, 65);
        // Exactly at the limit is within it.
        let (result, calls) = listing(64, MIB).await;
        assert_eq!(result.unwrap().len(), 64);
        assert_eq!(calls, 64);
        // One byte more is not, also when it comes with the last page.
        let (result, calls) = listing(64, MIB + 1).await;
        assert_eq!(result.unwrap_err().kind(), ErrorKind::Protocol);
        assert_eq!(calls, 64);
        // Largest answers the transport reads: the listing ends after seventeen of them.
        let (result, calls) = listing(0, 4 * MIB).await;
        assert_eq!(result.unwrap_err().kind(), ErrorKind::Protocol);
        assert_eq!(calls, 17);
        // Small pages are bounded by the page limit as before.
        let (result, calls) = listing(0, 100).await;
        assert!(result.unwrap_err().to_string().contains("1000 pages"));
        assert_eq!(calls, MAX_PAGES);
    }

    #[tokio::test]
    async fn what_a_fetch_reads_is_counted_whatever_it_requests() {
        // Several answers within one fetch, across its await points: all of them are input of
        // the listing, each counted once.
        let calls = AtomicU32::new(0);
        let result = collect(1u32, |page| {
            calls.fetch_add(1, Ordering::SeqCst);
            async move {
                for _ in 0..3 {
                    count(MIB + MIB / 2);
                    tokio::task::yield_now().await;
                }
                Ok(Page {
                    items: vec![page],
                    next: Some(page + 1),
                })
            }
        })
        .await;
        assert_eq!(result.unwrap_err().kind(), ErrorKind::Protocol);
        // 4.5 MiB a fetch: the fifteenth passes 64 MiB.
        assert_eq!(calls.load(Ordering::SeqCst), 15);
        // Outside a listing a count goes nowhere, and each listing starts at zero.
        count(usize::MAX);
        let (result, _) = listing(3, MIB).await;
        assert_eq!(result.unwrap(), [1, 2, 3]);
    }

    #[tokio::test]
    async fn a_listing_inside_a_fetch_counts_toward_both() {
        // Each fetch of the outer listing reads an inner listing of eight pages of a mebibyte:
        // the outer one fails at its ninth fetch, although no inner listing is near the limit.
        let outer_calls = AtomicU32::new(0);
        let result = collect(1u32, |page| {
            outer_calls.fetch_add(1, Ordering::SeqCst);
            async move {
                let (inner, _) = listing(8, MIB).await;
                Ok(Page {
                    items: inner?,
                    next: Some(page + 1),
                })
            }
        })
        .await;
        let e = result.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol);
        assert!(e.to_string().contains("larger than 64 MiB"), "{e}");
        assert_eq!(outer_calls.load(Ordering::SeqCst), 9);
    }

    #[test]
    fn next_cursor_helpers() {
        assert_eq!(next_page_of_total(1, 3), Some(2));
        assert_eq!(next_page_of_total(3, 3), None);
        assert_eq!(next_page_of_total(1, 0), None);
        assert_eq!(next_token(Some("abc".to_owned())).as_deref(), Some("abc"));
        assert_eq!(next_token(Some(String::new())), None);
        assert_eq!(next_token(None), None);
    }
}
