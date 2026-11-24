//! The scrubber: removal of a client's secrets from text taken from a provider's answer (see the
//! parent module). Only HTTP provider clients take text from an answer into an error, so this is
//! compiled with `__http`.

// Design section 9.2: not every HTTP provider uses every part of the scrubber, so builds without
// `all-providers` allow unused code here; the build with all providers does not.
#![cfg_attr(not(feature = "all-providers"), allow(dead_code))]

use std::fmt;
use std::ops::Range;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use zeroize::Zeroizing;

use super::{DETAIL_MAX_BYTES, Detail, bound, is_unsafe_char};
use crate::error::ProviderCode;

/// Marker that takes the place of a removed secret.
pub(crate) const REDACTED: &str = "[redacted]";

/// The whole text of a [`Detail`] whose source quoted a credential in a spelling the scrubber
/// cannot replace in place (see [`Scrubber`]).
pub(crate) const WITHHELD: &str = "[redacted] (the provider's message was withheld: it quoted a credential in an encoding that cannot be removed in place)";

/// Rounds of decoding applied to a text before the scrubber concludes it holds no secret.
const DECODE_ROUNDS: u32 = 3;

/// The widest escape one of the [`DECODERS`] turns into a single byte: a character reference
/// such as `&#x00000061;`. A percent escape is 3 bytes and a JSON `\uXXXX` escape is 6.
const ESCAPE_MAX_BYTES: usize = 12;

/// How far the encoding of one byte of a needle can reach in the text: the widest escape in
/// each of the [`DECODE_ROUNDS`] rounds, 1728 bytes.
const LOOKAHEAD_PER_BYTE: usize = ESCAPE_MAX_BYTES.pow(DECODE_ROUNDS);

/// Longest prefix of a scrubbed text that is decoded and searched again (see [`window`]): 64 KiB.
const DECODE_WINDOW_MAX: usize = 64 * 1024;

/// The most bytes of text a [`Detail`] is made from: four for each of its bytes (see [`bound`]).
const TAKEN_MAX: usize = 4 * DETAIL_MAX_BYTES;

/// How many bytes at the end of a decoded layer of a prefix of a text can differ from the same
/// layer of the whole text: each of the [`DECODE_ROUNDS`] rounds adds at most the bytes of an
/// escape that the end of the prefix cut, one less than [`ESCAPE_MAX_BYTES`]. 33 bytes; the
/// argument is on [`ends_in_needle_head`].
const CUT_TAIL_MAX: usize = (ESCAPE_MAX_BYTES - 1) * 3;

const _: () = assert!(DECODE_ROUNDS == 3);

// The part of a text a `Detail` is made from is always decoded whole.
const _: () = assert!(TAKEN_MAX <= DECODE_WINDOW_MAX);

// The part of a text a `Detail` is made from ends more than a marker before the end of a
// beginning of the redacted text that is long enough for the decoded check (see [`detail_reach`]),
// so the range of a marker that the part ends in is known whole (see [`detail_from`]).
const _: () = assert!(TAKEN_MAX + REDACTED.len() < DECODE_WINDOW_MAX);
const _: () = assert!(REDACTED.len() < LOOKAHEAD_PER_BYTE);

// Where the limit cuts the look-ahead, the head of a needle that the decoded check takes for a
// credential whose encoding goes on behind the prefix is never empty: an empty head would be found
// at the end of every text. The prefix is at most 3 bytes shorter than the limit, for a character
// boundary.
const _: () = assert!((DECODE_WINDOW_MAX - 3 - TAKEN_MAX) / LOOKAHEAD_PER_BYTE >= 2);

/// Identifies one source of secrets obtained at run time, such as one token cache or one signer
/// of assertions. The scrubber keeps the current and the previous secret of every slot, so that
/// a client with several token sources never loses the coverage of a live token.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct SecretSlot(u64);

impl SecretSlot {
    /// A slot no other slot in the process equals.
    pub(crate) fn new() -> SecretSlot {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        SecretSlot(NEXT.fetch_add(1, Ordering::Relaxed))
    }
}

/// Removes the secrets of one client from text taken from a provider's answer.
///
/// Created in the client's constructor from every field of its credentials; every token the client
/// obtains at run time and every signed assertion it sends is added with [`Scrubber::remember`]
/// under the [`SecretSlot`] of its source, which keeps that source's current and previous secret.
///
/// Matching works in two ways.
///
/// 1. Encoded needles, replaced in place. For each secret the scrubber searches for the spellings
///    in which an API most often echoes it:
///    - verbatim;
///    - `application/x-www-form-urlencoded` (WHATWG serializer), with `+` and with `%20` for a
///      space;
///    - RFC 3986 percent-encoding (unreserved characters kept, uppercase hex), the encoding of
///      the crate's own URL builder;
///    - as the inside of a JSON string;
///    - JSON with `\/` and lowercase `\uXXXX` escapes for non-ASCII characters (the PHP
///      `json_encode` default);
///    - XML-escaped;
///    - each of these once more for the secret as a request carries it in a form body, a query
///      or a path (form-urlencoded with `+` and with `%20`, RFC 3986 percent-encoded): an API
///      that echoes the value it received writes the encoded value in its own encoding, so the
///      secret is quoted encoded twice;
///    - and, for the truncation rule only in effect, each of these with its unsafe characters
///      replaced by spaces, the way [`Detail`] cleans them.
///
///    Every secret is spelled in all of these ways, whether it was given at construction or
///    registered at run time, and a credential field is registered once, as one secret.
///
///    Every occurrence of any spelling, including overlapping ones, is replaced by `[redacted]`;
///    overlapping or adjacent occurrences become one marker. Empty secrets are ignored.
/// 2. A decoded haystack, for every other dialect (lowercase percent-hex, other percent-encoding
///    safe sets, numeric XML character references, partial escaping, uppercase or extra JSON
///    `\u` escapes, JSON inside JSON, form-encoded JSON). After the replacement above, the text
///    is decoded — percent-decoding of any hex case with and without `+` for a space, XML entity
///    decoding (the five named entities, decimal and hexadecimal references), JSON string
///    unescaping — in every combination, up to three rounds deep. If any needle appears in any
///    decoded layer, the secret cannot be cut out in place, and the whole [`Detail`] becomes the
///    constant [`WITHHELD`] text. A decoded layer is searched as it is and, for a secret with a
///    space in it, once more with its unsafe characters replaced by spaces: an answer can quote
///    such a secret with a line break in the place of the space and another character escaped.
///
///    What is decoded is a prefix of the text: the part the `Detail` is made from, and a
///    look-ahead behind it for a secret whose encoding begins in that part and ends after the
///    cut. The first is measured in bytes of the text, not of the `Detail`: a control or
///    formatting character of two or three bytes becomes a one-byte space, so the 512 bytes of a
///    `Detail` can come from up to 1536 bytes of text. The look-ahead is 1728 bytes for every
///    byte of the longest needle: the widest escape a decoder reads is 12 bytes for one byte (a
///    character reference such as `&#x00000061;`), and three rounds undo three such escapes
///    nested. The whole prefix is at most 64 KiB, so the work is bounded by 84 decoded layers
///    of at most 64 KiB, each searched for every needle, and at most once more cleaned. A secret found anywhere in the prefix
///    withholds the `Detail`, also when the `Detail` would not have shown it.
///
///    Where the 64 KiB end the look-ahead before its full length and the text goes on, the
///    encoding of a secret can begin in the part the `Detail` shows and end behind the prefix.
///    It is found by its head. The prefix and each of its decoded layers are then also searched
///    at their end for the beginning of a needle: the `Detail` is withheld when one of them
///    ends with the first bytes of a needle, at least 35 of them, followed by at most 33 other
///    bytes. Every encoding that begins in the part shown and is not decoded to its end leaves
///    such a head ([`ends_in_needle_head`] has the argument), so no part of it reaches a
///    `Detail`. A text is withheld by this rule without quoting a secret only when the first
///    64 KiB of it, decoded, end in 35 or more bytes with which a registered secret begins.
///
/// 3. A secret inside another. Both ways read the text after the replacement in place, and a
///    marker can stand in the middle of what spells another secret. Where one registered secret
///    is part of another (a login inside a password, an account identifier at the beginning of
///    a key) and a text quotes the longer one in a dialect of the second way, the shorter one
///    matches inside the encoding and its marker breaks it: no decoded layer holds the longer
///    secret any more. For each secret that holds another one found in the text, the text is
///    therefore also redacted for that secret alone, with everything else left as the provider
///    wrote it, and this text is decoded and searched for the secret as above, and cleaned and
///    searched for it once more ([`hidden_by_a_secret_inside`]). A find withholds the
///    [`Detail`]. A client none of whose secrets is part of another never makes this check, and
///    another client makes it only for a text that quotes the inner secret near the part shown:
///    one more decoded prefix for each secret that holds a secret found.
///
///    Not found, stated plainly, is an encoding of the second way that a marker breaks for
///    another reason: two secrets that overlap in the text without one being part of the other
///    (the end of one is the beginning of the next), and a secret that matches inside the
///    escapes of an encoding, as a secret `2f` does in `%2f`. And [`Scrubber::scrub`] replaces
///    in place only, so a text taken from a body after it holds the marker already, and
///    [`Scrubber::detail`] cannot make this check for it.
///
/// Only the beginning of a text is read for a [`Detail`]. What can reach its 512 bytes ends with
/// the look-ahead of the decoded check, so [`Scrubber::detail`] searches about 64 KiB of a text
/// and twice the longest needle behind them, whatever the length of the text, and its result is
/// the one the whole text gives ([`redact_start`] has the argument). The check for a secret
/// inside another reads as much again for each secret it is made for, behind the place where
/// the part shown ends. [`Scrubber::scrub`] reads all of its text.
///
/// [`Scrubber::code`] applies a further check of its own, described there.
///
/// The needles are held in zeroizing memory, and `Debug` prints none of them.
///
/// A scrub does not hold a lock. The secrets registered at run time are in a list that is never
/// changed: [`Scrubber::remember`] puts a new list in the place of the old one, and a scrub takes
/// the list that is in place when it begins and works on it for as long as it likes, so it
/// removes every secret registered before it began. The lock guards the place alone, for the
/// time of taking or putting a list. A list refers to its secrets by counted pointers: each
/// secret and each of its spellings exists once, whatever the number of lists and of scrubs
/// under way, and neither a registration nor a scrub copies secret material. A secret is wiped
/// when the scrubber has forgotten it and the last scrub that began before that has ended. (A
/// copy of the needles for each scrub, wiped at its end, would have multiplied the secrets by
/// the scrubs under way.)
pub(crate) struct Scrubber {
    /// The spellings of each secret given at construction, one list for a secret.
    fixed: Vec<Vec<Zeroizing<String>>>,
    /// The spellings of the fixed secrets that drop a provider code, ASCII-lowercased.
    fixed_code: Vec<Zeroizing<String>>,
    /// The list of the secrets registered at run time that is in place now.
    runtime: Mutex<Arc<Vec<SlotEntry>>>,
}

/// The secrets of one [`SecretSlot`]. A copy shares the secrets.
#[derive(Clone)]
struct SlotEntry {
    slot: u64,
    current: Arc<RuntimeSecret>,
    previous: Option<Arc<RuntimeSecret>>,
}

/// A secret registered at run time with its spellings. It is made once and never copied or
/// changed; every field wipes itself when the last pointer to the secret is dropped.
struct RuntimeSecret {
    secret: Zeroizing<String>,
    spellings: Vec<Zeroizing<String>>,
    /// The spellings that drop a provider code, ASCII-lowercased.
    code_spellings: Vec<Zeroizing<String>>,
}

impl fmt::Debug for Scrubber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Scrubber").finish_non_exhaustive()
    }
}

impl Scrubber {
    /// A scrubber for the given secrets; empty ones are ignored.
    pub(crate) fn new<'a>(secrets: impl IntoIterator<Item = &'a str>) -> Scrubber {
        let mut secrets: Vec<&str> = secrets.into_iter().collect();
        // A secret given twice is one secret.
        let mut distinct = Vec::with_capacity(secrets.len());
        secrets.retain(|secret| {
            let first = !secret.is_empty() && !distinct.contains(secret);
            if first {
                distinct.push(*secret);
            }
            first
        });
        let fixed: Vec<Vec<Zeroizing<String>>> = secrets.iter().copied().map(spellings).collect();
        let mut fixed_code: Vec<Zeroizing<String>> =
            secrets.iter().copied().flat_map(code_spellings).collect();
        sort_longest_first(&mut fixed_code);
        Scrubber {
            fixed,
            fixed_code,
            runtime: Mutex::new(Arc::new(Vec::new())),
        }
    }

    /// Registers a secret obtained at run time (a token, a signed assertion) as the current
    /// secret of `slot`; the slot's previous current secret stays registered as its previous
    /// one, and the one before is forgotten. Registering the slot's current secret again costs a
    /// comparison and changes nothing.
    ///
    /// It never waits for a scrub. The comparison and the making of the spellings happen outside
    /// the lock; under it, a new list is made from the pointers of the list in place and put in
    /// its place.
    pub(crate) fn remember(&self, slot: &SecretSlot, secret: &str) {
        if secret.is_empty() {
            return;
        }
        let is_current = |list: &[SlotEntry]| {
            list.iter()
                .any(|entry| entry.slot == slot.0 && entry.current.secret.as_str() == secret)
        };
        if is_current(&self.registered()) {
            return;
        }
        let fresh = Arc::new(RuntimeSecret {
            secret: Zeroizing::new(secret.to_owned()),
            spellings: spellings(secret),
            code_spellings: code_spellings(secret),
        });
        // A panic while the lock was held cannot leave anything half-done that matters here:
        // the list in place is whole before the assignment and whole after it.
        let mut runtime = self.runtime.lock().unwrap_or_else(PoisonError::into_inner);
        // The list is read again under the lock that guards its replacement, so registrations
        // that run at the same time each build on the other's list, and none is lost.
        if is_current(&runtime) {
            return;
        }
        let mut list: Vec<SlotEntry> = Vec::with_capacity(runtime.len().saturating_add(1));
        list.extend(runtime.iter().cloned());
        match list.iter_mut().find(|entry| entry.slot == slot.0) {
            Some(entry) => {
                let old = std::mem::replace(&mut entry.current, fresh);
                entry.previous = Some(old);
            }
            None => list.push(SlotEntry {
                slot: slot.0,
                current: fresh,
                previous: None,
            }),
        }
        let replaced = std::mem::replace(&mut *runtime, Arc::new(list));
        drop(runtime);
        // Outside the lock: this wipes a forgotten secret when no scrub is using it.
        drop(replaced);
    }

    /// The list of the secrets registered at run time that is in place now. The lock is held
    /// for the time it takes to count one more pointer to the list.
    fn registered(&self) -> Arc<Vec<SlotEntry>> {
        Arc::clone(&self.runtime.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// The text with every registered secret replaced, not bounded. For bodies that are parsed
    /// after scrubbing; only encoded needles are replaced here. The text taken from the parsed
    /// body then goes through [`Scrubber::detail`], which applies the decoded check as well.
    pub(crate) fn scrub(&self, text: &str) -> String {
        self.with_needles(|needles| redact(text, &needles.all))
    }

    /// A [`Detail`] from text taken from a provider's answer.
    ///
    /// Order: replace encoded needles; replace unsafe characters by spaces and truncate to 512
    /// bytes on a character boundary; if a needle is found in a decoded layer of the part of the
    /// text this used, or of the look-ahead behind it (see [`window`]), return [`WITHHELD`]
    /// instead, and the same if the look-ahead was cut and ends in the head of a needle. The
    /// same when the cleaned text, or a decoded layer once it is cleaned, holds a needle that
    /// it did not hold before: an unsafe character stood where the secret has a space. The same again when a secret that only decoding or
    /// cleaning finds has another secret inside it, whose marker hides it from both checks (see
    /// [`hidden_by_a_secret_inside`]). When the text was cut, a trailing fragment that is a
    /// prefix of any registered spelling is removed as well, so that the head of a secret cut by
    /// the limit is not exposed.
    ///
    /// The result is that of these steps applied to the whole text, but only as much of the
    /// text is read as can reach it (see [`detail_reach`] and [`redact_start`]): a `Detail` of
    /// 512 bytes from an error body of megabytes costs the search of some 64 KiB of it.
    pub(crate) fn detail(&self, text: &str) -> Detail {
        self.with_needles(|needles| {
            // Only a beginning of the text can reach the `Detail`; no more of it is searched.
            let need = detail_reach(longest(&needles.all));
            let redacted = redact_start(text, &needles.all, need);
            detail_from(text, &redacted, needles)
        })
    }

    /// A [`ProviderCode`] from the text of the field a provider defines as its error code.
    ///
    /// There is no code when any of these holds:
    ///
    /// - [`Scrubber::detail`] changes the text in any way: a spelling of a registered secret
    ///   that it removes or withholds (see [`Scrubber`]), a character cleaned, the text cut;
    /// - the text contains, compared ASCII-case-insensitively, a non-empty secret registered now
    ///   (given to [`Scrubber::new`], or the current or previous secret of a slot);
    ///   the lowercase or uppercase hexadecimal spelling of its UTF-8 bytes; or its base64
    ///   spelling in the standard or the URL-safe alphabet (RFC 4648 sections 4 and 5), with or
    ///   without padding; or one of these for the secret form-urlencoded or percent-encoded, as
    ///   a request carries it;
    /// - the text breaks the alphabet or length rules of [`ProviderCode`].
    ///
    /// A text that holds only part of a secret, or a spelling not listed here, is not detected
    /// by these checks.
    pub(crate) fn code(&self, text: &str) -> Option<ProviderCode> {
        if self.detail(text).as_str() != text {
            return None;
        }
        if self.holds_code_spelling(text) {
            return None;
        }
        ProviderCode::new(text)
    }

    /// True when `text` contains, ASCII-case-insensitively, one of the spellings of a registered
    /// secret that [`Scrubber::code`] compares (see [`code_spellings`]).
    fn holds_code_spelling(&self, text: &str) -> bool {
        let lower = text.to_ascii_lowercase();
        let runtime = self.registered();
        self.fixed_code
            .iter()
            .chain(runtime.iter().flat_map(|entry| {
                entry
                    .current
                    .code_spellings
                    .iter()
                    .chain(entry.previous.iter().flat_map(|p| p.code_spellings.iter()))
            }))
            .any(|needle| lower.contains(needle.as_str()))
    }

    /// Runs `f` with every needle, fixed and run-time: the secrets registered before the call.
    /// No lock is held while `f` runs; the needles are borrowed from the list that was in place
    /// when the call began, which lives until `f` returns.
    fn with_needles<R>(&self, f: impl FnOnce(&Needles<'_>) -> R) -> R {
        let runtime = self.registered();
        let mut needles = Needles {
            all: Vec::new(),
            secrets: Vec::new(),
        };
        let lists = self.fixed.iter().chain(runtime.iter().flat_map(|entry| {
            std::iter::once(&entry.current.spellings)
                .chain(entry.previous.iter().map(|previous| &previous.spellings))
        }));
        for spellings in lists {
            let from = needles.all.len();
            needles
                .all
                .extend(spellings.iter().map(|needle| needle.as_str()));
            needles.secrets.push(from..needles.all.len());
        }
        f(&needles)
    }
}

/// The needles of one scrub: the spellings of every registered secret.
struct Needles<'a> {
    /// Every spelling of every secret. The same spelling can stand here more than once, for
    /// two secrets that share it; the search finds the same either way.
    all: Vec<&'a str>,
    /// For each secret, where its spellings stand in `all`.
    secrets: Vec<Range<usize>>,
}

impl<'a> Needles<'a> {
    /// The spellings of each secret, one slice for a secret.
    fn by_secret(&self) -> impl Iterator<Item = &[&'a str]> {
        self.secrets
            .iter()
            .map(|place| self.all.get(place.clone()).unwrap_or(&[]))
    }
}

/// The length of the longest needle.
fn longest(needles: &[&str]) -> usize {
    needles.iter().map(|needle| needle.len()).max().unwrap_or(0)
}

/// How many leading bytes of a redacted text can reach the [`Detail`] made from it. This is the
/// one place that says so, and [`detail_from`] reads no further:
///
/// - the part the `Detail` is made from, at most [`TAKEN_MAX`];
/// - behind it the look-ahead of the decoded check, [`LOOKAHEAD_PER_BYTE`] for each byte of the
///   longest needle, the two together at most [`DECODE_WINDOW_MAX`] (see [`window`]);
/// - one byte more, which tells a text that ends there from one that goes on. The bounding step
///   and the decoded check both ask that, and neither asks what the rest is.
///
/// [`redact_start`] adds what it takes to know that much of the redacted text.
fn detail_reach(longest_needle: usize) -> usize {
    TAKEN_MAX
        .saturating_add(look_ahead(longest_needle))
        .min(DECODE_WINDOW_MAX)
        .saturating_add(1)
}

/// The steps of [`Scrubber::detail`] behind the replacement of the encoded needles.
///
/// `redacted` is what [`redact`] made of `text`, or a beginning of that at least
/// [`detail_reach`] bytes long, with the ranges it replaced. The result is the same for both:
/// the bounding step reads at most [`TAKEN_MAX`] bytes and one character behind them, the
/// decoded check reads the [`window`], and each of the two asks otherwise only whether the text
/// goes on behind what it read. The check for a secret inside another reads `text` itself, and
/// takes from `redacted` only the place where the part shown ends (see
/// [`hidden_by_a_secret_inside`]).
fn detail_from(text: &str, redacted: &Redacted, needles: &Needles<'_>) -> Detail {
    let all = needles.all.as_slice();
    let scrubbed = redacted.text.as_str();
    // The decoded check covers the bytes of the text the `Detail` is made from, and the
    // bounding step is what counts them: there is no second count that could differ.
    let (mut out, taken) = bound(scrubbed);
    if hidden_in_decoded(&window(scrubbed, taken, longest(all)), all) {
        return Detail::constant(WITHHELD);
    }
    // Cleaning can spell a needle that was not in the text: a secret with a space in it, quoted
    // with a line break or another unsafe character in the place of that space, is no needle
    // until the character becomes a space. Every needle that was in the text is a marker by
    // now, so one found between the markers was made here.
    if formed_by_cleaning(&out, all) {
        return Detail::constant(WITHHELD);
    }
    // Both checks read the text after the replacement, and a marker in the place of one secret
    // can stand in the middle of what spells another. Without a replacement there is no marker.
    // The part shown ends at most `TAKEN_MAX` bytes into the redacted text, more than a marker
    // before the end of a beginning of it, so every range up to there is one of the whole text.
    if !redacted.ranges.is_empty() {
        let shown = source_end(&redacted.ranges, taken);
        if hidden_by_a_secret_inside(text, shown, needles) {
            return Detail::constant(WITHHELD);
        }
    }
    if taken < scrubbed.len() {
        strip_cut_prefix(&mut out, all);
    }
    Detail(out.into_boxed_str())
}

/// How many leading bytes of a text its redacted form was made from, up to the first `len`
/// bytes of that form. `ranges` are the ranges of the text that were replaced, in order (see
/// [`Redacted`]). A marker that the `len` bytes hold in part or whole counts with all of its
/// range, and a marker that begins where they end counts with none of it.
fn source_end(ranges: &[(usize, usize)], len: usize) -> usize {
    // What was read of the text, and what that made of the redacted form.
    let mut read = 0_usize;
    let mut made = 0_usize;
    for &(start, end) in ranges {
        let kept = start.saturating_sub(read);
        if made.saturating_add(kept) >= len {
            break;
        }
        made = made.saturating_add(kept).saturating_add(REDACTED.len());
        read = end;
        if made >= len {
            return read;
        }
    }
    read.saturating_add(len.saturating_sub(made))
}

/// True when a secret that is quoted in an encoding only the decoded check finds, or that only
/// cleaning spells, would be shown in part because another secret stands inside it and was
/// replaced in place. `shown` is how many leading bytes of `text` the [`Detail`] is made from
/// (see [`source_end`]).
///
/// The case: two registered secrets of which one is part of the other, such as a login inside
/// a password or an account identifier at the beginning of a key, and a text that quotes the
/// longer one with lowercase percent escapes. No spelling of the longer one matches, the
/// shorter one matches inside it, and the marker that takes its place breaks the encoding: no
/// decoded layer of the redacted text holds the longer secret any more, and what is left of it
/// on both sides of the marker would be shown.
///
/// The check, for every secret that has a spelling with a spelling of another secret inside it,
/// where that other spelling occurs near the part shown: the text is redacted with the
/// spellings of this one secret alone, so that everything else stands as the provider wrote it,
/// and the decoded check is made on that text for this secret. The same text, cleaned, is
/// searched for it between the markers, for the secret that only cleaning spells. The window
/// is the one of [`window`], measured from the place in that text where the part shown ends,
/// and a look-ahead that the limit cuts is searched for the head of the secret as there.
///
/// Why this finds the case. Take an encoding of a secret that begins in the part shown, with
/// spellings of other secrets inside it. With the other secrets left standing it is whole, and
/// it begins in the part shown of the text redacted for this secret alone, so the argument of
/// [`window`] and [`ends_in_needle_head`] applies to that text as it applies to the redacted
/// text when no secret is inside another. Where the part shown is too long for the window,
/// because much of it is other secrets left standing, the head to search for becomes short or
/// empty and the answer is that a secret is hidden.
///
/// Whether the check is made for a secret is decided from the text, not from the registered
/// secrets alone, so that a client pays for it only when an answer quotes a secret that is part
/// of another: the spellings found in the text up to the end of the look-ahead behind the part
/// shown, and one longest needle more for an occurrence that begins there. A marker further on
/// leaves the redacted text as it was up to the end of its window, and the decoded check of
/// [`detail_from`] has found the encoding or its head. Every secret has the same set of
/// spellings (see [`spellings`]), and every encoding of this module maps a character to its
/// escape without regard to its neighbors, also where two of them are applied one after the
/// other. So a secret that is part of another has, for each spelling that can be found, the same
/// spelling of the other around it. This holds because a secret is one entry of the list
/// whatever its source: were an encoding of a secret registered as a secret of its own, its
/// spellings would reach one encoding further than those of a plain secret around it, and no
/// spelling of the outer one would hold them.
///
/// What it does not find is stated on [`Scrubber`]: two secrets that overlap without one being
/// part of the other, and a secret that matches inside the escapes of an encoding.
fn hidden_by_a_secret_inside(text: &str, shown: usize, needles: &Needles<'_>) -> bool {
    let all = needles.all.as_slice();
    let near = shown
        .saturating_add(look_ahead(longest(all)).min(DECODE_WINDOW_MAX))
        .saturating_add(longest(all));
    let near = text.get(..text.floor_char_boundary(near)).unwrap_or(text);
    let found: Vec<&str> = all
        .iter()
        .copied()
        .filter(|needle| !needle.is_empty() && near.contains(needle))
        .collect();
    let part_shown = text.get(..shown).unwrap_or(text);
    holding_another(needles, &found).any(|own| {
        // No occurrence straddles the end of the part shown: it would be inside a range the
        // `Detail` was made from, and the part shown ends where such a range ends.
        let replaced = occurrences(part_shown, own);
        let removed: usize = replaced
            .iter()
            .map(|&(start, end)| end.saturating_sub(start))
            .sum();
        // The length of the part shown once it is redacted for this secret alone.
        let taken = part_shown
            .len()
            .saturating_sub(removed)
            .saturating_add(replaced.len().saturating_mul(REDACTED.len()));
        let longest = longest(own);
        let need = taken
            .saturating_add(look_ahead(longest))
            .min(DECODE_WINDOW_MAX)
            .saturating_add(1);
        let redacted = redact_start(text, own, need);
        let window = window(&redacted.text, taken, longest);
        if hidden_in_decoded(&window, own) {
            return true;
        }
        let cleaned = clean(window.text);
        formed_by_cleaning(&cleaned, own)
            || window
                .cut_head
                .is_some_and(|min| ends_in_needle_head(&cleaned, own, min))
    })
}

/// The secrets, each as its spellings, that have a spelling with one of `found` inside it
/// which is not a spelling of the same secret.
fn holding_another<'n, 'a>(
    needles: &'n Needles<'a>,
    found: &'n [&'a str],
) -> impl Iterator<Item = &'n [&'a str]> {
    needles.by_secret().filter(|own| {
        found
            .iter()
            .filter(|inner| !own.contains(inner))
            .any(|inner| own.iter().any(|needle| needle.contains(inner)))
    })
}

/// The look-ahead of the decoded check for a needle of `longest_needle` bytes, before the limit
/// of [`DECODE_WINDOW_MAX`] is applied to it and the part in front of it.
fn look_ahead(longest_needle: usize) -> usize {
    longest_needle.saturating_mul(LOOKAHEAD_PER_BYTE)
}

/// The part of a scrubbed text that the decoded check reads (see [`window`]).
struct Window<'a> {
    /// The prefix of the text that is decoded.
    text: &'a str,
    /// Set when [`DECODE_WINDOW_MAX`], and not the end of the text, ended the look-ahead before
    /// its full length: the shortest head of a needle that stands for a credential whose
    /// encoding goes on behind the prefix (see [`ends_in_needle_head`]).
    cut_head: Option<usize>,
}

/// The prefix of `text` that is decoded, on a character boundary.
///
/// It holds the `taken` leading bytes the [`Detail`] is made from (see [`bound`]), so that
/// everything the `Detail` shows has been decoded, and behind them [`LOOKAHEAD_PER_BYTE`] bytes
/// per byte of the longest needle, so that an encoding of a needle that begins in the part taken
/// is inside the prefix up to its end. The whole is at most [`DECODE_WINDOW_MAX`], which cuts
/// the look-ahead only: the part a `Detail` is taken from is always shorter. Where it does cut
/// the look-ahead of a text that goes on, the result says so with the length of the head to
/// search for.
///
/// [`hidden_by_a_secret_inside`] asks for the prefix of a text in which secrets were left
/// standing, where `taken` can be longer than [`TAKEN_MAX`] and than the limit. The head is
/// then shorter than [`ends_in_needle_head`] states, down to no byte at all when the limit
/// leaves no look-ahead, and a head of no bytes is found at the end of every text: the answer
/// errs toward a secret that is hidden.
fn window(text: &str, taken: usize, longest_needle: usize) -> Window<'_> {
    let reach = taken.saturating_add(look_ahead(longest_needle));
    let want = reach.min(DECODE_WINDOW_MAX);
    if text.len() <= want {
        return Window {
            text,
            cut_head: None,
        };
    }
    let mut end = want;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    // With the whole look-ahead inside the prefix, an encoding that begins in the part taken
    // ends on a character boundary at or before `want`, so at or before `end`.
    let cut_head =
        (want < reach).then(|| (end.saturating_sub(taken) / LOOKAHEAD_PER_BYTE).saturating_sub(1));
    Window {
        text: text.get(..end).unwrap_or(""),
        cut_head,
    }
}

/// The decoders of the decoded check.
const DECODERS: &[fn(&str) -> Option<String>] = &[
    percent_decode_plus,
    percent_decode_keep_plus,
    entity_decode,
    json_unescape,
];

/// True when some needle occurs in a layer obtained from the window's text by up to
/// [`DECODE_ROUNDS`] rounds of the [`DECODERS`] in every combination, or when the window's
/// look-ahead was cut and its text or one of those layers ends in the head of a needle (see
/// [`ends_in_needle_head`]).
///
/// A layer that holds an unsafe character is searched once more with those characters replaced
/// by spaces, the way a [`Detail`] cleans them, when a needle has a space in it. The cleaned
/// form is searched only: the next round decodes the layer as it is. The window's text itself is
/// not searched here; [`detail_from`] searches its cleaned form between the markers.
///
/// Every text that up to [`DECODE_ROUNDS`] decoders make of the window's text, one after the
/// other, is among the layers searched or is the window's text itself: a decoder that changes
/// nothing adds no layer, and a layer that was met before was searched and decoded further when
/// it was met, in an earlier round or the same one.
fn hidden_in_decoded(window: &Window<'_>, needles: &[&str]) -> bool {
    if needles.is_empty() {
        return false;
    }
    let cut = |layer: &str| {
        window
            .cut_head
            .is_some_and(|min| ends_in_needle_head(layer, needles, min))
    };
    if cut(window.text) {
        return true;
    }
    // Cleaning can spell a needle in a decoded layer as it can in the text: a secret with a
    // space in it, quoted with an unsafe character in the place of the space and another
    // character escaped, is in no layer until that character becomes a space. Only a needle
    // with a space in it can be spelled so, and only in a layer that has an unsafe character.
    let spaced = needles.iter().any(|needle| needle.contains(' '));
    let cleaned_holds = |layer: &str| {
        if !spaced || !layer.chars().any(is_unsafe_char) {
            return false;
        }
        let cleaned = clean(layer);
        needles.iter().any(|n| !n.is_empty() && cleaned.contains(n)) || cut(&cleaned)
    };
    let mut seen: Vec<String> = Vec::new();
    let mut frontier: Vec<String> = vec![window.text.to_owned()];
    for _ in 0..DECODE_ROUNDS {
        let mut next = Vec::new();
        for layer in &frontier {
            for decode in DECODERS.iter() {
                let Some(decoded) = decode(layer) else {
                    continue;
                };
                if seen.contains(&decoded) {
                    continue;
                }
                if needles.iter().any(|n| !n.is_empty() && decoded.contains(n))
                    || cut(&decoded)
                    || cleaned_holds(&decoded)
                {
                    return true;
                }
                seen.push(decoded.clone());
                next.push(decoded);
            }
        }
        if next.is_empty() {
            break;
        }
        frontier = next;
    }
    false
}

/// True when `layer`, with at most [`CUT_TAIL_MAX`] bytes left out at its end, ends with the
/// first `min` or more bytes of a needle. `layer` is the prefix of a text whose look-ahead
/// [`DECODE_WINDOW_MAX`] cut (see [`window`]), or a decoded layer of that prefix.
///
/// This finds every needle whose encoding begins in the part of the text a [`Detail`] shows and
/// ends behind the prefix. The argument, with `len` for the length of the prefix and `taken` for
/// the length of the part shown:
///
/// - Each of the [`DECODERS`] reads its input from left to right in steps. A step begins at a
///   character, is decided by at most [`ESCAPE_MAX_BYTES`] bytes from there, consumes no more
///   than those, and writes one character that is not longer than what it consumed: a
///   character kept as it is, the character an escape or a run of percent escapes stands for,
///   which is shorter than they are, or U+FFFD, three bytes, for at least three bytes of
///   escapes that stand for no character.
/// - So a decoder treats a prefix of a text as it treats the whole text, except in the steps
///   that begin in the last 11 bytes of the prefix: what it makes of the prefix is a beginning
///   of what it makes of the whole text, followed by at most 11 bytes of its own. Round after
///   round, a layer of the prefix is a beginning of the same layer of the whole text followed
///   by at most 11, 22 and 33 bytes, and that beginning is made from all of the prefix except
///   at most 11, then 11 + 11 x 12, then 11 + 11 x 12 + 11 x 144 = 1727 bytes at its end.
/// - A step writes at least one byte for at most 12 it consumes, so three rounds make at least
///   one byte of every 1728 bytes of text that follow one another.
/// - Take a needle that stands in a layer of the whole text, made from text that begins before
///   `taken` and ends behind `len`. If the same layer of the prefix holds it whole, it is found
///   there. Otherwise the beginning that the two layers share ends inside the needle, and holds
///   what the text from the beginning of the encoding up to `len - 1727` makes: more than
///   `(len - taken) / 1728 - 1` bytes, all of them the needle's first. The layer of the prefix
///   therefore ends with at least `min` leading bytes of the needle and at most 33 bytes behind
///   them, where `min` is `(len - taken) / 1728 - 1` rounded down, which is 35 or more.
/// - A needle of `min` bytes or fewer needs no such search: its encoding is at most 1728 bytes
///   for each of them and ends inside the prefix.
///
/// The search costs one pass over the end of the layer for each needle (Knuth-Morris-Pratt),
/// whatever the needle and the layer hold.
fn ends_in_needle_head(layer: &str, needles: &[&str], min: usize) -> bool {
    let layer = layer.as_bytes();
    needles.iter().any(|needle| {
        let needle = needle.as_bytes();
        if needle.len() <= min {
            return false;
        }
        // A head shorter than the needle that ends in the last `CUT_TAIL_MAX` bytes begins in
        // this part of the layer.
        let region_len = (needle.len() - 1).saturating_add(CUT_TAIL_MAX);
        let region = layer
            .get(layer.len().saturating_sub(region_len)..)
            .unwrap_or(layer);
        let borders = borders(needle);
        // The length of the longest end of what was read that is a beginning of the needle.
        let mut matched = 0;
        for (at, &byte) in region.iter().enumerate() {
            while matched > 0 && needle.get(matched) != Some(&byte) {
                matched = borders.get(matched - 1).copied().unwrap_or(0);
            }
            if needle.get(matched) == Some(&byte) {
                matched += 1;
            }
            if matched >= min && at + 1 + CUT_TAIL_MAX >= region.len() {
                return true;
            }
        }
        false
    })
}

/// For every beginning of `needle`, the length of its longest proper end that is also a
/// beginning of the needle (the failure function of Knuth, Morris and Pratt). It is derived from
/// a secret, so it is wiped like one.
fn borders(needle: &[u8]) -> Zeroizing<Vec<usize>> {
    let mut table = Zeroizing::new(vec![0_usize; needle.len()]);
    let mut matched = 0;
    for (at, byte) in needle.iter().enumerate().skip(1) {
        while matched > 0 && needle.get(matched) != Some(byte) {
            matched = table.get(matched - 1).copied().unwrap_or(0);
        }
        if needle.get(matched) == Some(byte) {
            matched += 1;
        }
        if let Some(entry) = table.get_mut(at) {
            *entry = matched;
        }
    }
    table
}

/// The value of an ASCII hexadecimal digit, either case.
fn hex_value(b: u8) -> Option<u8> {
    char::from(b)
        .to_digit(16)
        .and_then(|d| u8::try_from(d).ok())
}

/// Percent-decoding with `%XX` in either hex case; `+` becomes a space when `plus` is set.
/// Malformed escapes stay as they are; bytes that are not UTF-8 are replaced. `None` when
/// nothing changes.
fn percent_decode(s: &str, plus: bool) -> Option<String> {
    if !s.contains('%') && !(plus && s.contains('+')) {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        match b {
            b'%' => {
                let hi = bytes.get(i + 1).copied().and_then(hex_value);
                let lo = bytes.get(i + 2).copied().and_then(hex_value);
                if let (Some(hi), Some(lo)) = (hi, lo) {
                    out.push(hi << 4 | lo);
                    i += 3;
                    continue;
                }
                out.push(b);
            }
            b'+' if plus => out.push(b' '),
            b => out.push(b),
        }
        i += 1;
    }
    let decoded = String::from_utf8_lossy(&out).into_owned();
    (decoded != s).then_some(decoded)
}

fn percent_decode_plus(s: &str) -> Option<String> {
    percent_decode(s, true)
}

fn percent_decode_keep_plus(s: &str) -> Option<String> {
    percent_decode(s, false)
}

/// XML entity decoding: `&amp; &lt; &gt; &quot; &apos;`, `&#NNN;` and `&#xHHH;` (either case).
/// Anything else stays as it is. `None` when nothing changes.
///
/// Like the other [`DECODERS`], it reads a bounded part of the text for each character it
/// writes, so its work grows with the length of the text and no faster.
fn entity_decode(s: &str) -> Option<String> {
    if !s.contains('&') {
        return None;
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(pos) = rest.find('&') {
        out.push_str(rest.get(..pos).unwrap_or(""));
        let tail = rest.get(pos..).unwrap_or("");
        // Only the bytes that can hold the end of a reference are read: a reference is at most
        // `ESCAPE_MAX_BYTES` long with its `&`, so its `;` is among the 11 bytes behind the
        // `&`. A search for the next `;` wherever it stands reads the rest of the text for
        // every `&` in it, and a text of `&` alone then costs the square of its length.
        let entity = tail.get(1..).and_then(|t| {
            t.bytes()
                .take(ESCAPE_MAX_BYTES - 1)
                .position(|b| b == b';')
                .map(|end| (t, end))
        });
        let decoded = entity.and_then(|(t, end)| {
            let name = t.get(..end)?;
            let c = match name {
                "amp" => '&',
                "lt" => '<',
                "gt" => '>',
                "quot" => '"',
                "apos" => '\'',
                _ => {
                    let number = name.strip_prefix('#')?;
                    let value = match number.strip_prefix(['x', 'X']) {
                        Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                        None => number.parse::<u32>().ok()?,
                    };
                    char::from_u32(value)?
                }
            };
            Some((c, end + 2))
        });
        match decoded {
            Some((c, len)) => {
                out.push(c);
                rest = tail.get(len..).unwrap_or("");
            }
            None => {
                out.push('&');
                rest = tail.get(1..).unwrap_or("");
            }
        }
    }
    out.push_str(rest);
    (out != s).then_some(out)
}

/// Four hexadecimal digits of either case at the start of `s`.
fn hex4(s: &str) -> Option<u32> {
    let digits = s.get(..4)?;
    if digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        u32::from_str_radix(digits, 16).ok()
    } else {
        None
    }
}

/// JSON string unescaping: `\" \\ \/ \b \f \n \r \t` and `\uXXXX` in either hex case,
/// surrogate pairs joined, a lone surrogate replaced. Unknown escapes stay as they are. `None`
/// when nothing changes.
fn json_unescape(s: &str) -> Option<String> {
    if !s.contains('\\') {
        return None;
    }
    let mut out = String::with_capacity(s.len());
    let mut chars = s.char_indices();
    while let Some((i, c)) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        let rest = s.get(i + 1..).unwrap_or("");
        let simple = match rest.chars().next() {
            Some('"') => Some('"'),
            Some('\\') => Some('\\'),
            Some('/') => Some('/'),
            Some('b') => Some('\u{08}'),
            Some('f') => Some('\u{0c}'),
            Some('n') => Some('\n'),
            Some('r') => Some('\r'),
            Some('t') => Some('\t'),
            _ => None,
        };
        if let Some(c) = simple {
            out.push(c);
            chars.next();
            continue;
        }
        let unit = rest.strip_prefix('u').and_then(hex4);
        match unit {
            Some(high @ 0xD800..=0xDBFF) => {
                let low = rest
                    .get(5..)
                    .and_then(|r| r.strip_prefix("\\u"))
                    .and_then(hex4)
                    .filter(|low| (0xDC00..=0xDFFF).contains(low));
                match low {
                    Some(low) => {
                        let code = 0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00);
                        out.push(char::from_u32(code).unwrap_or('\u{FFFD}'));
                        for _ in 0..11 {
                            chars.next();
                        }
                    }
                    None => {
                        out.push('\u{FFFD}');
                        for _ in 0..5 {
                            chars.next();
                        }
                    }
                }
            }
            Some(unit) => {
                out.push(char::from_u32(unit).unwrap_or('\u{FFFD}'));
                for _ in 0..5 {
                    chars.next();
                }
            }
            None => out.push('\\'),
        }
    }
    (out != s).then_some(out)
}

/// Every spelling of `secret` the scrubber searches for, longest first, without duplicates: the
/// spellings of the secret and of each encoding a request carries it in (see [`sent_forms`] and
/// [`push_spellings_of`]).
///
/// Every secret gets the same set, whether it was given at construction or registered at run
/// time. The check for a secret inside another rests on that (see
/// [`hidden_by_a_secret_inside`]): each spelling is made by encodings that map a character to
/// its escape without regard to its neighbors, so where one secret is part of another, each
/// spelling of the shorter one is part of the same spelling of the longer one.
fn spellings(secret: &str) -> Vec<Zeroizing<String>> {
    let mut out = Vec::new();
    for form in sent_forms(secret) {
        push_spellings_of(&mut out, &form);
    }
    out.retain(|spelling| !spelling.is_empty());
    sort_longest_first(&mut out);
    out
}

/// A secret as it is and as a request carries it in a form body, a query or a path: form-encoded
/// with `+` and with `%20` for a space, and percent-encoded per RFC 3986, the encodings of the
/// crate's own request builders. An API that echoes the encoded value encodes it once more, so
/// each of these is spelled in every way of [`push_spellings_of`]. None for an empty secret.
fn sent_forms(secret: &str) -> Vec<Zeroizing<String>> {
    if secret.is_empty() {
        return Vec::new();
    }
    vec![
        Zeroizing::new(secret.to_owned()),
        form_urlencode(secret, "+"),
        form_urlencode(secret, "%20"),
        percent_rfc3986(secret),
    ]
}

/// Appends the spellings in which an API most often echoes `text`: as it is, form-encoded with
/// `+` and with `%20`, RFC 3986 percent-encoded, as the inside of a JSON string in two dialects,
/// XML-escaped, and each of these that holds an unsafe character once more with those replaced
/// by spaces, the way a [`Detail`] cleans them.
fn push_spellings_of(out: &mut Vec<Zeroizing<String>>, text: &str) {
    let json = json_inner(text);
    let spelled = [
        Zeroizing::new(text.to_owned()),
        form_urlencode(text, "+"),
        form_urlencode(text, "%20"),
        percent_rfc3986(text),
        php_json_inner(&json),
        xml_escape(text),
        json,
    ];
    for spelling in spelled {
        if spelling.chars().any(is_unsafe_char) {
            out.push(clean(&spelling));
        }
        out.push(spelling);
    }
}

/// The spellings of `secret` that [`Scrubber::code`] compares ASCII-case-insensitively, each
/// ASCII-lowercased: for the secret and for each encoding a request carries it in (see
/// [`sent_forms`]), the text itself, the hexadecimal spelling of its bytes (lowercasing makes the
/// uppercase one the same needle), and its base64 spellings in the standard and the URL-safe
/// alphabet, with and without padding. None for an empty secret.
fn code_spellings(secret: &str) -> Vec<Zeroizing<String>> {
    let mut out = Vec::new();
    for form in sent_forms(secret) {
        let bytes = form.as_bytes();
        let mut hex = Zeroizing::new(String::with_capacity(bytes.len().saturating_mul(2)));
        for &b in bytes {
            push_hex_digit(&mut hex, b >> 4, false);
            push_hex_digit(&mut hex, b & 0x0f, false);
        }
        out.extend([
            hex,
            Zeroizing::new(STANDARD.encode(bytes)),
            Zeroizing::new(STANDARD_NO_PAD.encode(bytes)),
            Zeroizing::new(URL_SAFE.encode(bytes)),
            Zeroizing::new(URL_SAFE_NO_PAD.encode(bytes)),
        ]);
        out.push(form);
    }
    for spelling in &mut out {
        spelling.make_ascii_lowercase();
    }
    sort_longest_first(&mut out);
    out
}

/// Sorts needles longest first and removes duplicates.
fn sort_longest_first(needles: &mut Vec<Zeroizing<String>>) {
    needles.sort_unstable_by(|a, b| {
        b.len()
            .cmp(&a.len())
            .then_with(|| a.as_str().cmp(b.as_str()))
    });
    needles.dedup_by(|a, b| a.as_str() == b.as_str());
}

/// Appends the lowercase or uppercase hexadecimal digit for the low four bits of `nibble`.
fn push_hex_digit(out: &mut String, nibble: u8, uppercase: bool) {
    let digit = char::from_digit(u32::from(nibble & 0x0f), 16).unwrap_or('0');
    out.push(if uppercase {
        digit.to_ascii_uppercase()
    } else {
        digit
    });
}

/// `application/x-www-form-urlencoded` per the WHATWG URL standard's serializer: ASCII letters,
/// digits and `*-._` as they are, a space as `space`, every other byte as `%XX` (uppercase).
fn form_urlencode(s: &str, space: &str) -> Zeroizing<String> {
    // Capacity for the worst case, so the buffer never reallocates and leaves no unwiped copy.
    let mut out = Zeroizing::new(String::with_capacity(s.len().saturating_mul(3)));
    for b in s.bytes() {
        match b {
            b'*' | b'-' | b'.' | b'_' => out.push(char::from(b)),
            b if b.is_ascii_alphanumeric() => out.push(char::from(b)),
            b' ' => out.push_str(space),
            b => {
                out.push('%');
                push_hex_digit(&mut out, b >> 4, true);
                push_hex_digit(&mut out, b, true);
            }
        }
    }
    out
}

/// RFC 3986 percent-encoding: the unreserved characters (`A-Z a-z 0-9 - . _ ~`) as they are,
/// every other byte as `%XX` (uppercase), a space as `%20`.
fn percent_rfc3986(s: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(s.len().saturating_mul(3)));
    for b in s.bytes() {
        match b {
            b'-' | b'.' | b'_' | b'~' => out.push(char::from(b)),
            b if b.is_ascii_alphanumeric() => out.push(char::from(b)),
            b => {
                out.push('%');
                push_hex_digit(&mut out, b >> 4, true);
                push_hex_digit(&mut out, b, true);
            }
        }
    }
    out
}

/// The inside of a JSON string as `serde_json` (and most encoders) writes it: `"` and `\`
/// escaped, `\b \f \n \r \t` for those controls, `\u00xx` (lowercase) for the other C0
/// controls, everything else as it is.
fn json_inner(s: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(s.len().saturating_mul(6)));
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => {
                out.push_str("\\u00");
                let b = u8::try_from(u32::from(c)).unwrap_or(0);
                push_hex_digit(&mut out, b >> 4, false);
                push_hex_digit(&mut out, b, false);
            }
            c => out.push(c),
        }
    }
    out
}

/// The PHP `json_encode` default spelling, derived from [`json_inner`]: `/` as `\/` and every
/// non-ASCII character as lowercase `\uXXXX`, with UTF-16 surrogate pairs above U+FFFF.
fn php_json_inner(json: &str) -> Zeroizing<String> {
    // A non-ASCII character of n bytes becomes at most 12 bytes (a surrogate pair) for n = 4,
    // so three times the input is enough.
    let mut out = Zeroizing::new(String::with_capacity(json.len().saturating_mul(3)));
    for c in json.chars() {
        match c {
            '/' => out.push_str("\\/"),
            c if c.is_ascii() => out.push(c),
            c => {
                let mut units = [0u16; 2];
                for unit in c.encode_utf16(&mut units).iter() {
                    out.push_str("\\u");
                    for shift in [12u16, 8, 4, 0] {
                        let nibble = u8::try_from((unit >> shift) & 0x0f).unwrap_or(0);
                        push_hex_digit(&mut out, nibble, false);
                    }
                }
                units.fill(0);
            }
        }
    }
    out
}

/// XML text and attribute escaping of the five predefined entities.
fn xml_escape(s: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(s.len().saturating_mul(6)));
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

/// `s` with unsafe characters replaced by spaces, as [`bound`] does, without truncation.
fn clean(s: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(s.len()));
    for c in s.chars() {
        out.push(if is_unsafe_char(c) { ' ' } else { c });
    }
    out
}

/// True when `cleaned`, a redacted text after its unsafe characters became spaces, holds a
/// needle outside the [`REDACTED`] markers.
fn formed_by_cleaning(cleaned: &str, needles: &[&str]) -> bool {
    cleaned.split(REDACTED).any(|piece| {
        needles
            .iter()
            .any(|needle| !needle.is_empty() && piece.contains(needle))
    })
}

/// Replaces every occurrence of every needle in `text` by [`REDACTED`]. Occurrences are found
/// in the original text, overlapping ones included, and merged before replacement, so neither
/// the order of the needles nor the inserted markers affect what is found.
fn redact(text: &str, needles: &[&str]) -> String {
    let ranges = occurrences(text, needles);
    if ranges.is_empty() {
        return text.to_owned();
    }
    replace(text, &ranges, text.len())
}

/// A beginning of what [`redact`] makes of `text`: all of it, or at least `need` bytes of it,
/// with the ranges of the text that were found to replace. As little of the text is searched as
/// that takes.
///
/// A part of the text is searched first: `need` bytes, behind them the longest needle for an
/// occurrence that begins in those bytes and ends behind them, and the longest needle once
/// more, because a long occurrence replaced by the shorter marker leaves less than was read.
/// Where many replacements leave less than `need`, a part twice as long is searched, and so on
/// up to the whole text; all the parts together are less than twice the last one, so the work
/// is at worst about twice that of [`redact`] on the whole text, and that only for a text made
/// of needles.
///
/// Why the result is a beginning of `redact(text, needles)`. The occurrences found in a part
/// are those of the whole text that end inside the part. No occurrence is longer than the
/// longest needle, so with `sure` that many bytes before the end of the part, every occurrence
/// that begins at or before `sure` is found. Occurrences that overlap or touch are replaced
/// together, as one range:
///
/// - a range that ends before `sure` is the same in the part and in the whole text, since an
///   occurrence that could extend it would begin at or before its end;
/// - a range that begins before `sure` and reaches it begins at the same place in both, and in
///   the whole text it can only end later: the result ends with its marker;
/// - where no range of the part covers a byte before `sure`, none of the whole text does: an
///   occurrence that covers it begins before `sure` and is found in the part.
///
/// So the text up to `sure`, with its ranges replaced and nothing behind the marker of a range
/// that reaches `sure`, is the same for the part and the whole text.
fn redact_start(text: &str, needles: &[&str], need: usize) -> Redacted {
    let longest = longest(needles);
    // Two ends are moved back to a character boundary below, by at most 3 bytes each.
    let mut read = need
        .saturating_add(longest.saturating_mul(2))
        .saturating_add(6);
    while read < text.len() {
        let part = text.get(..text.floor_char_boundary(read)).unwrap_or(text);
        let sure = part.floor_char_boundary(part.len().saturating_sub(longest));
        let ranges = occurrences(part, needles);
        let out = replace(part, &ranges, sure);
        if out.len() >= need {
            return Redacted { text: out, ranges };
        }
        read = read.saturating_mul(2);
    }
    let ranges = occurrences(text, needles);
    Redacted {
        text: replace(text, &ranges, text.len()),
        ranges,
    }
}

/// A beginning of what [`redact`] makes of a text (see [`redact_start`]), or all of it.
struct Redacted {
    /// The redacted text.
    text: String,
    /// The ranges of the text that were found to replace, in order. Each marker in `text`
    /// stands for one of them, the first marker for the first range. A range that ends before
    /// the last marker of `text` is a range of the whole text; the last one can end later in
    /// the whole text than it does here, and ranges behind it were not looked for to their end.
    ranges: Vec<(usize, usize)>,
}

/// Where the needles occur in `text`: every occurrence of every non-empty needle, overlapping
/// ones included, as ranges of bytes in increasing order. Occurrences that overlap or touch are
/// one range.
fn occurrences(text: &str, needles: &[&str]) -> Vec<(usize, usize)> {
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for needle in needles.iter().filter(|needle| !needle.is_empty()) {
        let mut from = 0;
        while let Some(rest) = text.get(from..) {
            let Some(pos) = rest.find(needle) else {
                break;
            };
            let start = from + pos;
            let end = start + needle.len();
            match ranges.last_mut() {
                // Occurrences of one needle come in increasing order; merge them as they come
                // so that a short needle repeated many times does not grow the list.
                Some(last) if last.0 <= start && start <= last.1 => last.1 = last.1.max(end),
                _ => ranges.push((start, end)),
            }
            // Step one character forward to find overlapping occurrences as well. A needle is
            // valid UTF-8, so it only matches at character boundaries.
            let step = text
                .get(start..)
                .and_then(|tail| tail.chars().next())
                .map_or(1, char::len_utf8);
            from = start + step;
        }
    }
    ranges.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        match merged.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => merged.push((start, end)),
        }
    }
    merged
}

/// The first `upto` bytes of `text` with each of `ranges` (from [`occurrences`]) that begins
/// among them replaced by [`REDACTED`]. A range that reaches `upto` ends the result with its
/// marker. `upto` is a character boundary of `text`.
fn replace(text: &str, ranges: &[(usize, usize)], upto: usize) -> String {
    let mut out = String::with_capacity(upto.min(text.len()));
    let mut copied = 0;
    for &(start, end) in ranges {
        if start >= upto {
            break;
        }
        out.push_str(text.get(copied..start).unwrap_or(""));
        out.push_str(REDACTED);
        copied = end;
        if end >= upto {
            return out;
        }
    }
    out.push_str(text.get(copied..upto).unwrap_or(""));
    out
}

/// Removes the longest trailing fragment of `out` that is a prefix of any needle.
fn strip_cut_prefix(out: &mut String, needles: &[&str]) {
    let mut longest = 0;
    for needle in needles {
        let max = needle.len().min(out.len());
        let found = (1..=max)
            .rev()
            .filter(|&k| needle.is_char_boundary(k))
            .find(|&k| needle.get(..k).is_some_and(|head| out.ends_with(head)));
        if let Some(k) = found {
            longest = longest.max(k);
        }
    }
    if longest > 0 {
        let end = out.len() - longest;
        // The fragment matched a prefix that ends on a character boundary of a valid UTF-8
        // needle, so `end` is a character boundary of `out`.
        if out.is_char_boundary(end) {
            out.truncate(end);
        } else {
            out.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A canary that every listed encoding changes: `@`, a space, `/`, `+`, `&`, `"`, `<`, `'`,
    /// `>` and non-ASCII letters.
    const SECRET: &str = "p@ss w/rd+&ключ\"x<'>";

    /// The spellings of `SECRET`, written out by hand rather than by the functions under test.
    const SPELLINGS: [&str; 8] = [
        // Verbatim.
        "p@ss w/rd+&ключ\"x<'>",
        // Form-urlencoded, `+` for a space.
        "p%40ss+w%2Frd%2B%26%D0%BA%D0%BB%D1%8E%D1%87%22x%3C%27%3E",
        // Form-urlencoded, `%20` for a space.
        "p%40ss%20w%2Frd%2B%26%D0%BA%D0%BB%D1%8E%D1%87%22x%3C%27%3E",
        // Inside of a JSON string.
        "p@ss w/rd+&ключ\\\"x<'>",
        // PHP json_encode default.
        "p@ss w\\/rd+&\\u043a\\u043b\\u044e\\u0447\\\"x<'>",
        // XML-escaped.
        "p@ss w/rd+&amp;ключ&quot;x&lt;&apos;&gt;",
        // The form-urlencoded value with `+` for a space, form-urlencoded once more.
        "p%2540ss%2Bw%252Frd%252B%2526%25D0%25BA%25D0%25BB%25D1%258E%25D1%2587%2522x%253C%2527%253E",
        // The same for the value with `%20` for a space.
        "p%2540ss%2520w%252Frd%252B%2526%25D0%25BA%25D0%25BB%25D1%258E%25D1%2587%2522x%253C%2527%253E",
    ];

    fn assert_bounded(detail: &Detail) {
        let s = detail.as_str();
        assert!(s.len() <= DETAIL_MAX_BYTES, "{} bytes", s.len());
        assert!(!s.chars().any(is_unsafe_char), "{s:?}");
    }

    /// True when `s` ends with a prefix of `needle` at least `min` bytes long.
    fn ends_with_prefix(s: &str, needle: &str, min: usize) -> bool {
        (min..=needle.len().min(s.len()))
            .filter(|&k| needle.is_char_boundary(k))
            .any(|k| s.ends_with(&needle[..k]))
    }

    #[test]
    fn spellings_match_hand_written_forms() {
        let generated = spellings(SECRET);
        for expected in SPELLINGS {
            assert!(
                generated.iter().any(|s| s.as_str() == expected),
                "missing {expected}"
            );
        }
        assert_eq!(generated.len(), SPELLINGS.len());
        for pair in generated.windows(2) {
            assert!(pair[0].len() >= pair[1].len(), "not longest first");
        }
    }

    #[test]
    fn json_inner_agrees_with_serde_json() {
        for s in [
            SECRET,
            "plain",
            "tab\there\nnew\rline\u{08}\u{0c}",
            "\u{00}\u{01}\u{1f}\u{7f}",
            "back\\slash \"quoted\"",
            "emoji \u{1F600} and \u{FFFF}",
        ] {
            let full = serde_json::to_string(s).unwrap();
            let inner = &full[1..full.len() - 1];
            assert_eq!(json_inner(s).as_str(), inner, "{s:?}");
        }
    }

    #[test]
    fn php_json_uses_surrogate_pairs_above_the_bmp() {
        assert_eq!(
            php_json_inner(&json_inner("a/\u{1F600}é")).as_str(),
            "a\\/\\ud83d\\ude00\\u00e9"
        );
    }

    #[test]
    fn every_spelling_is_scrubbed() {
        let scrubber = Scrubber::new([SECRET, ""]);
        for spelling in SPELLINGS {
            let detail = scrubber.detail(&format!("error: {spelling} end"));
            assert_eq!(detail.as_str(), "error: [redacted] end", "{spelling}");
        }
        // Echoed inside a JSON document and a form body as an API would return them.
        let json = serde_json::json!({ "message": "bad", "password": SECRET }).to_string();
        let detail = scrubber.detail(&json);
        assert!(detail.as_str().contains(REDACTED), "{detail}");
        for spelling in SPELLINGS {
            assert!(!detail.as_str().contains(spelling));
        }
        assert!(!detail.as_str().contains("ключ") && !detail.as_str().contains("rd+"));
        let form = format!("user=u&password={}&x=1", SPELLINGS[1]);
        assert_eq!(
            scrubber.detail(&form).as_str(),
            "user=u&password=[redacted]&x=1"
        );
    }

    #[test]
    fn scrub_is_unbounded_and_detail_is_bounded() {
        let scrubber = Scrubber::new([SECRET]);
        let body = format!("{}{SECRET}", "a".repeat(10_000));
        let scrubbed = scrubber.scrub(&body);
        assert_eq!(scrubbed.len(), 10_000 + REDACTED.len());
        assert!(scrubbed.ends_with(REDACTED));
        assert_bounded(&scrubber.detail(&body));
    }

    #[test]
    fn repeated_occurrences_are_all_scrubbed() {
        let scrubber = Scrubber::new(["tok-123"]);
        assert_eq!(
            scrubber.scrub("tok-123 and tok-123,tok-123"),
            "[redacted] and [redacted],[redacted]"
        );
        // Adjacent occurrences become one marker.
        assert_eq!(scrubber.scrub("tok-123tok-123"), "[redacted]");
        // A secret that overlaps itself.
        let scrubber = Scrubber::new(["aXa"]);
        assert_eq!(scrubber.scrub("<aXaXa>"), "<[redacted]>");
    }

    #[test]
    fn overlapping_secrets_are_both_scrubbed() {
        let scrubber = Scrubber::new(["abcdef12", "ef12ghij"]);
        assert_eq!(scrubber.scrub("x abcdef12ghij y"), "x [redacted] y");
        // Order of registration does not matter.
        let scrubber = Scrubber::new(["ef12ghij", "abcdef12"]);
        assert_eq!(scrubber.scrub("x abcdef12ghij y"), "x [redacted] y");
        // One secret contained in another.
        let scrubber = Scrubber::new(["secret", "my-secret-value"]);
        assert_eq!(
            scrubber.scrub("a my-secret-value b secret"),
            "a [redacted] b [redacted]"
        );
    }

    #[test]
    fn a_secret_spelled_by_cleaning_is_withheld() {
        let scrubber = Scrubber::new(["SEC RET-0123456789"]);
        // An unsafe character where the secret has a space: no needle matches the text, and
        // cleaning would turn the character into that space.
        for separator in ["\n", "\t", "\r", "\u{2028}", "\u{202E}", "\u{0085}"] {
            let text = format!("error: SEC{separator}RET-0123456789 end");
            let detail = scrubber.detail(&text);
            assert_eq!(detail.as_str(), WITHHELD, "{separator:?}");
        }
        // The secret as it is spelled is replaced in place, as before, also next to text that
        // cleaning changes.
        let detail = scrubber.detail("error:\nSEC RET-0123456789 end");
        assert_eq!(detail.as_str(), "error: [redacted] end");
        // Cleaned text without the secret is kept.
        let detail = scrubber.detail("error: SEC\nRET-9999 end");
        assert_eq!(detail.as_str(), "error: SEC RET-9999 end");
        // A secret that is part of the marker does not withhold a text for the marker alone.
        let scrubber = Scrubber::new(["red", "tok-123"]);
        let detail = scrubber.detail("the token tok-123 was refused");
        assert_eq!(detail.as_str(), "the token [redacted] was refused");
    }

    #[test]
    fn one_character_and_empty_secrets() {
        let scrubber = Scrubber::new(["", "q"]);
        let detail = scrubber.detail("error: the key q was quoted");
        assert_eq!(
            detail.as_str(),
            "error: the key [redacted] was [redacted]uoted"
        );
        let detail = scrubber.detail(&"q".repeat(100_000));
        assert_bounded(&detail);
        assert_eq!(detail.as_str(), REDACTED);
        let detail = scrubber.detail(&"ab".repeat(1_000));
        assert_bounded(&detail);
        assert_eq!(detail.as_str(), "ab".repeat(256));
        // Only empty secrets: nothing changes.
        let scrubber = Scrubber::new(["", ""]);
        assert_eq!(scrubber.scrub("text"), "text");
        assert_eq!(scrubber.detail("").as_str(), "");
        scrubber.remember(&SecretSlot::new(), "");
        assert_eq!(scrubber.scrub("text"), "text");
    }

    #[test]
    fn full_secret_at_every_offset_around_the_cut() {
        let scrubber = Scrubber::new([SECRET]);
        for spelling in SPELLINGS {
            let start = DETAIL_MAX_BYTES - spelling.len() - 4;
            for fill in start..DETAIL_MAX_BYTES + 4 {
                let text = format!("{}{spelling} tail", "x".repeat(fill));
                let detail = scrubber.detail(&text);
                assert_bounded(&detail);
                for needle in SPELLINGS {
                    assert!(!ends_with_prefix(detail.as_str(), needle, 1), "{detail}");
                    assert!(!detail.as_str().contains(needle));
                }
            }
        }
    }

    #[test]
    fn head_of_a_secret_left_at_the_cut_is_removed() {
        // The provider itself cut its echo: only the head of the secret is in the text, and our
        // truncation ends inside it.
        let secret = "SECRETTOKEN-0123456789";
        let scrubber = Scrubber::new([secret]);
        let head = &secret[..secret.len() - 1];
        // Every fill for which the cut falls inside the head.
        for fill in DETAIL_MAX_BYTES - head.len() + 1..DETAIL_MAX_BYTES {
            let text = format!("{}{head} and more text", "x".repeat(fill));
            let detail = scrubber.detail(&text);
            assert_bounded(&detail);
            assert!(!ends_with_prefix(detail.as_str(), secret, 1), "{detail}");
            assert!(detail.as_str().chars().all(|c| c == 'x'), "{detail}");
        }
        // Text that was not cut keeps its end, even if it looks like a secret's head.
        assert_eq!(scrubber.detail("status 401 S").as_str(), "status 401 S");
    }

    #[test]
    fn multibyte_secret_at_the_cut() {
        let secret = "ключ-секрет-€-\u{1F600}-значение";
        let scrubber = Scrubber::new([secret]);
        let encodings = spellings(secret);
        for fill in DETAIL_MAX_BYTES - 60..DETAIL_MAX_BYTES {
            let filler = "я".repeat(fill / 2) + &"z".repeat(fill % 2);
            // Every head of the secret that our cut falls inside, followed by other text as if
            // the provider had cut its echo.
            let cuts = (1..secret.len())
                .filter(|&k| secret.is_char_boundary(k) && fill + k > DETAIL_MAX_BYTES);
            for cut in cuts {
                let text = format!("{filler}{} ZZZZZZZZ", &secret[..cut]);
                let detail = scrubber.detail(&text);
                assert_bounded(&detail);
                for needle in &encodings {
                    assert!(!ends_with_prefix(detail.as_str(), needle, 1), "{detail}");
                }
            }
        }
        // Filler of three-byte characters whose cut falls inside a character.
        let detail = scrubber.detail(&"€".repeat(400));
        assert_bounded(&detail);
        assert_eq!(detail.as_str().len(), 510);
    }

    #[test]
    fn secret_with_a_control_character() {
        // A PEM key spans lines: scrubbed verbatim and JSON-escaped before cleaning, and its
        // cleaned form is known to the truncation rule.
        let secret = "line-one\nline-two";
        let scrubber = Scrubber::new([secret]);
        assert_eq!(
            scrubber.detail("a line-one\nline-two b").as_str(),
            "a [redacted] b"
        );
        assert_eq!(
            scrubber.detail("a line-one\\nline-two b").as_str(),
            "a [redacted] b"
        );
        let text = format!("{}line-one\nline-", "x".repeat(DETAIL_MAX_BYTES - 10));
        let detail = scrubber.detail(&format!("{text}tw"));
        assert_bounded(&detail);
        assert!(!detail.as_str().contains("line"), "{detail}");
    }

    #[test]
    fn runtime_secrets_are_kept_per_slot_current_and_previous() {
        let scrubber = Scrubber::new(["pw-1"]);
        let tokens = SecretSlot::new();
        let other = SecretSlot::new();
        scrubber.remember(&tokens, "tok-aaaa");
        assert_eq!(scrubber.scrub("a tok-aaaa pw-1"), "a [redacted] [redacted]");
        // Any number of other slots does not evict this slot's secrets.
        for i in 0..20 {
            scrubber.remember(&SecretSlot::new(), &format!("other-{i:02}"));
        }
        scrubber.remember(&other, "jwt-1111");
        assert_eq!(scrubber.scrub("tok-aaaa"), REDACTED);
        // Current and previous are kept; the one before is forgotten.
        scrubber.remember(&tokens, "tok-bbbb");
        assert_eq!(scrubber.scrub("tok-aaaa tok-bbbb"), "[redacted] [redacted]");
        scrubber.remember(&tokens, "tok-cccc");
        assert_eq!(
            scrubber.scrub("tok-aaaa tok-bbbb tok-cccc"),
            "tok-aaaa [redacted] [redacted]"
        );
        // Registering the current secret again changes nothing.
        scrubber.remember(&tokens, "tok-cccc");
        assert_eq!(scrubber.scrub("tok-bbbb tok-cccc"), "[redacted] [redacted]");
        // The other slots are untouched.
        assert_eq!(
            scrubber.scrub("jwt-1111 other-00 other-19"),
            "[redacted] [redacted] [redacted]"
        );
        // Run-time secrets are found in every spelling too.
        scrubber.remember(&other, "a b/c");
        assert_eq!(scrubber.scrub("x a+b%2Fc y"), "x [redacted] y");
        assert_eq!(scrubber.scrub("pw-1"), REDACTED);
    }

    /// No lock is held while a scrub works: a registration made meanwhile, on the same thread
    /// or another, does not wait for it, and the scrub goes on with the secrets it began with.
    #[test]
    fn a_scrub_holds_no_lock() {
        let scrubber = Scrubber::new(["pw-1"]);
        let slot = SecretSlot::new();
        scrubber.remember(&slot, "tok-aaaa");
        let during = scrubber.with_needles(|needles| {
            assert!(
                scrubber.runtime.try_lock().is_ok(),
                "the lock is held during a scrub"
            );
            // Two registrations make the scrubber forget `tok-aaaa`; this scrub still has it.
            scrubber.remember(&slot, "tok-bbbb");
            scrubber.remember(&slot, "tok-cccc");
            scrubber.remember(&SecretSlot::new(), "tok-dddd");
            redact("pw-1 tok-aaaa tok-bbbb tok-cccc tok-dddd", &needles.all)
        });
        assert_eq!(during, "[redacted] [redacted] tok-bbbb tok-cccc tok-dddd");
        assert_eq!(
            scrubber.scrub("pw-1 tok-aaaa tok-bbbb tok-cccc tok-dddd"),
            "[redacted] tok-aaaa [redacted] [redacted] [redacted]"
        );
        // The same for the comparison of a provider code.
        assert!(scrubber.code("tok-dddd").is_none());

        // Another thread registers a secret and returns while this scrub is under way.
        let scrubber = Arc::new(scrubber);
        let (begun, wait_begun) = std::sync::mpsc::channel();
        let (registered, wait_registered) = std::sync::mpsc::channel();
        let wait = std::time::Duration::from_secs(20);
        let registrar = std::thread::spawn({
            let scrubber = Arc::clone(&scrubber);
            move || {
                wait_begun.recv_timeout(wait).unwrap();
                scrubber.remember(&SecretSlot::new(), "tok-late");
                registered.send(()).unwrap();
            }
        });
        let during = scrubber.with_needles(|needles| {
            begun.send(()).unwrap();
            wait_registered
                .recv_timeout(wait)
                .expect("a registration waited for the scrub to end");
            redact("pw-1 tok-late", &needles.all)
        });
        registrar.join().unwrap();
        assert_eq!(during, "[redacted] tok-late");
        assert_eq!(scrubber.scrub("pw-1 tok-late"), "[redacted] [redacted]");
    }

    /// A secret registered before a scrub begins is removed by it, whatever other threads
    /// register meanwhile: no registration is lost when several replace the list at once.
    #[test]
    fn a_secret_registered_before_a_scrub_is_always_removed() {
        let scrubber = Arc::new(Scrubber::new(["pw-1"]));
        let threads: Vec<_> = (0..4)
            .map(|thread| {
                let scrubber = Arc::clone(&scrubber);
                std::thread::spawn(move || {
                    let slot = SecretSlot::new();
                    for round in 0..300 {
                        let token = format!("tok-{thread}-{round:03}");
                        scrubber.remember(&slot, &token);
                        // A slot of its own each round as well, so that the list grows under
                        // the other threads.
                        let once = format!("once-{thread}-{round:03}");
                        scrubber.remember(&SecretSlot::new(), &once);
                        let text = format!("a {token} b {once} c pw-1 d");
                        assert_eq!(
                            scrubber.scrub(&text),
                            "a [redacted] b [redacted] c [redacted] d"
                        );
                        assert_eq!(
                            scrubber.detail(&text).as_str(),
                            "a [redacted] b [redacted] c [redacted] d"
                        );
                        assert!(scrubber.code(&token).is_none());
                        if round > 0 {
                            // The slot's previous secret is still registered.
                            let previous = format!("tok-{thread}-{:03}", round - 1);
                            assert_eq!(scrubber.scrub(&previous), REDACTED);
                        }
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        // Every registration is in the list: four slots with two secrets, 1200 with one.
        let list = scrubber.registered();
        assert_eq!(list.len(), 4 + 4 * 300);
        assert_eq!(
            list.iter().filter(|entry| entry.previous.is_some()).count(),
            4
        );
    }

    /// Several requests register the same new token at once, as they do right after a token
    /// was renewed: each of them saw the old token as the current one before it took the lock.
    /// The registration that comes second must find the token registered and change nothing;
    /// if it put the token in place once more, the token would be current and previous, and
    /// the old token, which requests still in flight carry, would be forgotten.
    #[test]
    fn the_same_token_registered_at_once_keeps_the_previous_one() {
        const THREADS: usize = 8;
        for round in 0..200 {
            let scrubber = Arc::new(Scrubber::new(["pw-1"]));
            let slot = Arc::new(SecretSlot::new());
            let old = format!("tok-old-{round:03}");
            scrubber.remember(&slot, &old);
            let barrier = Arc::new(std::sync::Barrier::new(THREADS));
            let threads: Vec<_> = (0..THREADS)
                .map(|_| {
                    let (scrubber, slot, barrier) = (
                        Arc::clone(&scrubber),
                        Arc::clone(&slot),
                        Arc::clone(&barrier),
                    );
                    std::thread::spawn(move || {
                        barrier.wait();
                        scrubber.remember(&slot, "tok-new");
                    })
                })
                .collect();
            for thread in threads {
                thread.join().unwrap();
            }
            assert_eq!(
                scrubber.scrub(&format!("a {old} b tok-new c")),
                "a [redacted] b [redacted] c",
                "round {round}"
            );
            let list = scrubber.registered();
            assert_eq!(list.len(), 1);
            assert_eq!(list[0].current.secret.as_str(), "tok-new");
            let previous = list[0].previous.as_ref().map(|p| p.secret.as_str());
            assert_eq!(previous, Some(old.as_str()), "round {round}");
        }
    }

    /// Secret material exists once: lists and scrubs share a secret, and it is dropped, which
    /// wipes it, when the scrubber has forgotten it and no scrub uses it any more.
    #[test]
    fn a_runtime_secret_is_shared_and_dropped_when_forgotten() {
        let scrubber = Scrubber::new([]);
        let slot = SecretSlot::new();
        scrubber.remember(&slot, "tok-aaaa");
        let in_use = scrubber.registered();
        let first = Arc::downgrade(&in_use[0].current);
        // Registrations replace the list; the secret is not copied into the new ones.
        for i in 0..10 {
            scrubber.remember(&SecretSlot::new(), &format!("other-{i}"));
        }
        let now = scrubber.registered();
        assert!(Arc::ptr_eq(&in_use[0].current, &now[0].current));
        assert_eq!(Arc::strong_count(&now[0].current), 2);
        drop(now);
        // The lists that were replaced meanwhile are gone: one list in place, one in use.
        assert_eq!(Arc::strong_count(&in_use), 1);
        assert_eq!(Arc::strong_count(&scrubber.registered()), 2);
        // Forgotten by the scrubber, still held by the scrub that began before.
        scrubber.remember(&slot, "tok-bbbb");
        scrubber.remember(&slot, "tok-cccc");
        assert_eq!(scrubber.scrub("tok-aaaa"), "tok-aaaa");
        assert_eq!(first.strong_count(), 1);
        drop(in_use);
        assert_eq!(first.strong_count(), 0);
        assert!(first.upgrade().is_none());
        // Registering the current secret again makes no new list.
        let before = scrubber.registered();
        scrubber.remember(&slot, "tok-cccc");
        assert!(Arc::ptr_eq(&before, &scrubber.registered()));
    }

    #[test]
    fn rfc3986_spelling_keeps_tilde_and_encodes_star() {
        let scrubber = Scrubber::new(["k~e*y v"]);
        assert_eq!(
            scrubber.detail("q=k~e%2Ay%20v&x").as_str(),
            "q=[redacted]&x"
        );
        assert_eq!(scrubber.detail("q=k%7Ee*y+v&x").as_str(), "q=[redacted]&x");
    }

    /// Dialects no encoded needle covers: the detail is withheld as a whole.
    #[test]
    fn secrets_in_other_dialects_withhold_the_detail() {
        let secret = "p\"a'ss &w<o>rd/x+y~z*=ключ";
        let scrubber = Scrubber::new([secret]);
        let json = serde_json::to_string(secret).unwrap();
        let dialects = [
            // Lowercase percent-hex.
            "p%22a%27ss%20%26w%3co%3erd%2fx%2by%7ez%2a%3d%d0%ba%d0%bb%d1%8e%d1%87".to_owned(),
            // Python `quote`: `/` kept.
            "p%22a%27ss%20%26w%3Co%3Erd/x%2By~z%2A%3D%D0%BA%D0%BB%D1%8E%D1%87".to_owned(),
            // `encodeURIComponent`: `~ * '` kept.
            "p%22a'ss%20%26w%3Co%3Erd%2Fx%2By~z*%3D%D0%BA%D0%BB%D1%8E%D1%87".to_owned(),
            // XML numeric references.
            "p&#34;a&#39;ss &#x26;w&#60;o&#x3E;rd&#x2F;x+y~z*=ключ".to_owned(),
            // Text-node escaping of `&` and `<` only.
            "p\"a'ss &amp;w&lt;o>rd/x+y~z*=ключ".to_owned(),
            // .NET-style JSON: uppercase `\u`, `+ & < > ' "` escaped.
            "p\\u0022a\\u0027ss \\u0026w\\u003Co\\u003Erd/x\\u002By~z*=\\u043A\\u043B\\u044E\\u0447".to_owned(),
            // JSON inside JSON.
            serde_json::to_string(&json).unwrap(),
            // Form-encoded JSON.
            form_urlencode(&json, "+").to_string(),
        ];
        for text in dialects {
            let detail = scrubber.detail(&format!("error: {text} end"));
            assert_eq!(detail.as_str(), WITHHELD, "{text}");
        }
        // A text without the secret is left alone, escapes and all.
        let clean = "error: a%2fb &#39;c&#39; \\u0041 end";
        assert_eq!(scrubber.detail(clean).as_str(), clean);

        // A `+` that is part of the secret, kept as it is next to lowercase percent escapes:
        // only percent-decoding that leaves the `+` alone gives the secret back, since the
        // decoding of a form turns it into a space.
        let scrubber = Scrubber::new(["tok+abc/def-0123456789"]);
        let detail = scrubber.detail("error: tok+abc%2fdef-0123456789 end");
        assert_eq!(detail.as_str(), WITHHELD);
        // And a space written as `+` next to them: only the decoding of a form does.
        let scrubber = Scrubber::new(["tok abc/def-0123456789"]);
        let detail = scrubber.detail("error: tok+abc%2fdef-0123456789 end");
        assert_eq!(detail.as_str(), WITHHELD);
    }

    #[test]
    fn the_decoded_check_covers_what_reaches_the_detail() {
        let secret = "SECRET/token+1";
        let scrubber = Scrubber::new([secret]);
        // Straddling the cut, lowercase hex.
        let encoded = "SECRET%2ftoken%2b1";
        let text = format!("{}{encoded} tail", "x".repeat(DETAIL_MAX_BYTES - 6));
        assert_eq!(scrubber.detail(&text).as_str(), WITHHELD);
        // Far beyond what the detail shows: no effect.
        let text = format!("{}{encoded}", "x".repeat(DECODE_WINDOW_MAX));
        assert_eq!(
            scrubber.detail(&text).as_str(),
            "x".repeat(DETAIL_MAX_BYTES)
        );
        // A secret replaced in place does not trigger the withholding.
        assert_eq!(
            scrubber.detail("a SECRET/token+1 b").as_str(),
            "a [redacted] b"
        );
    }

    /// Every byte of `s` as a lowercase `%xx` escape: a spelling no encoded needle covers.
    fn percent_lower(s: &str) -> String {
        s.bytes().map(|b| format!("%{b:02x}")).collect()
    }

    /// Every character of `s` as a hexadecimal character reference of twelve bytes, the widest
    /// escape a decoder turns into one character.
    fn wide_reference(s: &str) -> String {
        s.chars()
            .map(|c| format!("&#x{:08x};", u32::from(c)))
            .collect()
    }

    /// An unsafe character of two or three bytes becomes a one-byte space, so a detail can be
    /// made from up to three times its own length of such a text. All of it is decoded.
    #[test]
    fn the_decoded_check_covers_text_behind_multibyte_unsafe_characters() {
        let secret = "0123456789abcdefghijABCDEFGHIJ0123456789";
        let scrubber = Scrubber::new([secret]);
        let encoded = percent_lower(secret);
        assert_eq!(encoded.len(), 120);
        // The control: with nothing in front, the encoded credential withholds the detail.
        assert_eq!(scrubber.detail(&encoded).as_str(), WITHHELD);
        // A line separator, two bidirectional formatting characters (three bytes each), a C1
        // control and the Arabic letter mark (two bytes each).
        for separator in ["\u{2028}", "\u{202e}", "\u{2069}", "\u{85}", "\u{61c}"] {
            // The encoded credential is shown whole (up to 392 separators), ends exactly at the
            // cut (392) or straddles it (up to 511).
            for count in [1, 100, 300, 391, 392, 393, 450, 511] {
                let text = format!("{}{encoded} tail", separator.repeat(count));
                let detail = scrubber.detail(&text);
                assert_eq!(detail.as_str(), WITHHELD, "{count} x {separator:?}");
            }
            // Nothing of it is shown: whatever the scrubber answers, no part of it is there.
            let text = format!("{}{encoded} tail", separator.repeat(DETAIL_MAX_BYTES));
            let detail = scrubber.detail(&text);
            assert_bounded(&detail);
            assert!(!detail.as_str().contains('%'), "{detail}");
        }
        // A text of the same shape without the credential is cleaned and kept.
        let harmless = format!(
            "{}{} tail",
            "\u{2028}".repeat(300),
            percent_lower("harmless")
        );
        assert_eq!(
            scrubber.detail(&harmless).as_str(),
            format!("{}{} tail", " ".repeat(300), percent_lower("harmless"))
        );
    }

    /// A credential whose encoding begins in the part of the text the detail shows and ends
    /// behind the cut is found, however wide the encoding is: up to twelve bytes for a byte in
    /// each of the three rounds.
    #[test]
    fn the_decoded_check_reaches_the_end_of_an_encoding_that_straddles_the_cut() {
        // The widest encoding the decoders undo: three rounds of twelve-byte references.
        let secret = "k9Zq";
        let scrubber = Scrubber::new([secret]);
        let widest = wide_reference(&wide_reference(&wide_reference(secret)));
        assert_eq!(widest.len(), secret.len() * LOOKAHEAD_PER_BYTE);
        // Only its first byte is in the part the detail shows.
        let text = format!("{}{widest}", "y".repeat(DETAIL_MAX_BYTES - 1));
        assert_eq!(scrubber.detail(&text).as_str(), WITHHELD);
        // The same behind three-byte unsafe characters.
        let text = format!("{}{widest}", "\u{2028}".repeat(DETAIL_MAX_BYTES - 1));
        assert_eq!(scrubber.detail(&text).as_str(), WITHHELD);

        // The head of a credential in lowercase percent-hex, shown whole, and its last byte in
        // an encoding of 432 bytes that the cut falls into.
        let secret = "SECRET/token+1";
        let scrubber = Scrubber::new([secret]);
        let (head, last) = secret.split_at(secret.len() - 1);
        let head = percent_lower(head);
        let last = percent_lower(&wide_reference(&wide_reference(last)));
        assert_eq!(last.len(), 432);
        let fill = DETAIL_MAX_BYTES - head.len() - 10;
        let text = format!("{}{head}{last} tail", "y".repeat(fill));
        assert_eq!(scrubber.detail(&text).as_str(), WITHHELD);
    }

    /// `len` ASCII letters and digits in no regular order.
    fn long_secret(len: usize) -> String {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPRSTUVWXYZabcdefghijklmnoprstuvwxyz0123456789";
        let mut state: u32 = 0x2545_f491;
        (0..len)
            .map(|_| {
                state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                char::from(ALPHABET[(state >> 16) as usize % ALPHABET.len()])
            })
            .collect()
    }

    /// Every character of `s` as a JSON `\u` escape with uppercase digits, six bytes.
    fn json_upper(s: &str) -> String {
        s.chars()
            .map(|c| format!("\\u{:04X}", u32::from(c)))
            .collect()
    }

    /// A credential whose encoding begins in the part of the text the detail shows and ends
    /// behind the 64 KiB that are decoded is found by its head, wherever the end of the decoded
    /// part falls inside the nested escapes.
    #[test]
    fn an_encoding_that_ends_behind_the_decoded_prefix_withholds_the_detail() {
        // The look-ahead for this secret is 80 times 1728 bytes, more than the limit.
        let secret = long_secret(80);
        let scrubber = Scrubber::new([secret.as_str()]);
        let (head, rest) = secret.split_at(20);
        // The head as it is, shown whole in the detail; behind it references nested twice
        // (144 bytes for a byte) and three times (1728). The two loops move the end of the
        // decoded part through the widest encoding of a byte: over each of the 144 places in a
        // reference nested twice, and in every such reference over each of the 12 places in
        // the outermost one.
        for doubled in 0..12 {
            let (middle, tail) = rest.split_at(doubled);
            let encoding = format!(
                "{head}{}{}",
                wide_reference(&wide_reference(middle)),
                wide_reference(&wide_reference(&wide_reference(tail)))
            );
            assert!(encoding.len() > DECODE_WINDOW_MAX + LOOKAHEAD_PER_BYTE);
            let step = if doubled == 0 { 1 } else { 7 };
            for fill in (0..144).step_by(step) {
                let text = format!("{}{encoding} end", "y".repeat(fill));
                let detail = scrubber.detail(&text);
                assert_eq!(detail.as_str(), WITHHELD, "{doubled} doubled, fill {fill}");
            }
        }

        // Three different decoders: JSON escapes inside references inside percent escapes, 216
        // bytes for a byte.
        let secret = long_secret(400);
        let scrubber = Scrubber::new([secret.as_str()]);
        let (head, tail) = secret.split_at(30);
        let encoding = format!(
            "{head}{}",
            percent_lower(&wide_reference(&json_upper(tail)))
        );
        assert!(encoding.len() > DECODE_WINDOW_MAX + 216);
        for fill in (0..216).step_by(5) {
            let text = format!("{}{encoding} end", "y".repeat(fill));
            assert_eq!(scrubber.detail(&text).as_str(), WITHHELD, "fill {fill}");
        }
    }

    /// The same for a long credential in one layer of encoding, where the end of the decoded
    /// part falls between the bytes of a character or inside a percent escape.
    #[test]
    fn a_long_secret_encoded_behind_the_decoded_prefix_withholds_the_detail() {
        let secret = "ключ-значение/".repeat(1_000);
        let scrubber = Scrubber::new([secret.as_str()]);
        let encoded = percent_lower(&secret);
        assert!(encoded.len() > DECODE_WINDOW_MAX);
        for fill in 0..12 {
            let text = format!("{}{encoded}", "y".repeat(fill));
            assert_eq!(scrubber.detail(&text).as_str(), WITHHELD, "fill {fill}");
        }

        // A credential quoted as it is but for one character behind its first hundred: no
        // spelling matches, and the detail would show its beginning.
        let (first, second) = (long_secret(100), long_secret(69_000));
        let secret = format!("{first}/{second}");
        let scrubber = Scrubber::new([secret.as_str()]);
        let text = format!("{first}%2f{second}");
        assert_eq!(scrubber.detail(&text).as_str(), WITHHELD);
        // The one character stands behind the decoded part: the text itself, not a layer of
        // it, ends in the head of the credential.
        let secret = format!("{second}/{first}");
        let scrubber = Scrubber::new([secret.as_str()]);
        let text = format!("error: {second}%2f{first}");
        assert_eq!(scrubber.detail(&text).as_str(), WITHHELD);
    }

    /// A long text without a credential is kept although the look-ahead for the registered
    /// secret is cut; only a text whose decoded part ends in a long head of the secret is not.
    #[test]
    fn a_long_harmless_text_is_kept_when_the_look_ahead_is_cut() {
        let secret = format!("Q{}", long_secret(199));
        let scrubber = Scrubber::new([secret.as_str()]);
        // Escapes of every decoder, single and nested, so that the layers differ from the text.
        let line = "error &amp;amp; reason: a%2fb%252fc &#39;d&#39; \\u0041\\\\u0042 e+f; ";
        let body = line.repeat(5 * DECODE_WINDOW_MAX / line.len());
        assert!(!body.contains('Q'));
        assert_eq!(scrubber.detail(&body), Detail::new(&body));

        // The first bytes of the secret at the end of the decoded part, as they are and in
        // lowercase percent-hex: 20 of them are not taken for a credential that goes on.
        let end = DECODE_WINDOW_MAX;
        let short = &secret[..20];
        for head in [short.to_owned(), percent_lower(short)] {
            for back in [0, 1, 20, CUT_TAIL_MAX] {
                let at = end - head.len() - back;
                let text = format!("{}{head}{}", &body[..at], &body[at..]);
                assert_eq!(scrubber.detail(&text), Detail::new(&body), "{head} {back}");
            }
        }
        // 40 of them are: the credential may go on behind the decoded part in any encoding.
        let long = &secret[..40];
        for head in [long.to_owned(), percent_lower(long)] {
            for back in [0, 1, 20, CUT_TAIL_MAX] {
                let at = end - head.len() - back;
                let text = format!("{}{head}{}", &body[..at], "z".repeat(DECODE_WINDOW_MAX));
                assert_eq!(scrubber.detail(&text).as_str(), WITHHELD, "{head} {back}");
            }
            // Further from the end than a cut escape can account for, the head is harmless.
            let at = end - head.len() - 2 * LOOKAHEAD_PER_BYTE;
            let text = format!("{}{head}{}", &body[..at], "z".repeat(DECODE_WINDOW_MAX));
            assert_eq!(scrubber.detail(&text), Detail::new(&body), "{head}");
        }
        // A secret short enough for its whole look-ahead is not searched for by its head: the
        // part that is decoded ends where its look-ahead ends, before the limit, and an
        // encoding that begins in the part shown ends inside it. All but the last byte of the
        // secret stand at the end of that part, in a text that goes on.
        let short_secret = &secret[..30];
        let scrubber = Scrubber::new([short_secret]);
        let end = DETAIL_MAX_BYTES + short_secret.len() * LOOKAHEAD_PER_BYTE;
        assert!(end < DECODE_WINDOW_MAX);
        let head = &short_secret[..29];
        let at = end - head.len();
        let text = format!("{}{head}{}", &body[..at], &body[at..]);
        assert_eq!(scrubber.detail(&text), Detail::new(&body));
    }

    /// One secret inside another: the marker of the shorter one must not break the encoding of
    /// the longer one in a dialect that only decoding finds, and leave the rest of it standing.
    #[test]
    fn a_secret_inside_another_does_not_uncover_the_rest_of_it() {
        // An account identifier at the beginning of a key, quoted in lowercase percent-hex.
        for secrets in [
            ["acct-42", "acct-42/Zk9+secretpart=="],
            ["acct-42/Zk9+secretpart==", "acct-42"],
        ] {
            let scrubber = Scrubber::new(secrets);
            let detail = scrubber.detail("bad key acct-42%2fZk9%2bsecretpart%3d%3d");
            assert_eq!(detail.as_str(), WITHHELD);
        }
        // A login inside a password.
        let scrubber = Scrubber::new(["bob", "Xbob/2024+pw=="]);
        let detail = scrubber.detail("the password is not Xbob%2f2024%2bpw%3d%3d");
        assert_eq!(detail.as_str(), WITHHELD);
        // Other dialects of the longer secret: character references, JSON escapes.
        for quoted in ["Xbob&#47;2024&#x2b;pw==", "Xbob\\u002f2024\\u002Bpw=="] {
            let detail = scrubber.detail(&format!("refused: {quoted} end"));
            assert_eq!(detail.as_str(), WITHHELD, "{quoted}");
        }

        // The longer secret as it is, or in a spelling that is replaced in place, is replaced
        // in place and nothing is withheld, also in a text with escapes of its own.
        for quoted in [
            "Xbob/2024+pw==",
            "Xbob%2F2024%2Bpw%3D%3D",
            "Xbob\\/2024+pw==",
        ] {
            let detail = scrubber.detail(&format!("bad key {quoted} given"));
            assert_eq!(detail.as_str(), "bad key [redacted] given", "{quoted}");
            let text = format!("bad key {quoted} given &amp; a%2fb \\u0041 c+d");
            assert_eq!(
                scrubber.detail(&text).as_str(),
                "bad key [redacted] given &amp; a%2fb \\u0041 c+d",
                "{quoted}"
            );
        }
        // A text that holds the shorter secret alone: replaced in place as well.
        assert_eq!(
            scrubber.detail("user bob is unknown").as_str(),
            "user [redacted] is unknown"
        );
        assert_eq!(
            scrubber
                .detail("user bob is unknown &amp; a%2fb \\u0041 c+d")
                .as_str(),
            "user [redacted] is unknown &amp; a%2fb \\u0041 c+d"
        );
        // Both in one text, each as it is.
        assert_eq!(
            scrubber
                .detail("user bob, key Xbob/2024+pw==, &lt;refused&gt;")
                .as_str(),
            "user [redacted], key [redacted], &lt;refused&gt;"
        );
        // The shorter one next to an encoding of the longer one, not inside it.
        let detail = scrubber.detail("user bob, key X%62ob%2f2024%2bpw%3d%3d");
        assert_eq!(detail.as_str(), WITHHELD);

        // A secret registered at run time that holds a fixed one, while it is registered.
        let scrubber = Scrubber::new(["acct-42"]);
        let slot = SecretSlot::new();
        let text = "bad token acct-42%2fZk9%2bsecretpart%3d%3d";
        assert_eq!(
            scrubber.detail(text).as_str(),
            "bad token [redacted]%2fZk9%2bsecretpart%3d%3d"
        );
        scrubber.remember(&slot, "acct-42/Zk9+secretpart==");
        assert_eq!(scrubber.detail(text).as_str(), WITHHELD);
        scrubber.remember(&slot, "tok-2");
        assert_eq!(scrubber.detail(text).as_str(), WITHHELD);
        scrubber.remember(&slot, "tok-3");
        assert_eq!(
            scrubber.detail(text).as_str(),
            "bad token [redacted]%2fZk9%2bsecretpart%3d%3d"
        );
    }

    /// Three secrets, each inside the next: a marker of the middle one breaks an encoding of
    /// the longest as a marker of the shortest does, and the middle one quoted as it is stays a
    /// marker.
    #[test]
    fn secrets_inside_one_another_three_deep() {
        let scrubber = Scrubber::new(["bob", "Xbob/", "Xbob/2024+pw=="]);
        for quoted in [
            // Only the shortest stands inside the encoding as it is.
            "Xbob%2f2024%2bpw%3d%3d",
            // The middle one does, with the shortest inside it.
            "Xbob/2024%2bpw%3d%3d",
        ] {
            let detail = scrubber.detail(&format!("refused: {quoted} end"));
            assert_eq!(detail.as_str(), WITHHELD, "{quoted}");
        }
        // The middle one in an encoding that the shortest breaks.
        let detail = scrubber.detail("refused: Xbob%2f end");
        assert_eq!(detail.as_str(), WITHHELD);
        // Each of them as it is, in a text with escapes.
        for quoted in ["bob", "Xbob/", "Xbob/2024+pw=="] {
            let detail = scrubber.detail(&format!("dir {quoted} &amp; a%2fb c+d"));
            assert_eq!(
                detail.as_str(),
                "dir [redacted] &amp; a%2fb c+d",
                "{quoted}"
            );
        }
    }

    /// The inner secret has a character that the encodings change. The text quotes the outer
    /// one in a dialect that spells the inner part in a way that is replaced in place, and the
    /// layer that holds the outer secret holds it in another spelling than the one the inner
    /// spelling stands in.
    #[test]
    fn a_secret_inside_another_is_found_in_every_spelling() {
        let scrubber = Scrubber::new(["a b", "xa b/c+d-0123456789"]);
        for quoted in [
            // `%20` for the space is a spelling of the inner secret; the `/` is kept and the
            // `+` is lowercase percent-hex, which is no spelling of the outer one.
            "xa%20b/c%2bd-0123456789",
            "xa+b/c%2bd-0123456789",
            "xa b%2fc+d-0123456789",
            // Encoded twice.
            "xa%2520b%252fc%252bd-0123456789",
        ] {
            let detail = scrubber.detail(&format!("refused: {quoted} end"));
            assert_eq!(detail.as_str(), WITHHELD, "{quoted}");
        }
        for quoted in [
            "a b",
            "a%20b",
            "a+b",
            "xa b/c+d-0123456789",
            "xa%20b%2Fc%2Bd-0123456789",
        ] {
            let detail = scrubber.detail(&format!("refused: {quoted} end &lt;"));
            assert_eq!(detail.as_str(), "refused: [redacted] end &lt;", "{quoted}");
        }
    }

    /// A secret with a space in it, quoted with an unsafe character in the place of the space
    /// and another character escaped: no decoded layer holds it and the cleaned text does not
    /// either, but a decoded layer does once it is cleaned.
    #[test]
    fn a_secret_that_decoding_and_cleaning_spell_together_is_withheld() {
        let scrubber = Scrubber::new(["pass word/x9"]);
        for quoted in [
            // A line break, raw, and the slash in lowercase percent-hex.
            "pass\nword%2fx9",
            "pass\u{2028}word%2fx9",
            "pass\u{85}word&#47;x9",
            // The line break escaped as well.
            "pass%0aword%2fx9",
            "pass&#10;word/x9",
            "pass\\nword\\u002Fx9",
            // Encoded twice.
            "pass%250aword%252fx9",
            "pass\nword%252fx9",
        ] {
            let detail = scrubber.detail(&format!("refused: {quoted} given"));
            assert_eq!(detail.as_str(), WITHHELD, "{quoted:?}");
        }
        // The layers are compared with the needles as they are: a carriage return and a line
        // feed make two spaces, which spell a secret that has two.
        let scrubber = Scrubber::new(["pass  word/x9"]);
        let detail = scrubber.detail("refused: pass%0D%0Aword%2fx9 given");
        assert_eq!(detail.as_str(), WITHHELD);

        // Inside another secret.
        let scrubber = Scrubber::new(["word", "pass word/x9"]);
        let detail = scrubber.detail("refused: pass\nword%2fx9 given");
        assert_eq!(detail.as_str(), WITHHELD);

        // What is not a quote of the secret is kept: escapes and unsafe characters elsewhere,
        // and a secret without a space next to them.
        let scrubber = Scrubber::new(["pass word/x9", "tok/1"]);
        assert_eq!(
            scrubber
                .detail("refused:\npass%2fx9 word a%0ab\ttok/1 end")
                .as_str(),
            "refused: pass%2fx9 word a%0ab [redacted] end"
        );
        assert_eq!(
            scrubber.detail("refused:\npass word/x9\n%2f").as_str(),
            "refused: [redacted] %2f"
        );
    }

    /// An API that echoes a value it received encoded writes it encoded twice, and the inner
    /// secret is then replaced in place in its own twice-encoded spelling. The outer one has
    /// the same spelling around it, so the check is made for it; and a secret registered at run
    /// time is spelled like one given at construction.
    #[test]
    fn a_secret_inside_another_is_found_when_the_text_encodes_it_twice() {
        for (login, password, once, twice) in [
            (
                "bob@x.io",
                "bob@x.io/Zk9+pw==",
                "bob%40x.io%2fZk9%2bpw%3d%3d",
                "bob%2540x.io%252fZk9%252bpw%253d%253d",
            ),
            (
                "my login",
                "my login/Zk9+pw==",
                "my+login%2fZk9%2bpw%3d%3d",
                "my%2Blogin%252fZk9%252bpw%253d%253d",
            ),
        ] {
            let fixed = Scrubber::new([login, password]);
            // The password registered at run time, as a token is.
            let runtime = Scrubber::new([login]);
            runtime.remember(&SecretSlot::new(), password);
            for scrubber in [&fixed, &runtime] {
                for quoted in [once, twice] {
                    let detail = scrubber.detail(&format!("bad passwd {quoted}"));
                    assert_eq!(detail.as_str(), WITHHELD, "{quoted}");
                }
                // The login alone, encoded twice, is replaced in place.
                let quoted = twice.split_once("%252f").unwrap().0;
                let detail = scrubber.detail(&format!("no user {quoted} here"));
                assert_eq!(detail.as_str(), "no user [redacted] here", "{quoted}");
            }
        }

        // A token registered at run time that holds a fixed secret, encoded twice: replaced in
        // place in the spelling the encoders of the crate give, withheld in another one.
        let scrubber = Scrubber::new(["m-t/i"]);
        scrubber.remember(&SecretSlot::new(), "QWm-t/i");
        assert_eq!(
            scrubber.detail("token QWm-t%252Fi refused").as_str(),
            "token [redacted] refused"
        );
        assert_eq!(
            scrubber.detail("token QWm-t%252fi refused").as_str(),
            WITHHELD
        );
        let scrubber = Scrubber::new(["m-t&i"]);
        scrubber.remember(&SecretSlot::new(), "QWm-t&i");
        assert_eq!(
            scrubber.detail("token QWm-t%2526i refused").as_str(),
            "token [redacted] refused"
        );
    }

    /// What the check for a secret inside another rests on: every secret has the same set of
    /// spellings, so each spelling of a secret that is part of another stands inside a
    /// spelling of that other one. Checked for secrets given at construction and registered at
    /// run time, in both orders.
    #[test]
    fn every_spelling_of_a_secret_inside_another_stands_inside_a_spelling_of_the_other() {
        let inner = "a b@x*~/\"k&\n";
        let outer = format!("<{inner}>+pw==");
        assert_eq!(spellings(inner).len(), spellings(&outer).len());
        for (fixed, runtime) in [
            (vec![inner, outer.as_str()], vec![]),
            (vec![inner], vec![outer.as_str()]),
            (vec![outer.as_str()], vec![inner]),
            (vec![], vec![inner, outer.as_str()]),
        ] {
            let scrubber = Scrubber::new(fixed);
            for secret in runtime {
                scrubber.remember(&SecretSlot::new(), secret);
            }
            scrubber.with_needles(|needles| {
                assert_eq!(needles.secrets.len(), 2);
                let of = |secret: &str| -> Vec<&str> {
                    needles
                        .by_secret()
                        .find(|own| own.contains(&secret))
                        .unwrap()
                        .to_vec()
                };
                let (short, long) = (of(inner), of(&outer));
                assert!(short.len() > 10, "{}", short.len());
                for spelling in &short {
                    assert!(
                        long.iter().any(|around| around.contains(spelling)),
                        "{spelling:?}"
                    );
                    let found = [*spelling];
                    let checked: Vec<&[&str]> = holding_another(needles, &found).collect();
                    assert_eq!(checked, [long.as_slice()], "{spelling:?}");
                }
            });
        }
    }

    /// The same for a secret that only cleaning spells: a line break where the outer secret has
    /// a space, and the inner secret behind it.
    #[test]
    fn a_secret_inside_another_that_cleaning_spells_is_withheld() {
        let scrubber = Scrubber::new(["RET-0123", "SEC RET-0123456789"]);
        for separator in ["\n", "\u{2028}", "\u{85}"] {
            let text = format!("error: SEC{separator}RET-0123456789 end");
            assert_eq!(scrubber.detail(&text).as_str(), WITHHELD, "{separator:?}");
        }
        assert_eq!(
            scrubber.detail("error:\nSEC RET-0123456789 end").as_str(),
            "error: [redacted] end"
        );
        assert_eq!(
            scrubber.detail("error:\nSEC RET-0123 end").as_str(),
            "error: SEC [redacted] end"
        );
    }

    /// The check for a secret inside another covers what the detail shows and the look-ahead
    /// behind it, as the decoded check does, and nothing further.
    #[test]
    fn a_secret_inside_another_at_the_cut() {
        let inner = "acct-42";
        // The inner secret at the beginning of the outer one and at its end.
        for (outer, encoded) in [
            (
                "acct-42/Zk9+secretpart==",
                "acct-42%2fZk9%2bsecretpart%3d%3d",
            ),
            (
                "Zk9+secretpart==/acct-42",
                "Zk9%2bsecretpart%3d%3d%2facct-42",
            ),
        ] {
            let scrubber = Scrubber::new([inner, outer]);
            // The encoding begins in the part shown, at every place where the cut falls into
            // it, and one byte in front of the cut.
            for fill in DETAIL_MAX_BYTES - encoded.len() - 12..DETAIL_MAX_BYTES {
                let text = format!("{}{encoded} tail", "y".repeat(fill));
                assert_eq!(scrubber.detail(&text).as_str(), WITHHELD, "{outer} {fill}");
                // Behind markers that stand for more text than they are long, and for less.
                for front in [outer.repeat(3), format!("{inner} ").repeat(5)] {
                    let text = format!("{front}{}{encoded} tail", "y".repeat(fill));
                    let detail = scrubber.detail(&text);
                    assert_bounded(&detail);
                    assert!(
                        !detail.as_str().contains('%') && !detail.as_str().contains("Zk9"),
                        "{outer} {fill}: {detail}"
                    );
                }
            }
            // Behind three-byte characters that become spaces, so that the part shown is
            // longer than the detail.
            let text = format!("{}{encoded} tail", "\u{2028}".repeat(DETAIL_MAX_BYTES - 3));
            assert_eq!(scrubber.detail(&text).as_str(), WITHHELD, "{outer}");
            // Far behind what the detail shows: no effect.
            let text = format!("{}{encoded}", "y".repeat(2 * DECODE_WINDOW_MAX));
            assert_eq!(
                scrubber.detail(&text).as_str(),
                "y".repeat(DETAIL_MAX_BYTES)
            );
        }

        // An outer secret whose encoding ends behind the 64 KiB that are decoded is found by
        // its head, which the marker of the inner secret would have broken.
        let outer = format!("{}/{inner}/{}", long_secret(30), long_secret(170));
        let scrubber = Scrubber::new([inner, outer.as_str()]);
        let (head, tail) = outer.split_at(30 + 1 + inner.len() + 5);
        let encoding = format!(
            "{head}{}",
            wide_reference(&wide_reference(&wide_reference(tail)))
        );
        assert!(encoding.len() > 2 * DECODE_WINDOW_MAX);
        for fill in [0, 100, 400] {
            let text = format!("{}{encoding} end", "y".repeat(fill));
            assert_eq!(scrubber.detail(&text).as_str(), WITHHELD, "fill {fill}");
        }
    }

    /// Texts put together at random from harmless pieces with escapes, the secrets as they are
    /// and encodings of the outer secret in which every character is written as it is or as one
    /// of four escapes, at random, so that the inner secret stands in them whole, in part or
    /// not at all. A text with such an encoding is withheld; any other is redacted in place.
    #[test]
    fn a_secret_inside_another_in_texts_put_together_at_random() {
        let mut state: u32 = 0x9e37_79b9;
        let mut next = move |below: usize| {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            (state >> 16) as usize % below
        };
        let harmless = [
            "error ",
            "a%2fb ",
            "&amp;lt; ",
            "\\u0041\\n ",
            "x+y ",
            "100% ",
            "; ",
        ];
        for (inner, outer) in [
            ("bob", "Xbob/2024+pw=="),
            ("acct-42", "acct-42/Zk9+secretpart=="),
            ("a b", "key<a b>/Zk9+x"),
            ("k&y", "0123/k&y"),
        ] {
            let scrubber = Scrubber::new([inner, outer]);
            let in_place = spellings(outer);
            let (mut withheld, mut kept) = (0, 0);
            for _ in 0..400 {
                let mut text = String::new();
                let mut expected = String::new();
                let mut encoded = false;
                for _ in 0..1 + next(6) {
                    let piece = harmless[next(harmless.len())];
                    text.push_str(piece);
                    expected.push_str(piece);
                    match next(5) {
                        0 => {
                            text.push_str(inner);
                            expected.push_str(REDACTED);
                        }
                        1 => {
                            text.push_str(outer);
                            expected.push_str(REDACTED);
                        }
                        2 | 3 => {
                            let quoted: String = outer
                                .chars()
                                .map(|c| match next(8) {
                                    0 => format!("%{:02x}", u32::from(c)),
                                    1 => format!("&#{};", u32::from(c)),
                                    2 => format!("&#x{:X};", u32::from(c)),
                                    3 => format!("\\u{:04X}", u32::from(c)),
                                    _ => c.to_string(),
                                })
                                .collect();
                            if in_place.iter().any(|spelling| spelling.as_str() == quoted) {
                                expected.push_str(REDACTED);
                            } else {
                                encoded = true;
                            }
                            text.push_str(&quoted);
                        }
                        _ => {}
                    }
                    text.push(' ');
                    expected.push(' ');
                }
                assert!(text.len() <= DETAIL_MAX_BYTES, "{}", text.len());
                let detail = scrubber.detail(&text);
                if encoded {
                    assert_eq!(detail.as_str(), WITHHELD, "{text:?}");
                    withheld += 1;
                } else {
                    assert_eq!(detail, Detail::new(&expected), "{text:?}");
                    kept += 1;
                }
            }
            assert!(
                withheld > 50 && kept > 50,
                "{withheld} withheld, {kept} kept"
            );
        }
    }

    /// The check is made for a secret that has another one inside it which the text quotes, and
    /// for no other: a client without such secrets pays nothing for it.
    #[test]
    fn the_check_for_a_secret_inside_another_is_made_only_where_one_is() {
        let scrubber = Scrubber::new([
            "login-1",
            "pass/word+1",
            "acct-42",
            "acct-42/Zk9+secretpart==",
            // A secret given twice is one secret.
            "login-1",
        ]);
        scrubber.remember(&SecretSlot::new(), "tok-0123456789");
        scrubber.with_needles(|needles| {
            assert_eq!(needles.secrets.len(), 5);
            let checked = |found: &[&str]| holding_another(needles, found).count();
            assert_eq!(checked(&[]), 0);
            // Secrets none of which is part of another, in any spelling.
            assert_eq!(
                checked(&[
                    "login-1",
                    "pass/word+1",
                    "pass%2Fword%2B1",
                    "tok-0123456789"
                ]),
                0
            );
            // The outer secret alone.
            assert_eq!(checked(&["acct-42/Zk9+secretpart=="]), 0);
            // The inner one: the check is made for the outer one and for that alone.
            let outer: Vec<&[&str]> = holding_another(needles, &["acct-42"]).collect();
            assert_eq!(outer.len(), 1);
            assert!(outer[0].contains(&"acct-42/Zk9+secretpart=="));
            assert!(outer[0].contains(&"acct-42%2FZk9%2Bsecretpart%3D%3D"));
        });
        // Two secrets that share a spelling are not inside one another.
        let scrubber = Scrubber::new(["a b", "a+b"]);
        scrubber.with_needles(|needles| {
            assert_eq!(holding_another(needles, &["a+b"]).count(), 0);
        });
    }

    /// Where the part shown ends in the text: every marker in it counts with the range it
    /// stands for, a marker that is cut included.
    #[test]
    fn the_part_of_a_text_a_redacted_beginning_was_made_from() {
        // "ab[redacted]cd[redacted]e" from a text with ranges 2..5 and 7..30.
        let ranges = [(2, 5), (7, 30)];
        assert_eq!(source_end(&ranges, 0), 0);
        assert_eq!(source_end(&ranges, 1), 1);
        // The marker begins where the part ends: none of its range.
        assert_eq!(source_end(&ranges, 2), 2);
        // Inside the marker and at its end: all of its range.
        assert_eq!(source_end(&ranges, 3), 5);
        assert_eq!(source_end(&ranges, 12), 5);
        assert_eq!(source_end(&ranges, 13), 6);
        assert_eq!(source_end(&ranges, 14), 7);
        assert_eq!(source_end(&ranges, 15), 30);
        assert_eq!(source_end(&ranges, 24), 30);
        assert_eq!(source_end(&ranges, 25), 31);
        assert_eq!(source_end(&[], 7), 7);
        // It agrees with the replacement itself.
        let text = "ab-ab-ab-ab ключ q yyyyyyyyyyyyyyyy ab q";
        let needles = ["ab", "q", "ключ", "ab-ab-ab-ab"];
        let ranges = occurrences(text, &needles);
        let whole = redact(text, &needles);
        for len in (0..=whole.len()).filter(|&len| whole.is_char_boundary(len)) {
            let end = source_end(&ranges, len);
            let made = replace(text, &ranges, end);
            assert!(made.len() >= len && whole.starts_with(&made), "{len}");
            assert!(made.len() < len + REDACTED.len(), "{len}");
        }
    }

    /// What the search for a head rests on: a decoder makes of a prefix of a text what it makes
    /// of the whole text, but for at most eleven bytes at the end in each round.
    #[test]
    fn a_layer_of_a_prefix_differs_from_the_layer_of_the_text_only_at_its_end() {
        assert_eq!(
            CUT_TAIL_MAX,
            DECODE_ROUNDS as usize * (ESCAPE_MAX_BYTES - 1)
        );
        let pieces = [
            "%",
            "%4",
            "%41",
            "%d0",
            "%ba",
            "%f0%9f%98%80",
            "%e2%82",
            "%ff",
            "%25",
            "%26",
            "%5c",
            "&",
            "&amp;",
            "&#x41;",
            "&#x00000061;",
            "&#128512;",
            "&#",
            "#x26;",
            "&#37;",
            "&#92;",
            ";",
            "\\",
            "\\\\",
            "\\n",
            "\\u0041",
            "\\ud83d",
            "\\ude00",
            "\\u00",
            "\\u0025",
            "\\u0026",
            "+",
            "a",
            "u",
            "41",
            "к",
            "\u{1F600}",
        ];
        let total =
            |decode: fn(&str) -> Option<String>, s: &str| decode(s).unwrap_or_else(|| s.to_owned());
        let common =
            |a: &str, b: &str| a.bytes().zip(b.bytes()).take_while(|(x, y)| x == y).count();
        let mut state: u32 = 7;
        for _ in 0..24 {
            let text: String = (0..24)
                .map(|_| {
                    state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                    pieces[(state >> 16) as usize % pieces.len()]
                })
                .collect();
            for &first in DECODERS {
                for &second in DECODERS {
                    for &third in DECODERS {
                        let layers = |s: &str| {
                            let one = total(first, s);
                            let two = total(second, &one);
                            let three = total(third, &two);
                            [one, two, three]
                        };
                        let whole = layers(&text);
                        for cut in (0..text.len()).filter(|&cut| text.is_char_boundary(cut)) {
                            let part = layers(&text[..cut]);
                            for (round, (part, whole)) in part.iter().zip(&whole).enumerate() {
                                let tail = part.len() - common(part, whole);
                                assert!(
                                    tail <= (round + 1) * (ESCAPE_MAX_BYTES - 1),
                                    "{tail} bytes in round {round}: {text:?} cut at {cut}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    /// `Scrubber::detail` as it is defined: its steps applied to the whole text, redacted whole.
    fn detail_of_whole(scrubber: &Scrubber, text: &str) -> Detail {
        scrubber.with_needles(|needles| {
            let ranges = occurrences(text, &needles.all);
            let redacted = Redacted {
                text: replace(text, &ranges, text.len()),
                ranges,
            };
            assert_eq!(redacted.text, redact(text, &needles.all));
            detail_from(text, &redacted, needles)
        })
    }

    /// `len` bytes of text that holds no escape and no letter `Q`.
    fn filler(len: usize) -> String {
        let unit = "the provider said no; ";
        let mut text = unit.repeat(len / unit.len() + 1);
        text.truncate(len);
        text
    }

    /// The beginning that is redacted instead of the whole text is a beginning of the redacted
    /// whole text and long enough, for every length asked for: needles that overlap, touch,
    /// repeat and straddle the end of the part that is searched, and characters of several bytes
    /// at that end.
    #[test]
    fn the_start_of_a_redacted_text_begins_the_redacted_whole_text() {
        let needles = ["ab", "bcb", "q", "ключ", "ab-ab-ab-ab"];
        let pieces = [
            "ab",
            "a",
            "b",
            "c",
            "bc",
            "q",
            "-",
            "ключ",
            "клю",
            "ч",
            "€",
            "x",
            "abab",
            "ab-ab-",
            "yyyyyyyyyyyyyyyy",
        ];
        let mut state: u32 = 99;
        let mut cut_short = 0;
        for _ in 0..150 {
            let text: String = (0..40)
                .map(|_| {
                    state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                    pieces[(state >> 16) as usize % pieces.len()]
                })
                .collect();
            let whole = redact(&text, &needles);
            for need in 0..whole.len() + 2 {
                let start = redact_start(&text, &needles, need).text;
                assert!(whole.starts_with(&start), "{need}: {text:?}");
                assert!(start.len() >= need || start == whole, "{need}: {text:?}");
                cut_short += usize::from(start.len() < whole.len());
            }
        }
        // The test is of the beginnings, not of whole texts under another name.
        assert!(cut_short > 1_000, "{cut_short}");
        // A text made of needles is read to its end, and the result is that of the whole.
        let text = "q".repeat(300_000);
        assert_eq!(redact_start(&text, &needles, 100).text, REDACTED);
        let text = format!("{}tail", "ab".repeat(100_000));
        assert_eq!(redact_start(&text, &needles, 12).text, "[redacted]tail");
    }

    /// Only the beginning of a long text is searched: a secret far behind what can reach the
    /// detail is not looked for, and the beginning is no longer than the detail needs.
    #[test]
    fn a_long_text_is_not_searched_whole() {
        let secret = "tok-0123456789";
        let need = detail_reach(secret.len());
        assert_eq!(need, TAKEN_MAX + secret.len() * LOOKAHEAD_PER_BYTE + 1);
        let text = format!("{}{secret}", filler(4 * 1024 * 1024));
        let start = redact_start(&text, &[secret], need).text;
        assert!(start.len() >= need, "{}", start.len());
        assert!(
            start.len() <= need + 2 * secret.len() + 6,
            "{}",
            start.len()
        );
        assert!(!start.contains(REDACTED));
        // A longer secret: the limit of the decoded check bounds what is read.
        assert_eq!(detail_reach(2_000), DECODE_WINDOW_MAX + 1);
        assert_eq!(detail_reach(usize::MAX), DECODE_WINDOW_MAX + 1);
        // No secret at all: what the bounding step reads.
        assert_eq!(detail_reach(0), TAKEN_MAX + 1);
        let scrubber = Scrubber::new([secret]);
        assert_eq!(scrubber.detail(&text), Detail::new(&text));
    }

    /// The detail of a long text is the detail of the whole text redacted whole, with a secret
    /// before, across and behind every place where the text is cut.
    #[test]
    fn a_detail_from_the_start_of_a_text_is_the_detail_of_the_whole_text() {
        let secret = format!("Q{}", long_secret(49));
        let scrubber = Scrubber::new([secret.as_str()]);
        let need = detail_reach(secret.len());
        assert_eq!(need, DECODE_WINDOW_MAX + 1);
        // The length of the part that is searched first.
        let read = need + 2 * secret.len() + 6;
        let total = 3 * DECODE_WINDOW_MAX;
        let encoded = percent_lower(&secret);
        let head = &secret[..40];
        let mut withheld = 0;
        let mut kept = 0;
        let mut check = |text: &str| {
            let detail = scrubber.detail(text);
            assert_eq!(detail, detail_of_whole(&scrubber, text));
            if detail.as_str() == WITHHELD {
                withheld += 1;
            } else {
                kept += 1;
            }
        };

        // One spelling of the secret, or its head, at a place: in the part the detail shows,
        // across the cut of the detail, at the end of the decoded part, at the end of the part
        // that is searched first, and far behind.
        let mut places = vec![
            0,
            100,
            DETAIL_MAX_BYTES - 20,
            DETAIL_MAX_BYTES + 5,
            2 * need,
        ];
        for edge in [DECODE_WINDOW_MAX, need, read - secret.len(), read] {
            places.extend((edge - 12..edge + 4).step_by(3));
            places.push(edge - encoded.len() - 1);
            places.push(edge - encoded.len() / 2);
        }
        for quoted in [secret.as_str(), encoded.as_str(), head] {
            for &place in &places {
                let text = format!(
                    "{}{quoted}{}",
                    filler(place),
                    filler(total - place - quoted.len())
                );
                check(&text);
            }
        }

        // Replacements make the redacted text shorter than the text, so more of the text
        // reaches the decoded part than is searched first: 20 occurrences are 800 bytes.
        let shrunk = 20 * (secret.len() - REDACTED.len());
        let front = format!("{}{}", filler(600), secret.repeat(20));
        for quoted in [secret.as_str(), encoded.as_str(), head] {
            // From inside the part searched first to behind the end of the decoded part.
            let places = (read - 300..DECODE_WINDOW_MAX + shrunk + 100).step_by(41);
            // The end of the decoded part at places inside what is quoted.
            let end = DECODE_WINDOW_MAX + shrunk;
            let step = quoted.len() / 40;
            for place in places.chain((end - quoted.len() - 2..end + 2).step_by(step)) {
                let text = format!(
                    "{front}{}{quoted}{}",
                    filler(place - front.len()),
                    filler(total - place - quoted.len())
                );
                check(&text);
            }
        }
        // Characters of two and three bytes at the ends of the parts.
        for (unit, quoted) in [("я", encoded.as_str()), ("€", secret.as_str())] {
            for shift in 0..4 {
                let text = format!(
                    "{}{}{quoted}{}",
                    "y".repeat(shift),
                    unit.repeat((read - 200) / unit.len()),
                    unit.repeat(total / unit.len())
                );
                check(&text);
            }
        }

        // Both outcomes occurred, so the places were on both sides of what is decoded.
        assert!(
            withheld > 50 && kept > 50,
            "{withheld} withheld, {kept} kept"
        );

        // A secret of one letter: every replacement makes the redacted text longer.
        let scrubber = Scrubber::new(["Q"]);
        for text in [
            "Q".repeat(total),
            "aQ".repeat(total / 2),
            format!("{}Q{}", filler(read - 1), filler(total)),
            filler(total),
        ] {
            assert_eq!(scrubber.detail(&text), detail_of_whole(&scrubber, &text));
        }
        // No secret.
        let scrubber = Scrubber::new([]);
        let text = format!("{}\u{2028}{}", "\u{85}".repeat(700), filler(total));
        assert_eq!(scrubber.detail(&text), detail_of_whole(&scrubber, &text));
        assert_eq!(scrubber.detail(&text), Detail::new(&text));
    }

    /// The same with one secret inside another: the check made for the outer secret reads the
    /// text and not the beginning that was redacted, and gives what the whole text gives.
    #[test]
    fn a_detail_from_the_start_of_a_text_with_a_secret_inside_another() {
        let inner = format!("Q{}", long_secret(5));
        let (before, behind) = (long_secret(20), long_secret(23));
        let outer = format!("{before}/{inner}+{behind}");
        let scrubber = Scrubber::new([inner.as_str(), outer.as_str()]);
        let need = detail_reach(outer.len());
        assert_eq!(need, DECODE_WINDOW_MAX + 1);
        let read = need + 2 * outer.len() + 6;
        let total = 3 * DECODE_WINDOW_MAX;
        // The outer secret in lowercase percent-hex around the inner one as it is.
        let broken = format!(
            "{}{inner}{}",
            percent_lower(&format!("{before}/")),
            percent_lower(&format!("+{behind}"))
        );
        let encoded = percent_lower(&outer);
        let quotes = [
            inner.as_str(),
            outer.as_str(),
            broken.as_str(),
            encoded.as_str(),
        ];
        let mut withheld = 0;
        let mut kept = 0;
        let mut check = |text: &str| {
            let detail = scrubber.detail(text);
            assert_eq!(detail, detail_of_whole(&scrubber, text));
            assert!(!detail.as_str().contains('%'), "{detail}");
            if detail.as_str() == WITHHELD {
                withheld += 1;
            } else {
                kept += 1;
            }
        };
        // In front: nothing; outer secrets, whose markers stand for more text than they are
        // long; inner ones, whose markers stand for less.
        assert!(inner.len() < REDACTED.len() && REDACTED.len() < outer.len());
        let fronts = [
            String::new(),
            format!("{} ", outer.repeat(20)),
            format!("{inner} ").repeat(40),
        ];
        for front in &fronts {
            // The front is this much longer in the text than in the redacted text, or shorter:
            // the places where the part that is decoded and the part that is searched first
            // end are that much further in the text, or nearer.
            let redacted_front = scrubber.scrub(front).len();
            let mut places = vec![
                front.len(),
                front.len() + 100,
                front.len() + DETAIL_MAX_BYTES - 20,
                front.len() + DETAIL_MAX_BYTES + 5,
                DETAIL_MAX_BYTES - 20,
                DETAIL_MAX_BYTES + 5,
                2 * need,
            ];
            for edge in [DECODE_WINDOW_MAX, need, read - outer.len(), read] {
                for edge in [edge, edge + front.len() - redacted_front] {
                    places.extend((edge - 12..edge + 4).step_by(5));
                    places.push(edge - broken.len() - 1);
                    places.push(edge - broken.len() / 2);
                }
            }
            places.retain(|&place| place >= front.len());
            for quoted in quotes {
                for &place in &places {
                    let text = format!(
                        "{front}{}{quoted}{}",
                        filler(place - front.len()),
                        filler(total - place - quoted.len())
                    );
                    check(&text);
                }
            }
        }
        assert!(
            withheld > 50 && kept > 50,
            "{withheld} withheld, {kept} kept"
        );
    }

    /// The look-ahead of the decoded check rests on no decoder making one byte from more than
    /// twelve.
    #[test]
    fn no_decoder_reads_an_escape_wider_than_the_look_ahead_assumes() {
        assert_eq!(ESCAPE_MAX_BYTES, 12);
        // Character references: twelve bytes at most, in either notation.
        assert_eq!(entity_decode("&#x00000061;").as_deref(), Some("a"));
        assert_eq!(entity_decode("&#000000097;").as_deref(), Some("a"));
        assert_eq!(entity_decode("&#x000000061;"), None);
        assert_eq!(entity_decode("&#0000000097;"), None);
        // A JSON escape is six bytes for a character and twelve for a surrogate pair of four
        // bytes; a percent escape is three bytes for a byte.
        assert_eq!(json_unescape("\\u0061").as_deref(), Some("a"));
        assert_eq!(
            json_unescape("\\ud83d\\ude00").as_deref(),
            Some("\u{1F600}")
        );
        assert_eq!(percent_decode_keep_plus("%61").as_deref(), Some("a"));
    }

    /// The work of a decoder grows with the length of the text and no faster: a step reads the
    /// few bytes that decide it, wherever the escape it begins would end. Each text here begins
    /// an escape at every place and ends none, four megabytes of it. A decoder that looked for
    /// the end of an escape as far as the text goes would read half of the text for each of its
    /// bytes, some 10^13 bytes, which takes a quarter of an hour or more; reading a few bytes for
    /// each takes under a second. The limit is far from both, so that it says which of the two
    /// it was on any machine and under any load.
    #[test]
    fn a_decoder_reads_a_bounded_part_of_the_text_for_each_escape() {
        const LEN: usize = 4 * 1024 * 1024;
        type Decoder = fn(&str) -> Option<String>;
        let cases: [(&str, Decoder); 5] = [
            ("&", entity_decode),
            ("&#x", entity_decode),
            ("%4", percent_decode_keep_plus),
            ("\\u", json_unescape),
            ("\\ud83d\\u", json_unescape),
        ];
        let (done, wait_done) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for (unit, decode) in cases {
                let text = unit.repeat(LEN / unit.len());
                done.send((unit, decode(&text).map(|decoded| decoded.len())))
                    .unwrap();
            }
        });
        for (unit, _) in cases {
            let decoded = wait_done
                .recv_timeout(std::time::Duration::from_secs(60))
                .unwrap_or_else(|_| panic!("decoding a text of {unit:?} does not end"));
            let expected = match unit {
                // A high surrogate without its low one is replaced: three bytes for six, and
                // the `\\u` behind it stays.
                "\\ud83d\\u" => Some(LEN / 8 * 5),
                // No other escape here is complete, so the text stays as it is.
                _ => None,
            };
            assert_eq!(decoded, (unit, expected));
        }
    }

    #[test]
    fn code_is_dropped_when_scrubbing_changes_it() {
        let scrubber = Scrubber::new(["TOKEN_123"]);
        assert_eq!(
            scrubber.code("INVALID_ZONE").map(|c| c.to_string()),
            Some("INVALID_ZONE".to_owned())
        );
        // The credential itself, alone and embedded in a code.
        assert!(scrubber.code("TOKEN_123").is_none());
        assert!(scrubber.code("E_TOKEN_123_X").is_none());
        // Outside the alphabet or too long.
        assert!(scrubber.code("bad code").is_none());
        assert!(scrubber.code(&"A".repeat(65)).is_none());
    }

    /// Each spelling `Scrubber::code` compares is found, in any ASCII case, for a secret given
    /// at construction and for one registered at run time (current and previous of its slot).
    #[test]
    fn code_spellings_are_found() {
        // UTF-8 6b 5a 39 cf bf: five bytes, so the base64 spellings are padded.
        let secret = "kZ9\u{3ff}";
        // UTF-8 ef af bf ef af bf: the standard and the URL-safe base64 differ (`+/`, `-_`).
        let other = "\u{fbff}\u{fbff}";
        let spellings = [
            ("verbatim", "kZ9\u{3ff}"),
            ("verbatim, other case", "KZ9\u{3ff}"),
            ("hex lowercase", "6b5a39cfbf"),
            ("hex uppercase", "6B5A39CFBF"),
            ("base64 padded", "a1o5z78="),
            ("base64 unpadded", "a1o5z78"),
            ("base64 unpadded, other case", "A1O5Z78"),
            ("base64 standard", "76+/76+/"),
            ("base64 URL-safe", "76-_76-_"),
        ];
        let fixed = Scrubber::new([secret, other]);
        let runtime = Scrubber::new([]);
        let slot = SecretSlot::new();
        runtime.remember(&slot, secret);
        let other_slot = SecretSlot::new();
        runtime.remember(&other_slot, other);
        let unrelated = Scrubber::new(["unrelated-secret"]);
        for (what, spelling) in spellings {
            let text = format!("E_{spelling}_X");
            assert!(fixed.holds_code_spelling(&text), "{what}");
            assert!(runtime.holds_code_spelling(&text), "{what}");
            assert!(!unrelated.holds_code_spelling(&text), "{what}");
        }
        // Part of a secret is not one of its spellings.
        assert!(!fixed.holds_code_spelling("E_6b5a39cf_X"));
        // The secret as a request carries it, `a%2Fb` for `a/b`, in hexadecimal.
        let encoded = Scrubber::new(["a/b"]);
        assert!(encoded.holds_code_spelling("E_6125324662_X"));
        runtime.remember(&SecretSlot::new(), "a/b");
        assert!(runtime.holds_code_spelling("E_6125324662_X"));
        assert!(!unrelated.holds_code_spelling("E_6125324662_X"));
        // The previous secret of a slot still counts, the one before it no longer.
        runtime.remember(&slot, "second-secret");
        assert!(runtime.holds_code_spelling("E_6B5A39CFBF_X"));
        runtime.remember(&slot, "third-secret");
        assert!(!runtime.holds_code_spelling("E_6B5A39CFBF_X"));
    }

    /// A text in the alphabet of `ProviderCode`, which therefore passes on its own, is dropped
    /// when it holds a spelling of a secret that the alphabet admits: the secret in another
    /// case, its hex spelling in either case, and its unpadded base64 (URL-safe alphabet).
    #[test]
    fn code_is_dropped_for_a_spelling_the_alphabet_admits() {
        let scrubber = Scrubber::new(["Token-123", "\u{fbff}\u{fbff}"]);
        let unrelated = Scrubber::new(["unrelated-secret"]);
        for text in [
            "E_TOKEN-123",
            "E_token-123_X",
            "546f6b656e2d313233",
            "E_546F6B656E2D313233_X",
            // base64 of `Token-123` without padding.
            "VG9rZW4tMTIz",
            "E_vg9rzw4tmtiz",
            // URL-safe base64 of the second secret.
            "E_76-_76-_",
        ] {
            assert!(ProviderCode::new(text).is_some(), "{text}");
            assert!(unrelated.code(text).is_some(), "{text}");
            assert!(scrubber.code(text).is_none(), "{text}");
        }
    }

    #[test]
    fn decoders() {
        assert_eq!(
            percent_decode_plus("a+b%2fc%2F%zz%").as_deref(),
            Some("a b/c/%zz%")
        );
        assert_eq!(percent_decode_keep_plus("a+b%41").as_deref(), Some("a+bA"));
        assert_eq!(percent_decode_plus("plain"), None);
        assert_eq!(percent_decode_keep_plus("%ff").as_deref(), Some("\u{FFFD}"));
        assert_eq!(
            entity_decode("&amp;&lt;&gt;&quot;&apos;&#39;&#x2F;&#X2f;&nbsp;&#;&").as_deref(),
            Some("&<>\"''//&nbsp;&#;&")
        );
        assert_eq!(entity_decode("&#99999999999;"), None);
        assert_eq!(
            json_unescape(r#"\"\\\/\b\f\n\r\t\u0041\u00e9\uD83D\uDE00\ud800x\q\u12"#).as_deref(),
            Some("\"\\/\u{8}\u{c}\n\r\tAé\u{1F600}\u{FFFD}x\\q\\u12")
        );
        assert_eq!(json_unescape("plain"), None);
    }

    #[test]
    fn debug_prints_no_secret() {
        let scrubber = Scrubber::new([SECRET, "fixed-canary"]);
        scrubber.remember(&SecretSlot::new(), "runtime-canary");
        let debug = format!("{scrubber:?} {scrubber:#?}");
        assert_eq!(format!("{scrubber:?}"), "Scrubber { .. }");
        for canary in ["fixed-canary", "runtime-canary", "ключ", "p@ss"] {
            assert!(!debug.contains(canary), "{debug}");
        }
    }

    #[test]
    fn detail_is_always_bounded() {
        let scrubber = Scrubber::new([SECRET, "x"]);
        let pieces = [
            "a",
            "я",
            "€",
            "\u{1F600}",
            "\n",
            "\u{85}",
            "\u{2028}",
            SECRET,
            "x",
        ];
        for len in [0, 1, 100, 509, 510, 511, 512, 513, 514, 1_000, 5_000] {
            for (i, piece) in pieces.iter().enumerate() {
                let mut text = String::new();
                let mut j = i;
                while text.len() < len {
                    text.push_str(piece);
                    text.push_str(pieces[j % pieces.len()]);
                    j += 1;
                }
                assert_bounded(&Detail::new(&text));
                let detail = scrubber.detail(&text);
                assert_bounded(&detail);
                assert!(!detail.as_str().contains('x'), "{detail}");
                assert!(!detail.as_str().contains("ключ"), "{detail}");
            }
        }
    }
}
