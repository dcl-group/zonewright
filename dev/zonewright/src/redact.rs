//! Redaction of secrets from text that leaves the crate in errors.
//!
//! [`Detail`] is the bounded text an error carries: at most [`DETAIL_MAX_BYTES`] bytes and no
//! control characters, whoever built it. `Scrubber` (in `scrub`, compiled with `__http`) is the
//! only way the crate turns text taken from a provider's answer into a [`Detail`]: it knows every
//! secret its client holds and removes each of them, in every spelling an API can echo it in,
//! before the text is bounded.
//!
//! The limit, stated plainly: redaction is by substring. A secret echoed in a transformation not
//! listed on `Scrubber` (base64, a hash, a partial value) is not recognized. The defense for
//! those cases is that request bodies and headers never enter error text at all; the scrubber
//! covers what the provider sends back.

use std::fmt;

/// Upper bound of a [`Detail`] in bytes.
pub(crate) const DETAIL_MAX_BYTES: usize = 512;

/// Bounded text taken from a provider's answer or composed by the client.
///
/// A `Detail` is at most 512 bytes long and contains no control characters, whoever built it.
#[derive(Clone, PartialEq, Eq)]
pub struct Detail(Box<str>);

impl Detail {
    /// Replaces control characters by spaces and truncates to 512 bytes. It does not know any
    /// secret: whoever calls it is responsible for the text containing none.
    ///
    /// Besides the Unicode control characters (category Cc), the line and paragraph separators
    /// (U+2028, U+2029) and the bidirectional formatting characters are replaced too, so that a
    /// `Detail` cannot break a log line or reorder the text around it when displayed.
    /// Truncation happens on a character boundary.
    #[must_use]
    pub fn new(text: &str) -> Detail {
        Detail(bound(text).0.into_boxed_str())
    }

    /// The text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// A `Detail` from text fixed in the crate's source. Such text contains no secret by
    /// construction; it is bounded and cleaned like any other.
    pub(crate) fn constant(text: &'static str) -> Detail {
        Detail::new(text)
    }
}

impl fmt::Display for Detail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for Detail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&*self.0, f)
    }
}

/// True for characters a `Detail` never contains.
fn is_unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            // Line and paragraph separators.
            '\u{2028}' | '\u{2029}'
            // Bidirectional formatting: marks, embeddings, overrides and isolates.
            | '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
}

/// Replaces unsafe characters by spaces and truncates to [`DETAIL_MAX_BYTES`] on a character
/// boundary.
///
/// The number is how many leading bytes of `text` the result was made from: all of them unless
/// the text was cut. It can be larger than the result is long, because an unsafe character of
/// two or three bytes becomes a one-byte space; whatever characters are unsafe, it is at most
/// four bytes for each byte of the result.
fn bound(text: &str) -> (String, usize) {
    let mut out = String::with_capacity(text.len().min(DETAIL_MAX_BYTES));
    for (at, c) in text.char_indices() {
        let c = if is_unsafe_char(c) { ' ' } else { c };
        if out.len() + c.len_utf8() > DETAIL_MAX_BYTES {
            return (out, at);
        }
        out.push(c);
    }
    (out, text.len())
}

#[cfg(feature = "__http")]
mod scrub;

#[cfg(feature = "__http")]
pub(crate) use scrub::{Scrubber, SecretSlot};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detail_new_bounds_and_cleans() {
        let detail = Detail::new("a\nb\rc\td\u{0}e\u{7f}f\u{85}g\u{2028}h\u{202e}i\u{2066}j");
        assert_eq!(detail.as_str(), "a b c d e f g h i j");
        assert_eq!(detail.to_string(), "a b c d e f g h i j");
        assert_eq!(format!("{detail:?}"), "\"a b c d e f g h i j\"");
        let long = "x".repeat(10_000);
        assert_eq!(Detail::new(&long).as_str().len(), DETAIL_MAX_BYTES);
        assert_eq!(
            Detail::new(&"я".repeat(300)).as_str().len(),
            DETAIL_MAX_BYTES
        );
        assert_eq!(Detail::new(&"€".repeat(200)).as_str().len(), 510);
        assert_eq!(Detail::new(&"\u{1F600}".repeat(200)).as_str().len(), 512);
        assert_eq!(Detail::constant("fixed text").as_str(), "fixed text");
        assert_eq!(Detail::new(""), Detail::new(""));
    }

    #[test]
    fn bound_reports_the_bytes_it_took() {
        assert_eq!(bound(""), (String::new(), 0));
        assert_eq!(bound("a\nb"), ("a b".to_owned(), 3));
        // Cut: the bytes taken are those in front of the first character left out.
        assert_eq!(bound(&"x".repeat(600)), ("x".repeat(512), 512));
        assert_eq!(bound(&"€".repeat(200)), ("€".repeat(170), 510));
        // An unsafe character of three or two bytes becomes one byte, so more bytes are taken
        // than the result holds.
        assert_eq!(bound(&"\u{2028}".repeat(600)), (" ".repeat(512), 1536));
        assert_eq!(bound(&"\u{85}".repeat(600)), (" ".repeat(512), 1024));
        let mixed = format!("{}tail", "\u{2028}".repeat(300));
        assert_eq!(bound(&mixed), (format!("{}tail", " ".repeat(300)), 904));
    }
}
