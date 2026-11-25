//! Reading an RSA private key from PEM, shared by the signers that use a service-account key:
//! [`Ps256Key`](super::Ps256Key) (Yandex Cloud) and [`Rs256Key`](super::Rs256Key) (Google Cloud
//! DNS).
//!
//! The PEM armor is read here rather than with `rustls-pki-types`, whose reader collects the
//! base64 text of a section in buffers of its own that are dropped without being wiped, and
//! leaves the decoded key unwiped when its decoding fails partway. Here the base64 text of the
//! key and the DER decoded from it are held only in zeroizing buffers allocated once at their
//! final size, so that no growth leaves a copy behind; both are wiped when they are dropped,
//! whatever the outcome. The rules follow the reader of `rustls-pki-types` 1.16.0
//! (`src/pem.rs`, `read`; `src/base64.rs`), which this module replaced, so that the same key files
//! are read as before.

use aws_lc_rs::signature::RsaKeyPair;
use base64::Engine as _;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use zeroize::Zeroizing;

use super::KeyError;

/// Standard base64 that accepts a body with or without its final padding, as the PEM reader of
/// `rustls-pki-types` does.
const BASE64: GeneralPurpose = GeneralPurpose::new(
    &base64::alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::Indifferent)
        // As that reader did: the unused bits of the last character are not checked.
        .with_decode_allow_trailing_bits(true),
);

/// The kind of a private-key section, by its label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KeyLabel {
    /// "PRIVATE KEY": PKCS#8 (RFC 5958).
    Pkcs8,
    /// "RSA PRIVATE KEY": PKCS#1 (RFC 8017).
    Pkcs1,
    /// "EC PRIVATE KEY": SEC1 (RFC 5915), never an RSA key.
    Sec1,
}

impl KeyLabel {
    /// The private-key kind of a section label; `None` for any other section.
    fn of(label: &[u8]) -> Option<KeyLabel> {
        match label {
            b"PRIVATE KEY" => Some(KeyLabel::Pkcs8),
            b"RSA PRIVATE KEY" => Some(KeyLabel::Pkcs1),
            b"EC PRIVATE KEY" => Some(KeyLabel::Sec1),
            _ => None,
        }
    }
}

/// The RSA key of the first private-key section of a PEM document: "PRIVATE KEY" (PKCS#8) or
/// "RSA PRIVATE KEY" (PKCS#1); text before the section and sections of other labels are ignored.
/// Errors never contain key material.
///
/// An "EC PRIVATE KEY" section, a PKCS#8 key of another algorithm and an RSA key outside 2048 to
/// 8192 bits are [`KeyError::UnsupportedKey`]; text without a decodable private-key section is
/// [`KeyError::Pem`].
pub(super) fn rsa_key_pair(pem: &str) -> Result<RsaKeyPair, KeyError> {
    let (label, der) = private_key_der(pem.as_bytes())?;
    // The backend copies the key into its own object; `der` is wiped when it is dropped.
    match label {
        KeyLabel::Pkcs8 => RsaKeyPair::from_pkcs8(&der).map_err(|_| KeyError::UnsupportedKey),
        KeyLabel::Pkcs1 => RsaKeyPair::from_der(&der).map_err(|_| KeyError::UnsupportedKey),
        KeyLabel::Sec1 => Err(KeyError::UnsupportedKey),
    }
}

/// The label and the decoded body of the first private-key section of `pem`.
///
/// A line is ended by `\n` or `\r`. A line that starts with `-----BEGIN ` opens a section: the
/// label runs to the five dashes that end the line, before any trailing spaces and line breaks,
/// and a line with another number of dashes there is [`KeyError::Pem`]. The section ends at a
/// line that starts with `-----END `, the label and `-----`. The lines in between are its body,
/// base64 in which spaces, tabs and line breaks are ignored. Text outside a section is ignored, and
/// so is a section whose label is not a private key's, without decoding it. A private-key
/// section without its end line, a body that is not base64 and a document without a private-key
/// section are [`KeyError::Pem`].
fn private_key_der(pem: &[u8]) -> Result<(KeyLabel, Zeroizing<Vec<u8>>), KeyError> {
    let mut rest = pem;
    let mut section: Option<Section<'_>> = None;
    while let Some(line) = next_line(&mut rest) {
        if let Some(after) = line.strip_prefix(b"-----BEGIN ") {
            let label = begin_label(after).ok_or(KeyError::Pem)?;
            // A body never holds more bytes than the document: the buffer never grows, and no
            // copy of the text it held is left behind by a reallocation.
            let key = KeyLabel::of(label)
                .map(|kind| (kind, Zeroizing::new(Vec::with_capacity(pem.len()))));
            section = Some(Section { label, key });
            continue;
        }
        let Some(open) = &mut section else {
            continue;
        };
        if is_end(line, open.label) {
            if let Some(Section {
                key: Some((kind, body)),
                ..
            }) = section.take()
            {
                return Ok((kind, decode(&body)?));
            }
            continue;
        }
        if let Some((_, body)) = &mut open.key {
            body.extend(line.iter().copied().filter(|b| !is_space(*b)));
        }
    }
    Err(KeyError::Pem)
}

/// A section being read.
struct Section<'a> {
    /// Its label.
    label: &'a [u8],
    /// For a private key, its kind and the body read so far.
    key: Option<(KeyLabel, Zeroizing<Vec<u8>>)>,
}

/// The next line of `rest`, without its line break, and `rest` moved behind it; `None` at the end.
fn next_line<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    if rest.is_empty() {
        return None;
    }
    let text: &'a [u8] = rest;
    match text.iter().position(|b| matches!(b, b'\n' | b'\r')) {
        Some(at) => {
            let (line, tail) = text.split_at(at);
            *rest = tail.get(1..).unwrap_or_default();
            Some(line)
        }
        None => {
            *rest = &[];
            Some(text)
        }
    }
}

/// The label of a `-----BEGIN ` line, given what follows that prefix: the text before the dashes
/// that end the line, when there are exactly five of them after it (trailing spaces and line
/// breaks aside).
fn begin_label(after: &[u8]) -> Option<&[u8]> {
    let mut end = after.len();
    while end > 0
        && after
            .get(end - 1)
            .is_some_and(|b| matches!(b, b' ' | b'\n' | b'\r'))
    {
        end -= 1;
    }
    let trimmed = after.get(..end)?;
    let label = trimmed.strip_suffix(b"-----")?;
    (!label.ends_with(b"-")).then_some(label)
}

/// Whether `line` ends the section `label`: `-----END `, the label, then `-----`.
fn is_end(line: &[u8], label: &[u8]) -> bool {
    line.strip_prefix(b"-----END ")
        .and_then(|rest| rest.strip_prefix(label))
        .is_some_and(|rest| rest.starts_with(b"-----"))
}

/// The characters a body may hold between its base64 characters: space and `\t` to `\r`.
fn is_space(b: u8) -> bool {
    b == b' ' || (b'\t'..=b'\r').contains(&b)
}

/// `body`, base64 without spaces, decoded into a zeroizing buffer allocated at its final size.
fn decode(body: &[u8]) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    let mut der = Zeroizing::new(vec![0u8; body.len() / 4 * 3 + 3]);
    let len = BASE64
        .decode_slice(body, der.as_mut_slice())
        .map_err(|_| KeyError::Pem)?;
    der.truncate(len);
    Ok(der)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A body that is base64 of `der`, in lines of `width`.
    fn section(label: &str, der: &[u8], width: usize, newline: &str) -> String {
        let body = base64::engine::general_purpose::STANDARD.encode(der);
        let mut out = format!("-----BEGIN {label}-----{newline}");
        for line in body.as_bytes().chunks(width) {
            out.push_str(std::str::from_utf8(line).unwrap());
            out.push_str(newline);
        }
        out.push_str(&format!("-----END {label}-----{newline}"));
        out
    }

    #[test]
    fn the_first_private_key_section_is_decoded() {
        let der: Vec<u8> = (0..=255).collect();
        for newline in ["\n", "\r\n", "\r"] {
            for (label, kind) in [
                ("PRIVATE KEY", KeyLabel::Pkcs8),
                ("RSA PRIVATE KEY", KeyLabel::Pkcs1),
                ("EC PRIVATE KEY", KeyLabel::Sec1),
            ] {
                let text = format!(
                    "preamble{newline}{}{}",
                    section("CERTIFICATE", b"not decoded", 64, newline),
                    section(label, &der, 64, newline)
                );
                let (found, decoded) = private_key_der(text.as_bytes()).unwrap();
                assert_eq!(found, kind, "{label} {newline:?}");
                assert_eq!(decoded.as_slice(), der.as_slice());
            }
        }
        // Spaces and tabs inside the body, trailing spaces after the dashes, and a body without
        // its final padding.
        let text = "-----BEGIN PRIVATE KEY-----  \n AAEC \tAw\n-----END PRIVATE KEY-----";
        assert_eq!(
            private_key_der(text.as_bytes()).unwrap().1.as_slice(),
            [0, 1, 2, 3]
        );
        let text = "-----BEGIN PRIVATE KEY-----\nAAECAw==\n-----END PRIVATE KEY-----\n";
        assert_eq!(
            private_key_der(text.as_bytes()).unwrap().1.as_slice(),
            [0, 1, 2, 3]
        );
        // A section of another label is skipped even when its body is not base64.
        let text = "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n\
                    -----BEGIN PRIVATE KEY-----\nAAECAw\n-----END PRIVATE KEY-----\n";
        assert_eq!(
            private_key_der(text.as_bytes()).unwrap().1.as_slice(),
            [0, 1, 2, 3]
        );
    }

    /// The unused bits of the last base64 character are not checked, as the reader this module
    /// replaced did not check them.
    #[test]
    fn unused_bits_of_the_last_character_are_ignored() {
        let pem = "-----BEGIN PRIVATE KEY-----\nQR==\n-----END PRIVATE KEY-----\n";
        let (_, der) = private_key_der(pem.as_bytes()).unwrap();
        assert_eq!(der.as_slice(), [0x41]);
    }

    #[test]
    fn malformed_armor_is_a_pem_error() {
        for text in [
            "",
            "no section",
            // Four and six dashes after the label.
            "-----BEGIN PRIVATE KEY----\nAAECAw\n-----END PRIVATE KEY-----\n",
            "-----BEGIN PRIVATE KEY------\nAAECAw\n-----END PRIVATE KEY-----\n",
            // No end line, and an end line of another label.
            "-----BEGIN PRIVATE KEY-----\nAAECAw\n",
            "-----BEGIN PRIVATE KEY-----\nAAECAw\n-----END RSA PRIVATE KEY-----\n",
            // Not base64, and padding in the middle.
            "-----BEGIN PRIVATE KEY-----\nAA!CAw\n-----END PRIVATE KEY-----\n",
            "-----BEGIN PRIVATE KEY-----\nAA==AAEC\n-----END PRIVATE KEY-----\n",
            // Only sections that are not private keys.
            "-----BEGIN PUBLIC KEY-----\nAAECAw\n-----END PUBLIC KEY-----\n",
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAECAw\n-----END ENCRYPTED PRIVATE KEY-----\n",
        ] {
            assert_eq!(
                private_key_der(text.as_bytes()).unwrap_err(),
                KeyError::Pem,
                "{text:?}"
            );
        }
    }
}
