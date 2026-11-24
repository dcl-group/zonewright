//! Stored configuration: the parser of the two JSON objects a client is built from (design
//! section 2.8).
//!
//! An application that stores `(provider ID, settings, credentials)` builds a client through
//! `from_json`, which is exactly: parse both objects, call the client's `new`. The parsing is the
//! same for every client and lives here; a client states what differs as one [`StoredForm`]
//! constant in its `config.rs` and keeps its `from_json` as the call of [`parse`] and of `new`.
//!
//! No error quotes the input. The deserializer's message can, so it is never used as text:
//!
//! - A settings object that does not deserialize is reported by the position of the problem
//!   ([`Error::settings_syntax`]), an unknown key included; when a key the client lists as
//!   required is absent, the error names that key instead ([`Error::settings_missing_key`]).
//! - A credentials object that does not deserialize is the client's one fixed text, which names
//!   the expected keys. It carries no position: the object holds the secrets.
//! - Either text has to be a JSON object. The derived deserializer of a struct also reads a JSON
//!   array, taking its elements for the fields in the order they are declared, so `["token"]`
//!   would be read as credentials and an array of the right length as settings. A text whose
//!   first character other than whitespace is not `{` is refused before the deserializer sees
//!   it, with the same two errors: the position of that character for the settings, the fixed
//!   text for the credentials. The check looks at the characters of the text in place; the
//!   credentials are not parsed into any value on the way.
//!
//! - A credential value that is itself JSON text (the registrations of acme-dns, a key file) is
//!   held to the same rule by [`Object`].
//!
//! The settings are parsed first, so of two objects that do not deserialize the settings are the
//! ones reported.

// Every client parses its stored configuration here; with `__provider` enabled without a provider
// nothing does (design section 9.2).
#![cfg_attr(not(feature = "all-providers"), allow(dead_code))]

use std::fmt;
use std::marker::PhantomData;

use secrecy::{ExposeSecret as _, SecretString};
use serde::de::value::MapAccessDeserializer;
use serde::de::{Deserialize, DeserializeOwned, Deserializer, MapAccess, Visitor};

use crate::error::Error;
use crate::redact::Detail;

/// What one client's stored configuration has to look like, as far as its errors say.
#[derive(Clone, Copy, Debug)]
pub(crate) struct StoredForm {
    /// The settings keys whose absence is reported by name, in the order they are looked for. A
    /// required key that is not listed is reported by position, like any other problem.
    pub(crate) required_keys: &'static [&'static str],
    /// The text of the error for a credentials object that does not deserialize. It names the
    /// expected keys and never a value.
    pub(crate) credentials: &'static str,
}

/// Parses the settings object and the credentials object of a client, in this order.
///
/// # Errors
///
/// `Error::Config`, with a text that is fixed apart from the line and column of a problem in the
/// settings, or the name of a missing required key.
pub(crate) fn parse<S, C>(
    settings: &str,
    credentials: &SecretString,
    form: &StoredForm,
) -> Result<(S, C), Error>
where
    S: DeserializeOwned,
    C: DeserializeOwned,
{
    if let Some((line, column)) = not_an_object(settings) {
        return Err(Error::settings_syntax(line, column));
    }
    let settings = serde_json::from_str(settings).map_err(|e| settings_error(&e, form))?;
    let refused = || Error::Config {
        detail: Detail::constant(form.credentials),
        maybe_applied: false,
    };
    let credentials = credentials.expose_secret();
    if not_an_object(credentials).is_some() {
        return Err(refused());
    }
    let credentials = serde_json::from_str(credentials).map_err(|_| refused())?;
    Ok((settings, credentials))
}

/// The line and column of the first character of `text` that is not JSON whitespace, when that
/// character is not `{`: the text then holds a JSON value that is not an object. `None` for a
/// text that begins an object, and for one with nothing but whitespace, which the deserializer
/// reports as it reports any other text that ends too early.
///
/// The position is counted as the deserializer counts it (lines and columns from 1), so that
/// the error for an array has the form of the error for any other problem. Only the text is
/// looked at, in place: nothing of it is copied or kept.
// Source: RFC 8259 section 2: "Insignificant whitespace is allowed before or after any of the
// six structural characters", whitespace being space, horizontal tab, line feed and carriage
// return.
fn not_an_object(text: &str) -> Option<(usize, usize)> {
    let mut line: usize = 1;
    let mut column: usize = 1;
    for byte in text.bytes() {
        match byte {
            b'\n' => {
                line = line.saturating_add(1);
                column = 1;
            }
            b' ' | b'\t' | b'\r' => column = column.saturating_add(1),
            b'{' => return None,
            _ => return Some((line, column)),
        }
    }
    None
}

/// A `T` read from a JSON object and from nothing else, for the JSON texts inside credentials
/// (the registrations of acme-dns, a key file of Yandex Cloud or Google Cloud).
///
/// The same rule as for the two texts of [`parse`], and for the same reason: the derived
/// deserializer of a struct also reads an array, its elements taken for the fields in the order
/// they are declared. Here the rule is made by the deserializer itself, which hands an array to
/// a visitor that takes a map only, so it holds for each element of a list of such objects, and
/// the text is parsed once, into `T`: no other value is made of a text that holds secrets.
pub(crate) struct Object<T>(pub(crate) T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Object<T>, D::Error> {
        struct OnlyMap<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for OnlyMap<T> {
            type Value = T;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
                T::deserialize(MapAccessDeserializer::new(map))
            }
        }

        deserializer
            .deserialize_map(OnlyMap(PhantomData))
            .map(Object)
    }
}

/// The error for a settings object that does not deserialize. The deserializer's message is
/// only compared with the names of the required keys, which are constants of the crate.
fn settings_error(error: &serde_json::Error, form: &StoredForm) -> Error {
    if !form.required_keys.is_empty() {
        let message = error.to_string();
        let missing = form
            .required_keys
            .iter()
            .find(|key| message.starts_with(&format!("missing field `{key}`")));
        if let Some(key) = missing {
            return Error::settings_missing_key(key);
        }
    }
    Error::settings_syntax(error.line(), error.column())
}

#[cfg(test)]
mod tests {
    use secrecy::{ExposeSecret as _, SecretString};
    use serde::Deserialize;

    use super::{StoredForm, parse};
    use crate::error::{Error, ErrorKind};

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Settings {
        account: String,
        region: String,
        #[serde(default)]
        ttl: u32,
    }

    #[derive(Debug, Deserialize)]
    struct Credentials {
        token: SecretString,
    }

    const FORM: StoredForm = StoredForm {
        required_keys: &["account"],
        credentials: "the credentials must be a JSON object with the string key token",
    };

    const CANARY: &str = "canary-9f2c";

    fn run(
        settings: &str,
        credentials: &str,
        form: &StoredForm,
    ) -> Result<(Settings, Credentials), Error> {
        parse(settings, &SecretString::from(credentials), form)
    }

    /// The detail of the `Config` error, after checking that nothing printable holds the canary.
    fn config_text(result: Result<(Settings, Credentials), Error>) -> String {
        let error = result.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Config, "{error:?}");
        assert!(!error.to_string().contains(CANARY), "{error}");
        assert!(!format!("{error:?}").contains(CANARY));
        let Error::Config { detail, .. } = &error else {
            panic!("{error:?}");
        };
        detail.as_str().to_owned()
    }

    #[test]
    fn both_objects_are_parsed() {
        let (settings, credentials) = run(
            r#"{"account": "a", "region": "r"}"#,
            r#"{"token": "t", "note": "unknown keys of the credentials are ignored"}"#,
            &FORM,
        )
        .unwrap();
        assert_eq!(settings.account, "a");
        assert_eq!(settings.region, "r");
        assert_eq!(settings.ttl, 0);
        assert_eq!(credentials.token.expose_secret(), "t");
    }

    /// A key the client lists is reported by its name; the text is the one every client used.
    #[test]
    fn a_listed_required_key_is_named() {
        let text = config_text(run(
            r#"{"region": "canary-9f2c"}"#,
            r#"{"token": "t"}"#,
            &FORM,
        ));
        assert_eq!(text, "the settings lack the required key account");
    }

    /// A required key the client does not list, an unknown key, a wrong type and text that is
    /// not JSON are reported by the deserializer's position only.
    #[test]
    fn other_settings_problems_are_reported_by_position() {
        let text = config_text(run(
            r#"{"account": "canary-9f2c"}"#,
            r#"{"token": "t"}"#,
            &FORM,
        ));
        assert_eq!(
            text,
            "the settings are not a valid settings object (line 1, column 26); unknown keys are \
             refused"
        );
        for settings in [
            r#"{"account": "a", "region": "r", "canary-9f2c": 1}"#,
            "{\"account\": \"a\",\n \"region\": \"r\", \"ttl\": \"canary-9f2c\"}",
            "canary-9f2c",
            "",
        ] {
            let at = serde_json::from_str::<Settings>(settings).unwrap_err();
            let text = config_text(run(settings, r#"{"token": "t"}"#, &FORM));
            assert_eq!(
                text,
                format!(
                    "the settings are not a valid settings object (line {}, column {}); unknown \
                     keys are refused",
                    at.line(),
                    at.column()
                ),
                "{settings:?}"
            );
        }
    }

    /// Without a list every missing key is reported by position, and with several listed keys
    /// the one that is absent is the one named.
    #[test]
    fn the_list_of_required_keys_decides_what_is_named() {
        let none = StoredForm {
            required_keys: &[],
            ..FORM
        };
        let text = config_text(run(r#"{"region": "r"}"#, r#"{"token": "t"}"#, &none));
        assert!(text.contains("(line 1, column 15)"), "{text}");

        let both = StoredForm {
            required_keys: &["account", "region"],
            ..FORM
        };
        let text = config_text(run(r#"{"account": "a"}"#, r#"{"token": "t"}"#, &both));
        assert_eq!(text, "the settings lack the required key region");
        // A key whose name only starts like a listed one is not that key.
        let prefix = StoredForm {
            required_keys: &["acc"],
            ..FORM
        };
        let text = config_text(run(r#"{"region": "r"}"#, r#"{"token": "t"}"#, &prefix));
        assert!(text.contains("(line 1, column 15)"), "{text}");
    }

    /// Any failure of the credentials is the client's fixed text: no position, no input.
    #[test]
    fn credentials_that_do_not_parse_are_one_fixed_text() {
        for credentials in [
            "",
            "canary-9f2c",
            r#"{"token": 7, "x": "canary-9f2c"}"#,
            r#"{"other": "canary-9f2c"}"#,
            r#""canary-9f2c""#,
            r#"{"token": "canary-9f2c""#,
        ] {
            let text = config_text(run(
                r#"{"account": "a", "region": "r"}"#,
                credentials,
                &FORM,
            ));
            assert_eq!(
                text,
                "the credentials must be a JSON object with the string \
                 key token",
                "{credentials:?}"
            );
        }
    }

    /// A JSON array is not an object, although the derived deserializer of a struct reads one
    /// by taking its elements for the fields in order. Both texts are refused, with the error
    /// each has for any other problem, and neither error holds the input.
    #[test]
    fn an_array_in_field_order_is_refused() {
        // What the deserializer alone makes of the two arrays: a settings and a credentials
        // value. This is what the parser must not hand to a client.
        let as_settings: Settings = serde_json::from_str(r#"["a", "canary-9f2c", 5]"#).unwrap();
        assert_eq!(
            (as_settings.account.as_str(), as_settings.ttl),
            ("a", 5),
            "{as_settings:?}"
        );
        let as_credentials: Credentials = serde_json::from_str(r#"["canary-9f2c"]"#).unwrap();
        assert_eq!(as_credentials.token.expose_secret(), CANARY);

        let good_settings = r#"{"account": "a", "region": "r"}"#;
        let good_credentials = r#"{"token": "t"}"#;
        for (settings, line, column) in [
            (r#"["a", "canary-9f2c", 5]"#, 1, 1),
            (r#"  ["a", "canary-9f2c"]"#, 1, 3),
            ("\r\n\t [\"a\", \"canary-9f2c\"]", 2, 3),
            ("[]", 1, 1),
        ] {
            let text = config_text(run(settings, good_credentials, &FORM));
            assert_eq!(
                text,
                format!(
                    "the settings are not a valid settings object (line {line}, column \
                     {column}); unknown keys are refused"
                ),
                "{settings:?}"
            );
        }
        for credentials in [
            r#"["canary-9f2c"]"#,
            "  [\"canary-9f2c\"]",
            "\n\t[\"canary-9f2c\", \"x\"]",
            "[]",
        ] {
            let text = config_text(run(good_settings, credentials, &FORM));
            assert_eq!(
                text, "the credentials must be a JSON object with the string key token",
                "{credentials:?}"
            );
        }
        // The same texts as objects are read, with whitespace in front of them as well.
        let (settings, credentials) = run(
            "\r\n\t {\"account\": \"a\", \"region\": \"r\"}",
            "\n {\"token\": \"t\"}",
            &FORM,
        )
        .unwrap();
        assert_eq!(settings.account, "a");
        assert_eq!(credentials.token.expose_secret(), "t");
    }

    /// A value that is neither an object nor an array is refused as before; the position of a
    /// settings text is that of its first character, where the deserializer reports "expected
    /// value" as well.
    #[test]
    fn other_values_that_are_not_objects_are_refused() {
        for value in [r#""canary-9f2c""#, "7", "null", "true", "canary-9f2c"] {
            let text = config_text(run(value, r#"{"token": "t"}"#, &FORM));
            assert_eq!(
                text,
                "the settings are not a valid settings object (line 1, column 1); unknown keys \
                 are refused",
                "{value}"
            );
            let text = config_text(run(r#"{"account": "a", "region": "r"}"#, value, &FORM));
            assert_eq!(
                text, "the credentials must be a JSON object with the string key token",
                "{value}"
            );
        }
    }

    /// The settings are parsed first: their error is the one returned when both objects fail.
    #[test]
    fn the_settings_are_reported_before_the_credentials() {
        let text = config_text(run("{", "canary-9f2c", &FORM));
        assert!(
            text.contains("the settings are not a valid settings object"),
            "{text}"
        );
    }
}
