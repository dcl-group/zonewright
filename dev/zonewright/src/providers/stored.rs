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
//!
//! The settings are parsed first, so of two objects that do not deserialize the settings are the
//! ones reported.

// Every client parses its stored configuration here; with `__provider` enabled without a provider
// nothing does (design section 9.2).
#![cfg_attr(not(feature = "all-providers"), allow(dead_code))]

use secrecy::{ExposeSecret as _, SecretString};
use serde::de::DeserializeOwned;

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
    let settings = serde_json::from_str(settings).map_err(|e| settings_error(&e, form))?;
    let credentials =
        serde_json::from_str(credentials.expose_secret()).map_err(|_| Error::Config {
            detail: Detail::constant(form.credentials),
            maybe_applied: false,
        })?;
    Ok((settings, credentials))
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
