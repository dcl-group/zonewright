//! Settings and credentials of the RFC 2136 client (design sections 2.8 and 11.3).
//!
//! The keys are those of the earlier TXT-only implementation, minus its propagation timeout (an
//! application setting now). They are a compatibility surface: applications persist them. The
//! optional keys accept `null` as "the default", as the earlier implementation did; the default
//! is declared on the field (design section 2.8), so a deserialized config holds it.

use std::net::{IpAddr, SocketAddr};

use base64::Engine as _;
use secrecy::{ExposeSecret as _, SecretSlice, SecretString};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::context::Context;
use crate::error::Error;
use crate::name::DomainName;
use crate::providers::stored::StoredForm;
use crate::record::{RrsetTtl, Ttl};
use crate::redact::Detail;

use super::axfr::DECODED_FACTOR;
use super::tsig::{Algorithm, Key};

/// TTL of a new record when the caller gives none.
// The earlier implementation's default; lego's default TTL comes from `dns01.DefaultTTL`
// (providers/dns/rfc2136/rfc2136.go, `NewDefaultConfig`).
pub(super) const DEFAULT_TTL: u32 = 60;

/// TTL range the client accepts for its setting, in seconds. A bound of the client, not of the
/// protocol (RFC 2181 section 8 allows up to 2^31 - 1).
pub(super) const TTL_MIN: u32 = 1;
pub(super) const TTL_MAX: u32 = 86_400;

/// The most a zone transfer may take on the wire when the setting is not given, in MiB: a
/// thousand messages of the largest size the framing carries (65535 octets, RFC 1035 section
/// 4.2.2), several hundred thousand records of a typical zone. This was the client's fixed
/// bound before it became a setting.
pub(super) const DEFAULT_TRANSFER_MIB: u32 = 64;

/// The range of `max_transfer_mib`. The lower bound holds any single message; the upper bound
/// is the client's own: four times it, the bound on the records held once decoded, is 4 GiB.
pub(super) const TRANSFER_MIB_MIN: u32 = 1;
pub(super) const TRANSFER_MIB_MAX: u32 = 1024;

/// The octet limit of a transfer for `mib`, when it and the bound on the records held once
/// decoded, [`DECODED_FACTOR`] times it, are at most `max` (the address space, `usize::MAX`).
/// `None` otherwise: on a target with 32-bit pointers the largest setting would make the decoded
/// bound 4 GiB, which no count of memory can reach, and the bound would never apply.
fn transfer_octets(mib: u32, max: usize) -> Option<usize> {
    let octets = usize::try_from(mib).ok()?.checked_mul(1024 * 1024)?;
    (octets.checked_mul(DECODED_FACTOR)? <= max).then_some(octets)
}

/// The DNS port (RFC 1035 section 4.2.2; lego appends 53 when the configured nameserver has no
/// port, providers/dns/rfc2136/rfc2136.go, `NewDNSProviderConfig`).
pub(super) const DEFAULT_PORT: u16 = 53;

/// Shortest secret accepted, in octets: half the output of SHA-256. RFC 8945 section 8: "The
/// secret SHOULD be at least as long as the keyed hash output"; design section 11.3 sets the
/// floor at 16.
pub(super) const MIN_SECRET_LEN: usize = 16;

/// Settings of the RFC 2136 client: the non-secret part of its configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct Rfc2136Config {
    /// The primary server of the zone, reached over TCP: `host`, `host:port`, `IPv4`,
    /// `IPv4:port`, `IPv6` or `[IPv6]:port`; port 53 by default.
    ///
    /// A host name is resolved for every connection. When it has several addresses they are
    /// tried in the order the resolver gives them, each within its share of
    /// [`ContextOptions::connect_timeout`](crate::ContextOptions::connect_timeout): the time
    /// left divided by the addresses not yet tried. An address that does not answer therefore
    /// leaves time for the others, and the first of `n` addresses has `1/n` of the timeout: a
    /// server that needs longer than that to accept a connection needs a longer timeout, or its
    /// IP address here.
    pub server: String,
    /// The name of the TSIG key, as configured on the server.
    pub key_name: String,
    /// `hmac-sha256` (the default), `hmac-sha384` or `hmac-sha512`. An absent key, `null` and an
    /// empty text mean the default.
    #[serde(
        default = "default_algorithm",
        deserialize_with = "algorithm_or_default"
    )]
    pub algorithm: String,
    /// TTL of new records, in seconds: 1 to 86400; default 60. An absent key and `null` mean
    /// the default (60), as they always have; `"provider_default"` is refused, since every RR
    /// carries a TTL on the wire.
    #[serde(default = "default_ttl", deserialize_with = "ttl_or_default")]
    pub ttl: RrsetTtl,
    /// The most a zone transfer may take on the wire, in MiB: 1 to 1024; default 64. An absent
    /// key and `null` mean the default.
    ///
    /// `list_rrsets` reads the zone by a transfer (AXFR). What is counted is every octet read
    /// from the connection in one attempt of the transfer, the two-octet length prefix of each
    /// message included; a transfer that goes beyond it ends with
    /// [`Error::Protocol`](crate::Error::Protocol) and nothing is returned. The value also
    /// bounds the memory of a listing: the records held once decoded, counted as a fixed part
    /// per record plus its owner name and its data as held, are bounded at four times the
    /// value (256 MiB by default, 4 GiB at the largest setting), and the listing built from
    /// them takes memory of the same order again. On a target with 32-bit pointers 1024 is
    /// refused, since four times it does not fit the address space. Lower the value to bound what a server can
    /// make the application hold; raise it for a zone that does not fit. The other bounds of
    /// a transfer (100 000 messages, the time limits) are not settings.
    #[serde(
        default = "default_max_transfer_mib",
        deserialize_with = "max_transfer_mib_or_default"
    )]
    pub max_transfer_mib: u32,
}

/// The default of `algorithm`.
fn default_algorithm() -> String {
    Algorithm::HmacSha256.as_str().to_owned()
}

/// The default of `ttl`.
fn default_ttl() -> RrsetTtl {
    RrsetTtl::Explicit(Ttl::clamped(DEFAULT_TTL))
}

/// The default of `max_transfer_mib`.
fn default_max_transfer_mib() -> u32 {
    DEFAULT_TRANSFER_MIB
}

/// `max_transfer_mib`, with `null` read as the default.
fn max_transfer_mib_or_default<'de, D: serde::Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
    Ok(Option::<u32>::deserialize(d)?.unwrap_or_else(default_max_transfer_mib))
}

/// `algorithm`, with `null` read as the default.
fn algorithm_or_default<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    Ok(Option::<String>::deserialize(d)?.unwrap_or_else(default_algorithm))
}

/// `ttl`, with `null` read as the default.
fn ttl_or_default<'de, D: serde::Deserializer<'de>>(d: D) -> Result<RrsetTtl, D::Error> {
    Ok(Option::<RrsetTtl>::deserialize(d)?.unwrap_or_else(default_ttl))
}

impl Rfc2136Config {
    /// Settings with the two required keys; the others start at their defaults.
    #[must_use]
    pub fn new(server: String, key_name: String) -> Rfc2136Config {
        Rfc2136Config {
            server,
            key_name,
            algorithm: default_algorithm(),
            ttl: default_ttl(),
            max_transfer_mib: default_max_transfer_mib(),
        }
    }

    /// Checks everything that can be checked without the network. Error texts name the key,
    /// never its value.
    pub(super) fn validate(
        &self,
        credentials: &Rfc2136Credentials,
        ctx: &Context,
    ) -> Result<Settings, Error> {
        let server = parse_server(&self.server)?;
        if ctx.options().loopback_only {
            let loopback = matches!(&server, Server::Addr(addr) if addr.ip().is_loopback());
            if !loopback {
                return Err(config(
                    "server must be a loopback IP address: the context allows loopback \
                     connections only",
                ));
            }
        }
        let key_name = DomainName::parse(self.key_name.trim())
            .ok()
            .filter(|name| !name.is_root())
            .ok_or_else(|| config("key_name must be a domain-style key name"))?;
        let algorithm = match self.algorithm.trim() {
            "" => Algorithm::HmacSha256,
            text => Algorithm::parse(text).ok_or_else(|| {
                config("algorithm must be hmac-sha256, hmac-sha384 or hmac-sha512")
            })?,
        };
        let ttl = match self.ttl {
            RrsetTtl::Explicit(ttl) if (TTL_MIN..=TTL_MAX).contains(&ttl.as_secs()) => {
                ttl.as_secs()
            }
            RrsetTtl::Explicit(_) => return Err(config("ttl must be between 1 and 86400")),
            RrsetTtl::ProviderDefault => {
                return Err(config(
                    "ttl cannot be provider_default: the provider has no default TTL of its own",
                ));
            }
        };
        if !(TRANSFER_MIB_MIN..=TRANSFER_MIB_MAX).contains(&self.max_transfer_mib) {
            return Err(config("max_transfer_mib must be between 1 and 1024"));
        }
        let max_transfer_octets =
            transfer_octets(self.max_transfer_mib, usize::MAX).ok_or_else(|| {
                config(
                    "max_transfer_mib is too large for this platform: four times it must fit \
                     the address space",
                )
            })?;
        let secret = decode_secret(&credentials.secret)?;
        Ok(Settings {
            server,
            key: Key::new(key_name, algorithm, secret),
            ttl,
            max_transfer_octets,
        })
    }
}

/// The settings after validation, in the form the client uses.
#[derive(Debug)]
pub(super) struct Settings {
    pub(super) server: Server,
    pub(super) key: Key,
    pub(super) ttl: u32,
    /// `max_transfer_mib` in octets.
    pub(super) max_transfer_octets: usize,
}

/// Where the server is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Server {
    /// An IP literal with its port.
    Addr(SocketAddr),
    /// A host name, resolved on every connection, with its port.
    Host {
        /// Lowercase, without the trailing dot.
        host: String,
        port: u16,
    },
}

/// `host`, `host:port`, `IPv4`, `IPv4:port`, `IPv6`, `[IPv6]:port`.
fn parse_server(text: &str) -> Result<Server, Error> {
    let bad = || config("server must be host, host:port, an IP address or [IPv6]:port");
    let text = text.trim();
    if text.is_empty() {
        return Err(bad());
    }
    let nonzero = |port: u16| if port == 0 { Err(bad()) } else { Ok(port) };
    if let Ok(addr) = text.parse::<SocketAddr>() {
        nonzero(addr.port())?;
        return Ok(Server::Addr(addr));
    }
    if let Ok(ip) = text.parse::<IpAddr>() {
        return Ok(Server::Addr(SocketAddr::new(ip, DEFAULT_PORT)));
    }
    let (host, port) = match text.rsplit_once(':') {
        Some((host, port)) => (host, nonzero(port.parse::<u16>().map_err(|_| bad())?)?),
        None => (text, DEFAULT_PORT),
    };
    let host = DomainName::parse(host)
        .ok()
        .filter(|name| !name.is_root() && !name.is_wildcard())
        .ok_or_else(bad)?;
    Ok(Server::Host {
        host: host.without_dot().to_owned(),
        port,
    })
}

/// Decodes the base64 secret into memory that is wiped when the key drops.
///
/// No buffer on the way is left behind unwiped. The text without its whitespace and the decoder's
/// output are each allocated once, at a size known up front, so neither grows and frees a copy,
/// and both are wiped on every path, a failed decode included. The key is allocated at its exact
/// length, so nothing reallocates it to drop spare capacity.
fn decode_secret(secret: &SecretString) -> Result<SecretSlice<u8>, Error> {
    let text = secret.expose_secret();
    // The text without whitespace is never longer than the text.
    let mut compact = Zeroizing::new(String::with_capacity(text.len()));
    compact.extend(text.chars().filter(|c| !c.is_whitespace()));
    // `decoded_len_estimate` is never less than the decoded length; `decode_slice` refuses a
    // shorter output.
    let mut scratch = Zeroizing::new(vec![0u8; base64::decoded_len_estimate(compact.len())]);
    let decoded = base64::engine::general_purpose::STANDARD
        .decode_slice(compact.as_bytes(), &mut scratch)
        .ok()
        .and_then(|len| scratch.get(..len))
        .ok_or_else(|| config("secret must be base64"))?;
    if decoded.len() < MIN_SECRET_LEN {
        return Err(config("secret must decode to at least 16 octets"));
    }
    Ok(SecretSlice::from(Box::<[u8]>::from(decoded)))
}

/// Credentials of the RFC 2136 client: the secret part of its configuration.
///
/// Unknown keys are ignored. Nothing prints or serializes the secret.
#[derive(Debug, Deserialize)]
#[non_exhaustive]
pub struct Rfc2136Credentials {
    /// The TSIG secret in base64, as `tsig-keygen` or `keymgr` print it; at least 16 octets
    /// once decoded.
    pub secret: SecretString,
}

impl Rfc2136Credentials {
    /// Credentials with the base64 TSIG secret.
    #[must_use]
    pub fn new(secret: SecretString) -> Rfc2136Credentials {
        Rfc2136Credentials { secret }
    }
}

/// The form of the stored configuration, for `from_json`: the settings keys whose absence is
/// reported by name, and the text of the error for credentials that do not parse.
pub(super) const STORED_FORM: StoredForm = StoredForm {
    required_keys: &["server", "key_name"],
    credentials: "the credentials must be a JSON object with the string key secret",
};

fn config(text: &'static str) -> Error {
    Error::Config {
        detail: Detail::constant(text),
        maybe_applied: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(h: &str, port: u16) -> Server {
        Server::Host {
            host: h.to_owned(),
            port,
        }
    }

    /// The octet limit of a transfer, and the refusal of a setting whose decoded bound does not
    /// fit the address space: 1024 MiB on a target with 32-bit pointers.
    #[test]
    fn transfer_octets_fit_the_address_space() {
        assert_eq!(transfer_octets(64, usize::MAX), Some(64 << 20));
        // The whole address space of this target: the largest setting fits only where pointers
        // are wider than 32 bits.
        assert_eq!(
            transfer_octets(1024, usize::MAX).is_some(),
            usize::BITS > 32
        );
        let address_space_32 = usize::try_from(u32::MAX).unwrap();
        assert_eq!(transfer_octets(1023, address_space_32), Some(1023 << 20));
        assert_eq!(transfer_octets(1024, address_space_32), None);
    }

    /// `max_transfer_mib`: 64 when absent or `null`, the number otherwise; what is not a
    /// non-negative integer is refused by the parser.
    #[test]
    fn transfer_limit_key() {
        let parse = |extra: &str| {
            serde_json::from_str::<Rfc2136Config>(&format!(
                r#"{{"server":"192.0.2.1","key_name":"k"{extra}}}"#
            ))
        };
        assert_eq!(parse("").unwrap().max_transfer_mib, DEFAULT_TRANSFER_MIB);
        assert_eq!(DEFAULT_TRANSFER_MIB, 64);
        assert_eq!(
            parse(r#","max_transfer_mib":null"#)
                .unwrap()
                .max_transfer_mib,
            64
        );
        assert_eq!(
            parse(r#","max_transfer_mib":8"#).unwrap().max_transfer_mib,
            8
        );
        for bad in [r#""8""#, "-1", "1.5", "4294967296"] {
            assert!(
                parse(&format!(r#","max_transfer_mib":{bad}"#)).is_err(),
                "{bad}"
            );
        }
        let config = Rfc2136Config::new("192.0.2.1".to_owned(), "k".to_owned());
        assert_eq!(config.max_transfer_mib, 64);
        // The setting is written back as a number.
        let stored = serde_json::to_value(&config).unwrap();
        assert_eq!(stored["max_transfer_mib"], 64);
    }

    #[test]
    fn server_forms() {
        assert_eq!(
            parse_server("ns1.example.org").unwrap(),
            host("ns1.example.org", 53)
        );
        assert_eq!(
            parse_server("NS1.example.org:5353").unwrap(),
            host("ns1.example.org", 5353)
        );
        assert_eq!(
            parse_server("192.0.2.1").unwrap(),
            Server::Addr("192.0.2.1:53".parse().unwrap())
        );
        assert_eq!(
            parse_server("192.0.2.1:54").unwrap(),
            Server::Addr("192.0.2.1:54".parse().unwrap())
        );
        assert_eq!(
            parse_server("[2001:db8::1]:53").unwrap(),
            Server::Addr("[2001:db8::1]:53".parse().unwrap())
        );
        assert_eq!(
            parse_server("2001:db8::1").unwrap(),
            Server::Addr("[2001:db8::1]:53".parse().unwrap())
        );
        for bad in [
            "",
            "host:",
            "host:0",
            "host:99999",
            "a b:53",
            "[::1]",
            "192.0.2.1:0",
            ".",
            "*.example.org",
            "http://ns1.example.org",
        ] {
            assert!(parse_server(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn secret_rules() {
        let ok = SecretString::from("MDEyMzQ1Njc4OWFiY2RlZg==".to_owned());
        assert!(decode_secret(&ok).is_ok());
        let spaced = SecretString::from("MDEyMzQ1 Njc4OWFi\nY2RlZg==".to_owned());
        assert!(decode_secret(&spaced).is_ok());
        let short = SecretString::from("c2hvcnQ=".to_owned());
        assert!(decode_secret(&short).is_err());
        let garbage = SecretString::from("not base64!".to_owned());
        assert!(decode_secret(&garbage).is_err());
    }

    /// What the decoder yields for each shape of input: the octets of the key, or the same
    /// refusal as before.
    #[test]
    fn secret_decodes_to_the_same_octets() {
        let decode = |text: &str| {
            decode_secret(&SecretString::from(text.to_owned()))
                .map(|key| key.expose_secret().to_vec())
                .map_err(|e| e.to_string())
        };
        // 16 octets, two padding characters.
        assert_eq!(
            decode("MDEyMzQ1Njc4OWFiY2RlZg==").unwrap(),
            b"0123456789abcdef"
        );
        // 17 octets, one padding character.
        assert_eq!(
            decode("MDEyMzQ1Njc4OWFiY2RlZmc=").unwrap(),
            b"0123456789abcdefg"
        );
        // 18 octets need no padding; whitespace of every kind around and inside is dropped.
        assert_eq!(
            decode(" MDEyMzQ1\tNjc4OWFi\r\nY2RlZmdo\u{a0}\n").unwrap(),
            b"0123456789abcdefgh"
        );
        // 32 octets that are not text, as `tsig-keygen` prints a key.
        let octets: Vec<u8> = (0u8..32).map(|i| i.wrapping_mul(37) ^ 0xa5).collect();
        let printed = base64::engine::general_purpose::STANDARD.encode(&octets);
        assert_eq!(decode(&printed).unwrap(), octets);

        // Refused as base64: a character outside the alphabet, padding left out, padding in
        // excess, a character behind the padding, the URL-safe alphabet, one character.
        for bad in [
            "MDEyMzQ1Njc4OWFiY2RlZg!=",
            "MDEyMzQ1Njc4OWFiY2RlZg",
            "MDEyMzQ1Njc4OWFiY2RlZmdo=",
            "MDEyMzQ1Njc4OWFiY2RlZg==MDEy",
            "MDEyMzQ1Njc4OWFiY2Rl_-8=",
            "M",
        ] {
            let e = decode(bad).unwrap_err();
            assert!(e.contains("secret must be base64"), "{bad}: {e}");
        }
        // Refused as too short: 15 octets, and nothing at all.
        for short in ["MDEyMzQ1Njc4OWFiY2Rl", "", " \n"] {
            let e = decode(short).unwrap_err();
            assert!(e.contains("at least 16 octets"), "{short:?}: {e}");
        }
    }
}
