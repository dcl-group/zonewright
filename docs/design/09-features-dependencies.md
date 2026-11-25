# zonewright design: Features and dependencies

Part of the [zonewright design](./README.md). Section numbers are those of the whole design.

## 9. Features and dependencies

### 9.1 Cargo features

No feature is enabled by default (decision 6).

| Feature                | Enables                                              | Optional dependencies it turns on                                                    |
| ---------------------- | ---------------------------------------------------- | ------------------------------------------------------------------------------------ |
| one per provider (2.4) | that provider's client and its `AnyProvider` variant | see the `[features]` table of the manifest                                           |
| `all-providers`        | all twenty-four provider features                    | their union                                                                          |
| `inspector`            | `zonewright::inspector`                              | `hickory-proto`, `futures-util`, `fastrand`, `tracing`; `tokio/net`, `tokio/io-util` |
| `socks`                | SOCKS5 proxies in `ContextOptions::proxy` (5.1)      | none; `reqwest`'s `socks` feature, when `reqwest` is in the build                    |
| `platform-verifier`    | `TrustRoots::Platform` (5.1)                         | `rustls-platform-verifier`                                                           |

Provider feature names are the provider IDs, underscores included: `acme_dns`, `azure_dns`,
`cloud_ru`, `google_cloud`, `selectel_v2`, `timeweb_cloud`, `vk_cloud`, `yandex_360`, `yandex_cloud`
and the fifteen IDs of one word (`beget`, `cloudflare`, `desec`, `digitalocean`, `dnsimple`,
`edgecenter`, `gandi`, `gcore`, `hetzner`, `nicru`, `ovh`, `porkbun`, `regru`, `rfc2136`,
`route53`). A provider then has one spelling everywhere: the persisted ID, the feature, the module,
the test file. `all-providers`, `inspector`, `socks` and `platform-verifier` are the only other
public features. `socks` and `platform-verifier` are enabled by no other feature, `all-providers`
included (decided by the maintainer on 2026-11-16, section 13.3); without an HTTP provider they
compile and change nothing.

Seven private features complete the table. Their names start with two underscores, they are
documented as internal, and they are not part of the SemVer surface.

Three group optional dependencies:

| Private feature | Dependencies                                                                                                  | Used by                                                     |
| --------------- | ------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------- |
| `__http`        | `reqwest`, `rustls`, `rustls-pki-types`, `webpki-roots`, `bytes`, `jiff`, `fastrand`, `serde_json`, `tracing` | every provider except `rfc2136`                             |
| `__crypto`      | `aws-lc-rs`                                                                                                   | `google_cloud`, `ovh`, `rfc2136`, `route53`, `yandex_cloud` |
| `__xml`         | `roxmltree`                                                                                                   | `route53`, `nicru`                                          |

Four name the shared code a provider client is built on, the layers:

| Private feature | Compiled with it                                                                                                                                                                                                                                                     | Enabled by                                                                                                                                                        |
| --------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `__provider`    | the guard of the per-name locks (`locks.rs`), `Context::locks`, the parser of stored configuration (`providers/stored.rs`) with its two errors, the operation event (`operation.rs`), the TXT value layer (`values.rs`), the re-export of `Request` in `http/mod.rs` | every provider, directly or through `__rrsets`                                                                                                                    |
| `__rrsets`      | the record-level layer (`rrsets.rs`) and `record::singleton`                                                                                                                                                                                                         | every provider except `acme_dns` and `beget`                                                                                                                      |
| `__txt_dialect` | `TxtDialect` and `Txt::to_presentation` (`record/txt.rs`)                                                                                                                                                                                                            | the clients that read or write TXT data as text: the providers of `__record_text`, `beget`, `cloud_ru`, `gandi`, `route53`                                        |
| `__record_text` | `RecordData::from_provider` (`record/data.rs`)                                                                                                                                                                                                                       | `cloudflare`, `digitalocean`, `dnsimple`, `hetzner`, `nicru`, `ovh`, `porkbun`, `regru`, `selectel_v2`, `timeweb_cloud`, `vk_cloud`, `yandex_360`, `yandex_cloud` |

`__provider` turns on `tracing` (the operation event) and `serde_json` (the parser of stored
configuration), `__rrsets` enables `__provider` (the record-level layer calls the TXT value layer),
and `__record_text` enables `__txt_dialect`.

Shared code is conditionally compiled on these features and never on a list of provider features
(decision 70 of section 13.3). A provider feature names its dependency groups and the layers its
client uses, in one line of the manifest, and no `cfg` condition in a shared file has to learn of a
new provider. A list of provider features repeated by hand in each of those conditions would have a
provider missing from one of them found only by the build with that feature alone.

Two kinds of condition are not layer features:

- A condition may name the few clients that use one helper: the re-exports of `http/mod.rs` and
  `crypto/mod.rs` and the module `providers/gcore_shared`. Each such list is next to the helper and
  has its own membership, and one that misses a client fails that client's build at the import.
- A lint allowance for code that some builds do not use is `not(feature = "all-providers")`, not a
  list of the providers that use it (section 9.2).

Two conformance tests hold this (section 12.3): one refuses a `cfg` condition outside a provider's
own directory that names more than eight provider features; the other reads the manifest and checks
that every provider feature enables `__provider`, enables `__rrsets` exactly when the provider's
capabilities offer a record-level operation, enables `__txt_dialect` and `__record_text` exactly
when the client's sources use `TxtDialect` and `RecordData::from_provider`, and `__http` unless the
provider is `rfc2136`; that `all-providers` lists exactly the provider IDs; and that every other
feature but the public ones starts with two underscores.

The feature table is the `[features]` table of `dev/zonewright/Cargo.toml`: `default` is empty,
`all-providers`, `inspector`, `socks` and `platform-verifier` are listed first, then one entry per
provider, then the private features.

### 9.2 What compiles with no features

Names, the record model with normalization and the typed records, `Ttl`, errors and `Detail`,
`ProviderId`, metadata and capabilities of all twenty-four providers, the `Provider` trait,
`AnyProvider` (with no variants), `Context` (options and locks only), and `dns01`. The TXT value
layer (`values.rs`) and the operation event (`operation.rs`) come with any provider feature
(`__provider`), the record-level layer (`rrsets.rs`) with any provider except `acme_dns` and `beget`
(`__rrsets`), and the scrubber (`redact/scrub.rs`) with `__http`. Dependencies of that build:
`serde`, `secrecy`, `zeroize`, `thiserror`, `idna`, `base64`, `tokio` with `sync` and `time`;
`serde_json` and `tracing` come with the first HTTP provider, `rfc2136` or (`tracing` only) the
inspector. No TLS stack, no C compilation.

An application that only needs the inspector enables `inspector` and gets `hickory-proto` and
UDP/TCP sockets on top of that, still without a TLS stack.

Shared helpers are not all used by every provider. In builds without `all-providers`, `http/`,
`crypto/`, `values.rs`, `rrsets.rs`, `operation.rs`, `applied.rs`, `scoped.rs`,
`providers/stored.rs` and `redact/scrub.rs` allow `dead_code`, as do `TxtDialect` (`record/txt.rs`),
`RecordData::from_provider` and `RecordData::parse_provider` (`record/data.rs`), the provider
reading of the tokenizer (`Reading::Provider`, `record/text.rs`), two helpers of `Ttl`
(`record/ttl.rs`) and `Context::locks`; the constructor and the forwarding methods of `AnyProvider`
allow unused arguments, which is what they have when no client is compiled. The build with all
features has none of these allowances, so code no provider uses is still found. The condition is
always `not(feature = "all-providers")`: a list of the providers that use a helper would have to be
kept by hand, and it would not cover a private feature enabled by itself. That build, which
`cargo hack --each-feature` makes for every private feature, compiles a layer or a dependency group
with no client to use it, and it builds without warnings like every other.

### 9.3 Dependencies

Versions are the latest stable releases on 2026-11-16.

The dependencies are in `dev/zonewright/Cargo.toml`, in `[dependencies]` and `[dev-dependencies]`.

Why each is there, and what is deliberately absent:

- `reqwest` with `default-features = false` and `rustls-no-provider` only, as `AGENTS.md` requires.
  Not enabled: `json` (bodies are built and parsed by the transport so that secret-bearing bodies
  stay in zeroizing buffers and every response goes through the size cap), `http2`, `charset`,
  `gzip`, `cookies`, `system-proxy`, `form`, `query`, and `socks` unless the crate's own `socks`
  feature is on (`socks = ["reqwest?/socks"]`, section 5.1); in `reqwest` 0.13.5 it is an empty
  feature that adds no crate, but Cargo unifies it into every `reqwest` client of the application.
  `rustls-no-provider` also brings `rustls-platform-verifier`: every `rustls` feature of `reqwest`
  0.13.5 does, and `reqwest` builds it only for a TLS configuration of its own, which the crate
  never lets it build (section 5.1).
- `rustls` is a direct dependency only to build the `ClientConfig` of section 5.1; its `aws_lc_rs`
  feature provides the provider the crate passes explicitly. It must stay on the same `0.23` line as
  the `rustls` inside `reqwest`: `tls_backend_preconfigured` recognizes the configuration by type,
  and a second `rustls` version in the tree would make it an "unknown backend" error at
  `Context::new`. `rustls` 0.24 (pre-release at the time of writing) removes built-in providers; the
  move is made together with `reqwest`.
- `webpki-roots` (1.0.12, `CDLA-Permissive-2.0`) supplies Mozilla's root certificates as ready
  `rustls-pki-types` trust anchors (`TLS_SERVER_ROOTS`), which extend a `rustls::RootCertStore`
  without parsing; it is the set of `TrustRoots::Mozilla`, the default (section 5.1). Its only
  dependency is `rustls-pki-types`, already in the tree. `webpki-root-certs` (the same roots as
  certificates to parse) was not needed.
- `rustls-platform-verifier`, only with the `platform-verifier` feature, for the system trust store
  of `TrustRoots::Platform`; on Unix-like systems it reads the system CA files, so containers need
  them installed.
- `rustls-pki-types` reads the PEM of certificates (the client certificate for reg.ru, extra roots
  given as PEM in tests). A private key in PEM is read by the crate's own reader (section 6).
- `jiff` is private (decision 7) and minimal: RFC 3339 timestamps of token expiry, the `x-amz-date`
  format, and HTTP dates in `Retry-After` (its RFC 2822 parser accepts the HTTP date form), which
  makes a separate HTTP-date crate unnecessary. No time-zone database feature is enabled.
- `fastrand` supplies retry jitter, wait jitter and message IDs for RFC 2136 (which runs over TCP
  with every message authenticated). It is not used where unpredictability matters.
- `hickory-proto` with `std` only: message encoding and decoding. No resolver, no DNSSEC feature,
  therefore no crypto and no `ring` (hard rule 5).
- `futures-util` for running the inspector's queries concurrently without spawning tasks, so
  dropping `wait` cancels everything it started.
- `aws-lc-rs` needs a C compiler at build time (and NASM or the `prebuilt-nasm` feature on Windows
  x86-64); this cost is confined to builds with an HTTP provider or `rfc2136`.
- Not dependencies: `url` and `percent-encoding` (the transport uses `reqwest::Url` and its own
  encoders, which avoids a second copy of a type that must match `reqwest`'s), `httpdate`, `hex`,
  `async-trait`, `metrics`, `chrono`, `time`, `hickory-resolver`, `hickory-net`, any mock library.

The mock crate (published as `zonewright-mock`, with the same version as `zonewright`) depends on
`tokio` always and on everything else through its own cargo features (section 12.1): `axum` 0.8.9
with `default-features = false` and the features `http1`, `tokio`, `json`, `query`, `form`, and
`serde_json`, for the HTTP server under the provider mocks; `serde` for the three mocks that derive
with it; `aws-lc-rs` (its own verification of SigV4, TSIG and PS256, independent of the crate under
test) for the five mocks that check a signature; `base64`; `roxmltree` for the two mocks that read
XML; `hickory-proto` with `std` only (the DNS server for the inspector tests). It does not depend on
`zonewright`. It does not inherit `[workspace.lints]`: its own `[lints.rust]` denies `unsafe_code`
and `missing_docs`, and the workspace clippy denials do not apply to it.

`tracing` is also a dev-dependency because the secret tests' `tracing` capture
(`tests/common/echo.rs`) builds without any feature. The crate's manifest also sets
`[package.metadata.docs.rs] all-features = true` and `[lints] workspace = true`. The docs.rs build
gets no `--cfg` and enables no unstable rustdoc feature, so the pages carry no per-item feature
labels (decision 69 of section 13.3).

`cargo deny` (`dev/deny.toml`): `ring`, `openssl`, `openssl-sys` and `native-tls` are banned;
`[graph] all-features = true`; wildcard versions denied, path dependencies included (the mock crate
is named with its version); duplicate versions are a warning; only the crates.io registry is
allowed; licenses allowed: MIT, Apache-2.0, ISC, Unicode-3.0, Unlicense, BSD-3-Clause,
CDLA-Permissive-2.0 (confidence 0.8). `openssl-probe`, a certificate-path helper pulled in by the
platform verifier, is not OpenSSL and is not banned.
