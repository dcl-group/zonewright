# `#[non_exhaustive]` on eight enums of `zonewright-mock`

Decided by the maintainer on 2026-12-09, for the release of 0.4.1.

After 0.4.0 these public enums of `zonewright-mock` were marked `#[non_exhaustive]`, as the Timeweb
Cloud mock's already were: `beget::TxtField`, `cloud_ru::NameStyle`, `digitalocean::NameForm`,
`yandex_cloud::StrictFailure`, `yandex_cloud::ListingNames`, `dns::Data`, `dns::Action` and
`dns::Change`. Adding the attribute breaks a test outside the crate that matches one of them
exhaustively, so 0.4.1, which must be compatible with 0.4.0, ships them without it.

To do: put `#[non_exhaustive]` back on these eight enums in the next incompatible release (0.5.0),
with a `CHANGELOG.md` entry under "Changed" that names them and says such a `match` needs a wildcard
arm. Until then, a new variant on any of them is itself an incompatible change.
