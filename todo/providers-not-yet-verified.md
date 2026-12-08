# Providers implemented but not yet verified

Requested by the maintainer on 2026-12-07, after the release of 0.4.0.

The clients listed in `PROVIDERS.md`, section "Implemented, not yet verified", have to go through
[`TESTING_PROVIDERS.md`](../TESTING_PROVIDERS.md) one by one. Their live tests predate the standard:
each must first be brought to its five tests and the mock-backed twin of the assumptions test, and
only then does the operator run the series.

What each needs first:

- Route 53 (`route53`): an account, a public hosted zone delegated to it, an access key limited to
  that zone.
- VK Cloud (`vk_cloud`): a project account, a zone delegated to it, credentials.
- RFC 2136 (`rfc2136`): a name server that accepts signed updates and zone transfers for a zone
  delegated to it, and a TSIG key.
- Cloud.ru (`cloud_ru`): an account, a zone delegated to it, a service key.
- Hetzner (`hetzner`): an account, a primary-mode zone delegated to it, a token.
- EdgeCenter (`edgecenter`): an account, a zone delegated to it, a token.
- deSEC (`desec`): an account, a zone delegated to it, a token and a second restricted token.
- DNSimple (`dnsimple`): an account, a zone delegated to it, a token.
- Gandi (`gandi`): an account, a domain delegated to it, a token.
- OVHcloud (`ovh`): an account, a zone delegated to it, an application key, secret and consumer key.
- Google Cloud DNS (`google_cloud`): a project, a public managed zone delegated to it, a service
  account key.
- Azure DNS (`azure_dns`): a resource group, a public zone delegated to it, a service principal.
- acme-dns (`acme_dns`): a server, an account registered on it, a subdomain it serves.
- Beget (`beget`): on hold by the maintainer's decision; its account has no API access.

To decide first: the order, and which of these the maintainer can get an account for at all.

## Ready for the operator (working tree of 2026-12-08, not yet committed)

The five live tests of section 4 and the mock-backed twin
`<id>_assumptions_steps_hold_against_the_mock` exist, on the helpers of `tests/common/live.rs`; the
gates pass for the provider's feature alone and with `inspector`. Nothing has run against a live
API: request counts and durations in the tests' documentation are estimates. What is still open:

- acme-dns (`acme_dns`): the name is the registration's fixed `fulldomain`, not a generated label;
  no removal, read or cleanup through the API (NOT APPLICABLE, printed); the name servers are asked
  with `Dns::Present`. `common::live::settle_value` cannot settle an unknown outcome here (it reads
  with `get_rrset`, which the client does not offer), and `report_cleanup` prints "removed
  everything" although the last values stay on the server: both are changes to `live.rs` to decide.
  `ZONEWRIGHT_LIVE_ACME_DNS_PREFIX` must be set for `live_acme_dns_probes` though nothing is written
  under it.
- Azure DNS (`azure_dns`): the client-side live test `azure_dns_live_conditions_are_enforced` in
  `src/providers/azure_dns/live.rs` (the only one that sends a stale ETag) is not one of the five
  and keeps its old form; to decide whether it stays.
- Beget (`beget`): on hold. Unknown outcomes are settled by repeating the value operation (local
  helpers), because `settle_value` needs `get_rrset`.
- Cloud.ru (`cloud_ru`): nothing open beyond the probes.
- deSEC (`desec`): the client spaces its writes to one domain by `min_write_interval_ms`, 5000 ms by
  default (12 a minute against the documented 15). A full live series (the five tests) makes about
  93 writes to the zone: `live_desec_assumptions` about 85, `live_desec_add_and_remove` 4,
  `live_desec_record_round_trip` 4, and `live_desec_probes` up to 8 (counts from the tests' own
  docs, not from a run). At the default pace the writes alone take at least 85 × 5 s ≈ 7 min for the
  assumptions test and about 8 min for the series, plus name-server waits. The documented 100 writes
  an hour and 300 a day per domain are not paced: one series fits in an hour with 7 writes to spare,
  so a second series (or a repeat after a failure) in the same hour is refused part way with
  `RateLimited`, and at most three series fit in a day. The live TTL is the settings' `ttl`, which
  the operator sets to the zone's `minimum_ttl`. The restricted token
  (`ZONEWRIGHT_LIVE_DESEC_SCOPED_CREDENTIALS`) is checked live only; the twin prints NOT COVERED
  (the mock has no token policies).
- DNSimple (`dnsimple`): nothing open beyond the probes.
- EdgeCenter (`edgecenter`): its own tests in `tests/edgecenter.rs`, no longer the old functions of
  `tests/common/gcore_shared.rs` (left unchanged, Gcore still uses some). Sets that change use TTL
  120 (lego's default for EdgeCenter, not an observed plan minimum): to lower after P3. Gcore's
  paging and rate probes were not ported.
- Gandi (`gandi`): a domain on LiveDNS delegated to Gandi, and a token that can manage its records;
  `sharing_id` in the settings when the domain belongs to an organization. The settings' `ttl` must
  lie between 300 and 2592000. The assumptions test may take up to six name-server waits of 20
  minutes each (an estimate).
- Google Cloud DNS (`google_cloud`): a public managed zone delegated to Cloud DNS and a
  service-account key with `roles/dns.admin`. Also run the existing in-crate probe
  `live_google_cloud_change_semantics`, which needs `ZONEWRIGHT_LIVE_GOOGLE_CLOUD_PREFIX`.
- Hetzner (`hetzner`): a primary-mode zone delegated to Hetzner and a project token with Read &
  Write. Not covered: protected rrsets, and actions that end failed or locked.
- OVHcloud (`ovh`): an application key, secret and consumer key whose rights allow GET, POST, PUT
  and DELETE on `/domain/zone/*`, and the endpoint. Nothing else may be staged in the zone: every
  operation refreshes it, which publishes whatever is staged. The assumptions test sends about 700
  requests and takes 10 to 20 minutes (an estimate).
- RFC 2136 (`rfc2136`): a server that accepts TSIG-signed updates for a delegated zone, with the key
  allowed to query the zone and to transfer it (AXFR); the zone's apex should have an address
  record. The live request record now holds this client's exchanges (operation and RCODE), so the
  tests count them and check that a refusal sent no UPDATE.
- Route 53 (`route53`): an IAM key limited to the hosted zone; `hosted_zone_id` in the settings if
  several hosted zones share the name. Every write waits for `INSYNC`, so the assumptions test may
  take one to two hours (an estimate). The client has no pacing: run P6 before the series.
- VK Cloud (`vk_cloud`): a project user with a DNS role (`project_id`, `username`, `password`). The
  name-server waits are five minutes, as the provider states no propagation timeout. Only plain TXT
  values are written, so P1 decides whether more forms can be allowed. The API cannot change a TTL
  alone.
- All of them: a name outside the zone is refused as `NameOutsideZone`; section 6, item 7 of
  `TESTING_PROVIDERS.md` now names that kind, and the tests accept it for that input.
