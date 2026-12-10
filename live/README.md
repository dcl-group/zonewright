# Live-API tooling

The scripts and the sanitized logs that were used to verify provider clients against the providers'
real APIs. The procedure itself, and what "verified" means, is in
[`../TESTING_PROVIDERS.md`](../TESTING_PROVIDERS.md); the state of each client is in
[`../PROVIDERS.md`](../PROVIDERS.md).

Running anything from this directory is always the maintainer's initiative (`AGENTS.md`, "Tests"):
the maintainer decides when to run it, against which account and which zone. An agent never runs it
on its own. The live tests (`#[ignore]`) and every script here write to a real zone.

Nothing in this directory holds a secret, a real zone name or an account identifier. The scripts
read all of them from the environment. The logs were produced from private runs and sanitized
afterwards (see "Logs").

## Layout

- `scripts/` - the runner, the probe scripts and the snapshot wrapper.
- `logs/` - sanitized logs of the final live series of each release. History only; nothing reads
  them.

## What the scripts do

All scripts are bash. Run them from the repository root. They need `cargo` (the runner and a few
probes), `jq`, `curl`, `dig`, `openssl`, `git` and, for two probes, `python3`.

| Script                                                   | Purpose                                                                                                                                                                                                                                                                                                                                                                                                                      |
| -------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `scripts/live.sh`                                        | The runner: `env <id>` checks the variables of a provider (names only, never values), `list <id>` lists its live tests, `run <id> <test>` runs exactly one test and keeps its log, `ns`, `raw`, `setcred`, `setkeyfile`.                                                                                                                                                                                                     |
| `scripts/run-tests.sh <id> <test>...`                    | Takes a snapshot of `dev/` that compiles for the provider and runs each test from it through `live.sh`, so that edits made meanwhile cannot break a run.                                                                                                                                                                                                                                                                     |
| `scripts/live-probe-std-<id>.sh <mode>`                  | The standard probes of `TESTING_PROVIDERS.md`, section 6, for one provider: plain requests whose answer bodies are kept (the crate never logs a body). Each mode writes only below its own label.                                                                                                                                                                                                                            |
| `scripts/live-probe-050-<id>.sh <mode>`                  | The probes of release 0.5.0, one script per provider; the modes are in the header of each script. Each mode writes only below its own label `<prefix>-p050-<8 hex digits>`, or in a throwaway zone of that name. The `cleanup` mode removes only names of that exact form left by a crashed run, and is run only when no other run of that script is live (the one exception to `TESTING_PROVIDERS.md`, section 10, rule 2). |
| `scripts/live-probe.sh <provider> [mode]`                | Earlier reconnaissance probes for several providers; the header of the script lists the modes.                                                                                                                                                                                                                                                                                                                               |
| `scripts/live-probe-<provider>*.sh`, `live-probe-txt.sh` | Small early probes (TTL bounds, rate limits, TXT forms) of single providers, kept for reference.                                                                                                                                                                                                                                                                                                                             |

Every script prints its usage when run without arguments or in its header. Never add `set -x` to any
of them: it would print credentials.

Scripts that write a log put it in `live-logs/` at the repository root (override with
`ZW_LIVE_LOGS`). That directory is ignored by git, because a raw log holds the zone name, provider
answers and identifiers. Only a log sanitized as described below may be copied into `logs/`.

## Variables

The scripts read variables from the file named by `ZW_LIVE_ENV` (default `~/.env`), which must be
mode 600 and lives outside the repository. One variable per line, no `export`, the value in single
quotes:

```
ZONEWRIGHT_LIVE_<ID>_SETTINGS='{...}'
ZONEWRIGHT_LIVE_<ID>_CREDENTIALS='{...}'
ZONEWRIGHT_LIVE_<ID>_ZONE='<zone>'
ZONEWRIGHT_LIVE_<ID>_PREFIX='<one DNS label that begins with zw>'
```

`<ID>` is the provider ID in upper case. Only the lines of the provider being run are exported into
the test process. The values are never printed by the scripts, and never belong in a report or a
commit.

### Per provider

| Provider ID                                                                                                                                                                                                                                                                                               | Variables (names only)                                                                                 |
| --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------ |
| `acme_dns`, `azure_dns`, `beget`, `cloud_ru`, `cloudflare`, `desec`, `digitalocean`, `dnsimple`, `edgecenter`, `gandi`, `gcore`, `godaddy`, `google_cloud`, `hetzner`, `nicru`, `ovh`, `porkbun`, `regru`, `rfc2136`, `route53`, `selectel_v2`, `timeweb_cloud`, `vk_cloud`, `yandex_360`, `yandex_cloud` | `ZONEWRIGHT_LIVE_<ID>_SETTINGS`, `_CREDENTIALS`, `_ZONE`, `_PREFIX` (a test reads only those it needs) |

For GoDaddy, use `{}` for the default settings and `{"api_token":"<personal access token>"}` for the
credentials. The token needs DNS Management permission and the `domains.domain:read` and
`domains.dns:update` scopes. Use a zone hosted on GoDaddy's authoritative DNS. Authenticated live
read and listing requests worked; an SOA-filtered listing returned an empty-data placeholder with
only TTL, initially causing a parse failure. The client is not yet verified.

The initial read-only test and P1–P4 observations, including the SOA placeholder, TXT forms, NS
write refusals and TTL bounds, are recorded in [the 0.5.1 evidence](../docs/verification/0.5.1.md).

Providers that take more than the four:

| Provider ID           | Extra variables                                                                                                   |
| --------------------- | ----------------------------------------------------------------------------------------------------------------- |
| `cloudflare`          | `ZONEWRIGHT_LIVE_CLOUDFLARE_FOREIGN` (the label a probe left, read by the foreign-attributes test)                |
| `desec`               | `ZONEWRIGHT_LIVE_DESEC_SCOPED_*` (the second, restricted token of the assumptions test)                           |
| `gcore`               | `ZONEWRIGHT_LIVE_GCORE_FOREIGN_LABEL`, `ZONEWRIGHT_LIVE_GCORE_THROWAWAY_ZONE`, `ZONEWRIGHT_LIVE_GCORE_ZONE_STATE` |
| `gcore`, `edgecenter` | `ZONEWRIGHT_LIVE_PAGING_SETS` (paging tests)                                                                      |
| `yandex_cloud`        | `ZONEWRIGHT_LIVE_YANDEX_CLOUD_ZONE_ID`, `ZONEWRIGHT_LIVE_YANDEX_CLOUD_FOREIGN`                                    |

`live.sh env <id>` checks that the variables of a provider are set and well formed. A settings
object that overrides an endpoint URL is refused unless `ZW_LIVE_ALLOW_URL_OVERRIDE=1`, because the
real credentials would go to that endpoint.

### Common

| Variable                           | Meaning                                                                                    |
| ---------------------------------- | ------------------------------------------------------------------------------------------ |
| `ZW_LIVE_ENV`                      | The private variable file (default `~/.env`, mode 600).                                    |
| `ZW_LIVE_LOGS`                     | The directory of raw logs (default `live-logs/` at the repository root, ignored by git).   |
| `ZW_LIVE_ALLOW_URL_OVERRIDE`       | `1` allows a settings object to override an endpoint URL.                                  |
| `ZONEWRIGHT_LIVE_DNS`              | `off` skips the name-server checks (never in a series).                                    |
| `ZONEWRIGHT_LIVE_DNS_TIMEOUT_SECS` | Overrides the wait for the name servers for one run.                                       |
| `ZONEWRIGHT_LIVE_COMMIT`, `_TREE`  | Set by `live.sh`: the commit and whether the tree is clean; the first line of a run's log. |
| `CARGO_TARGET_DIR`                 | Build directory (default `~/.cache/zonewright-targets/live`).                              |

Script-specific knobs, each documented in the header of its script: `ZW_RATE_MAX`
(`live-probe-std-selectel_v2.sh`), `ZW_CLEAN_NAMES`, `ZW_APEX_MX`
(`live-probe-std-timeweb_cloud.sh`), `ZW_PURGE_LABELS` (`live-probe.sh`).

## How to run one live test

```bash
live/scripts/live.sh env  <id>               # the variables are present and well formed
live/scripts/live.sh list <id>               # the live tests of the provider
live/scripts/live.sh run  <id> <test name>   # one test, one process, one log
```

For GoDaddy, the operator can use `live/scripts/live.sh list godaddy`, then run one exact test, for
example `live/scripts/live.sh run godaddy live_godaddy_read_only`. A read-only raw request can be
made with `live/scripts/live.sh raw godaddy /v3/domains/zones/<zone>/dns-records`. The standard
probe script `live/scripts/live-probe-std-godaddy.sh` offers `txt`, `forms`, `ttl`, `zone`, `page`
and `rate` modes. `page make` leaves an exact-ID ledger; after running `live_godaddy_read_only`, use
`page drop <ledger>` to remove those records. The `rate` modes `burst`, `sustain` and `resume` are
read-only. See the script header for its arguments and cleanup rules.

Check the delegation of the zone first (`live/scripts/live.sh ns <zone>`), as `TESTING_PROVIDERS.md`
section 3 says. After a failed run, look in the zone for leftovers; every name a test or probe
writes carries a label that begins with `zw` (`zwlive-`, `zw-live-`, `zwprobe-`, or the provider's
`_PREFIX`).

The cleanup regressions run offline with synthetic configuration and stubbed DNS and HTTP commands.
From the repository root, run `python3 live/tests/test_probe_cleanup.py`.

## Logs

`logs/` holds the logs of past runs, one file per run, named
`<UTC time>-<provider>-<test or probe>.log.txt`. The `.txt` is deliberate: the repository ignores
`*.log`. Each file is a copy of a raw log with these replacements:

- the zone the run wrote to: `<zone>`; any other real zone name in the same log: `<other-zone-N>`;
  other real record names found in a zone: `<host-N>`; other real domains: `<other-domain-N>`;
- record, zone, account, organization, project, folder, request and service identifiers, cookies and
  paging tokens: `<id>`;
- IP addresses, except the public resolvers (`1.1.1.1`, `8.8.8.8`, and the like), loopback and the
  documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`):
  `<ip>`;
- e-mail addresses (except `example.*`): `<email>`; the user name and the home directory: `<user>`,
  `<home>`; DKIM public keys: `<key>`; domain-verification tokens: `<id>`.

The test labels (`zwlive-<hex>`, `zw-live-<hex>`, `zwprobe-<hex>`) are random and are kept. Numbers
that are plain values (TTLs, counts, serial numbers, timings) are kept.

For the 0.5.0 series, each public log retains only recognized fields. The trace indices refer to
lines in the private original. The public file records a SHA-256 digest so the operator can match
the original during an audit. Unrecognized or account-specific text is omitted. Separate read-only
receipts record the counts after cleanup; apex receipts also record the status of the temporary zone
after deletion where a temporary zone was used.

To add a log here, remove identifying data and scan the result before it is staged. A log that
cannot be sanitized with confidence stays private.
