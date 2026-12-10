//! The time bounds of the nic.ru client (design section 3.7): its worst chains, what
//! [`Provider::time_bound`](crate::Provider::time_bound) computes from them, the table the design
//! document publishes, and the tests that hold both to the code.
//!
//! Costs, from the primitives of `crate::bounds`:
//!
//! - `G`, a listing (`GET /zones`, `GET …/records`): a request the transport repeats. Strictly,
//!   a token exchange can happen inside each send (`Http::run`: at most one per send), and a
//!   listing answered with error 4097 in its body is sent once more with a new token
//!   (`Api::call_edit`): `G = 2(F + A)`. While the cached token stays valid, `G₀ = A`.
//! - `N`, an edit, a commit or a rollback: sent once. Strictly `N = F + a`; `N₀ = a`.
//! - The pauses between the attempts of a commit or a rollback (`COMMIT_BACKOFF`).
//!
//! Under a cap of `N` calls (`Settings::contenders` = `N − 1`), each attempt also waits at the
//! pacing gate behind the contenders (`a = T + N × I`), and each exchange of the strict count
//! behind theirs at the token cache (`N × F` in place of `F`).
//!
//! A chain counts the listings and sends of the worst path of one operation, per endpoint, so
//! that a request-count test can force that path against the mock and compare.

use std::time::Duration;

use crate::bounds::{Bound, Settings, Terms, Unbounded};
use crate::error::Operation;

use super::client::{COMMIT_ATTEMPTS, COMMIT_BACKOFF};
#[cfg(test)]
use crate::bounds::seconds;
#[cfg(test)]
use std::fmt::Write as _;

/// The costs of one request of each kind.
#[derive(Clone, Copy, Debug)]
struct Costs {
    /// `G`: a listing.
    listing: Duration,
    /// `N`: a request sent once.
    send: Duration,
    /// `F`: a token exchange of its own (`check`).
    exchange: Duration,
}

impl Costs {
    /// The costs under `settings`; `strict` counts a token exchange inside every request (and
    /// the contenders' exchanges ahead of it) and a second send of every listing.
    fn new(settings: Settings, strict: bool) -> Costs {
        let terms = Terms::new(settings);
        let (a, repeated, exchange) = (terms.attempt, terms.repeated(), terms.exchange());
        if strict {
            let exchanges = exchange.saturating_mul(settings.contenders.saturating_add(1));
            Costs {
                listing: exchanges.saturating_add(repeated).saturating_mul(2),
                send: exchanges.saturating_add(a),
                exchange: exchanges,
            }
        } else {
            Costs {
                listing: repeated,
                send: a,
                exchange,
            }
        }
    }
}

/// The requests and pauses of one path through the client, per endpoint.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Chain {
    /// Token exchanges of their own (`check`).
    exchanges: u32,
    /// `GET /zones`.
    zone_listings: u32,
    /// `GET …/records`.
    record_listings: u32,
    /// `PUT …/records` and `DELETE …/records/{id}`.
    edits: u32,
    /// `POST …/commit`.
    commits: u32,
    /// `POST …/rollback`.
    rollbacks: u32,
    /// The pauses between attempts of commits and rollbacks.
    pauses: Duration,
}

impl Chain {
    fn then(self, next: Chain) -> Chain {
        Chain {
            exchanges: self.exchanges + next.exchanges,
            zone_listings: self.zone_listings + next.zone_listings,
            record_listings: self.record_listings + next.record_listings,
            edits: self.edits + next.edits,
            commits: self.commits + next.commits,
            rollbacks: self.rollbacks + next.rollbacks,
            pauses: self.pauses + next.pauses,
        }
    }

    #[cfg(test)]
    fn times(self, n: u32) -> Chain {
        (0..n).fold(Chain::default(), |sum, _| sum.then(self))
    }

    fn listings(&self) -> u32 {
        self.zone_listings + self.record_listings
    }

    fn sends(&self) -> u32 {
        self.edits + self.commits + self.rollbacks
    }

    fn time(&self, costs: Costs) -> Duration {
        costs
            .exchange
            .saturating_mul(self.exchanges)
            .saturating_add(costs.listing.saturating_mul(self.listings()))
            .saturating_add(costs.send.saturating_mul(self.sends()))
            .saturating_add(self.pauses)
    }

    /// The chain as a formula in `F`, `G` and `N`.
    #[cfg(test)]
    fn formula(&self) -> String {
        let mut terms = Vec::new();
        let term = |n: u32, symbol: &str| match n {
            0 => None,
            1 => Some(symbol.to_owned()),
            n => Some(format!("{n}{symbol}")),
        };
        terms.extend(term(self.exchanges, "F"));
        terms.extend(term(self.listings(), "G"));
        terms.extend(term(self.sends(), "N"));
        if !self.pauses.is_zero() {
            terms.push(format!("{} s", self.pauses.as_secs_f64()));
        }
        terms.join(" + ")
    }
}

/// The longest of `chains` under `settings`, counted strictly (a token exchange inside every
/// request): the guaranteed figure.
pub(crate) fn worst(settings: Settings, chains: &[Chain]) -> Duration {
    let costs = Costs::new(settings, true);
    chains
        .iter()
        .map(|chain| chain.time(costs))
        .fold(Duration::ZERO, Duration::max)
}

/// The remaining time after a stop, including staged edits and their settlement.
pub(crate) fn after_stop(
    settings: Option<Settings>,
    attempt: Duration,
    operation: Operation,
    grace: Option<Duration>,
) -> Bound {
    let grace_bound = grace.map(|period| period.saturating_add(attempt));
    let tail = match operation {
        Operation::AddTxtValue | Operation::RemoveTxtValue => txt_section(),
        // A singleton replacement may stage any number of deletes before adding its new
        // record. Once its first delete starts, those edits also run past the grace period.
        Operation::SetRrset => return Bound::Unbounded(Unbounded::StepsNotCounted),
        // A singleton deletion stages all deletes in one settling section. It never uses
        // the finishing section that runs past grace, since the plan contains only deletes.
        Operation::DeleteRrset => {
            return grace_bound.map_or(Bound::Unbounded(Unbounded::StepsNotCounted), Bound::Within);
        }
        // A read settles what an earlier operation left staged, and `settle_staged` settles
        // what it is asked to: the commit or the rollback and the listing after them.
        Operation::GetRrset
        | Operation::ListRrsets
        | Operation::GetSoa
        | Operation::StagedState
        | Operation::SettleStaged => commit_worst(),
        // Nothing settles: only an attempt in flight (an exchange, a listing) remains.
        // The SOA write is unsupported and sends no request.
        Operation::Check | Operation::ListZones | Operation::UpdateSoa => {
            return Bound::Within(attempt);
        }
    };
    let uncut = settings.map(|settings| attempt.max(worst(settings, &[tail])));
    match (uncut, grace_bound) {
        (Some(a), Some(b)) => Bound::Within(a.min(b)),
        (Some(bound), None) | (None, Some(bound)) => Bound::Within(bound),
        (None, None) => Bound::Unbounded(Unbounded::NoConcurrencyCap),
    }
}

/// The chain of a whole call of `operation`, where the number of its requests does not depend
/// on the zone: `None` where it does (the records a removal or a write touches) or where the
/// crate has no chain for it.
pub(crate) fn whole(operation: Operation) -> Option<Chain> {
    match operation {
        Operation::AddTxtValue => Some(add_txt_value()),
        Operation::GetRrset | Operation::ListRrsets => Some(read_ending()),
        Operation::ListZones => Some(ZONES),
        Operation::Check => Some(EXCHANGE.then(ZONES)),
        _ => None,
    }
}

const ZONES: Chain = Chain {
    exchanges: 0,
    zone_listings: 1,
    record_listings: 0,
    edits: 0,
    commits: 0,
    rollbacks: 0,
    pauses: Duration::ZERO,
};

const RECORDS: Chain = Chain {
    record_listings: 1,
    zone_listings: 0,
    ..ZONES
};

const EDIT: Chain = Chain {
    edits: 1,
    zone_listings: 0,
    ..ZONES
};

const EXCHANGE: Chain = Chain {
    exchanges: 1,
    zone_listings: 0,
    ..ZONES
};

/// Every attempt of a commit (`Nicru::attempts`), with the pauses between them.
fn commits() -> Chain {
    Chain {
        commits: COMMIT_ATTEMPTS,
        zone_listings: 0,
        pauses: (1..COMMIT_ATTEMPTS).map(|n| COMMIT_BACKOFF * n).sum(),
        ..ZONES
    }
}

/// The same for a rollback.
fn rollbacks() -> Chain {
    Chain {
        commits: 0,
        rollbacks: COMMIT_ATTEMPTS,
        ..commits()
    }
}

/// The worst commit of what is staged (`Nicru::commit_staged`): the attempts end with a stated
/// refusal after refusals that were not stated, every rollback attempt fails, and a listing
/// follows. The call ends.
fn commit_worst() -> Chain {
    commits().then(rollbacks()).then(ZONES)
}

#[cfg(test)]
/// The worst rollback of a record-level operation's own edits (`Nicru::discard_own`): a
/// listing, every rollback attempt failing, and the listing after them.
fn discard_worst() -> Chain {
    ZONES.then(rollbacks()).then(ZONES)
}

/// The read phase of a call that goes on: the zone listing, the leftover commit succeeding at
/// its last attempt, the record listing.
fn read_going_on() -> Chain {
    ZONES.then(commits()).then(RECORDS)
}

/// The read phase of a call that ends in it: the zone listing and the worst leftover commit.
fn read_ending() -> Chain {
    ZONES.then(commit_worst())
}

/// One TXT edit section, worst: the edit of unknown outcome, the listing that finds it staged,
/// and the worst commit of it.
fn txt_section() -> Chain {
    EDIT.then(ZONES).then(commit_worst())
}

#[cfg(test)]
/// A TXT edit section that goes on: the edit and its commit at the last attempt.
fn txt_section_going_on() -> Chain {
    EDIT.then(commits())
}

/// The worst chains of each operation; a record-level write has two, whichever is longer.
fn add_txt_value() -> Chain {
    read_going_on().then(txt_section())
}

#[cfg(test)]
fn remove_txt_value(records: u32) -> Chain {
    read_going_on()
        .then(txt_section_going_on().times(records.saturating_sub(1)))
        .then(txt_section())
}

#[cfg(test)]
fn record_level(edits: u32) -> [Chain; 2] {
    let staged = read_going_on().then(EDIT.times(edits));
    [staged.then(discard_worst()), staged.then(commit_worst())]
}

#[cfg(test)]
/// The settling tail of a record-level write with two edits left, for the design table.
fn record_level_tail() -> [Chain; 2] {
    let edits = EDIT.times(2);
    [edits.then(discard_worst()), edits.then(commit_worst())]
}

#[cfg(test)]
/// The settings the table is computed for: the context's defaults and the client's default
/// pacing.
fn defaults(stated_waits: bool) -> Settings {
    Settings {
        request_timeout: crate::ContextOptions::default().request_timeout,
        pacing: Duration::from_millis(super::config::DEFAULT_MIN_REQUEST_INTERVAL_MS),
        stated_waits,
        contenders: 0,
    }
}

#[cfg(test)]
/// One row of the table: the operation, its chains, and the cell with its formula.
fn row(out: &mut String, operation: &str, chains: &[Chain]) {
    let formula = match chains {
        [one] => one.formula(),
        _ => format!(
            "max({})",
            chains
                .iter()
                .map(Chain::formula)
                .collect::<Vec<_>>()
                .join(", ")
        ),
    };
    let mut cells = vec![operation.to_owned(), format!("`{formula}`")];
    for (strict, stated) in [(false, false), (false, true), (true, false), (true, true)] {
        let costs = Costs::new(defaults(stated), strict);
        let worst = chains
            .iter()
            .map(|chain| chain.time(costs))
            .fold(Duration::ZERO, Duration::max);
        cells.push(seconds(worst.as_secs_f64()));
    }
    let _ = writeln!(out, "| {} |", cells.join(" | "));
}

#[cfg(test)]
/// The table of design section 3.7, at the default settings.
fn table() -> String {
    let mut out = String::new();
    out.push_str(
        "| Operation | Bound | Cached token, back-off | Cached token, stated waits \
         | Strict, back-off | Strict, stated waits |\n",
    );
    out.push_str("| --- | --- | --- | --- | --- | --- |\n");
    row(&mut out, "`add_txt_value`", &[add_txt_value()]);
    row(
        &mut out,
        "`remove_txt_value`, one record",
        &[remove_txt_value(1)],
    );
    row(
        &mut out,
        "`remove_txt_value`, two records",
        &[remove_txt_value(2)],
    );
    row(
        &mut out,
        "`set_rrset`, `delete_rrset`, one edit",
        &record_level(1),
    );
    row(
        &mut out,
        "`set_rrset`, `delete_rrset`, two edits",
        &record_level(2),
    );
    row(&mut out, "`get_rrset`, `list_rrsets`", &[read_ending()]);
    row(&mut out, "`list_zones`", &[ZONES]);
    row(&mut out, "`check`", &[EXCHANGE.then(ZONES)]);
    row(&mut out, "Tail after a stop, TXT", &[txt_section()]);
    row(
        &mut out,
        "Tail after a stop, two record edits",
        &record_level_tail(),
    );
    out
}

#[cfg(test)]
/// The cells of a Markdown table row, trimmed; the separator row as dashes.
fn cells(line: &str) -> Vec<String> {
    line.trim()
        .trim_matches('|')
        .split('|')
        .map(|cell| {
            let cell = cell.trim();
            if !cell.is_empty() && cell.chars().all(|c| c == '-' || c == ':') {
                "---".to_owned()
            } else {
                cell.to_owned()
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Instant;

    use secrecy::SecretString;
    use zonewright_mock::Fault;
    use zonewright_mock::nicru::{NicruMock, Seed};

    use super::*;
    use crate::provider::Provider;
    use crate::providers::nicru::{Nicru, NicruConfig, NicruCredentials};
    use crate::{Context, ContextOptions, DomainName, Txt};

    /// The markers around the table in the design document.
    const BEGIN: &str = "<!-- bounds:nicru:begin -->";
    const END: &str = "<!-- bounds:nicru:end -->";

    /// The design document holds the table this file renders, cell for cell (Prettier aligns
    /// the columns; the comparison ignores the padding).
    #[test]
    fn the_published_table_is_the_calculators() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/design/03-semantics.md"
        );
        let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        if manifest_dir.join(".cargo_vcs_info.json").exists() {
            // The published archive does not contain the repository design document.
            return;
        }
        let document = std::fs::read_to_string(path).unwrap();
        let start = document.find(BEGIN).expect("the begin marker") + BEGIN.len();
        let end = document.find(END).expect("the end marker");
        let published: Vec<Vec<String>> = document[start..end]
            .lines()
            .filter(|line| line.trim_start().starts_with('|'))
            .map(cells)
            .collect();
        let rendered: Vec<Vec<String>> = table().lines().map(cells).collect();
        assert_eq!(
            published,
            rendered,
            "the table in {path} differs from the calculator; it renders as:\n{}",
            table()
        );
    }

    /// The headline figures of the design: `add_txt_value` at the defaults.
    #[test]
    fn the_headline_figures() {
        let chain = add_txt_value();
        assert_eq!(chain.formula(), "4G + 10N + 1.8 s");
        let figure = |strict, stated| {
            chain
                .time(Costs::new(defaults(stated), strict))
                .as_secs_f64()
        };
        assert!((figure(false, false) - 680.3).abs() < 1e-6);
        assert!((figure(false, true) - 912.8).abs() < 1e-6);
        assert!((figure(true, false) - 2734.55).abs() < 1e-6);
        assert!((figure(true, true) - 4245.8).abs() < 1e-6);
        assert_eq!(txt_section().formula(), "2G + 7N + 1.2 s");
        assert_eq!(
            remove_txt_value(3).formula(),
            "4G + 18N + 3 s",
            "4G + 10N + 1.8 s + 2(4N + 0.6 s)"
        );
    }

    fn zone() -> DomainName {
        DomainName::parse("example.org").unwrap()
    }

    fn name() -> DomainName {
        DomainName::parse("_acme-challenge.example.org").unwrap()
    }

    fn fail_body(code: &str) -> String {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\" ?>\n<response><status>fail</status>\
             <errors><error code=\"{code}\">refused for the test</error></errors></response>"
        )
    }

    /// The requests of the worst path of `add_txt_value` with the cached token valid, forced
    /// against the mock, are exactly the calculator's chain, per endpoint; and the time it
    /// takes with small settings is within the calculator's bound for them.
    ///
    /// The path: a confirmed leftover mark whose commit succeeds at its last attempt after two
    /// refusals; every listing at its last attempt; the edit of unknown outcome (applied, its
    /// answer lost); the commit of it refused with a stated refusal after two refusals that
    /// state nothing; every rollback attempt refused; the listing after them.
    #[tokio::test]
    async fn the_worst_path_of_an_add_sends_what_the_chain_counts() {
        const ZONES_PATH: &str = "/dns-master/zones";
        const RECORDS_PATH: &str = "/dns-master/services/*/zones/*/records";
        const COMMIT: &str = "/dns-master/services/*/zones/*/commit";
        const ROLLBACK: &str = "/dns-master/services/*/zones/*/rollback";
        let settings = Settings {
            request_timeout: Duration::from_millis(500),
            pacing: Duration::from_millis(20),
            stated_waits: false,
            contenders: 0,
        };
        let seed = Seed::standard();
        let mock = NicruMock::start(seed.clone()).await;
        let ctx = Context::new(ContextOptions {
            loopback_only: true,
            request_timeout: settings.request_timeout,
            ..ContextOptions::default()
        })
        .unwrap();
        let mut config = NicruConfig::new(seed.username.clone());
        config.base_url = mock.base_url();
        config.token_url = mock.token_url();
        config.min_request_interval_ms = u64::try_from(settings.pacing.as_millis()).unwrap();
        let client = Nicru::new(
            config,
            NicruCredentials::new(
                SecretString::from(seed.password.clone()),
                SecretString::from(seed.client_id.clone()),
                SecretString::from(seed.client_secret.clone()),
            ),
            &ctx,
        )
        .unwrap();

        // A leftover: three commits refused without a stated reason leave the edit staged
        // under a confirmed mark.
        mock.faults()
            .push(Fault::on("POST", COMMIT).times(3).status(429));
        let first = client
            .add_txt_value(&zone(), &name(), &Txt::new("first").unwrap(), None)
            .await;
        assert!(first.is_err());
        let mark = client.mark_of(&zone()).unwrap();
        assert!(mark.confirmed && !mark.unsure);

        let log = mock.log();
        let count = |method: &str, path: &str| log.count(Some(method), path);
        let before = [
            count("POST", "/oauth/token"),
            count("GET", ZONES_PATH),
            count("GET", RECORDS_PATH),
            count("PUT", RECORDS_PATH),
            count("POST", COMMIT),
            count("POST", ROLLBACK),
        ];
        let faults = mock.faults();
        // Every listing at its last attempt: three zone listings and one record listing.
        for skip in [0, 1, 1] {
            faults.push(Fault::on("GET", ZONES_PATH).skip(skip).times(2).status(502));
        }
        faults.push(Fault::on("GET", RECORDS_PATH).times(2).status(502));
        // The leftover commit at its last attempt; then the commit of the edit: two refusals
        // and a stated one.
        faults.push(Fault::on("POST", COMMIT).times(2).status(429));
        faults.push(Fault::on("POST", COMMIT).skip(1).times(2).status(429));
        faults.push(Fault::on("POST", COMMIT).respond(409, fail_body("4019")));
        // The edit is applied and its answer lost.
        let control = Arc::new(mock.control().clone());
        faults.push(
            Fault::on("PUT", RECORDS_PATH)
                .run(move || {
                    control.stage_record("example.org", "_acme-challenge", "TXT", "ours", None);
                })
                .status(502),
        );
        faults.push(Fault::on("POST", ROLLBACK).times(3).status(429));

        let started = Instant::now();
        let result = client
            .add_txt_value(&zone(), &name(), &Txt::new("ours").unwrap(), None)
            .await;
        let elapsed = started.elapsed().as_secs_f64();
        assert!(result.is_err(), "{result:?}");
        assert_eq!(faults.pending(), 0, "every fault of the path was used");
        let after = [
            count("POST", "/oauth/token"),
            count("GET", ZONES_PATH),
            count("GET", RECORDS_PATH),
            count("PUT", RECORDS_PATH),
            count("POST", COMMIT),
            count("POST", ROLLBACK),
        ];
        let sent: Vec<usize> = after.iter().zip(before).map(|(a, b)| a - b).collect();
        let chain = add_txt_value();
        let attempts = usize::try_from(crate::http::retry::MAX_ATTEMPTS).unwrap();
        let expected = [
            0,
            usize::try_from(chain.zone_listings).unwrap() * attempts,
            usize::try_from(chain.record_listings).unwrap() * attempts,
            usize::try_from(chain.edits).unwrap(),
            usize::try_from(chain.commits).unwrap(),
            usize::try_from(chain.rollbacks).unwrap(),
        ];
        assert_eq!(
            sent, expected,
            "token, zones, records, edits, commits, rollbacks"
        );
        // Within the bound for these settings, with room for a loaded machine.
        let bound = chain.time(Costs::new(settings, false)).as_secs_f64();
        assert!(
            elapsed <= bound + 5.0,
            "{elapsed} s against a bound of {bound} s"
        );
    }
}
