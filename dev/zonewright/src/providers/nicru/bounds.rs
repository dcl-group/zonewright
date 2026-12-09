//! The time bounds of the nic.ru client (design section 3.7): its worst chains, the table the
//! design document publishes, and the tests that hold both to the code.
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
//! A chain counts the listings and sends of the worst path of one operation, per endpoint, so
//! that a request-count test can force that path against the mock and compare.

use std::fmt::Write as _;
use std::time::Duration;

use crate::bounds::{Settings, Terms, seconds};

use super::client::{COMMIT_ATTEMPTS, COMMIT_BACKOFF};

/// The costs of one request of each kind, in seconds.
#[derive(Clone, Copy, Debug)]
struct Costs {
    /// `G`: a listing.
    listing: f64,
    /// `N`: a request sent once.
    send: f64,
    /// `F`: a token exchange of its own (`check`).
    exchange: f64,
}

impl Costs {
    /// The costs under `settings`; `strict` counts a token exchange inside every request and a
    /// second send of every listing.
    fn new(settings: Settings, strict: bool) -> Costs {
        let terms = Terms::new(settings);
        let (a, repeated, exchange) = (terms.attempt, terms.repeated(), terms.exchange());
        if strict {
            Costs {
                listing: 2.0 * (exchange + repeated),
                send: exchange + a,
                exchange,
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
struct Chain {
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

    fn times(self, n: u32) -> Chain {
        (0..n).fold(Chain::default(), |sum, _| sum.then(self))
    }

    fn listings(&self) -> u32 {
        self.zone_listings + self.record_listings
    }

    fn sends(&self) -> u32 {
        self.edits + self.commits + self.rollbacks
    }

    fn time(&self, costs: Costs) -> f64 {
        f64::from(self.exchanges) * costs.exchange
            + f64::from(self.listings()) * costs.listing
            + f64::from(self.sends()) * costs.send
            + self.pauses.as_secs_f64()
    }

    /// The chain as a formula in `F`, `G` and `N`.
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

/// A TXT edit section that goes on: the edit and its commit at the last attempt.
fn txt_section_going_on() -> Chain {
    EDIT.then(commits())
}

/// The worst chains of each operation; a record-level write has two, whichever is longer.
fn add_txt_value() -> Chain {
    read_going_on().then(txt_section())
}

fn remove_txt_value(records: u32) -> Chain {
    read_going_on()
        .then(txt_section_going_on().times(records.saturating_sub(1)))
        .then(txt_section())
}

fn record_level(edits: u32) -> [Chain; 2] {
    let staged = read_going_on().then(EDIT.times(edits));
    [staged.then(discard_worst()), staged.then(commit_worst())]
}

/// The settling tail after a stop without a grace period: a TXT section just started, and a
/// record-level write's edits that run on in a section (an edit in flight, or the delete and
/// the create of a single-record replacement, one settling section) followed by the worst of
/// the commit and the rollback.
fn record_level_tail() -> [Chain; 2] {
    let edits = EDIT.times(2);
    [edits.then(discard_worst()), edits.then(commit_worst())]
}

/// The settings the table is computed for: the context's defaults and the client's default
/// pacing.
fn defaults(stated_waits: bool) -> Settings {
    Settings {
        request_timeout: crate::ContextOptions::default().request_timeout,
        pacing: Duration::from_millis(super::config::DEFAULT_MIN_REQUEST_INTERVAL_MS),
        stated_waits,
    }
}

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
            .fold(0.0, f64::max);
        cells.push(seconds(worst));
    }
    let _ = writeln!(out, "| {} |", cells.join(" | "));
}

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
        "Tail after a stop, record level",
        &record_level_tail(),
    );
    out
}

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
        let figure = |strict, stated| chain.time(Costs::new(defaults(stated), strict));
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
        let bound = chain.time(Costs::new(settings, false));
        assert!(
            elapsed <= bound + 5.0,
            "{elapsed} s against a bound of {bound} s"
        );
    }
}
