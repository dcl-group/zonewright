//! The RFC 2136 client against server implementations: BIND 9 `named`, Knot DNS `knotd` and the
//! PowerDNS Authoritative Server `pdns_server` with its SQLite backend (design section 13.4,
//! item 23).
//!
//! Each test starts its server by hand, as the user running the tests, on a free port of
//! 127.0.0.1 with a configuration, keys and a zone written for the run into a directory under
//! `/var/tmp/zw-rfc2136-servers`, and stops it and removes the directory at the end. Nothing
//! listens on another address and no system service is used. The zone is the synthetic `zw.test`;
//! the TSIG keys are generated per run. The tests are ignored by default; a test whose server
//! binary is absent prints why and passes without checking anything. Run them with
//!
//! ```text
//! cargo test --features rfc2136 --test rfc2136_servers -- --ignored --test-threads 1
//! ```
//!
//! Observed on 2026-12-08 (Debian 13 packages) with BIND 9.20.30-1~deb13u1, Knot DNS 3.4.6 and
//! PowerDNS Authoritative Server 4.9.20 (`pdns-backend-sqlite3` 4.9.20); the observations are
//! recorded next to the assertions that hold them. The test of the clock difference runs the
//! server under `faketime` (libfaketime 0.9.10), two hours ahead.
#![cfg(feature = "rfc2136")]
// Test code: a failed assumption is a failed test.
// The observations are printed for the run's log.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::print_stderr,
    clippy::print_stdout
)]

mod common;

use std::fmt::Write as _;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use secrecy::SecretString;
use zonewright::providers::rfc2136::{Rfc2136, Rfc2136Config, Rfc2136Credentials};
use zonewright::{
    AddOutcome, DeleteOutcome, DomainName, Error, ErrorKind, Expect, Provider, RecordData,
    RecordType, RemoveOutcome, RrSet, RrsetTtl, SetOutcome, Txt, TxtBoundaries,
};

use common::{context, dn};

const NAMED: &str = "/usr/sbin/named";
const KNOTD: &str = "/usr/sbin/knotd";
const PDNS: &str = "/usr/sbin/pdns_server";
const PDNSUTIL: &str = "/usr/bin/pdnsutil";
const FAKETIME: &str = "/usr/bin/faketime";
const DIG: &str = "/usr/bin/dig";
const SQLITE3: &str = "/usr/bin/sqlite3";
const PDNS_SCHEMA: &str = "/usr/share/doc/pdns-backend-sqlite3/schema.sqlite3.sql";

/// Where each run keeps its configuration, zone and logs.
const BASE: &str = "/var/tmp/zw-rfc2136-servers";

/// The zone every server serves.
const ZONE: &str = "zw.test";

/// The longest a server may take to answer after it was started.
const STARTUP: Duration = Duration::from_secs(20);
/// The longest a client operation may take.
const SLOW: Duration = Duration::from_secs(20);
/// The longest a helper process (`pdnsutil`, `sqlite3`, `dig`) may run.
const CHILD_DEADLINE: Duration = Duration::from_secs(30);

/// Records of the zone file written by the bulk generator: enough octets that every server
/// sends the transfer in several messages (each message carries at most 65535 octets).
const BULK: usize = 1500;

// ---- Keys --------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Key {
    name: &'static str,
    algorithm: &'static str,
    secret: Vec<u8>,
}

impl Key {
    fn new(name: &'static str, algorithm: &'static str, len: usize) -> Key {
        Key {
            name,
            algorithm,
            secret: secret(len),
        }
    }

    fn b64(&self) -> String {
        base64::engine::general_purpose::STANDARD.encode(&self.secret)
    }
}

fn nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_nanos() % u128::from(u64::MAX)).unwrap())
        .unwrap()
}

/// Synthetic key material: splitmix64 over the clock and a counter, different on every run.
fn secret(len: usize) -> Vec<u8> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut state = nanos() ^ (u64::from(std::process::id()) << 32);
    state ^= COUNTER
        .fetch_add(1, Ordering::Relaxed)
        .wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        out.extend_from_slice(&z.to_be_bytes());
    }
    out.truncate(len);
    out
}

/// The keys of a run: one per algorithm the client implements, all allowed to update and
/// transfer the zone; `kro`, known to the server and allowed to do neither; `kq`, allowed to
/// transfer the zone and not to update it (every key may query).
struct Keys {
    k256: Key,
    k384: Key,
    k512: Key,
    kro: Key,
    kq: Key,
}

impl Keys {
    fn new() -> Keys {
        Keys {
            k256: Key::new("k256", "hmac-sha256", 32),
            k384: Key::new("k384", "hmac-sha384", 48),
            k512: Key::new("k512", "hmac-sha512", 64),
            kro: Key::new("kro", "hmac-sha256", 32),
            kq: Key::new("kq", "hmac-sha256", 32),
        }
    }

    fn writers(&self) -> [&Key; 3] {
        [&self.k256, &self.k384, &self.k512]
    }
}

// ---- Processes ---------------------------------------------------------------------------------

/// Runs `program` with `args` to its end, killed after [`CHILD_DEADLINE`]; panics with its
/// output when it fails.
fn run(program: &str, args: &[&str], stdin: Option<&Path>) -> String {
    let mut command = Command::new(program);
    command
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(file) = stdin {
        command.stdin(std::fs::File::open(file).unwrap());
    } else {
        command.stdin(Stdio::null());
    }
    let mut child = command
        .spawn()
        .unwrap_or_else(|e| panic!("cannot start {program}: {e}"));
    let mut out = child.stdout.take().unwrap();
    let mut err = child.stderr.take().unwrap();
    let out = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = out.read_to_string(&mut s);
        s
    });
    let err = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = err.read_to_string(&mut s);
        s
    });
    let deadline = Instant::now() + CHILD_DEADLINE;
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Some(status);
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let (out, err) = (out.join().unwrap(), err.join().unwrap());
    assert!(
        status.is_some_and(|s| s.success()),
        "{program} {args:?} failed ({status:?})\nstdout: {out}\nstderr: {err}"
    );
    out
}

/// A port of 127.0.0.1 that was free for TCP and UDP a moment ago.
fn free_port() -> u16 {
    loop {
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = tcp.local_addr().unwrap().port();
        if std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

// ---- The servers -------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Bind,
    Knot,
    Pdns,
}

impl Kind {
    fn binary(self) -> &'static str {
        match self {
            Kind::Bind => NAMED,
            Kind::Knot => KNOTD,
            Kind::Pdns => PDNS,
        }
    }

    /// The binaries the server needs; the first one absent, if any.
    fn missing(self) -> Option<&'static str> {
        let mut needed = vec![self.binary()];
        if self == Kind::Pdns {
            needed.extend([PDNSUTIL, SQLITE3, PDNS_SCHEMA]);
        }
        needed.into_iter().find(|path| !Path::new(path).exists())
    }
}

/// A running server; stopped, and its directory removed, when dropped.
struct Server {
    kind: Kind,
    dir: PathBuf,
    port: u16,
    child: Child,
    keys: Keys,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if std::thread::panicking() {
            eprintln!(
                "{:?}: the server's log is kept in {}",
                self.kind,
                self.dir.display()
            );
        } else {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

/// The zone file: SOA and NS, two wildcards, a wildcard CNAME and [`BULK`] TXT records.
fn zone_file() -> String {
    let mut zone = String::from(
        "$ORIGIN zw.test.\n\
         $TTL 300\n\
         @ IN SOA ns1.zw.test. admin.zw.test. 1 3600 600 86400 300\n\
         @ IN NS ns1.zw.test.\n\
         ns1 IN A 127.0.0.1\n\
         *.wild IN TXT \"synth\"\n\
         *.wild IN A 192.0.2.99\n\
         *.cn IN CNAME target.zw.test.\n",
    );
    for i in 0..BULK {
        writeln!(
            zone,
            "bulk-{i:04} IN TXT \"{}\"",
            "x".repeat(100) // 100 octets of data per record
        )
        .unwrap();
    }
    zone
}

impl Server {
    /// Starts `kind` with a fresh directory and keys; `None`, after saying why, when a binary is
    /// absent.
    async fn start(kind: Kind) -> Option<Server> {
        if let Some(missing) = kind.missing() {
            eprintln!(
                "SKIPPED: {kind:?} needs {missing}, which is not installed; nothing was checked"
            );
            return None;
        }
        let dir = PathBuf::from(BASE).join(format!("{kind:?}-{}-{}", std::process::id(), nanos()));
        std::fs::create_dir_all(&dir).unwrap();
        let port = free_port();
        let keys = Keys::new();
        let program = kind.binary();
        let args: Vec<String> = match kind {
            Kind::Bind => bind_setup(&dir, port, &keys),
            Kind::Knot => knot_setup(&dir, port, &keys),
            Kind::Pdns => pdns_setup(&dir, port, &keys),
        };
        let log = std::fs::File::create(dir.join("server.log")).unwrap();
        let mut command = Command::new(program);
        command
            .args(&args)
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log);
        let child = command
            .spawn()
            .unwrap_or_else(|e| panic!("cannot start {program}: {e}"));
        let server = Server {
            kind,
            dir,
            port,
            child,
            keys,
        };
        server.wait_ready().await;
        Some(server)
    }

    /// Waits until the server answers a signed query, whatever the answer.
    async fn wait_ready(&self) {
        let started = Instant::now();
        let client = self.client(&self.keys.k256);
        loop {
            let result = tokio::time::timeout(
                Duration::from_secs(2),
                client.get_rrset(&zone(), &zone(), RecordType::SOA),
            )
            .await;
            if let Ok(result) = result
                && !matches!(&result, Err(e) if e.kind() == ErrorKind::Transient)
            {
                return;
            }
            assert!(
                started.elapsed() < STARTUP,
                "{:?} did not answer within {STARTUP:?}; log:\n{}",
                self.kind,
                self.log()
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("server.log")).unwrap_or_default()
    }

    fn client(&self, key: &Key) -> Rfc2136 {
        self.client_with(key.name, key.algorithm, &key.secret)
    }

    fn client_with(&self, name: &str, algorithm: &str, secret: &[u8]) -> Rfc2136 {
        let mut config = Rfc2136Config::new(format!("127.0.0.1:{}", self.port), name.to_owned());
        config.algorithm = algorithm.to_owned();
        let credentials = Rfc2136Credentials::new(SecretString::from(
            base64::engine::general_purpose::STANDARD.encode(secret),
        ));
        Rfc2136::new(config, credentials, &context()).unwrap()
    }

    /// `dig` over UDP (`tcp` false) or TCP, unsigned, `+norec`; its output.
    fn dig(&self, name: &str, rtype: &str, tcp: bool, extra: &[&str]) -> String {
        let port = self.port.to_string();
        let mut args = vec![
            "@127.0.0.1",
            "-p",
            &port,
            "+norec",
            "+time=2",
            "+tries=1",
            "+ignore",
        ];
        if tcp {
            args.push("+tcp");
        }
        args.extend_from_slice(extra);
        args.extend([name, rtype]);
        run(DIG, &args, None)
    }
}

fn bind_setup(dir: &Path, port: u16, keys: &Keys) -> Vec<String> {
    std::fs::write(dir.join("zw.test.db"), zone_file()).unwrap();
    let d = dir.display();
    let mut conf = format!(
        "options {{\n  directory \"{d}\";\n  listen-on port {port} {{ 127.0.0.1; }};\n  \
         listen-on-v6 {{ none; }};\n  pid-file \"{d}/named.pid\";\n  \
         session-keyfile \"{d}/session.key\";\n  recursion no;\n  notify no;\n  \
         dnssec-validation no;\n}};\ncontrols {{ }};\n"
    );
    for key in keys.writers().into_iter().chain([&keys.kro, &keys.kq]) {
        writeln!(
            conf,
            "key \"{}\" {{ algorithm {}; secret \"{}\"; }};",
            key.name,
            key.algorithm,
            key.b64()
        )
        .unwrap();
    }
    writeln!(
        conf,
        "zone \"{ZONE}\" {{\n  type primary;\n  file \"zw.test.db\";\n  update-policy {{ \
         grant k256 zonesub ANY; grant k384 zonesub ANY; grant k512 zonesub ANY; }};\n  \
         allow-transfer {{ key k256; key k384; key k512; key kq; }};\n}};"
    )
    .unwrap();
    std::fs::write(dir.join("named.conf"), conf).unwrap();
    vec![
        "-g".into(),
        "-4".into(),
        "-n".into(),
        "2".into(),
        "-c".into(),
        format!("{d}/named.conf"),
    ]
}

fn knot_setup(dir: &Path, port: u16, keys: &Keys) -> Vec<String> {
    std::fs::write(dir.join("zw.test.zone"), zone_file()).unwrap();
    std::fs::create_dir_all(dir.join("db")).unwrap();
    let d = dir.display();
    let mut conf = format!(
        "server:\n    rundir: \"{d}\"\n    pidfile: \"{d}/knot.pid\"\n    \
         listen: 127.0.0.1@{port}\ndatabase:\n    storage: \"{d}/db\"\nlog:\n  - target: stderr\n    \
         any: info\nkey:\n"
    );
    for key in keys.writers().into_iter().chain([&keys.kro, &keys.kq]) {
        write!(
            conf,
            "  - id: {}\n    algorithm: {}\n    secret: {}\n",
            key.name,
            key.algorithm,
            key.b64()
        )
        .unwrap();
    }
    write!(
        conf,
        "acl:\n  - id: writers\n    key: [k256, k384, k512]\n    action: [update, transfer]\n\
         \x20 - id: readers\n    key: [kq]\n    action: [transfer]\n\
         zone:\n  - domain: {ZONE}\n    storage: \"{d}\"\n    file: \"zw.test.zone\"\n    \
         acl: [writers, readers]\n    zonefile-sync: -1\n    zonefile-load: whole\n    \
         journal-content: none\n"
    )
    .unwrap();
    std::fs::write(dir.join("knot.conf"), conf).unwrap();
    vec!["-c".into(), format!("{d}/knot.conf")]
}

fn pdns_setup(dir: &Path, port: u16, keys: &Keys) -> Vec<String> {
    let d = dir.display();
    let database = dir.join("pdns.sqlite3");
    run(
        SQLITE3,
        &[database.to_str().unwrap()],
        Some(Path::new(PDNS_SCHEMA)),
    );
    let conf = format!(
        "launch=gsqlite3\ngsqlite3-database={d}/pdns.sqlite3\nlocal-address=127.0.0.1:{port}\n\
         dnsupdate=yes\nallow-dnsupdate-from=127.0.0.0/8\nsocket-dir={d}\nguardian=no\n\
         daemon=no\ndisable-syslog=yes\nloglevel=5\nwebserver=no\napi=no\nprimary=no\n\
         secondary=no\n"
    );
    std::fs::write(dir.join("pdns.conf"), conf).unwrap();
    std::fs::write(dir.join("zw.test.zone"), zone_file()).unwrap();
    let config_dir = format!("--config-dir={d}");
    let util = |args: &[&str]| {
        let mut all = vec![config_dir.as_str()];
        all.extend_from_slice(args);
        run(PDNSUTIL, &all, None);
    };
    util(&[
        "load-zone",
        ZONE,
        dir.join("zw.test.zone").to_str().unwrap(),
    ]);
    for key in keys.writers().into_iter().chain([&keys.kro, &keys.kq]) {
        util(&["import-tsig-key", key.name, key.algorithm, &key.b64()]);
    }
    for key in keys.writers() {
        util(&["add-meta", ZONE, "TSIG-ALLOW-DNSUPDATE", key.name]);
    }
    for key in keys.writers().into_iter().chain([&keys.kq]) {
        util(&["add-meta", ZONE, "TSIG-ALLOW-AXFR", key.name]);
    }
    vec![config_dir]
}

// ---- Helpers -----------------------------------------------------------------------------------

fn zone() -> DomainName {
    dn(ZONE)
}

async fn bounded<T>(f: impl Future<Output = T>) -> T {
    tokio::time::timeout(SLOW, f)
        .await
        .expect("the operation is bounded")
}

fn rrset(name: &str, rtype: RecordType, ttl: u32, texts: &[&str]) -> RrSet {
    RrSet::new(
        dn(name),
        rtype,
        Some(RrsetTtl::from_secs(ttl).unwrap()),
        texts.iter().map(|t| RecordData::parse(rtype, t).unwrap()),
    )
    .unwrap()
}

fn txt(value: &[u8]) -> Txt {
    Txt::new(value.to_vec()).unwrap()
}

/// The TXT values the server holds at `name`, read by the client.
async fn values(client: &Rfc2136, name: &str) -> Vec<Vec<u8>> {
    let set = bounded(client.get_rrset(&zone(), &dn(name), RecordType::TXT))
        .await
        .unwrap();
    let mut out: Vec<Vec<u8>> = set
        .map(|set| {
            set.records()
                .iter()
                .map(|r| {
                    let wire = r.to_wire(RecordType::TXT).unwrap();
                    txt_data(&wire)
                })
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    out
}

/// The data of TXT RDATA: its character-strings concatenated.
fn txt_data(rdata: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = rdata;
    while let Some((&len, tail)) = rest.split_first() {
        let (chunk, tail) = tail.split_at(usize::from(len));
        out.extend_from_slice(chunk);
        rest = tail;
    }
    out
}

/// What a listing holds at `name` of `rtype`, if anything.
fn listed<'a>(listing: &'a [RrSet], name: &str, rtype: RecordType) -> Option<&'a RrSet> {
    listing
        .iter()
        .find(|s| s.name() == &dn(name) && s.rtype() == rtype)
}

fn kind_of<T: std::fmt::Debug>(result: &Result<T, Error>) -> Result<&T, ErrorKind> {
    result.as_ref().map_err(Error::kind)
}

// ---- The tests ---------------------------------------------------------------------------------

macro_rules! per_server {
    ($scenario:ident: $($name:ident => $kind:expr),+ $(,)?) => {
        $(
            #[tokio::test(flavor = "multi_thread")]
            #[ignore = "starts a DNS server implementation on 127.0.0.1; run with --ignored"]
            async fn $name() {
                $scenario($kind).await;
            }
        )+
    };
}

per_server!(connection_check:
    bind_connection_check => Kind::Bind,
    knot_connection_check => Kind::Knot,
    pdns_connection_check => Kind::Pdns,
);

/// `check` with the zone, without zones and with a zone the server does not serve.
///
/// Observed on 2026-12-08: BIND 9.20.30 and PowerDNS 4.9.20 answer the update of a zone they do
/// not serve NOTAUTH, signed: the zone is not found. Knot DNS 3.4.6 answers it NOTAUTH without a
/// TSIG record: the zone is not found next to one that got a signed answer, and alone, with
/// nothing to prove the key, `check` is `Error::Auth`.
async fn connection_check(kind: Kind) {
    let Some(server) = Server::start(kind).await else {
        return;
    };
    for key in server.keys.writers() {
        let client = server.client(key);
        let report = bounded(client.check([&zone()])).await.unwrap();
        assert!(report.credentials_verified);
        assert!(report.zones[0].found, "{kind:?} {}: {report:?}", key.name);
        // Without zones: the query for the root SOA. Knot DNS 3.4.6 answers it REFUSED without
        // a TSIG record, which proves nothing about the key; BIND 9.20.30 and PowerDNS 4.9.20
        // sign their answer (observed on 2026-12-08).
        let report = bounded(client.check(std::iter::empty())).await.unwrap();
        assert_eq!(report.credentials_verified, kind != Kind::Knot, "{kind:?}");
        let other = dn("other.test");
        let report = bounded(client.check([&other, &zone()])).await;
        eprintln!("{kind:?} check of a zone not served: {report:?}");
        let report = report.unwrap();
        assert!(!report.zones[0].found, "{kind:?}: {report:?}");
        assert!(report.zones[1].found, "{kind:?}: {report:?}");
        let alone = bounded(client.check([&other])).await;
        match kind {
            Kind::Bind | Kind::Pdns => assert!(!alone.unwrap().zones[0].found, "{kind:?}"),
            Kind::Knot => assert_eq!(alone.unwrap_err().kind(), ErrorKind::Auth),
        }
    }
}

per_server!(listing:
    bind_listing => Kind::Bind,
    knot_listing => Kind::Knot,
    pdns_listing => Kind::Pdns,
);

/// The zone transfer with each key: the zone file comes back whole, over several messages.
async fn listing(kind: Kind) {
    let Some(server) = Server::start(kind).await else {
        return;
    };
    for key in server.keys.writers() {
        let client = server.client(key);
        let listing = bounded(client.list_rrsets(&zone())).await.unwrap();
        assert!(
            listing.skipped.is_empty(),
            "{kind:?}: {:?}",
            listing.skipped
        );
        let rrsets = &listing.rrsets;
        let soa = listed(rrsets, ZONE, RecordType::SOA).unwrap();
        assert_eq!(soa.records().len(), 1);
        assert!(listed(rrsets, ZONE, RecordType::NS).is_some());
        assert!(listed(rrsets, "*.wild.zw.test", RecordType::TXT).is_some());
        assert!(listed(rrsets, "*.wild.zw.test", RecordType::A).is_some());
        assert!(listed(rrsets, "*.cn.zw.test", RecordType::CNAME).is_some());
        let bulk = rrsets
            .iter()
            .filter(|s| s.name().as_str().starts_with("bulk-"))
            .count();
        assert_eq!(bulk, BULK, "{kind:?} {}", key.name);
        // SOA, NS, ns1 A, two wildcards at one name, the wildcard CNAME, the bulk.
        assert_eq!(rrsets.len(), BULK + 6, "{kind:?} {}", key.name);
    }
    // A key that may not transfer the zone. BIND 9.20.30 answers REFUSED, signed; Knot DNS
    // 3.4.6 and PowerDNS 4.9.20 answer NOTAUTH without a TSIG record (observed on 2026-12-08).
    let refused = bounded(server.client(&server.keys.kro).list_rrsets(&zone())).await;
    eprintln!("{kind:?} transfer with a key without the right: {refused:?}");
    let expected = match kind {
        Kind::Bind => ErrorKind::Forbidden,
        Kind::Knot | Kind::Pdns => ErrorKind::Auth,
    };
    assert_eq!(refused.unwrap_err().kind(), expected, "{kind:?}");
}

per_server!(record_level:
    bind_record_level => Kind::Bind,
    knot_record_level => Kind::Knot,
    pdns_record_level => Kind::Pdns,
);

/// The rrsets of the record-level operations: one per type the record model has a canonical
/// form for, with two members where the type allows it.
fn record_cases() -> Vec<RrSet> {
    vec![
        rrset(
            "a.rl.zw.test",
            RecordType::A,
            300,
            &["192.0.2.1", "192.0.2.2"],
        ),
        rrset(
            "aaaa.rl.zw.test",
            RecordType::AAAA,
            300,
            &["2001:db8::1", "2001:db8::2"],
        ),
        rrset(
            "cname.rl.zw.test",
            RecordType::CNAME,
            300,
            &["target.example.org."],
        ),
        rrset(
            "mx.rl.zw.test",
            RecordType::MX,
            300,
            &["10 ns1.zw.test.", "20 mx2.example.org."],
        ),
        rrset(
            "_sip._tcp.rl.zw.test",
            RecordType::SRV,
            300,
            &["10 60 5060 sip.zw.test."],
        ),
        rrset(
            "ptr.rl.zw.test",
            RecordType::PTR,
            300,
            &["host.example.org."],
        ),
        rrset(
            "ns.rl.zw.test",
            RecordType::NS,
            300,
            &["ns1.example.org.", "ns2.example.org."],
        ),
        rrset(
            "dname.rl.zw.test",
            RecordType::DNAME,
            300,
            &["example.org."],
        ),
        rrset(
            "caa.rl.zw.test",
            RecordType::CAA,
            300,
            &[
                "0 issue \"ca.example.org\"",
                "128 iodef \"mailto:sec@example.org\"",
            ],
        ),
        rrset(
            "_443._tcp.tlsa.rl.zw.test",
            RecordType::TLSA,
            300,
            &["3 1 1 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"],
        ),
        rrset(
            "sshfp.rl.zw.test",
            RecordType::SSHFP,
            300,
            &["4 2 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"],
        ),
        rrset(
            "https.rl.zw.test",
            RecordType::HTTPS,
            300,
            &[
                "1 . alpn=h2,h3 port=8443",
                "2 svc.example.org. ipv4hint=192.0.2.7",
            ],
        ),
        rrset(
            "svcb.rl.zw.test",
            RecordType::SVCB,
            300,
            &["0 svc.example.org."],
        ),
        rrset(
            "txt.rl.zw.test",
            RecordType::TXT,
            300,
            &["\"one\"", "\"two\""],
        ),
    ]
}

/// Create, read back, replace conditionally, refuse a stale expectation, delete, for every case.
async fn record_level(kind: Kind) {
    let Some(server) = Server::start(kind).await else {
        return;
    };
    let client = server.client(&server.keys.k256);
    let mut failures = Vec::new();
    for set in record_cases() {
        let (name, rtype) = (set.name().clone(), set.rtype());
        let label = format!("{kind:?} {name} {rtype}");
        let created = bounded(client.set_rrset(&zone(), &set, Expect::Absent)).await;
        if !matches!(created, Ok(SetOutcome::Created)) {
            failures.push(format!("{label}: create: {created:?}"));
            continue;
        }
        let read = bounded(client.get_rrset(&zone(), &name, rtype))
            .await
            .unwrap();
        match &read {
            Some(read) if read.same_records(&set) && read.ttl() == set.ttl() => {}
            other => failures.push(format!("{label}: read back: {other:?}")),
        }
        let again = bounded(client.set_rrset(&zone(), &set, Expect::Any)).await;
        if !matches!(again, Ok(SetOutcome::Unchanged)) {
            failures.push(format!("{label}: the same set again: {again:?}"));
        }
        // A replacement with one member less (or a new TTL for a single member), expecting the
        // set as written.
        let smaller = if set.records().len() > 1 {
            RrSet::new(
                name.clone(),
                rtype,
                set.ttl(),
                set.records()[..1].iter().cloned(),
            )
            .unwrap()
        } else {
            set.clone()
                .with_ttl(Some(RrsetTtl::from_secs(600).unwrap()))
        };
        let replaced = bounded(client.set_rrset(&zone(), &smaller, Expect::Matches(&set))).await;
        if !matches!(replaced, Ok(SetOutcome::Replaced)) {
            failures.push(format!("{label}: replace: {replaced:?}"));
        }
        let stale = bounded(client.set_rrset(&zone(), &set, Expect::Matches(&set))).await;
        if kind_of(&stale) != Err(ErrorKind::PreconditionFailed) {
            failures.push(format!("{label}: a stale expectation: {stale:?}"));
        }
        let deleted =
            bounded(client.delete_rrset(&zone(), &name, rtype, Expect::Matches(&smaller))).await;
        if !matches!(deleted, Ok(DeleteOutcome::Deleted)) {
            failures.push(format!("{label}: delete: {deleted:?}"));
        }
        let gone = bounded(client.get_rrset(&zone(), &name, rtype)).await;
        if !matches!(gone, Ok(None)) {
            failures.push(format!("{label}: after the delete: {gone:?}"));
        }
    }
    // A TXT value next to a CNAME is refused, and the CNAME stays.
    let alias = rrset(
        "alias.rl.zw.test",
        RecordType::CNAME,
        300,
        &["target.example.org."],
    );
    bounded(client.set_rrset(&zone(), &alias, Expect::Absent))
        .await
        .unwrap();
    let beside = bounded(client.add_txt_value(&zone(), alias.name(), &txt(b"v"), None)).await;
    if kind_of(&beside) != Err(ErrorKind::Rejected) {
        failures.push(format!("{kind:?}: a TXT value beside a CNAME: {beside:?}"));
    }
    let other = rrset("alias.rl.zw.test", RecordType::A, 300, &["192.0.2.5"]);
    let beside = bounded(client.set_rrset(&zone(), &other, Expect::Any)).await;
    if kind_of(&beside) != Err(ErrorKind::Rejected) {
        failures.push(format!("{kind:?}: an A rrset beside a CNAME: {beside:?}"));
    }
    // A CNAME at a name that holds other data is refused.
    let host = rrset("host.rl.zw.test", RecordType::A, 300, &["192.0.2.6"]);
    bounded(client.set_rrset(&zone(), &host, Expect::Absent))
        .await
        .unwrap();
    let cname = rrset(
        "host.rl.zw.test",
        RecordType::CNAME,
        300,
        &["target.example.org."],
    );
    let beside = bounded(client.set_rrset(&zone(), &cname, Expect::Any)).await;
    if kind_of(&beside) != Err(ErrorKind::Rejected) {
        failures.push(format!("{kind:?}: a CNAME beside an A rrset: {beside:?}"));
    }
    // An MX whose target inside the zone has no address record. BIND 9.20.30 refuses the
    // update (REFUSED; its log: "has no address records (A or AAAA)"), Knot DNS 3.4.6 and
    // PowerDNS 4.9.20 store it (observed on 2026-12-08). An SRV with such a target is stored by
    // all three (the SRV case above).
    let mx = rrset(
        "mx2.rl.zw.test",
        RecordType::MX,
        300,
        &["10 nohost.rl.zw.test."],
    );
    let written = bounded(client.set_rrset(&zone(), &mx, Expect::Absent)).await;
    match kind {
        Kind::Bind => {
            let e = written.unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Forbidden, "{e:?}");
            assert!(e.to_string().contains("checks of the zone"), "{e}");
        }
        Kind::Knot | Kind::Pdns => assert_eq!(written.unwrap(), SetOutcome::Created),
    }
    // SOA is read, not written.
    let soa = bounded(client.get_rrset(&zone(), &zone(), RecordType::SOA))
        .await
        .unwrap();
    assert!(soa.is_some(), "{kind:?}");
    assert!(failures.is_empty(), "{kind:?}:\n{}", failures.join("\n"));
}

per_server!(reader_key:
    bind_reader_key => Kind::Bind,
    knot_reader_key => Kind::Knot,
    pdns_reader_key => Kind::Pdns,
);

/// A key that may query and transfer the zone but not update it reads and lists it. A read that
/// finds records asks whether the name holds them (the prerequisite-only UPDATE); observed on
/// 2026-12-08: BIND 9.20.30 answers it as for any key (NOERROR, or NXDOMAIN below a wildcard),
/// PowerDNS 4.9.20 REFUSED, signed, and Knot DNS 3.4.6 NOTAUTH without a TSIG record. The last
/// two leave the read as it was, so below a wildcard such a key reads the wildcard's records.
async fn reader_key(kind: Kind) {
    let Some(server) = Server::start(kind).await else {
        return;
    };
    let writer = server.client(&server.keys.k256);
    let set = rrset(
        "r.zw.test",
        RecordType::A,
        300,
        &["192.0.2.21", "192.0.2.22"],
    );
    bounded(writer.set_rrset(&zone(), &set, Expect::Absent))
        .await
        .unwrap();
    let reader = server.client(&server.keys.kq);
    let read = bounded(reader.get_rrset(&zone(), set.name(), RecordType::A)).await;
    assert!(
        matches!(&read, Ok(Some(found)) if found.same_records(&set)),
        "{kind:?}: {read:?}"
    );
    let bulk = bounded(reader.get_rrset(&zone(), &dn("bulk-0001.zw.test"), RecordType::TXT)).await;
    assert!(matches!(bulk, Ok(Some(_))), "{kind:?}: {bulk:?}");
    let listing = bounded(reader.list_rrsets(&zone())).await.unwrap();
    assert!(
        listed(&listing.rrsets, "r.zw.test", RecordType::A).is_some(),
        "{kind:?}"
    );
    let below = bounded(reader.get_rrset(&zone(), &dn("x.wild.zw.test"), RecordType::A)).await;
    eprintln!("{kind:?} reader key below a wildcard: {below:?}");
    match kind {
        Kind::Bind => assert!(matches!(below, Ok(None)), "{kind:?}: {below:?}"),
        Kind::Knot | Kind::Pdns => assert!(matches!(below, Ok(Some(_))), "{kind:?}: {below:?}"),
    }
    let add = bounded(reader.add_txt_value(&zone(), &dn("r.zw.test"), &txt(b"v"), None)).await;
    assert!(add.is_err(), "{kind:?}: {add:?}");
}

per_server!(txt_values:
    bind_txt_values => Kind::Bind,
    knot_txt_values => Kind::Knot,
    pdns_txt_values => Kind::Pdns,
);

/// The TXT value operations with each key, and the forms of a value.
async fn txt_values(kind: Kind) {
    let Some(server) = Server::start(kind).await else {
        return;
    };
    for key in server.keys.writers() {
        let client = server.client(key);
        let name = format!("_acme-challenge.{}.zw.test", key.name);
        let n = dn(&name);
        let (a, b) = (txt(b"value-a"), txt(b"value-b"));
        let label = format!("{kind:?} {}", key.name);
        assert_eq!(
            bounded(client.add_txt_value(&zone(), &n, &a, None))
                .await
                .unwrap(),
            AddOutcome::Created,
            "{label}"
        );
        assert_eq!(
            bounded(client.add_txt_value(&zone(), &n, &b, None))
                .await
                .unwrap(),
            AddOutcome::Appended,
            "{label}"
        );
        assert_eq!(
            bounded(client.add_txt_value(&zone(), &n, &a, None))
                .await
                .unwrap(),
            AddOutcome::AlreadyPresent,
            "{label}"
        );
        assert_eq!(
            values(&client, &name).await,
            [b"value-a".to_vec(), b"value-b".to_vec()]
        );
        assert_eq!(
            bounded(client.remove_txt_value(&zone(), &n, &a))
                .await
                .unwrap(),
            RemoveOutcome::Removed,
            "{label}"
        );
        assert_eq!(
            bounded(client.remove_txt_value(&zone(), &n, &a))
                .await
                .unwrap(),
            RemoveOutcome::NotPresent,
            "{label}"
        );
        assert_eq!(
            bounded(client.remove_txt_value(&zone(), &n, &b))
                .await
                .unwrap(),
            RemoveOutcome::RrsetDeleted,
            "{label}"
        );
        assert!(values(&client, &name).await.is_empty(), "{label}");
    }

    // The forms of a value, each added, read back byte for byte, listed, and removed.
    let client = server.client(&server.keys.k256);
    let long: Vec<u8> = (0..1000u32)
        .map(|i| b'a' + u8::try_from(i % 26).unwrap())
        .collect();
    let forms: Vec<(&str, Vec<u8>)> = vec![
        ("plain", b"plain".to_vec()),
        ("space", b"two words".to_vec()),
        ("quote", b"say \"hi\"".to_vec()),
        ("backslash", b"back\\slash".to_vec()),
        ("semicolon", b"a;b".to_vec()),
        ("utf8", "\u{0436}\u{0443}\u{043a}".as_bytes().to_vec()),
        ("binary", vec![0, 1, 2, 0x7f, 0xff]),
        ("long", long),
        ("exactly255", vec![b'z'; 255]),
        ("empty", Vec::new()),
    ];
    let mut failures = Vec::new();
    for (label, data) in &forms {
        let name = format!("{label}.forms.zw.test");
        let n = dn(&name);
        let added = bounded(client.add_txt_value(&zone(), &n, &txt(data), None)).await;
        if !matches!(added, Ok(AddOutcome::Created)) {
            failures.push(format!("{label}: add: {added:?}"));
            continue;
        }
        let held = values(&client, &name).await;
        if held != [data.clone()] {
            failures.push(format!("{label}: read back {held:?}"));
        }
        let again = bounded(client.add_txt_value(&zone(), &n, &txt(data), None)).await;
        if !matches!(again, Ok(AddOutcome::AlreadyPresent)) {
            failures.push(format!("{label}: add again: {again:?}"));
        }
    }
    let listing = bounded(client.list_rrsets(&zone())).await.unwrap();
    for (label, data) in &forms {
        let name = format!("{label}.forms.zw.test");
        let set = listed(&listing.rrsets, &name, RecordType::TXT);
        let held: Vec<Vec<u8>> = set
            .map(|s| {
                s.records()
                    .iter()
                    .map(|r| txt_data(&r.to_wire(RecordType::TXT).unwrap()))
                    .collect()
            })
            .unwrap_or_default();
        if held != [data.clone()] {
            failures.push(format!("{label}: listed {held:?}"));
        }
        let removed = bounded(client.remove_txt_value(&zone(), &dn(&name), &txt(data))).await;
        if !matches!(removed, Ok(RemoveOutcome::RrsetDeleted)) {
            failures.push(format!("{label}: remove: {removed:?}"));
        }
    }
    assert!(failures.is_empty(), "{kind:?}:\n{}", failures.join("\n"));
}

per_server!(tsig_refusals:
    bind_tsig_refusals => Kind::Bind,
    knot_tsig_refusals => Kind::Knot,
    pdns_tsig_refusals => Kind::Pdns,
);

/// What each kind of key trouble gives, for a query, an update and `check`.
///
/// Observed on 2026-12-08:
///
/// - BIND 9.20.30 answers an unknown key name and a key of another algorithm BADKEY, a wrong
///   secret BADSIG, each NOTAUTH with a TSIG record of an empty MAC (RFC 8945 sections 5.2.1
///   and 5.2.2). A key the update policy grants nothing may query, and `check` finds the zone:
///   the prerequisite-only update of `check` has no record for the policy to refuse. Its
///   update is REFUSED, signed.
/// - Knot DNS 3.4.6 answers a wrong secret BADSIG as BIND does; an unknown key name, a key of
///   another algorithm and a key its ACL does not list for the zone get NOTAUTH without a TSIG
///   record, for queries and updates alike.
/// - PowerDNS 4.9.20 answers every TSIG failure NOTAUTH without a TSIG record. A key the zone's
///   `TSIG-ALLOW-DNSUPDATE` does not list may query; its update, and the update of `check`, are
///   REFUSED, signed.
///
/// Every error is `Error::Auth`, the refused update `Error::Forbidden`; nothing is written.
async fn tsig_refusals(kind: Kind) {
    let Some(server) = Server::start(kind).await else {
        return;
    };
    let k = &server.keys.k256;
    let cases = [
        (
            "unknown key name",
            server.client_with("knone", k.algorithm, &k.secret),
        ),
        (
            "wrong secret",
            server.client_with(k.name, k.algorithm, &secret(32)),
        ),
        (
            "wrong algorithm",
            server.client_with(k.name, "hmac-sha512", &k.secret),
        ),
    ];
    let name = dn("_acme-challenge.refused.zw.test");
    for (label, client) in &cases {
        let read = bounded(client.get_rrset(&zone(), &name, RecordType::TXT)).await;
        let add = bounded(client.add_txt_value(&zone(), &name, &txt(b"x"), None)).await;
        let check = bounded(client.check([&zone()])).await;
        eprintln!("{kind:?} {label}:\n  read  {read:?}\n  add   {add:?}\n  check {check:?}");
        let text = match (kind, *label) {
            (Kind::Bind, "wrong secret") | (Kind::Knot, "wrong secret") => "BADSIG",
            (Kind::Bind, _) => "BADKEY",
            (Kind::Knot | Kind::Pdns, _) => "without signing",
        };
        for (op, e) in [
            ("read", read.map(drop)),
            ("add", add.map(drop)),
            ("check", check.map(drop)),
        ] {
            let e = e.unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Auth, "{kind:?} {label} {op}: {e:?}");
            assert!(e.to_string().contains(text), "{kind:?} {label} {op}: {e}");
            assert!(!e.maybe_applied(), "{kind:?} {label} {op}: {e:?}");
        }
    }
    // A key the server knows and does not let update the zone.
    let client = server.client(&server.keys.kro);
    let read = bounded(client.get_rrset(&zone(), &name, RecordType::TXT)).await;
    let add = bounded(client.add_txt_value(&zone(), &name, &txt(b"x"), None)).await;
    let check = bounded(client.check([&zone()])).await;
    eprintln!("{kind:?} key without rights:\n  read  {read:?}\n  add   {add:?}\n  check {check:?}");
    match kind {
        Kind::Bind | Kind::Pdns => {
            assert_eq!(read.unwrap(), None, "{kind:?}");
            assert_eq!(add.unwrap_err().kind(), ErrorKind::Forbidden, "{kind:?}");
            let report = check.unwrap();
            assert!(report.credentials_verified);
            assert_eq!(
                report.zones[0].found,
                kind == Kind::Bind,
                "{kind:?}: {report:?}"
            );
        }
        Kind::Knot => {
            for e in [read.map(drop), add.map(drop), check.map(drop)] {
                assert_eq!(e.unwrap_err().kind(), ErrorKind::Auth, "{kind:?}");
            }
        }
    }
    let reader = server.client(k);
    assert!(
        values(&reader, name.as_str()).await.is_empty(),
        "{kind:?}: nothing was written"
    );
}

per_server!(clock_difference:
    bind_clock_difference => Kind::Bind,
    knot_clock_difference => Kind::Knot,
    pdns_clock_difference => Kind::Pdns,
);

/// The environment variables through which [`clock_difference`] hands the server to
/// [`clock_difference_child`].
const CHILD_PORT: &str = "ZW_RFC2136_CHILD_PORT";
const CHILD_SECRET: &str = "ZW_RFC2136_CHILD_SECRET";

/// The clocks of the client and the server two hours apart: the server answers BADTIME (RFC
/// 8945 section 5.2.3). BIND does not start under `faketime` (it hangs before it loads its
/// configuration, with and without `FAKETIME_DONT_FAKE_MONOTONIC`), so the client's clock is
/// moved instead: this test runs [`clock_difference_child`] of this binary under `faketime`,
/// two hours behind, against the server it started.
///
/// Observed on 2026-12-08: BIND 9.20.30 and Knot DNS 3.4.6 sign the BADTIME answer with a full
/// MAC over the request MAC, Time Signed copied from the request and the server's time in Other
/// Data (6 octets), as section 5.2.3 asks; the client verifies it and reports `Error::Auth`
/// naming BADTIME. PowerDNS 4.9.20 answers NOTAUTH without a TSIG record, which the client
/// reports as `Error::Auth` for an unsigned NOTAUTH; its log says "Invalid TSIG time delta".
async fn clock_difference(kind: Kind) {
    if !Path::new(FAKETIME).exists() {
        eprintln!("SKIPPED: {kind:?}: {FAKETIME} is not installed; nothing was checked");
        return;
    }
    let Some(server) = Server::start(kind).await else {
        return;
    };
    let exe = std::env::current_exe().unwrap();
    let out = tokio::task::spawn_blocking({
        let port = server.port.to_string();
        let secret = server.keys.k256.b64();
        move || {
            let output = Command::new(FAKETIME)
                .args(["-f", "-2h"])
                .arg(exe)
                .args([
                    "--exact",
                    "clock_difference_child",
                    "--ignored",
                    "--nocapture",
                ])
                .env("FAKETIME_DONT_FAKE_MONOTONIC", "1")
                .env(CHILD_PORT, port)
                .env(CHILD_SECRET, secret)
                .output()
                .unwrap();
            String::from_utf8_lossy(&output.stdout).into_owned()
                + &String::from_utf8_lossy(&output.stderr)
        }
    })
    .await
    .unwrap();
    eprintln!("{kind:?} two hours apart:\n{out}");
    let results: Vec<&str> = out.lines().filter(|l| l.starts_with("RESULT ")).collect();
    assert_eq!(results.len(), 4, "{kind:?}: the child did not run:\n{out}");
    let expected = match kind {
        Kind::Bind | Kind::Knot => "BADTIME",
        Kind::Pdns => "without signing",
    };
    for line in results {
        assert!(line.contains("Auth"), "{kind:?}: {line}");
        assert!(line.contains(expected), "{kind:?}: {line}");
    }
    let reader = server.client(&server.keys.k256);
    assert!(
        values(&reader, "_acme-challenge.skew.zw.test")
            .await
            .is_empty(),
        "{kind:?}: nothing was written"
    );
}

/// The client side of [`clock_difference`]; without its environment it does nothing.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "run by the clock_difference tests under faketime"]
async fn clock_difference_child() {
    let (Ok(port), Ok(secret)) = (std::env::var(CHILD_PORT), std::env::var(CHILD_SECRET)) else {
        return;
    };
    let mut config = Rfc2136Config::new(format!("127.0.0.1:{port}"), "k256".to_owned());
    config.algorithm = "hmac-sha256".to_owned();
    let client = Rfc2136::new(
        config,
        Rfc2136Credentials::new(SecretString::from(secret)),
        &context(),
    )
    .unwrap();
    let name = dn("_acme-challenge.skew.zw.test");
    let read = bounded(client.get_rrset(&zone(), &name, RecordType::TXT)).await;
    println!("RESULT read {read:?}");
    let add = bounded(client.add_txt_value(&zone(), &name, &txt(b"x"), None)).await;
    println!("RESULT add {add:?}");
    let check = bounded(client.check([&zone()])).await;
    println!("RESULT check {check:?}");
    let list = bounded(client.list_rrsets(&zone()))
        .await
        .map(|l| l.rrsets.len());
    println!("RESULT list {list:?}");
}

per_server!(wildcards:
    bind_wildcards => Kind::Bind,
    knot_wildcards => Kind::Knot,
    pdns_wildcards => Kind::Pdns,
);

/// Names below `*.wild.zw.test` (TXT "synth", A) and `*.cn.zw.test` (CNAME) do not exist; a
/// query for them is answered from the wildcard (RFC 4592).
async fn wildcards(kind: Kind) {
    let Some(server) = Server::start(kind).await else {
        return;
    };
    let client = server.client(&server.keys.k256);
    let mut failures = Vec::new();
    // A value the wildcard holds, added at a name below it: it must be stored.
    let name = dn("_acme-challenge.one.wild.zw.test");
    let added = bounded(client.add_txt_value(&zone(), &name, &txt(b"synth"), None)).await;
    eprintln!("{kind:?} add of the wildcard's value below it: {added:?}");
    let listing = bounded(client.list_rrsets(&zone())).await.unwrap();
    let stored = listed(&listing.rrsets, name.as_str(), RecordType::TXT).is_some();
    if !(matches!(added, Ok(AddOutcome::Created)) && stored) {
        failures.push(format!("add synth: {added:?}, stored: {stored}"));
    }
    // A value the wildcard holds, removed at a name below it: not present.
    let name = dn("_acme-challenge.two.wild.zw.test");
    let removed = bounded(client.remove_txt_value(&zone(), &name, &txt(b"synth"))).await;
    eprintln!("{kind:?} removal of the wildcard's value below it: {removed:?}");
    if !matches!(removed, Ok(RemoveOutcome::NotPresent)) {
        failures.push(format!("remove synth: {removed:?}"));
    }
    // Another value added below it: Created, and the wildcard's value is not part of it.
    let name = dn("_acme-challenge.three.wild.zw.test");
    let added = bounded(client.add_txt_value(&zone(), &name, &txt(b"mine"), None)).await;
    if !matches!(added, Ok(AddOutcome::Created)) {
        failures.push(format!("add mine: {added:?}"));
    }
    if values(&client, name.as_str()).await != [b"mine".to_vec()] {
        failures.push("add mine: the wildcard's value is listed with it".to_owned());
    }
    // The record level: nothing at a name below the wildcard, and a set written there.
    let name = dn("four.wild.zw.test");
    let read = bounded(client.get_rrset(&zone(), &name, RecordType::A)).await;
    eprintln!("{kind:?} read of A below the wildcard: {read:?}");
    if !matches!(read, Ok(None)) {
        failures.push(format!("read A: {read:?}"));
    }
    let set = rrset("four.wild.zw.test", RecordType::A, 300, &["192.0.2.4"]);
    let written = bounded(client.set_rrset(&zone(), &set, Expect::Absent)).await;
    eprintln!("{kind:?} set of A below the wildcard: {written:?}");
    if !matches!(written, Ok(SetOutcome::Created)) {
        failures.push(format!("set A: {written:?}"));
    }
    // A TXT value below a wildcard CNAME: the name holds no CNAME of its own.
    let name = dn("_acme-challenge.five.cn.zw.test");
    let added = bounded(client.add_txt_value(&zone(), &name, &txt(b"v"), None)).await;
    eprintln!("{kind:?} add below a wildcard CNAME: {added:?}");
    if !matches!(added, Ok(AddOutcome::Created)) {
        failures.push(format!("add below the CNAME wildcard: {added:?}"));
    }
    // The wildcard itself, by its own name.
    let own = bounded(client.get_rrset(&zone(), &dn("*.wild.zw.test"), RecordType::TXT)).await;
    if !matches!(&own, Ok(Some(set)) if set.records().len() == 1) {
        failures.push(format!("the wildcard by its name: {own:?}"));
    }
    assert!(failures.is_empty(), "{kind:?}:\n{}", failures.join("\n"));
}

per_server!(transports:
    bind_transports => Kind::Bind,
    knot_transports => Kind::Knot,
    pdns_transports => Kind::Pdns,
);

/// An rrset larger than a UDP answer: `dig` over UDP gets it truncated (TC), the client, which
/// speaks TCP only, reads it whole; and a value close to the 64 KiB bound of one message.
async fn transports(kind: Kind) {
    let Some(server) = Server::start(kind).await else {
        return;
    };
    let client = server.client(&server.keys.k256);
    let name = "big.zw.test";
    for i in 0..40u8 {
        let mut value = vec![b'a' + i % 26; 200];
        value[0] = b'0' + i / 26;
        bounded(client.add_txt_value(&zone(), &dn(name), &txt(&value), None))
            .await
            .unwrap();
    }
    assert_eq!(values(&client, name).await.len(), 40, "{kind:?}");
    if Path::new(DIG).exists() {
        let udp = server.dig(name, "TXT", false, &["+bufsize=1232"]);
        assert!(udp.contains(" tc"), "{kind:?}: no TC over UDP:\n{udp}");
        let tcp = server.dig(name, "TXT", true, &[]);
        assert!(!tcp.contains(" tc"), "{kind:?}:\n{tcp}");
    } else {
        eprintln!("SKIPPED the dig part: {DIG} is not installed");
    }
    // One value of 60 000 octets: one message of nearly 64 KiB each way.
    let huge = txt(&vec![b'h'; 60_000]);
    let added = bounded(client.add_txt_value(&zone(), &dn("huge.zw.test"), &huge, None)).await;
    eprintln!("{kind:?} 60000-octet value: {added:?}");
    if added.is_ok() {
        assert_eq!(
            values(&client, "huge.zw.test").await,
            [vec![b'h'; 60_000]],
            "{kind:?}"
        );
        bounded(client.remove_txt_value(&zone(), &dn("huge.zw.test"), &huge))
            .await
            .unwrap();
    }
}

// ---- Kept TXT, the SOA, the apex NS rrset and DS (design sections 2.6, 3.6, 3.7 and 6.2) -------
//
// Written for the release's local runs (design section 6.2); not yet observed. Each scenario
// prints what the server did, so that one run records it, and then asserts what the client's
// capabilities claim: TXT strings kept, every SOA field, the apex NS rrset, DS at a delegation.

per_server!(kept_txt:
    bind_kept_txt => Kind::Bind,
    knot_kept_txt => Kind::Knot,
    pdns_kept_txt => Kind::Pdns,
);

/// TXT records in the kept reading (`TxtBoundaries::Kept`): strings `a`+`b`, 255+45, 100+200,
/// an empty string before another and a lone empty string are written as given; the query (the
/// client's read and `dig`) and the zone transfer give them back as written; a change of cuts
/// alone is a replacement; a delete under the kept set as read removes them.
async fn kept_txt(kind: Kind) {
    let Some(server) = Server::start(kind).await else {
        return;
    };
    let client = server.client(&server.keys.k256);
    let strings = |parts: &[&[u8]]| {
        zonewright::CharacterStrings::new(parts.iter().map(|part| part.to_vec())).unwrap()
    };
    let kept = |name: &str, records: Vec<zonewright::CharacterStrings>| {
        RrSet::new_txt_kept(dn(name), Some(RrsetTtl::from_secs(300).unwrap()), records).unwrap()
    };
    let (s255, s45, s100, s200) = (
        vec![b'f'; 255],
        vec![b'g'; 45],
        vec![b'h'; 100],
        vec![b'i'; 200],
    );
    let wanted = kept(
        "kept.zw.test",
        vec![
            strings(&[b"a", b"b"]),
            strings(&[&s255, &s45]),
            strings(&[&s100, &s200]),
            strings(&[b"", b"x"]),
            strings(&[b""]),
        ],
    );
    let written = bounded(client.set_rrset(&zone(), &wanted, Expect::Absent)).await;
    eprintln!("{kind:?} kept TXT write: {written:?}");
    assert_eq!(written.unwrap(), SetOutcome::Created, "{kind:?}");
    let read = bounded(client.get_rrset_with(
        &zone(),
        &dn("kept.zw.test"),
        RecordType::TXT,
        TxtBoundaries::Kept,
    ))
    .await
    .unwrap()
    .unwrap();
    eprintln!("{kind:?} kept TXT read: {:?}", read.records());
    assert!(read.same_records(&wanted), "{kind:?}: {read:?}");
    let listing = bounded(client.list_rrsets_with(&zone(), TxtBoundaries::Kept))
        .await
        .unwrap();
    let listed_set = listed(&listing.rrsets, "kept.zw.test", RecordType::TXT).unwrap();
    assert!(listed_set.same_records(&wanted), "{kind:?}: {listed_set:?}");
    if Path::new(DIG).exists() {
        let served = server.dig("kept.zw.test", "TXT", true, &[]);
        eprintln!("{kind:?} kept TXT served:\n{served}");
        assert!(served.contains("\"a\" \"b\""), "{kind:?}:\n{served}");
        assert!(served.contains("\"\" \"x\""), "{kind:?}:\n{served}");
    }
    let again = bounded(client.set_rrset(&zone(), &wanted, Expect::Matches(&read))).await;
    assert_eq!(again.unwrap(), SetOutcome::Unchanged, "{kind:?}");
    // The cuts of one record alone.
    let recut = kept(
        "kept.zw.test",
        vec![
            strings(&[b"ab"]),
            strings(&[&s255, &s45]),
            strings(&[&s100, &s200]),
            strings(&[b"", b"x"]),
            strings(&[b""]),
        ],
    );
    let replaced = bounded(client.set_rrset(&zone(), &recut, Expect::Matches(&read))).await;
    eprintln!("{kind:?} kept TXT change of cuts: {replaced:?}");
    assert_eq!(replaced.unwrap(), SetOutcome::Replaced, "{kind:?}");
    let read = bounded(client.get_rrset_with(
        &zone(),
        &dn("kept.zw.test"),
        RecordType::TXT,
        TxtBoundaries::Kept,
    ))
    .await
    .unwrap()
    .unwrap();
    assert!(read.same_records(&recut), "{kind:?}: {read:?}");
    // The joined reading of the same records.
    let joined = bounded(client.get_rrset(&zone(), &dn("kept.zw.test"), RecordType::TXT))
        .await
        .unwrap()
        .unwrap();
    eprintln!("{kind:?} joined reading: {:?}", joined.records());
    // An exact delete.
    let deleted = bounded(client.delete_rrset(
        &zone(),
        &dn("kept.zw.test"),
        RecordType::TXT,
        Expect::Matches(&read),
    ))
    .await;
    assert_eq!(deleted.unwrap(), DeleteOutcome::Deleted, "{kind:?}");
    assert!(
        bounded(client.get_rrset(&zone(), &dn("kept.zw.test"), RecordType::TXT))
            .await
            .unwrap()
            .is_none(),
        "{kind:?}"
    );
}

per_server!(soa_and_apex_ns:
    bind_soa_and_apex_ns => Kind::Bind,
    knot_soa_and_apex_ns => Kind::Knot,
    pdns_soa_and_apex_ns => Kind::Pdns,
);

/// The apex steps (`tests/common/apex.rs`): `get_soa`, `update_soa` of every field in turn with
/// its `Unchanged` repeat and the refusals, the apex NS rrset widened and put back; then whether
/// the server advances the serial itself when a record changes (`SoaSerial::Unknown` until this
/// run records it). The zone is the server's own synthetic `zw.test`, delegated nowhere.
async fn soa_and_apex_ns(kind: Kind) {
    let Some(server) = Server::start(kind).await else {
        return;
    };
    let client = server.client(&server.keys.k256);
    let label = format!("{kind:?}");
    let report = common::apex::apex_steps(
        &client,
        &zone(),
        "ns-zw-apex.example.net.",
        false,
        &label,
        || 0,
    )
    .await;
    eprintln!("{kind:?} apex steps: {report:?}");
    let before = bounded(client.get_soa(&zone())).await.unwrap().serial;
    let set = rrset("serial-probe.zw.test", RecordType::A, 300, &["192.0.2.7"]);
    bounded(client.set_rrset(&zone(), &set, Expect::Absent))
        .await
        .unwrap();
    let after = bounded(client.get_soa(&zone())).await.unwrap().serial;
    eprintln!("{kind:?} serial around a record change: {before:?} -> {after:?}");
    assert!(report.refused.is_empty(), "{kind:?}: {report:?}");
    assert!(report.apex_ns_replaced, "{kind:?}: {report:?}");
}

per_server!(ds_at_a_delegation:
    bind_ds_at_a_delegation => Kind::Bind,
    knot_ds_at_a_delegation => Kind::Knot,
    pdns_ds_at_a_delegation => Kind::Pdns,
);

/// A DS rrset at the name of a delegation inside the zone (RFC 4035 section 3.1.4.1): the
/// delegation's NS rrset is written first, then the DS rrset is written, read with the AA
/// answer of the parent side, listed by the transfer, and deleted; then the delegation.
async fn ds_at_a_delegation(kind: Kind) {
    let Some(server) = Server::start(kind).await else {
        return;
    };
    let client = server.client(&server.keys.k256);
    let delegation = rrset(
        "sub.zw.test",
        RecordType::NS,
        300,
        &["ns.other.example.net."],
    );
    bounded(client.set_rrset(&zone(), &delegation, Expect::Absent))
        .await
        .unwrap();
    let ds = rrset(
        "sub.zw.test",
        RecordType::DS,
        300,
        &["12345 13 2 2bb183af5f22588179a53b0a98631fad1a292118a1e5e5e2c2d8c9b9ee8a5b4e"],
    );
    let written = bounded(client.set_rrset(&zone(), &ds, Expect::Absent)).await;
    eprintln!("{kind:?} DS at a delegation: {written:?}");
    assert_eq!(written.unwrap(), SetOutcome::Created, "{kind:?}");
    let read = bounded(client.get_rrset(&zone(), &dn("sub.zw.test"), RecordType::DS))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read, ds, "{kind:?}");
    if Path::new(DIG).exists() {
        let served = server.dig("sub.zw.test", "DS", true, &[]);
        eprintln!("{kind:?} DS served:\n{served}");
        assert!(
            served.contains(" aa"),
            "{kind:?}: not authoritative:\n{served}"
        );
    }
    let listing = bounded(client.list_rrsets(&zone())).await.unwrap();
    assert_eq!(
        listed(&listing.rrsets, "sub.zw.test", RecordType::DS),
        Some(&ds),
        "{kind:?}"
    );
    let deleted = bounded(client.delete_rrset(
        &zone(),
        &dn("sub.zw.test"),
        RecordType::DS,
        Expect::Matches(&read),
    ))
    .await;
    assert_eq!(deleted.unwrap(), DeleteOutcome::Deleted, "{kind:?}");
    let ns = bounded(client.get_rrset(&zone(), &dn("sub.zw.test"), RecordType::NS))
        .await
        .unwrap()
        .unwrap();
    bounded(client.delete_rrset(
        &zone(),
        &dn("sub.zw.test"),
        RecordType::NS,
        Expect::Matches(&ns),
    ))
    .await
    .unwrap();
}
