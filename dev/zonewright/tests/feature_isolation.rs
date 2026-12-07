//! The promises of design section 9.5, checked against the manifests and the resolved dependency
//! graph:
//!
//! - a build with the feature `inspector` alone holds no HTTP stack, no TLS stack and nothing of
//!   the provider clients;
//! - the requirement on `hickory-proto` is a compatible range, so an application that uses the
//!   same release line gets one copy of it.
//!
//! The tests run in every build of the test suite, whatever features it was compiled with: they
//! read files and ask `cargo tree`, and do not depend on the code under test. They need no
//! network (`cargo tree --offline` reads the lock file and the local registry cache, which a
//! machine that has built the crate has). `--locked` makes a lock file that does not match the
//! manifests fail the test instead of being rewritten by it.
// Test code: a failed assumption is a failed test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::{Path, PathBuf};
use std::process::Command;

/// Crates that make up the HTTP stack, the TLS stack and what the provider clients add. None of
/// them may be a dependency of a build with the feature `inspector` alone. The list names the
/// crates this workspace resolves today and the ones hard rule 5 bans; a prefix ends in `*`.
const NOT_IN_AN_INSPECTOR_BUILD: &[&str] = &[
    // HTTP.
    "reqwest",
    "hyper*",
    "h2",
    "h3*",
    "http",
    "http-body*",
    "httparse",
    "tower*",
    "quinn*",
    // TLS and cryptography.
    "rustls*",
    "tokio-rustls",
    "webpki*",
    "aws-lc*",
    "ring",
    "openssl*",
    "native-tls",
    "rcgen",
    // What only the provider clients use.
    "serde_json",
    "jiff*",
    "roxmltree",
];

fn banned(name: &str) -> bool {
    NOT_IN_AN_INSPECTOR_BUILD
        .iter()
        .any(|pattern| match pattern.strip_suffix('*') {
            Some(prefix) => name.starts_with(prefix),
            None => name == *pattern,
        })
}

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// The names of the packages `cargo tree` lists for `zonewright` with these arguments, the
/// crate itself included.
fn tree(arguments: &[&str]) -> Vec<String> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let output = Command::new(cargo)
        .arg("tree")
        .arg("--manifest-path")
        .arg(manifest_dir().join("Cargo.toml"))
        .args([
            "--offline",
            "--locked",
            "-p",
            "zonewright",
            "--prefix",
            "none",
        ])
        .args(["--format", "{p}"])
        .args(arguments)
        .output()
        .expect("cargo tree runs");
    assert!(
        output.status.success(),
        "cargo tree failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut names: Vec<String> = String::from_utf8(output.stdout)
        .expect("cargo tree prints UTF-8")
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .map(str::to_owned)
        .collect();
    names.sort();
    names.dedup();
    names
}

/// The gate command of design section 9.5:
/// `cargo tree -p zonewright --no-default-features --features inspector -e normal`.
#[test]
fn an_inspector_build_has_no_http_stack_no_tls_stack_and_no_provider_code() {
    let names = tree(&[
        "--no-default-features",
        "--features",
        "inspector",
        "-e",
        "normal",
    ]);
    // The tree is the inspector's: the check below would pass on an empty list too.
    for expected in ["zonewright", "hickory-proto", "futures-util", "tokio"] {
        assert!(
            names.iter().any(|name| name == expected),
            "{expected} is missing from {names:?}"
        );
    }
    let found: Vec<&String> = names.iter().filter(|name| banned(name)).collect();
    assert!(
        found.is_empty(),
        "a build with the feature `inspector` alone depends on {found:?}"
    );
    // Build dependencies add nothing of the kind either (no C compilation, no code generation
    // from a TLS or HTTP crate).
    let with_build = tree(&[
        "--no-default-features",
        "--features",
        "inspector",
        "-e",
        "normal,build",
    ]);
    let found: Vec<&String> = with_build.iter().filter(|name| banned(name)).collect();
    assert!(found.is_empty(), "build dependencies: {found:?}");
}

/// The list is not vacuous: a build with an HTTP provider does hold what the list names.
#[test]
fn the_list_recognizes_the_http_and_tls_stack_of_a_provider_build() {
    let names = tree(&[
        "--no-default-features",
        "--features",
        "cloudflare",
        "-e",
        "normal",
    ]);
    for expected in ["reqwest", "rustls", "hyper", "http", "serde_json"] {
        assert!(
            names.iter().any(|name| name == expected),
            "{expected} is not in a provider build: the list of this test is out of date"
        );
        assert!(banned(expected));
    }
    assert!(!banned("hickory-proto"));
    assert!(!banned("tokio"));
}

/// The text between the first pair of double quotes in `text`.
fn quoted(text: &str) -> Option<String> {
    let rest = &text[text.find('"')? + 1..];
    Some(rest[..rest.find('"')?].to_owned())
}

/// The version requirement on `package` in the text of a manifest, in each form a manifest can
/// have: `name = "…"`, `name = { version = "…", … }` as in the repository, and the table
/// `[dependencies.name]` with a `version = "…"` line that `cargo package` writes.
fn requirement_in(manifest: &str, package: &str) -> Option<String> {
    let table = format!("[dependencies.{package}]");
    let mut lines = manifest.lines().map(str::trim);
    while let Some(line) = lines.next() {
        let assigned = line
            .strip_prefix(package)
            .and_then(|rest| rest.trim_start().strip_prefix('='));
        if let Some(value) = assigned {
            let value = value.trim_start();
            return match value.find("version") {
                Some(at) if value.starts_with('{') => quoted(&value[at..]),
                _ => quoted(value),
            };
        }
        if line == table {
            return lines
                .take_while(|line| !line.starts_with('['))
                .find(|line| line.starts_with("version"))
                .and_then(quoted);
        }
    }
    None
}

/// [`requirement_in`] for the manifest at `path`; `None` also when there is no such file.
fn requirement(path: &Path, package: &str) -> Option<String> {
    requirement_in(&std::fs::read_to_string(path).ok()?, package)
}

#[test]
fn the_requirement_is_read_from_each_form_of_a_manifest() {
    for (manifest, expected) in [
        (
            "[dependencies]\nother = \"1\"\nhickory-proto = \"0.26.3\"\n",
            Some("0.26.3"),
        ),
        (
            "[dependencies]\nhickory-proto = { version = \"=0.26.3\", optional = true }\n",
            Some("=0.26.3"),
        ),
        (
            "[dependencies]\nhickory-proto ={default-features = false, version = \"~0.26\"}\n",
            Some("~0.26"),
        ),
        (
            "[dependencies.hickory-proto]\noptional = true\nversion = \"0.26.3\"\n\n[x]\n",
            Some("0.26.3"),
        ),
        // A feature that names the package, and another package whose name starts the same.
        (
            "[features]\ndns = [\"dep:hickory-proto\"]\n[dependencies]\nhickory-proto-x = \"9\"\n",
            None,
        ),
    ] {
        assert_eq!(
            requirement_in(manifest, "hickory-proto").as_deref(),
            expected,
            "{manifest}"
        );
    }
}

/// A requirement written as a bare version is a caret requirement: `0.26.3` accepts every
/// `0.26.z` from `0.26.3` on, so an application on a later patch release of the same line
/// resolves one copy. An operator (`=`, `~`, `<`, `>`, `*`, a comma) would pin or split it.
#[test]
fn the_hickory_proto_requirement_is_a_compatible_range() {
    let own = manifest_dir().join("Cargo.toml");
    let mock = manifest_dir().join("../mock/Cargo.toml");
    let mut checked = 0;
    for path in [own, mock] {
        // The mock crate's manifest is next to this crate's only in the repository.
        let Some(requirement) = requirement(&path, "hickory-proto") else {
            continue;
        };
        checked += 1;
        assert!(
            !requirement.is_empty() && requirement.chars().all(|c| c.is_ascii_digit() || c == '.'),
            "{}: the requirement {requirement:?} is not a bare version",
            path.display()
        );
        assert!(
            requirement.starts_with("0.26."),
            "{}: the requirement {requirement:?} left the 0.26 line: update this test, design \
             section 9.5 and the README with it",
            path.display()
        );
    }
    assert!(checked >= 1, "no hickory-proto requirement was found");
}

/// One copy of `hickory-proto` in the workspace's own resolution: the crate and the mock crate
/// agree on the release line.
#[test]
fn the_lock_file_holds_one_hickory_proto() {
    // In the repository the lock file is the workspace's; a packaged crate has none.
    let Ok(lock) = std::fs::read_to_string(manifest_dir().join("../Cargo.lock")) else {
        return;
    };
    let copies = lock
        .lines()
        .filter(|line| line.trim() == "name = \"hickory-proto\"")
        .count();
    assert_eq!(copies, 1);
}
