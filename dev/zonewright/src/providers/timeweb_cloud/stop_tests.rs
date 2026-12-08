//! The explicit safe points of the Timeweb Cloud client, stopped at one by one (design section
//! 3.9): a create at a name that needs a subdomain passes the layer's point and the client's own
//! before the section that adds the subdomain and creates the record.

use secrecy::SecretString;
use zonewright_mock::timeweb_cloud::{Seed, TimewebCloudMock};

use crate::error::ErrorKind;
use crate::provider::Provider;
use crate::providers::timeweb_cloud::{TimewebCloud, TimewebCloudConfig, TimewebCloudCredentials};
use crate::{Context, ContextOptions, DomainName, StopSignal, Txt};

async fn setup() -> (TimewebCloudMock, TimewebCloud) {
    let mock = TimewebCloudMock::start(Seed::standard()).await;
    let options = ContextOptions {
        loopback_only: true,
        ..ContextOptions::default()
    };
    let config = TimewebCloudConfig {
        base_url: mock.base_url(),
        min_request_interval_ms: 0,
        ..TimewebCloudConfig::default()
    };
    let client = TimewebCloud::new(
        config,
        TimewebCloudCredentials::new(SecretString::from("test-only-token")),
        &Context::new(options).unwrap(),
    )
    .unwrap();
    (mock, client)
}

#[tokio::test]
async fn every_explicit_point_of_the_client_is_stopped_at() {
    let zone = DomainName::parse("example.org").unwrap();
    let www = DomainName::parse("www.example.org").unwrap();
    let value = Txt::new("ours").unwrap();
    let (_mock, client) = setup().await;
    let (result, points) = crate::stop::run_probed(&StopSignal::new(), None, || {
        client.add_txt_value(&zone, &www, &value, None)
    })
    .await;
    result.unwrap();
    let mut stopped_at = std::collections::BTreeSet::new();
    for j in 0..points.len() {
        let (mock, client) = setup().await;
        let (result, seen) = crate::stop::run_probed(&StopSignal::new(), Some(j), || {
            client.add_txt_value(&zone, &www, &value, None)
        })
        .await;
        assert_eq!(result.unwrap_err().kind(), ErrorKind::Stopped, "point {j}");
        assert_eq!(seen.len(), j + 1, "point {j}");
        // Stopped before the section: no subdomain was added.
        assert!(
            !mock
                .control()
                .subdomains()
                .iter()
                .any(|s| s.starts_with("www")),
            "point {j}"
        );
        stopped_at.insert(seen[j]);
        client
            .add_txt_value(&zone, &www, &value, None)
            .await
            .unwrap();
    }
    let mut points = std::collections::BTreeSet::new();
    for (name, source) in [
        ("subdomains.rs", include_str!("subdomains.rs")),
        ("records.rs", include_str!("records.rs")),
        ("txt.rs", include_str!("txt.rs")),
        ("client.rs", include_str!("client.rs")),
        ("api.rs", include_str!("api.rs")),
    ] {
        let file: &'static str = file!().replace("stop_tests.rs", name).leak();
        points.extend(crate::stop::points_in(file, source));
    }
    let missed: Vec<_> = points.difference(&stopped_at).collect();
    assert!(
        missed.is_empty(),
        "points no scenario stopped at: {missed:?}"
    );
}
