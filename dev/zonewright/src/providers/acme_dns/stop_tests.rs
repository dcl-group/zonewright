//! The explicit safe point of the acme-dns client, stopped at (design section 3.9): after the
//! pace and before the send, which is a settling section.

use secrecy::SecretString;
use zonewright_mock::acme_dns::{AcmeDnsMock, Seed};

use crate::error::ErrorKind;
use crate::provider::Provider;
use crate::providers::acme_dns::{AcmeDns, AcmeDnsConfig, AcmeDnsCredentials};
use crate::{Context, ContextOptions, DomainName, StopSignal, Txt};

#[tokio::test]
async fn every_explicit_point_of_the_client_is_stopped_at() {
    let mock = AcmeDnsMock::start(Seed::standard()).await;
    let options = ContextOptions {
        loopback_only: true,
        ..ContextOptions::default()
    };
    let client = AcmeDns::new(
        AcmeDnsConfig::new(mock.base_url()),
        AcmeDnsCredentials::new(SecretString::from(mock.control().registrations_text())),
        &Context::new(options).unwrap(),
    )
    .unwrap();
    let zone = DomainName::parse("auth.example.org").unwrap();
    let name = DomainName::parse(&mock.control().fulldomain(0)).unwrap();
    let value = Txt::new("a".repeat(43)).unwrap();
    let (result, points) = crate::stop::run_probed(&StopSignal::new(), Some(0), || {
        client.add_txt_value(&zone, &name, &value, None)
    })
    .await;
    assert_eq!(result.unwrap_err().kind(), ErrorKind::Stopped);
    assert_eq!(mock.log().len(), 0, "nothing was sent");
    let file: &'static str = file!().replace("stop_tests.rs", "client.rs").leak();
    let expected = crate::stop::points_in(file, include_str!("client.rs"));
    let stopped: std::collections::BTreeSet<_> = points.into_iter().collect();
    assert_eq!(stopped, expected);
    // Without a stop the value is sent.
    client
        .add_txt_value(&zone, &name, &value, None)
        .await
        .unwrap();
    assert_eq!(mock.log().len(), 1);
}
