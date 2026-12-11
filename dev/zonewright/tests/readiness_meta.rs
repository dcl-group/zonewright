//! Provider readiness recommendations in builds with and without provider features.

use std::time::Duration;

use zonewright::ProviderId;

#[test]
fn readiness_recommendations_exist_without_provider_features() {
    for &provider in ProviderId::ALL {
        let policy = provider.meta().recommended_readiness();
        let expected = if provider == ProviderId::Yandex360 {
            (Duration::from_secs(60), 2)
        } else {
            (Duration::ZERO, 0)
        };
        assert_eq!(
            (policy.stable_for, policy.required_resolvers),
            expected,
            "{provider}"
        );
    }
}
