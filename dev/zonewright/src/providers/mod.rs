//! Provider clients: one module per provider, and [`AnyProvider`], which dispatches to the
//! clients compiled into this build.
//!
//! Each provider module holds the provider's metadata in every build; its client, with the
//! `…Config` and `…Credentials` types, is compiled with the provider's cargo feature. The
//! modules and their cargo features are named like the provider IDs.

use secrecy::SecretString;

use crate::context::Context;
use crate::error::Error;
use crate::id::ProviderId;
use crate::meta::ProviderMeta;
use crate::name::DomainName;
use crate::provider::{
    AddOutcome, CheckReport, DeleteOutcome, Expect, Provider, RemoveOutcome, SetOutcome, ZoneInfo,
    ZoneListing,
};
use crate::record::{RecordType, RrSet, RrsetTtl, SoaFields, Txt, TxtBoundaries};
use crate::staged::{Resolution, Settled, StagedState};

pub mod acme_dns;
pub mod azure_dns;
pub mod beget;
pub mod cloud_ru;
pub mod cloudflare;
pub mod desec;
pub mod digitalocean;
pub mod dnsimple;
pub mod edgecenter;
pub mod gandi;
pub mod gcore;
pub mod godaddy;
pub mod google_cloud;
// The DNS API v2 that Gcore serves and EdgeCenter serves in a fork of its own: the code both
// clients share.
#[cfg(any(feature = "edgecenter", feature = "gcore"))]
mod gcore_shared;
pub mod hetzner;
pub mod nicru;
pub mod ovh;
pub mod porkbun;
pub mod regru;
pub mod rfc2136;
pub mod route53;
pub mod selectel_v2;
// The parser of the settings and credentials objects, shared by every client.
#[cfg(feature = "__provider")]
mod stored;
pub mod timeweb_cloud;
pub mod vk_cloud;
pub mod yandex_360;
pub mod yandex_cloud;

/// The metadata of a provider. Present for every provider in every build.
pub(crate) fn meta_of(id: ProviderId) -> &'static ProviderMeta {
    match id {
        ProviderId::AcmeDns => &acme_dns::meta::META,
        ProviderId::AzureDns => &azure_dns::meta::META,
        ProviderId::Beget => &beget::meta::META,
        ProviderId::CloudRu => &cloud_ru::meta::META,
        ProviderId::Cloudflare => &cloudflare::meta::META,
        ProviderId::Desec => &desec::meta::META,
        ProviderId::DigitalOcean => &digitalocean::meta::META,
        ProviderId::Dnsimple => &dnsimple::meta::META,
        ProviderId::EdgeCenter => &edgecenter::meta::META,
        ProviderId::Gandi => &gandi::meta::META,
        ProviderId::Gcore => &gcore::meta::META,
        ProviderId::GoDaddy => &godaddy::meta::META,
        ProviderId::GoogleCloud => &google_cloud::meta::META,
        ProviderId::Hetzner => &hetzner::meta::META,
        ProviderId::Nicru => &nicru::meta::META,
        ProviderId::Ovh => &ovh::meta::META,
        ProviderId::Porkbun => &porkbun::meta::META,
        ProviderId::Regru => &regru::meta::META,
        ProviderId::Rfc2136 => &rfc2136::meta::META,
        ProviderId::Route53 => &route53::meta::META,
        ProviderId::SelectelV2 => &selectel_v2::meta::META,
        ProviderId::TimewebCloud => &timeweb_cloud::meta::META,
        ProviderId::VkCloud => &vk_cloud::meta::META,
        ProviderId::Yandex360 => &yandex_360::meta::META,
        ProviderId::YandexCloud => &yandex_cloud::meta::META,
    }
}

/// One client of any provider compiled into this build.
///
/// With no provider feature enabled the enum has no variants; it still compiles, and
/// [`AnyProvider::from_json`] returns [`Error::NotCompiled`] for every ID.
///
/// # One client per account
///
/// An application builds one client for each account it has stored and keeps it, for example in
/// an `Arc`, for as long as the account's settings and credentials stay the same. It does not
/// build one for every call. What a client has learned and what it still owes lives in the
/// client, and a new one starts without it. Depending on the provider that is:
///
/// - the zone identifiers it looked up, which a new client looks up again;
/// - the access token it exchanged its credentials for, which a new client obtains again, with
///   one more request to the identity service;
/// - the spacing of its requests (`min_request_interval_ms` of Beget, EdgeCenter, nic.ru,
///   Porkbun, reg.ru and Timeweb Cloud) or of its writes to one domain (`min_write_interval_ms`
///   of deSEC, 5 seconds by default, 0 for none): two clients of one account are not spaced
///   against each other;
/// - at OVHcloud, the record of the writes that no refresh has published yet: a new client does
///   not know that a refresh is owed.
///
/// The per-name locks are not among them. They belong to the [`Context`], so two clients built
/// from one context still take their turns on a name.
///
/// # Futures
///
/// A method of `AnyProvider` builds the selected client's future on the heap when it is first
/// polled, one allocation per call, and awaits it there. Its own future holds the arguments and
/// that one pointer: a few dozen bytes, whatever the provider and however many providers are
/// compiled in, and proving an application's future `Send` stops at the pointer. A client called
/// directly allocates nothing for this, except the nic.ru client, which boxes its work once per
/// call (below); its futures hold their work once and take a few KiB.
///
/// The type of a client's future, called directly, nests every layer of the client. It is
/// `Send`, but the compiler's `recursion_limit` (128 by default) bounds two things an
/// application's future that awaits such a call needs:
///
/// - Its layout. Past the limit this is a hard error on stable compilers ("queries overflow the
///   depth limit"). The nic.ru client, whose layers nest deepest, boxes its own work, and the
///   view of a stop, [`Stoppable`](crate::Stoppable), boxes the future it runs. The reads and
///   writes of every client, called directly or through a view and joined inside two `async fn`
///   of the caller, compile with the limit lowered to 96 (stable 1.100.1; `tests/future_depth.rs`
///   holds them to the default limit).
/// - The proof that it is `Send`. Past the limit this is today a warning on nightly compilers,
///   announced to become an error. A Selectel v2 call inside seven `async fn` of the caller fits
///   the default limit on nightly 1.102.0; an eighth, or a `join!` around a further `async fn`,
///   does not.
///
/// The remedies are to call through `AnyProvider`, whose future's type ends at the box, or to
/// box the call (`Box::pin`) at the application's own task boundary.
#[derive(Debug)]
#[non_exhaustive]
// A client is built once and lives as long as the application uses the account; boxing the larger
// clients would add an indirection to every call to save bytes that are allocated once.
#[allow(clippy::large_enum_variant)]
pub enum AnyProvider {
    /// The acme-dns client (`acme_dns`).
    #[cfg(feature = "acme_dns")]
    AcmeDns(acme_dns::AcmeDns),
    /// The Azure DNS client (`azure_dns`).
    #[cfg(feature = "azure_dns")]
    AzureDns(azure_dns::AzureDns),
    /// The Beget client (`beget`).
    #[cfg(feature = "beget")]
    Beget(beget::Beget),
    /// The Cloud.ru client (`cloud_ru`).
    #[cfg(feature = "cloud_ru")]
    CloudRu(cloud_ru::CloudRu),
    /// The Cloudflare client (`cloudflare`).
    #[cfg(feature = "cloudflare")]
    Cloudflare(cloudflare::Cloudflare),
    /// The deSEC client (`desec`).
    #[cfg(feature = "desec")]
    Desec(desec::Desec),
    /// The DigitalOcean client (`digitalocean`).
    #[cfg(feature = "digitalocean")]
    DigitalOcean(digitalocean::DigitalOcean),
    /// The DNSimple client (`dnsimple`).
    #[cfg(feature = "dnsimple")]
    Dnsimple(dnsimple::Dnsimple),
    /// The EdgeCenter client (`edgecenter`).
    #[cfg(feature = "edgecenter")]
    EdgeCenter(edgecenter::EdgeCenter),
    /// The Gandi client (`gandi`).
    #[cfg(feature = "gandi")]
    Gandi(gandi::Gandi),
    /// The Gcore client (`gcore`).
    #[cfg(feature = "gcore")]
    Gcore(gcore::Gcore),
    /// The GoDaddy client (`godaddy`).
    #[cfg(feature = "godaddy")]
    GoDaddy(godaddy::GoDaddy),
    /// The Google Cloud DNS client (`google_cloud`).
    #[cfg(feature = "google_cloud")]
    GoogleCloud(google_cloud::GoogleCloud),
    /// The Hetzner client (`hetzner`).
    #[cfg(feature = "hetzner")]
    Hetzner(hetzner::Hetzner),
    /// The nic.ru client (`nicru`).
    #[cfg(feature = "nicru")]
    Nicru(nicru::Nicru),
    /// The OVHcloud client (`ovh`).
    #[cfg(feature = "ovh")]
    Ovh(ovh::Ovh),
    /// The Porkbun client (`porkbun`).
    #[cfg(feature = "porkbun")]
    Porkbun(porkbun::Porkbun),
    /// The reg.ru client (`regru`).
    #[cfg(feature = "regru")]
    Regru(regru::Regru),
    /// The RFC 2136 client (`rfc2136`).
    #[cfg(feature = "rfc2136")]
    Rfc2136(rfc2136::Rfc2136),
    /// The Route 53 client (`route53`).
    #[cfg(feature = "route53")]
    Route53(route53::Route53),
    /// The Selectel v2 client (`selectel_v2`).
    #[cfg(feature = "selectel_v2")]
    SelectelV2(selectel_v2::SelectelV2),
    /// The Timeweb Cloud client (`timeweb_cloud`).
    #[cfg(feature = "timeweb_cloud")]
    TimewebCloud(timeweb_cloud::TimewebCloud),
    /// The VK Cloud client (`vk_cloud`).
    #[cfg(feature = "vk_cloud")]
    VkCloud(vk_cloud::VkCloud),
    /// The Yandex 360 client (`yandex_360`).
    #[cfg(feature = "yandex_360")]
    Yandex360(yandex_360::Yandex360),
    /// The Yandex Cloud client (`yandex_cloud`).
    #[cfg(feature = "yandex_cloud")]
    YandexCloud(yandex_cloud::YandexCloud),
}

/// Forwards to the client inside an [`AnyProvider`]: a `match` with one arm per provider, each
/// behind the provider's feature. With no provider compiled in the `match` has no arms.
macro_rules! forward {
    ($any:expr, $client:ident => $body:expr) => {
        match *$any {
            #[cfg(feature = "acme_dns")]
            AnyProvider::AcmeDns(ref $client) => $body,
            #[cfg(feature = "azure_dns")]
            AnyProvider::AzureDns(ref $client) => $body,
            #[cfg(feature = "beget")]
            AnyProvider::Beget(ref $client) => $body,
            #[cfg(feature = "cloud_ru")]
            AnyProvider::CloudRu(ref $client) => $body,
            #[cfg(feature = "cloudflare")]
            AnyProvider::Cloudflare(ref $client) => $body,
            #[cfg(feature = "desec")]
            AnyProvider::Desec(ref $client) => $body,
            #[cfg(feature = "digitalocean")]
            AnyProvider::DigitalOcean(ref $client) => $body,
            #[cfg(feature = "dnsimple")]
            AnyProvider::Dnsimple(ref $client) => $body,
            #[cfg(feature = "edgecenter")]
            AnyProvider::EdgeCenter(ref $client) => $body,
            #[cfg(feature = "gandi")]
            AnyProvider::Gandi(ref $client) => $body,
            #[cfg(feature = "gcore")]
            AnyProvider::Gcore(ref $client) => $body,
            #[cfg(feature = "godaddy")]
            AnyProvider::GoDaddy(ref $client) => $body,
            #[cfg(feature = "google_cloud")]
            AnyProvider::GoogleCloud(ref $client) => $body,
            #[cfg(feature = "hetzner")]
            AnyProvider::Hetzner(ref $client) => $body,
            #[cfg(feature = "nicru")]
            AnyProvider::Nicru(ref $client) => $body,
            #[cfg(feature = "ovh")]
            AnyProvider::Ovh(ref $client) => $body,
            #[cfg(feature = "porkbun")]
            AnyProvider::Porkbun(ref $client) => $body,
            #[cfg(feature = "regru")]
            AnyProvider::Regru(ref $client) => $body,
            #[cfg(feature = "rfc2136")]
            AnyProvider::Rfc2136(ref $client) => $body,
            #[cfg(feature = "route53")]
            AnyProvider::Route53(ref $client) => $body,
            #[cfg(feature = "selectel_v2")]
            AnyProvider::SelectelV2(ref $client) => $body,
            #[cfg(feature = "timeweb_cloud")]
            AnyProvider::TimewebCloud(ref $client) => $body,
            #[cfg(feature = "vk_cloud")]
            AnyProvider::VkCloud(ref $client) => $body,
            #[cfg(feature = "yandex_360")]
            AnyProvider::Yandex360(ref $client) => $body,
            #[cfg(feature = "yandex_cloud")]
            AnyProvider::YandexCloud(ref $client) => $body,
        }
    };
}

impl AnyProvider {
    /// Builds the client for `id` from stored configuration: `settings` is the text of a JSON
    /// object with the non-secret fields, `credentials` the text of a JSON object with the
    /// secret fields (see [`ProviderMeta::fields`]).
    ///
    /// This is exactly: deserialize both objects, call the client's `new`. An ID whose feature is
    /// off is [`Error::NotCompiled`]. No error quotes a configured value.
    ///
    /// Call it once for a stored account and keep the client while the account's settings and
    /// credentials stay the same: the zone identifiers a client looked up, its access token, the
    /// spacing of its requests and OVHcloud's record of unpublished writes live in the client
    /// ([`AnyProvider`], "One client per account").
    // With every provider compiled in, no arm falls through and the final `NotCompiled` is
    // unreachable. With no provider compiled in, every arm returns `NotCompiled` and the
    // arguments are unused; a build with some providers uses them, so the allowance for every
    // build but the one with all providers hides nothing there.
    #[cfg_attr(feature = "all-providers", allow(unreachable_code))]
    #[cfg_attr(not(feature = "all-providers"), allow(unused_variables))]
    pub fn from_json(
        id: ProviderId,
        settings: &str,
        credentials: &SecretString,
        ctx: &Context,
    ) -> Result<AnyProvider, Error> {
        // An arm returns the client when its feature is on and falls through to `NotCompiled`
        // when it is off.
        match id {
            ProviderId::AcmeDns => {
                #[cfg(feature = "acme_dns")]
                return acme_dns::from_json(settings, credentials, ctx).map(AnyProvider::AcmeDns);
            }
            ProviderId::AzureDns => {
                #[cfg(feature = "azure_dns")]
                return azure_dns::from_json(settings, credentials, ctx).map(AnyProvider::AzureDns);
            }
            ProviderId::Beget => {
                #[cfg(feature = "beget")]
                return beget::from_json(settings, credentials, ctx).map(AnyProvider::Beget);
            }
            ProviderId::CloudRu => {
                #[cfg(feature = "cloud_ru")]
                return cloud_ru::from_json(settings, credentials, ctx).map(AnyProvider::CloudRu);
            }
            ProviderId::Cloudflare => {
                #[cfg(feature = "cloudflare")]
                return cloudflare::from_json(settings, credentials, ctx)
                    .map(AnyProvider::Cloudflare);
            }
            ProviderId::Desec => {
                #[cfg(feature = "desec")]
                return desec::from_json(settings, credentials, ctx).map(AnyProvider::Desec);
            }
            ProviderId::DigitalOcean => {
                #[cfg(feature = "digitalocean")]
                return digitalocean::from_json(settings, credentials, ctx)
                    .map(AnyProvider::DigitalOcean);
            }
            ProviderId::Dnsimple => {
                #[cfg(feature = "dnsimple")]
                return dnsimple::from_json(settings, credentials, ctx).map(AnyProvider::Dnsimple);
            }
            ProviderId::EdgeCenter => {
                #[cfg(feature = "edgecenter")]
                return edgecenter::from_json(settings, credentials, ctx)
                    .map(AnyProvider::EdgeCenter);
            }
            ProviderId::Gandi => {
                #[cfg(feature = "gandi")]
                return gandi::from_json(settings, credentials, ctx).map(AnyProvider::Gandi);
            }
            ProviderId::Gcore => {
                #[cfg(feature = "gcore")]
                return gcore::from_json(settings, credentials, ctx).map(AnyProvider::Gcore);
            }
            ProviderId::GoDaddy => {
                #[cfg(feature = "godaddy")]
                return godaddy::from_json(settings, credentials, ctx).map(AnyProvider::GoDaddy);
            }
            ProviderId::GoogleCloud => {
                #[cfg(feature = "google_cloud")]
                return google_cloud::from_json(settings, credentials, ctx)
                    .map(AnyProvider::GoogleCloud);
            }
            ProviderId::Hetzner => {
                #[cfg(feature = "hetzner")]
                return hetzner::from_json(settings, credentials, ctx).map(AnyProvider::Hetzner);
            }
            ProviderId::Nicru => {
                #[cfg(feature = "nicru")]
                return nicru::from_json(settings, credentials, ctx).map(AnyProvider::Nicru);
            }
            ProviderId::Ovh => {
                #[cfg(feature = "ovh")]
                return ovh::from_json(settings, credentials, ctx).map(AnyProvider::Ovh);
            }
            ProviderId::Porkbun => {
                #[cfg(feature = "porkbun")]
                return porkbun::from_json(settings, credentials, ctx).map(AnyProvider::Porkbun);
            }
            ProviderId::Regru => {
                #[cfg(feature = "regru")]
                return regru::from_json(settings, credentials, ctx).map(AnyProvider::Regru);
            }
            ProviderId::Rfc2136 => {
                #[cfg(feature = "rfc2136")]
                return rfc2136::from_json(settings, credentials, ctx).map(AnyProvider::Rfc2136);
            }
            ProviderId::Route53 => {
                #[cfg(feature = "route53")]
                return route53::from_json(settings, credentials, ctx).map(AnyProvider::Route53);
            }
            ProviderId::SelectelV2 => {
                #[cfg(feature = "selectel_v2")]
                return selectel_v2::from_json(settings, credentials, ctx)
                    .map(AnyProvider::SelectelV2);
            }
            ProviderId::TimewebCloud => {
                #[cfg(feature = "timeweb_cloud")]
                return timeweb_cloud::from_json(settings, credentials, ctx)
                    .map(AnyProvider::TimewebCloud);
            }
            ProviderId::VkCloud => {
                #[cfg(feature = "vk_cloud")]
                return vk_cloud::from_json(settings, credentials, ctx).map(AnyProvider::VkCloud);
            }
            ProviderId::Yandex360 => {
                #[cfg(feature = "yandex_360")]
                return yandex_360::from_json(settings, credentials, ctx)
                    .map(AnyProvider::Yandex360);
            }
            ProviderId::YandexCloud => {
                #[cfg(feature = "yandex_cloud")]
                return yandex_cloud::from_json(settings, credentials, ctx)
                    .map(AnyProvider::YandexCloud);
            }
        }
        Err(Error::not_compiled(id))
    }
}

impl Provider for AnyProvider {
    fn id(&self) -> ProviderId {
        forward!(self, client => client.id())
    }

    fn time_bound(
        &self,
        operation: crate::Operation,
        grace: Option<std::time::Duration>,
    ) -> crate::TimeBound {
        // Without a provider compiled in, the `match` has no arm and the arguments no use.
        let _ = (&operation, &grace);
        forward!(self, client => client.time_bound(operation, grace))
    }

    async fn check<'a>(
        &self,
        zones: impl IntoIterator<Item = &'a DomainName> + Send,
    ) -> Result<CheckReport, Error> {
        erase::check(self, zones).await
    }

    async fn list_zones(&self) -> Result<Vec<ZoneInfo>, Error> {
        erase::list_zones(self).await
    }

    async fn list_rrsets(&self, zone: &DomainName) -> Result<ZoneListing, Error> {
        erase::list_rrsets(self, zone).await
    }

    async fn list_rrsets_with(
        &self,
        zone: &DomainName,
        txt: TxtBoundaries,
    ) -> Result<ZoneListing, Error> {
        erase::list_rrsets_with(self, zone, txt).await
    }

    async fn get_rrset(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
    ) -> Result<Option<RrSet>, Error> {
        erase::get_rrset(self, zone, name, rtype).await
    }

    async fn get_rrset_with(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        txt: TxtBoundaries,
    ) -> Result<Option<RrSet>, Error> {
        erase::get_rrset_with(self, zone, name, rtype, txt).await
    }

    async fn set_rrset(
        &self,
        zone: &DomainName,
        rrset: &RrSet,
        expect: Expect<'_>,
    ) -> Result<SetOutcome, Error> {
        erase::set_rrset(self, zone, rrset, expect).await
    }

    async fn delete_rrset(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        expect: Expect<'_>,
    ) -> Result<DeleteOutcome, Error> {
        erase::delete_rrset(self, zone, name, rtype, expect).await
    }

    async fn add_txt_value(
        &self,
        zone: &DomainName,
        name: &DomainName,
        value: &Txt,
        ttl: Option<RrsetTtl>,
    ) -> Result<AddOutcome, Error> {
        erase::add_txt_value(self, zone, name, value, ttl).await
    }

    async fn remove_txt_value(
        &self,
        zone: &DomainName,
        name: &DomainName,
        value: &Txt,
    ) -> Result<RemoveOutcome, Error> {
        erase::remove_txt_value(self, zone, name, value).await
    }

    async fn staged_state(&self, zone: &DomainName) -> Result<StagedState, Error> {
        erase::staged_state(self, zone).await
    }

    async fn settle_staged(
        &self,
        zone: &DomainName,
        resolution: Resolution<'_>,
    ) -> Result<Settled, Error> {
        erase::settle_staged(self, zone, resolution).await
    }

    async fn get_soa(&self, zone: &DomainName) -> Result<SoaFields, Error> {
        erase::get_soa(self, zone).await
    }

    async fn update_soa(&self, zone: &DomainName, update: &SoaFields) -> Result<SetOutcome, Error> {
        erase::update_soa(self, zone, update).await
    }
}

/// The dispatch of the operations of [`AnyProvider`]: the one place where the future of an
/// operation is boxed.
///
/// Each method of `AnyProvider` awaits what a function here returns: the future of the selected
/// client's operation on the heap, with its type erased ([`Erased`]). Awaited inline instead, the
/// futures of all the clients compiled in would be variants of the future of each method of
/// `AnyProvider`, whose poll then reserves room for every one of them in a build without
/// optimizations, so that its frame grows with the number of providers; and the type of the
/// public future would nest every layer of every client, which proving an application's future
/// `Send` descends through. Behind the box the future of a method of `AnyProvider` holds its
/// arguments and one pointer, its type ends at the box, and the box is `Send` by its declared
/// bound. The cost is one allocation per operation, which makes network requests anyway. The
/// clients' own futures are not boxed: an application that calls a client directly allocates
/// nothing for this.
///
/// Nothing here is `async` and nothing runs before the returned future is polled: the clients'
/// methods only build their futures. The `match` over the variants is in a function of its own
/// (named like the operation), so that its arms, one per provider, take room in a frame that ends
/// before the future is polled, not in the frame of the method's poll; and each arm calls a
/// generic function (the operation's name with `_of`) that builds the client's future in its own
/// frame and moves it into the box, so that no frame holds the futures of all the clients.
// With no provider compiled in every `match` is empty: the arguments are unused and nothing calls
// the functions that build a client's future. The build with all providers has no such
// allowance.
#[cfg_attr(not(feature = "all-providers"), allow(unused_variables, dead_code))]
mod erase {
    use std::future::Future;
    use std::pin::Pin;

    use super::AnyProvider;
    use crate::error::Error;
    use crate::name::DomainName;
    use crate::provider::{
        AddOutcome, CheckReport, DeleteOutcome, Expect, Provider, RemoveOutcome, SetOutcome,
        ZoneInfo, ZoneListing,
    };
    use crate::record::{RecordType, RrSet, RrsetTtl, SoaFields, Txt, TxtBoundaries};
    use crate::staged::{Resolution, Settled, StagedState};

    /// The future of one operation of a client, on the heap and with its type erased.
    pub(super) type Erased<'a, T> = Pin<Box<dyn Future<Output = Result<T, Error>> + Send + 'a>>;

    pub(super) fn check<'f, 'z, Z>(any: &'f AnyProvider, zones: Z) -> Erased<'f, CheckReport>
    where
        Z: IntoIterator<Item = &'z DomainName> + Send + 'f,
        'z: 'f,
    {
        forward!(any, client => check_of(client, zones))
    }

    fn check_of<'f, 'z, P, Z>(client: &'f P, zones: Z) -> Erased<'f, CheckReport>
    where
        P: Provider,
        Z: IntoIterator<Item = &'z DomainName> + Send + 'f,
        'z: 'f,
    {
        Box::pin(client.check(zones))
    }

    pub(super) fn list_zones(any: &AnyProvider) -> Erased<'_, Vec<ZoneInfo>> {
        forward!(any, client => list_zones_of(client))
    }

    fn list_zones_of<P: Provider>(client: &P) -> Erased<'_, Vec<ZoneInfo>> {
        Box::pin(client.list_zones())
    }

    pub(super) fn list_rrsets<'f>(
        any: &'f AnyProvider,
        zone: &'f DomainName,
    ) -> Erased<'f, ZoneListing> {
        forward!(any, client => list_rrsets_of(client, zone))
    }

    fn list_rrsets_of<'f, P: Provider>(
        client: &'f P,
        zone: &'f DomainName,
    ) -> Erased<'f, ZoneListing> {
        Box::pin(client.list_rrsets(zone))
    }

    pub(super) fn list_rrsets_with<'f>(
        any: &'f AnyProvider,
        zone: &'f DomainName,
        txt: TxtBoundaries,
    ) -> Erased<'f, ZoneListing> {
        forward!(any, client => list_rrsets_with_of(client, zone, txt))
    }

    fn list_rrsets_with_of<'f, P: Provider>(
        client: &'f P,
        zone: &'f DomainName,
        txt: TxtBoundaries,
    ) -> Erased<'f, ZoneListing> {
        Box::pin(client.list_rrsets_with(zone, txt))
    }

    pub(super) fn get_rrset_with<'f>(
        any: &'f AnyProvider,
        zone: &'f DomainName,
        name: &'f DomainName,
        rtype: RecordType,
        txt: TxtBoundaries,
    ) -> Erased<'f, Option<RrSet>> {
        forward!(any, client => get_rrset_with_of(client, zone, name, rtype, txt))
    }

    fn get_rrset_with_of<'f, P: Provider>(
        client: &'f P,
        zone: &'f DomainName,
        name: &'f DomainName,
        rtype: RecordType,
        txt: TxtBoundaries,
    ) -> Erased<'f, Option<RrSet>> {
        Box::pin(client.get_rrset_with(zone, name, rtype, txt))
    }

    pub(super) fn get_soa<'f>(any: &'f AnyProvider, zone: &'f DomainName) -> Erased<'f, SoaFields> {
        forward!(any, client => get_soa_of(client, zone))
    }

    fn get_soa_of<'f, P: Provider>(client: &'f P, zone: &'f DomainName) -> Erased<'f, SoaFields> {
        Box::pin(client.get_soa(zone))
    }

    pub(super) fn update_soa<'f>(
        any: &'f AnyProvider,
        zone: &'f DomainName,
        update: &'f SoaFields,
    ) -> Erased<'f, SetOutcome> {
        forward!(any, client => update_soa_of(client, zone, update))
    }

    fn update_soa_of<'f, P: Provider>(
        client: &'f P,
        zone: &'f DomainName,
        update: &'f SoaFields,
    ) -> Erased<'f, SetOutcome> {
        Box::pin(client.update_soa(zone, update))
    }

    pub(super) fn get_rrset<'f>(
        any: &'f AnyProvider,
        zone: &'f DomainName,
        name: &'f DomainName,
        rtype: RecordType,
    ) -> Erased<'f, Option<RrSet>> {
        forward!(any, client => get_rrset_of(client, zone, name, rtype))
    }

    fn get_rrset_of<'f, P: Provider>(
        client: &'f P,
        zone: &'f DomainName,
        name: &'f DomainName,
        rtype: RecordType,
    ) -> Erased<'f, Option<RrSet>> {
        Box::pin(client.get_rrset(zone, name, rtype))
    }

    pub(super) fn set_rrset<'f>(
        any: &'f AnyProvider,
        zone: &'f DomainName,
        rrset: &'f RrSet,
        expect: Expect<'f>,
    ) -> Erased<'f, SetOutcome> {
        forward!(any, client => set_rrset_of(client, zone, rrset, expect))
    }

    fn set_rrset_of<'f, P: Provider>(
        client: &'f P,
        zone: &'f DomainName,
        rrset: &'f RrSet,
        expect: Expect<'f>,
    ) -> Erased<'f, SetOutcome> {
        Box::pin(client.set_rrset(zone, rrset, expect))
    }

    pub(super) fn delete_rrset<'f>(
        any: &'f AnyProvider,
        zone: &'f DomainName,
        name: &'f DomainName,
        rtype: RecordType,
        expect: Expect<'f>,
    ) -> Erased<'f, DeleteOutcome> {
        forward!(any, client => delete_rrset_of(client, zone, name, rtype, expect))
    }

    fn delete_rrset_of<'f, P: Provider>(
        client: &'f P,
        zone: &'f DomainName,
        name: &'f DomainName,
        rtype: RecordType,
        expect: Expect<'f>,
    ) -> Erased<'f, DeleteOutcome> {
        Box::pin(client.delete_rrset(zone, name, rtype, expect))
    }

    pub(super) fn add_txt_value<'f>(
        any: &'f AnyProvider,
        zone: &'f DomainName,
        name: &'f DomainName,
        value: &'f Txt,
        ttl: Option<RrsetTtl>,
    ) -> Erased<'f, AddOutcome> {
        forward!(any, client => add_txt_value_of(client, zone, name, value, ttl))
    }

    fn add_txt_value_of<'f, P: Provider>(
        client: &'f P,
        zone: &'f DomainName,
        name: &'f DomainName,
        value: &'f Txt,
        ttl: Option<RrsetTtl>,
    ) -> Erased<'f, AddOutcome> {
        Box::pin(client.add_txt_value(zone, name, value, ttl))
    }

    pub(super) fn remove_txt_value<'f>(
        any: &'f AnyProvider,
        zone: &'f DomainName,
        name: &'f DomainName,
        value: &'f Txt,
    ) -> Erased<'f, RemoveOutcome> {
        forward!(any, client => remove_txt_value_of(client, zone, name, value))
    }

    fn remove_txt_value_of<'f, P: Provider>(
        client: &'f P,
        zone: &'f DomainName,
        name: &'f DomainName,
        value: &'f Txt,
    ) -> Erased<'f, RemoveOutcome> {
        Box::pin(client.remove_txt_value(zone, name, value))
    }

    pub(super) fn staged_state<'f>(
        any: &'f AnyProvider,
        zone: &'f DomainName,
    ) -> Erased<'f, StagedState> {
        forward!(any, client => staged_state_of(client, zone))
    }

    fn staged_state_of<'f, P: Provider>(
        client: &'f P,
        zone: &'f DomainName,
    ) -> Erased<'f, StagedState> {
        Box::pin(client.staged_state(zone))
    }

    pub(super) fn settle_staged<'f>(
        any: &'f AnyProvider,
        zone: &'f DomainName,
        resolution: Resolution<'f>,
    ) -> Erased<'f, Settled> {
        forward!(any, client => settle_staged_of(client, zone, resolution))
    }

    fn settle_staged_of<'f, P: Provider>(
        client: &'f P,
        zone: &'f DomainName,
        resolution: Resolution<'f>,
    ) -> Erased<'f, Settled> {
        Box::pin(client.settle_staged(zone, resolution))
    }
}

#[cfg(feature = "acme_dns")]
impl From<acme_dns::AcmeDns> for AnyProvider {
    fn from(client: acme_dns::AcmeDns) -> AnyProvider {
        AnyProvider::AcmeDns(client)
    }
}

#[cfg(feature = "azure_dns")]
impl From<azure_dns::AzureDns> for AnyProvider {
    fn from(client: azure_dns::AzureDns) -> AnyProvider {
        AnyProvider::AzureDns(client)
    }
}

#[cfg(feature = "beget")]
impl From<beget::Beget> for AnyProvider {
    fn from(client: beget::Beget) -> AnyProvider {
        AnyProvider::Beget(client)
    }
}

#[cfg(feature = "cloud_ru")]
impl From<cloud_ru::CloudRu> for AnyProvider {
    fn from(client: cloud_ru::CloudRu) -> AnyProvider {
        AnyProvider::CloudRu(client)
    }
}

#[cfg(feature = "cloudflare")]
impl From<cloudflare::Cloudflare> for AnyProvider {
    fn from(client: cloudflare::Cloudflare) -> AnyProvider {
        AnyProvider::Cloudflare(client)
    }
}

#[cfg(feature = "desec")]
impl From<desec::Desec> for AnyProvider {
    fn from(client: desec::Desec) -> AnyProvider {
        AnyProvider::Desec(client)
    }
}

#[cfg(feature = "digitalocean")]
impl From<digitalocean::DigitalOcean> for AnyProvider {
    fn from(client: digitalocean::DigitalOcean) -> AnyProvider {
        AnyProvider::DigitalOcean(client)
    }
}

#[cfg(feature = "dnsimple")]
impl From<dnsimple::Dnsimple> for AnyProvider {
    fn from(client: dnsimple::Dnsimple) -> AnyProvider {
        AnyProvider::Dnsimple(client)
    }
}

#[cfg(feature = "edgecenter")]
impl From<edgecenter::EdgeCenter> for AnyProvider {
    fn from(client: edgecenter::EdgeCenter) -> AnyProvider {
        AnyProvider::EdgeCenter(client)
    }
}

#[cfg(feature = "gandi")]
impl From<gandi::Gandi> for AnyProvider {
    fn from(client: gandi::Gandi) -> AnyProvider {
        AnyProvider::Gandi(client)
    }
}

#[cfg(feature = "gcore")]
impl From<gcore::Gcore> for AnyProvider {
    fn from(client: gcore::Gcore) -> AnyProvider {
        AnyProvider::Gcore(client)
    }
}

#[cfg(feature = "google_cloud")]
impl From<google_cloud::GoogleCloud> for AnyProvider {
    fn from(client: google_cloud::GoogleCloud) -> AnyProvider {
        AnyProvider::GoogleCloud(client)
    }
}

#[cfg(feature = "hetzner")]
impl From<hetzner::Hetzner> for AnyProvider {
    fn from(client: hetzner::Hetzner) -> AnyProvider {
        AnyProvider::Hetzner(client)
    }
}

#[cfg(feature = "nicru")]
impl From<nicru::Nicru> for AnyProvider {
    fn from(client: nicru::Nicru) -> AnyProvider {
        AnyProvider::Nicru(client)
    }
}

#[cfg(feature = "ovh")]
impl From<ovh::Ovh> for AnyProvider {
    fn from(client: ovh::Ovh) -> AnyProvider {
        AnyProvider::Ovh(client)
    }
}

#[cfg(feature = "porkbun")]
impl From<porkbun::Porkbun> for AnyProvider {
    fn from(client: porkbun::Porkbun) -> AnyProvider {
        AnyProvider::Porkbun(client)
    }
}

#[cfg(feature = "regru")]
impl From<regru::Regru> for AnyProvider {
    fn from(client: regru::Regru) -> AnyProvider {
        AnyProvider::Regru(client)
    }
}

#[cfg(feature = "rfc2136")]
impl From<rfc2136::Rfc2136> for AnyProvider {
    fn from(client: rfc2136::Rfc2136) -> AnyProvider {
        AnyProvider::Rfc2136(client)
    }
}

#[cfg(feature = "route53")]
impl From<route53::Route53> for AnyProvider {
    fn from(client: route53::Route53) -> AnyProvider {
        AnyProvider::Route53(client)
    }
}

#[cfg(feature = "selectel_v2")]
impl From<selectel_v2::SelectelV2> for AnyProvider {
    fn from(client: selectel_v2::SelectelV2) -> AnyProvider {
        AnyProvider::SelectelV2(client)
    }
}

#[cfg(feature = "timeweb_cloud")]
impl From<timeweb_cloud::TimewebCloud> for AnyProvider {
    fn from(client: timeweb_cloud::TimewebCloud) -> AnyProvider {
        AnyProvider::TimewebCloud(client)
    }
}

#[cfg(feature = "vk_cloud")]
impl From<vk_cloud::VkCloud> for AnyProvider {
    fn from(client: vk_cloud::VkCloud) -> AnyProvider {
        AnyProvider::VkCloud(client)
    }
}

#[cfg(feature = "yandex_360")]
impl From<yandex_360::Yandex360> for AnyProvider {
    fn from(client: yandex_360::Yandex360) -> AnyProvider {
        AnyProvider::Yandex360(client)
    }
}

#[cfg(feature = "yandex_cloud")]
impl From<yandex_cloud::YandexCloud> for AnyProvider {
    fn from(client: yandex_cloud::YandexCloud) -> AnyProvider {
        AnyProvider::YandexCloud(client)
    }
}
