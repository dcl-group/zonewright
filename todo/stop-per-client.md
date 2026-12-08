# The stop and the time bounds, per client

Follows the maintainer's decisions of 2026-12-08 on items 4 and 5 of an application's request
(design section 3.9, section 13.3, decision 137). The shared core is done: `src/stop.rs`, the error
kind, the transport, the poller, the locks and the layers observe a stop for every client, and
`stop::conclude` turns any error of a call that observed a stop into `Error::Stopped`, so no client
can map a stop to another kind. nic.ru, acme-dns, RFC 2136, OVHcloud and Timeweb Cloud are done.
What is left:

## Tests (`tests/stop.rs`, harness `tests/common/stop.rs`)

Done: Cloudflare (add, remove of a value two records hold, a deadline), deSEC (add, remove), Route
53 (add with polls), nic.ru (`tests/nicru_stop.rs`), RFC 2136 (`tests/rfc2136_stop.rs`), OVHcloud
(add, remove of a value two records hold, `set_rrset` of a two-member set and of a CNAME, the grace
period and `unsettled`, the read pause), Timeweb Cloud (only its create at a new subdomain and the
grace period there), acme-dns (before the call, the pace wait, the send in flight), Azure DNS,
Beget, Cloud.ru, DigitalOcean, DNSimple, EdgeCenter, Gandi and Gcore (`tests/stop_clients_a.rs`),
Google Cloud DNS, Hetzner, Porkbun, reg.ru, Selectel v2, VK Cloud, Yandex 360 and Yandex Cloud (with
its read after a refusal) (`tests/stop_clients_b.rs`). To do, one function per client with the same
matrix (a stop with each request in flight, the judgment of `common::stop::judge`, a repeat
converges), for add and remove of a TXT value and for `set_rrset` of a two-member set where the
client has record-level operations, and for a singleton replacement (CNAME) at the per-record
clients:

- per record: Timeweb Cloud.
