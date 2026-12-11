"""Offline regression tests for probe cleanup. Run with python3 live/tests/test_probe_cleanup.py."""

import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest
from urllib.parse import parse_qs, urlencode, urlsplit


SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
ZONE = "series.example"
PROBE_ZONE = "zw-p050-12345678.com"
CF = "/client/v4/zones"
YC = "/dns/v1/zones"
GC = "/dns/v2/zones"
GD = f"/v3/domains/zones/{ZONE}/dns-records"
GD_LABEL = "zw-gdp-1234567890abcdef"
GD_PAT = "fixture-secret-pat"


def gd_filter(name, rtype="TXT"):
    return f"GET {GD}?name={name}&type={rtype}&page=1&pageSize=2"


def gd_record(name, identifier="rec-owned", data="zw-page-1"):
    return {"recordId": identifier, "name": name, "type": "TXT", "data": data, "ttl": 600}


def gd_page(*items, links=()):
    return {"items": list(items), "links": list(links)}


def fake_curl():
    """Record every attempted request and reply from a queue. Never open a socket."""
    args = sys.argv[2:]
    url = urlsplit(args[-1])
    method = "POST" if "--data-binary" in args else "GET"
    if "-X" in args:
        method = args[args.index("-X") + 1]
    trusted = {"api.cloudflare.com", "api.digitalocean.com", "api.gcore.com", "api.reg.ru", "api.godaddy.com",
               "dns.api.cloud.yandex.net", "iam.api.cloud.yandex.net", "operation.api.cloud.yandex.net"}
    target = url.path if url.scheme == "https" and url.netloc in trusted else "UNTRUSTED_ORIGIN"
    query = parse_qs(url.query)
    if target == GD and url.query:
        target += "?" + url.query
    if "offset" in query:
        target += "?" + url.query
    elif "pageToken" in query:
        target += "?" + urlencode({"pageToken": query["pageToken"][0]})
    elif (url.path == CF and query.get("name", [""])[0].startswith("contains:")) or url.path == "/v2/domains":
        target += "?" + urlencode({"page": query.get("page", ["1"])[0]})
    sys.stdin.buffer.read()
    log = Path(os.environ["TMPDIR"]) / "requests"
    index = len(log.read_text().splitlines())
    with log.open("a") as out:
        print(method, target, file=out)
    plan = json.loads((log.parent / "plan.json").read_text())
    if index >= len(plan) or plan[index][0] != f"{method} {target}":
        status, body = 500, {"error": "unexpected request"}
    else:
        _, status, body = plan[index]
    print(json.dumps(body))
    print(status, end="")


def cf_success(result):
    return {"success": True, "result": result, "errors": []}


CF_START = (f"GET {CF}", 200, cf_success([
    {"name": ZONE, "id": "series-id", "status": "active", "account": {"id": "account"}}
]))
YC_START = [
    ("POST /iam/v1/tokens", 200, {"iamToken": "synthetic-token"}),
    (f"GET {YC}", 200, {"dnsZones": [{"id": "series-id", "zone": ZONE + ".", "publicVisibility": {}}]}),
]


class ProbeCleanupTests(unittest.TestCase):
    def run_probe(self, provider, mode, plan, *, ledger=None):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            binaries = root / "bin"
            binaries.mkdir()
            for name, body in {
                "curl": f"exec {shlex.quote(sys.executable)} {shlex.quote(str(Path(__file__).resolve()))} --curl \"$@\"",
                "dig": "echo ns.fixture.example.",
                "openssl": 'cat >/dev/null; if [ "$*" = "rand -hex 8" ]; then echo 1234567890abcdef; else echo 12345678; fi',
                "sleep": "exit 0",
            }.items():
                command = binaries / name
                command.write_text("#!/bin/sh\n" + body + "\n")
                command.chmod(0o700)
            config = {
                "ZONE": ZONE, "PREFIX": "zw", "APEX_ZONE": PROBE_ZONE,
                "SETTINGS": json.dumps({"folder_id": "folder", "username": "fixture"}),
                "CREDENTIALS": json.dumps({"api_token": GD_PAT if provider == "godaddy" else "fixture",
                                           "password": "fixture",
                                           "authorized_key": {"id": "key", "service_account_id": "account",
                                                              "private_key": "fixture"}}),
            }
            envfile = root / "fixture.env"
            envfile.write_text("".join(f"ZONEWRIGHT_LIVE_{provider.upper()}_{k}='{v}'\n" for k, v in config.items()))
            envfile.chmod(0o600)
            (root / "plan.json").write_text(json.dumps(plan))
            log = root / "requests"
            log.touch()
            path = f"{binaries}:/usr/bin:/bin"
            if sys.platform == "darwin":
                # The probes use Bash 4+ and GNU stat syntax. Keep the fixture commands first.
                path = f"{binaries}:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"
                stat = binaries / "stat"
                stat.write_text('#!/bin/sh\n[ "$1 $2" = "-c %a" ] || exit 2\nexec /usr/bin/stat -f %Lp "$3"\n')
                stat.chmod(0o700)
            env = {"HOME": temp, "TMPDIR": temp, "XDG_RUNTIME_DIR": temp,
                   "PATH": path, "ZW_LIVE_ENV": str(envfile),
                   "ZW_LIVE_LOGS": temp}
            if provider == "godaddy":
                args = ["bash", SCRIPTS / "live-probe-std-godaddy.sh", *mode.split()]
                if ledger is not None:
                    ledger_path = root / "probe.ids"
                    ledger_path.write_text(ledger)
                    ledger_path.chmod(0o600)
                    args.append(ledger_path)
            else:
                args = ["bash", SCRIPTS / f"live-probe-050-{provider}.sh", mode]
            result = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True,
                                    text=True, env=env, timeout=30)
            self.assertNotIn(GD_PAT, result.stdout + result.stderr)
            for probe_log in root.glob("*-godaddy-*.log"):
                self.assertNotIn(GD_PAT, probe_log.read_text())
            self.assertEqual(log.read_text().splitlines(), [request for request, _, _ in plan], result.stdout)
            self.assertTrue(result.stdout.splitlines()[-1].startswith("summary:"), result.stdout)
            return result.returncode, result.stdout.splitlines()[-1]

    def test_failed_listing_cannot_authorize_deletions(self):
        # Even a plausible deletion candidate included in an error response must be ignored.
        bad_zone = {"name": PROBE_ZONE, "id": "untrusted"}
        rrsets = f"GET {GC}/{ZONE}/rrsets?offset=0&limit=1000"
        cases = {
            "cloudflare": ([CF_START, (f"GET {CF}/series-id/dns_records", 200, cf_success([
                                {"id": "test-record", "name": f"a.zw-p050-12345678.{ZONE}", "type": "TXT"}])),
                            (f"GET {CF}?page=1", 500, cf_success([bad_zone]))], "zone listing failed"),
            "yandex_cloud": ([*YC_START, (f"GET {YC}/series-id:listRecordSets", 200, {"recordSets": [
                                {"name": f"a.zw-p050-12345678.{ZONE}.", "type": "TXT", "ttl": "60", "data": ["fixture"]}]}),
                              (f"GET {YC}", 500, {"dnsZones": [{"id": "untrusted", "zone": PROBE_ZONE + ".",
                                                                 "name": "zw-p050-12345678"}]})], "zone listing failed"),
            "digitalocean": ([("GET /v2/domains?page=1", 500, {"domains": [bad_zone]})], "domain listing failed"),
            "gcore": ([(rrsets, 200, {"rrsets": []}),
                       (f"GET {GC}?offset=0&limit=1000", 500, {"zones": [bad_zone]})], "zone listing not verified"),
            # reg.ru's read is a POST; the operation name distinguishes it from a mutation.
            "regru": ([("POST /api/regru2/zone/get_resource_records", 200,
                        {"result": "error", "error_code": "ACCESS_DENIED"})], "record listing failed"),
        }
        for provider, (plan, diagnostic) in cases.items():
            with self.subTest(provider=provider):
                code, summary = self.run_probe(provider, "cleanup", plan)
                self.assertNotEqual(code, 0)
                self.assertIn(diagnostic, summary.lower())

    def test_rate_refusal_during_listing_is_reported_without_more_requests(self):
        rrsets = f"GET {GC}/{ZONE}/rrsets?offset=0&limit=1000"
        cases = {
            "cloudflare": ([CF_START, (f"GET {CF}/series-id/dns_records", 200, cf_success([])),
                            (f"GET {CF}?page=1", 429, {"success": False})], "zone listing failed"),
            "yandex_cloud": ([*YC_START, (f"GET {YC}/series-id:listRecordSets", 200, {}),
                              (f"GET {YC}", 429, {"error": "throttled"})], "zone listing failed"),
            "gcore": ([(rrsets, 200, {"rrsets": []}),
                       (f"GET {GC}?offset=0&limit=1000", 429, {})], "zone listing not verified"),
            "digitalocean": ([("GET /v2/domains?page=1", 429, {})], "domain listing failed"),
            "regru": ([("POST /api/regru2/zone/get_resource_records", 200,
                        {"result": "error", "error_code": "EXCEEDED_ALLOWED_CONNECTION_RATE"})],
                      "record listing failed"),
        }
        for provider, (plan, diagnostic) in cases.items():
            with self.subTest(provider=provider):
                code, summary = self.run_probe(provider, "cleanup", plan)
                self.assertEqual(code, 3)
                self.assertIn(diagnostic, summary.lower())

    def test_gcore_truncated_listing_does_not_delete_first_page_matches(self):
        plan = [(f"GET {GC}/{ZONE}/rrsets?offset=0&limit=1000", 200, {"rrsets": []}),
                (f"GET {GC}?offset=0&limit=1000", 200, {"zones": [{"name": PROBE_ZONE}], "total_amount": 2}),
                (f"GET {GC}?offset=1&limit=1000", 200, {"zones": [], "total_amount": 2})]
        code, summary = self.run_probe("gcore", "cleanup", plan)
        self.assertNotEqual(code, 0)
        self.assertIn("ZONE LISTING NOT VERIFIED", summary)

    def test_gcore_processes_matches_from_both_pages(self):
        rrsets = f"GET {GC}/{ZONE}/rrsets?offset=0&limit=1000"
        first = f"GET {GC}?offset=0&limit=1000"
        second = f"GET {GC}?offset=1&limit=1000"
        other = "zw-p050-23456789.com"
        plan = [(rrsets, 200, {"rrsets": []}),
                (first, 200, {"zones": [{"name": PROBE_ZONE}], "total_amount": 2}),
                (second, 200, {"zones": [{"name": other}], "total_amount": 2}),
                (f"DELETE {GC}/{PROBE_ZONE}", 204, {}), (f"DELETE {GC}/{other}", 204, {}),
                (first, 200, {"zones": [], "total_amount": 0})]
        code, summary = self.run_probe("gcore", "cleanup", plan)
        self.assertEqual(code, 0)
        self.assertIn("2 zones acknowledged deleted", summary)

    def test_valid_collections_allow_only_matching_deletions(self):
        get_records = "POST /api/regru2/zone/get_resource_records"
        remove = "POST /api/regru2/zone/remove_record"
        rr = {"subname": "a.zw-p050-12345678", "rectype": "TXT", "content": "fixture"}
        for n in (0, 1):
            reg_domain = {"result": "success", "rrs": [rr] * n}
            domain_list = {"domains": [{"name": "other.example"}] + [{"name": PROBE_ZONE}] * n}
            cases = (
                ("regru", [(get_records, 200, {"result": "success", "answer": {"domains": [reg_domain]}})]
                 + [(remove, 200, {"result": "success"})] * n, f"{n} records removed"),
                ("digitalocean", [("GET /v2/domains?page=1", 200, domain_list)]
                 + [(f"DELETE /v2/domains/{PROBE_ZONE}", 204, {})] * n, f"{n} domains deleted"),
            )
            for provider, plan, outcome in cases:
                with self.subTest(provider=provider, matching_entries=n):
                    code, summary = self.run_probe(provider, "cleanup", plan)
                    self.assertEqual(code, 0)
                    self.assertIn(outcome, summary)

    def test_zone_cleanup_reads_the_last_page_before_deleting(self):
        target_id = "0123456789abcdef0123456789abcdef"
        target = {"id": target_id, "name": PROBE_ZONE}
        other = {"id": "other-id", "name": "_acme-challenge.other.example"}
        yc_target = {"id": target_id, "zone": PROBE_ZONE + ".", "name": "zw-p050-12345678",
                     "publicVisibility": {}}
        token = "next+/=&"
        token_page = f"GET {YC}?" + urlencode({"pageToken": token})
        do_next = {"pages": {"next": "https://untrusted.invalid/v2/domains?page=2"}}

        def cf_page(rows):
            return dict(cf_success(rows), result_info={"total_pages": 2})

        for late_failure in (False, True):
            first, final = (target, other) if late_failure else (other, target)
            second_status = 500 if late_failure else 200
            cf_list = [
                CF_START, (f"GET {CF}/series-id/dns_records", 200, cf_success([])),
                (f"GET {CF}?page=1", 200, cf_page([first])),
                (f"GET {CF}?page=2", second_status, cf_page([final])),
            ]
            # Even the configured series zone can occur after the first page.
            yc_other = {"id": other["id"], "zone": other["name"] + "."}
            yc_first, yc_final = (yc_target, yc_other) if late_failure else (yc_other, yc_target)
            private = {"id": "private-id", "zone": PROBE_ZONE + ".", "name": yc_target["name"],
                       "privateVisibility": {}}
            yc_list = [
                YC_START[0], (f"GET {YC}", 200, {"dnsZones": [yc_other], "nextPageToken": token}),
                (token_page, 200, YC_START[1][2]),
                (f"GET {YC}/series-id:listRecordSets", 200, {}),
                (f"GET {YC}", 200, {"dnsZones": [yc_first, private], "nextPageToken": token}),
                (token_page, second_status, {"dnsZones": [yc_final]}),
            ]
            do_list = [
                ("GET /v2/domains?page=1", 200,
                 {"domains": [first], "links": do_next, "meta": {"total": 2}}),
                ("GET /v2/domains?page=2", second_status,
                 {"domains": [final], "meta": {"total": 2}}),
            ]
            for provider, pages, delete, noun in [
                ("cloudflare", cf_list, (f"DELETE {CF}/{target_id}", 200, cf_success({"id": target_id})), "zones"),
                ("yandex_cloud", yc_list, (f"DELETE {YC}/{target_id}", 200, {"done": True}), "zones"),
                ("digitalocean", do_list, (f"DELETE /v2/domains/{PROBE_ZONE}", 204, {}), "domains"),
            ]:
                with self.subTest(provider=provider, late_failure=late_failure):
                    code, summary = self.run_probe(provider, "cleanup", pages if late_failure else [*pages, delete])
                    if late_failure:
                        self.assertNotEqual(code, 0)
                        self.assertIn("listing failed", summary)
                    else:
                        self.assertEqual(code, 0, summary)
                        self.assertIn(f"1 {noun} deleted", summary)

    def test_inconsistent_zone_pages_never_authorize_cleanup(self):
        target = {"id": "test-id", "name": PROBE_ZONE}
        cf_first = dict(cf_success([target]), result_info={"total_pages": 2})
        cf_second = dict(cf_success([]), result_info={"total_pages": 3})
        yc_page = {"dnsZones": [{"id": "test-id", "zone": PROBE_ZONE + ".",
                                 "publicVisibility": {}, "name": "zw-p050-12345678"}],
                   "nextPageToken": "same"}
        plans = {
            "cloudflare": [CF_START, (f"GET {CF}/series-id/dns_records", 200, cf_success([])),
                           (f"GET {CF}?page=1", 200, cf_first), (f"GET {CF}?page=2", 200, cf_second)],
            "yandex_cloud": [*YC_START, (f"GET {YC}/series-id:listRecordSets", 200, {}),
                             (f"GET {YC}", 200, yc_page), (f"GET {YC}?pageToken=same", 200, yc_page)],
            "digitalocean": [("GET /v2/domains?page=1", 200, {"domains": [target], "meta": {"total": 2},
                              "links": {"pages": {"next": "https://api.digitalocean.com/v2/domains?page=2"}}}),
                             ("GET /v2/domains?page=2", 200, {"domains": [target], "meta": {"total": 2}})],
        }
        for provider, plan in plans.items():
            with self.subTest(provider=provider):
                code, summary = self.run_probe(provider, "cleanup", plan)
                self.assertNotEqual(code, 0)
                self.assertIn("listing failed", summary)

    def test_cloudflare_does_not_forget_a_zone_after_failed_verification(self):
        # A nonzero price takes the real probe straight from creation to its EXIT cleanup.
        created = {"id": "throwaway-id", "name": PROBE_ZONE, "plan": {"price": 1}}
        old = f"{CF}/throwaway-id"
        start = [CF_START, (f"GET {CF}", 200, cf_success([])), (f"POST {CF}", 200, cf_success(created))]
        plan = [*start, (f"DELETE {old}", 200, cf_success({"id": "throwaway-id"})),
                (f"GET {old}", 404, {"success": False})]
        _, summary = self.run_probe("cloudflare", "apex", plan)
        self.assertNotIn("NOT CONFIRMED", summary)
        for old_status, by_id, list_status, listing, retained in [
            (500, {"success": False}, 500, {"success": False}, True),
            (403, {"success": False}, 403, {"success": False}, True),
            (500, {"success": False}, 200, cf_success([]), True),
            (400, {"success": False, "errors": [{"code": 1001}]}, 200, {"success": True}, True),
            (400, {"success": False, "errors": [{"code": 1001}]}, 200, cf_success([]), False),
        ]:
            with self.subTest(old_status=old_status, listing=listing):
                plan = [*start, (f"DELETE {old}", 200, cf_success({"id": "throwaway-id"})),
                        (f"GET {old}", old_status, by_id), (f"GET {CF}", list_status, listing)]
                _, summary = self.run_probe("cloudflare", "apex", plan)
                self.assertEqual("throwaway-id" in summary, retained, summary)
                self.assertEqual("NOT CONFIRMED" in summary, retained, summary)

    def test_godaddy_uncertain_post_is_read_not_replayed(self):
        name = f"page-1.{GD_LABEL}"
        next_name = f"page-2.{GD_LABEL}"
        start = [(gd_filter(name), 200, gd_page()),
                 (f"POST {GD}", 502, {"recordId": "id-in-error", "message": GD_PAT})]
        # A single matching record is eligible for cleanup; the ID in the error body is not.
        plan = [*start, (gd_filter(name), 200, gd_page(gd_record(name))),
                (gd_filter(next_name), 500, gd_page()),
                (f"DELETE {GD}/rec-owned", 204, {})]
        code, _ = self.run_probe("godaddy", "page make", plan)
        self.assertNotEqual(code, 0)
        for items in ([],
                      [gd_record(f"somewhere-else.{GD_LABEL}")],
                      [gd_record(name, data="foreign")],
                      [gd_record(name, identifier="../foreign")],
                      [gd_record(name), gd_record(name, identifier="rec-other")]):
            with self.subTest(items=items):
                plan = [*start, (gd_filter(name), 200, gd_page(*items))]
                code, _ = self.run_probe("godaddy", "page make", plan)
                self.assertNotEqual(code, 0)

    def test_godaddy_rate_refusal_stops_even_known_id_cleanup(self):
        name = f"page-1.{GD_LABEL}"
        plan = [(gd_filter(name), 200, gd_page()),
                (f"POST {GD}", 201, gd_record(name)),
                (gd_filter(f"page-2.{GD_LABEL}"), 429, {"message": "limited"})]
        code, summary = self.run_probe("godaddy", "page make", plan)
        self.assertNotEqual(code, 0)
        self.assertIn("1 cleanup failures", summary)

    def test_godaddy_drop_requires_exact_ledger_scope_and_a_complete_check(self):
        name = f"page-1.{GD_LABEL}"
        extra = f"page-2.{GD_LABEL}"
        ledger = f"{ZONE}\t{GD_LABEL}\nrec-owned\t{name}\tTXT\n"
        verified = (gd_filter(name), 200, gd_page(gd_record(name)))
        code, _ = self.run_probe("godaddy", "page drop",
                                 [verified, (f"DELETE {GD}/rec-owned", 204, {})], ledger=ledger)
        self.assertEqual(code, 0)
        invalid = [
            (f"rec-outside\t{extra}.foreign\tTXT\n", []),
            (f"rec-next\t{extra}\tTXT\n", [(gd_filter(extra), 500, gd_page(gd_record(extra, "rec-next")))]),
            (f"rec-next\t{extra}\tTXT\n", [(gd_filter(extra), 200, gd_page(gd_record(extra, "rec-foreign")))]),
            (f"rec-next\t{extra}\tTXT\n", [(gd_filter(extra), 200, gd_page(
                gd_record(extra, "rec-next"), links=[{"rel": "next", "href": "https://example.net"}],
            ))]),
        ]
        for suffix, remaining in invalid:
            with self.subTest(suffix=suffix, remaining=remaining):
                code, _ = self.run_probe("godaddy", "page drop", [verified, *remaining], ledger=ledger + suffix)
                self.assertNotEqual(code, 0)


if __name__ == "__main__":
    if sys.argv[1:] and sys.argv[1] == "--curl":
        fake_curl()
    else:
        unittest.main()
