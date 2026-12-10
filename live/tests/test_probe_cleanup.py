"""Offline regression tests for probe cleanup. Run with python3 live/tests/test_probe_cleanup.py."""

import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest
from urllib.parse import urlsplit


SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
ZONE = "series.example"
PROBE_ZONE = "zw-p050-12345678.com"
CF = "/client/v4/zones"
YC = "/dns/v1/zones"
GC = "/dns/v2/zones"


def fake_curl():
    """Record every attempted request and reply from a queue. Never open a socket."""
    args = sys.argv[2:]
    url = urlsplit(args[-1])
    method = "POST" if "--data-binary" in args else "GET"
    if "-X" in args:
        method = args[args.index("-X") + 1]
    target = url.path + ("?" + url.query if url.query.startswith("offset=") else "")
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
    def run_probe(self, provider, mode, plan):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            binaries = root / "bin"
            binaries.mkdir()
            for name, body in {
                "curl": f"exec {shlex.quote(sys.executable)} {shlex.quote(str(Path(__file__).resolve()))} --curl \"$@\"",
                "dig": "echo ns.fixture.example.",
                "openssl": "cat >/dev/null; echo 12345678",
                "sleep": "exit 0",
            }.items():
                command = binaries / name
                command.write_text("#!/bin/sh\n" + body + "\n")
                command.chmod(0o700)
            config = {
                "ZONE": ZONE, "PREFIX": "zw", "APEX_ZONE": PROBE_ZONE,
                "SETTINGS": json.dumps({"folder_id": "folder", "username": "fixture"}),
                "CREDENTIALS": json.dumps({"api_token": "fixture", "password": "fixture",
                                           "authorized_key": {"id": "key", "service_account_id": "account",
                                                              "private_key": "fixture"}}),
            }
            envfile = root / "fixture.env"
            envfile.write_text("".join(f"ZONEWRIGHT_LIVE_{provider.upper()}_{k}='{v}'\n" for k, v in config.items()))
            envfile.chmod(0o600)
            (root / "plan.json").write_text(json.dumps(plan))
            log = root / "requests"
            log.touch()
            env = {"HOME": temp, "TMPDIR": temp, "XDG_RUNTIME_DIR": temp,
                   "PATH": f"{binaries}:/usr/bin:/bin", "ZW_LIVE_ENV": str(envfile),
                   "ZW_LIVE_LOGS": temp}
            result = subprocess.run(["bash", SCRIPTS / f"live-probe-050-{provider}.sh", mode],
                                    stdin=subprocess.DEVNULL, capture_output=True, text=True, env=env, timeout=30)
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
                            (f"GET {CF}", 500, cf_success([bad_zone]))], "zone listing failed"),
            "yandex_cloud": ([*YC_START, (f"GET {YC}/series-id:listRecordSets", 200, {"recordSets": [
                                {"name": f"a.zw-p050-12345678.{ZONE}.", "type": "TXT", "ttl": "60", "data": ["fixture"]}]}),
                              (f"GET {YC}", 500, {"dnsZones": [{"id": "untrusted", "zone": PROBE_ZONE + ".",
                                                                 "name": "zw-p050-12345678"}]})], "zone listing failed"),
            "digitalocean": ([("GET /v2/domains", 500, {"domains": [bad_zone]})], "domain listing failed"),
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
                            (f"GET {CF}", 429, {"success": False})], "zone listing failed"),
            "yandex_cloud": ([*YC_START, (f"GET {YC}/series-id:listRecordSets", 200, {}),
                              (f"GET {YC}", 429, {"error": "throttled"})], "zone listing failed"),
            "gcore": ([(rrsets, 200, {"rrsets": []}),
                       (f"GET {GC}?offset=0&limit=1000", 429, {})], "zone listing not verified"),
            "digitalocean": ([("GET /v2/domains", 429, {})], "domain listing failed"),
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
                ("digitalocean", [("GET /v2/domains", 200, domain_list)]
                 + [(f"DELETE /v2/domains/{PROBE_ZONE}", 204, {})] * n, f"{n} domains deleted"),
            )
            for provider, plan, outcome in cases:
                with self.subTest(provider=provider, matching_entries=n):
                    code, summary = self.run_probe(provider, "cleanup", plan)
                    self.assertEqual(code, 0)
                    self.assertIn(outcome, summary)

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


if __name__ == "__main__":
    if sys.argv[1:] and sys.argv[1] == "--curl":
        fake_curl()
    else:
        unittest.main()
