"""Offline baseline regressions: python3 live/tests/test_baseline_godaddy.py."""

import json
import os
from pathlib import Path
import shlex
import stat
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "live-baseline-godaddy.py"
ZONE = "populated.example"
TOKEN = "fixture-sensitive-token"
PREFIX = "zw-fixture"
HOSTS = ["ns22.domaincontrol.com.", "ns12.domaincontrol.com."]
SOA_DATA = f"{HOSTS[0]} hostmaster.{ZONE}. 123 28800 7200 604800 600"


def record(identifier, name, kind="TXT", data="fixture text", **extra):
    return dict(recordId=identifier, name=name, type=kind, data=data, ttl=600, **extra)


def page(*items, more=False, **totals):
    return {"items": list(items), "links": [{"rel": "next", "href": "https://untrusted.example/?page=99"}]
            if more else [], **totals}


def fake_command(kind, args):
    """Consume one expected DNS or API read. These replacements cannot use the network."""
    root = Path.cwd()
    consumed = root / "consumed"
    index = len(consumed.read_text().splitlines())
    expected_kind, expected_target, status, reply = json.loads((root / "plan").read_text())[index]
    print(f"unredacted diagnostic {ZONE} {TOKEN} {HOSTS[0]}", file=sys.stderr)
    assert kind == expected_kind
    if kind == "curl":
        assert args[0] == "-q" and "--location" not in args and "-L" not in args
        assert args[args.index("-X") + 1] == "GET" and args[args.index("-K") + 1] == "-"
        assert TOKEN not in " ".join(args)
        assert sys.stdin.read() == f'header = "Authorization: Bearer {TOKEN}"\n'
        assert args[-1] == (f"https://api.godaddy.com/v3/domains/zones/{ZONE}/dns-records"
                            f"?page={expected_target}&pageSize=100&totalRequired=true")
    else:
        name, rtype = expected_target
        assert args[:4] == ["-r", f"@{name}", f"{ZONE}.", rtype]
        assert ("+norecurse" in args) == (rtype == "SOA")
    with consumed.open("a") as out:
        print(kind, file=out)
    if kind == "dig":
        print(reply)
        return status
    if reply == "oversized":
        print(TOKEN + "x" * (4 * 1024 * 1024))
    else:
        print(json.dumps(reply))
    print(status, end="")
    return 0


def dns(server, kind, answers, *, status="NOERROR", flags="qr rd ra", code=0):
    text = (f";; ->>HEADER<<- opcode: QUERY, status: {status}, id: 700\n"
            f";; flags: {flags}; QUERY: 1, ANSWER: {len(answers)}, AUTHORITY: 0, ADDITIONAL: 0\n"
            + "\n".join(f"{ZONE}.\t600\tIN\t{kind}\t{answer}" for answer in answers))
    return "dig", [server, kind], code, text


def delegated():
    return [dns("1.1.1.1", "NS", [host.upper() for host in HOSTS]),
            *(dns(host, "SOA", [SOA_DATA], flags="qr aa") for host in sorted(HOSTS))]


def response(number, body, status=200):
    return "curl", number, status, body


class GoDaddyBaselineTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = root = Path(temp.name)
        self.envfile = root / "fixture.env"
        self.envfile.write_text(
            f"ZONEWRIGHT_LIVE_GODADDY_ZONE='{ZONE.upper()}.'\n"
            f"ZONEWRIGHT_LIVE_GODADDY_CREDENTIALS='{json.dumps({'api_token': TOKEN})}'\n"
            f"ZONEWRIGHT_LIVE_GODADDY_PREFIX='{PREFIX}'\n"
            "ZONEWRIGHT_LIVE_GODADDY_SETTINGS=$(touch unexpected-shell-side-effect)\n"
            "ZONEWRIGHT_LIVE_OTHER_ZONE='unrelated.example'\n")
        self.envfile.chmod(0o600)
        self.baseline = root / "baseline"
        for name in ("curl", "dig"):
            fake = root / name
            fake.write_text(f"#!/bin/sh\nexec {shlex.quote(sys.executable)} "
                            f"{shlex.quote(str(Path(__file__).resolve()))} --fake {name} \"$@\"\n")
            fake.chmod(0o700)

    def invoke(self, mode, plan, *, succeeds, diagnostic):
        (self.root / "plan").write_text(json.dumps(plan))
        consumed = self.root / "consumed"
        consumed.write_text("")
        result = subprocess.run([sys.executable, SCRIPT, mode, self.baseline], cwd=self.root,
                                env={"PATH": f"{self.root}:{os.defpath}", "HOME": str(self.root),
                                     "ZW_LIVE_ENV": str(self.envfile)},
                                capture_output=True, text=True, timeout=10, stdin=subprocess.DEVNULL)
        output = result.stdout + result.stderr
        self.assertEqual(result.returncode == 0, succeeds, output)
        self.assertIn(diagnostic, output)
        self.assertEqual(consumed.read_text().splitlines(), [step[0] for step in plan], output)
        for private in (ZONE, TOKEN, *HOSTS, "first-record-id", "second-record-id", PREFIX, str(self.baseline)):
            self.assertNotIn(private, output)
        self.assertFalse((self.root / "unexpected-shell-side-effect").exists())
        return output

    def test_paginated_snapshot_is_stable_and_only_ignores_soa_serial(self):
        a = record("first-record-id", "@", "SOA", SOA_DATA, annotation={"x": [1, 2], "y": True})
        b = record("second-record-id", "primary", "MX", "mail.example.", priority=10)
        counts = dict(totalPages=2, totalItems=2)
        self.invoke("capture", [*delegated(), response(1, page(a, more=True, **counts)), response(2, page(b, **counts))],
                    succeeds=True, diagnostic="baseline captured")
        self.assertEqual(stat.S_IMODE(self.baseline.stat().st_mode), 0o600)
        for secret in (ZONE, TOKEN, a["recordId"], b["recordId"], a["data"]):
            self.assertNotIn(secret, self.baseline.read_text())
        a["data"] = SOA_DATA.replace(" 123 ", " 1234567 ")
        a["annotation"] = {"y": True, "x": [1, 2]}
        self.invoke("compare", [*delegated(), response(1, page(b, **counts)), response(2, page(a, **counts))],
                    succeeds=True, diagnostic="zone matches baseline")
        for changed in (dict(a, data=a["data"].replace(" 7200 ", " 7201 ")), dict(a, ttl=601),
                        dict(a, annotation={"x": [2, 1], "y": True}), dict(a, recordId="replacement-id")):
            with self.subTest(changed=changed):
                self.invoke("compare", [*delegated(), response(1, page(b, changed))],
                            succeeds=False, diagnostic="zone records differ")

    def test_leftovers_count_exact_generated_owner_roots(self):
        suffix = "1234567890abcdef"
        shell = f"{PREFIX}-gdp-{suffix}"
        tests = [record("one", shell), record("two", f"*._tcp.{shell}.{ZONE}."),
                 record("three", f"{PREFIX}-{suffix}"), record("four", f"_zw-live-{suffix}"),
                 record("five", f"zw-live-{suffix}")]
        ordinary = [record("six", f"{shell}0"), record("seven", f"{shell}.ordinary"),
                    record("eight", f"pre-{shell}"), record("nine", f"{PREFIX}-ordinary"),
                    record("ten", f"{shell}.other.example.")]
        self.invoke("capture", [*delegated(), response(1, page(*ordinary))],
                    succeeds=True, diagnostic="records: 5; test records: 0; test labels: 0")
        self.invoke("compare", [*delegated(), response(1, page(*ordinary, *tests))],
                    succeeds=False, diagnostic="records: 10; test records: 5; test labels: 4")
        self.baseline.unlink()
        self.invoke("capture", [*delegated(), response(1, page(*tests))],
                    succeeds=False, diagnostic="test records are still present")
        self.assertFalse(self.baseline.exists())

    def test_incomplete_or_untrusted_reads_never_capture(self):
        a = record("first-record-id", "@", "SOA", "")
        cases = [([response(1, page(a, more=True)), response(2, page(a))], "duplicate"),
                 ([response(1, page(a, more=True)), response(2, page())], "empty continuation"),
                 ([response(1, page(dict(a, recordId="../../unexpected")))], "invalid GoDaddy DNS record identifier"),
                 ([response(1, page(a, totalItems=2))], "listing was incomplete"),
                 ([response(1, page(a, totalPages=101))], "exceeded its limit"),
                 ([response(1, "oversized")], "exceeded the size limit"),
                 ([response(1, page(a, more=True)), response(2, {"error": TOKEN}, 429)], "rate refused"),
                 ([response(1, {"error": ZONE}, 404)], "zone absent"),
                 ([response(1, {"error": TOKEN}, 302)], "request failed (HTTP 302)")]
        for plans, diagnostic in cases:
            with self.subTest(diagnostic=diagnostic):
                self.invoke("capture", [*delegated(), *plans], succeeds=False, diagnostic=diagnostic)
                self.assertFalse(self.baseline.exists())

    def test_dns_distinguishes_absence_failures_and_foreign_delegation(self):
        cases = [([dns("1.1.1.1", "NS", [], status="NXDOMAIN")], "public DNS zone absent"),
                 ([dns("1.1.1.1", "NS", [])], "delegation absent"),
                 ([dns("1.1.1.1", "NS", [], status="SERVFAIL")], "resolver query failed"),
                 ([dns("1.1.1.1", "NS", [HOSTS[0], HOSTS[1] + "untrusted.example."])], "not exclusively GoDaddy"),
                 ([*delegated()[:2], dns(HOSTS[0], "SOA", [SOA_DATA], flags="qr")], "authoritative DNS check failed"),
                 ([*delegated()[:2], dns(HOSTS[0], "SOA", [], code=9)], "authoritative DNS check failed")]
        for plans, diagnostic in cases:
            with self.subTest(diagnostic=diagnostic):
                self.invoke("capture", plans, succeeds=False, diagnostic=diagnostic)
                self.assertFalse(self.baseline.exists())

    def test_private_files_cannot_be_overwritten_or_substituted(self):
        a = record("first-record-id", "@", "SOA", "")
        self.invoke("capture", [*delegated(), response(1, page(a))], succeeds=True, diagnostic="baseline captured")
        original = self.baseline.read_bytes()
        self.invoke("capture", [], succeeds=False, diagnostic="already exists")
        self.assertEqual(self.baseline.read_bytes(), original)
        self.baseline.chmod(0o644)
        self.invoke("compare", [], succeeds=False, diagnostic="owned mode-600 regular file")
        self.baseline.chmod(0o600)
        saved = self.baseline.rename(self.root / "saved")
        self.baseline.symlink_to(saved)
        self.invoke("compare", [], succeeds=False, diagnostic="matching owned mode-600 regular file")
        self.baseline.unlink()
        saved.rename(self.baseline)
        self.envfile.write_text(self.envfile.read_text().replace(ZONE.upper(), "different.example"))
        self.invoke("compare", [], succeeds=False, diagnostic="matching owned mode-600 regular file")
        self.envfile.chmod(0o644)
        self.invoke("compare", [], succeeds=False, diagnostic="live environment must be an owned mode-600 regular file")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--fake"]:
        sys.exit(fake_command(sys.argv[2], sys.argv[3:]))
    unittest.main()
