#!/usr/bin/env python3
"""Maintainer only: capture before live tests and compare after cleanup. No DNS writes."""

import hashlib
import json
import os
import re
import stat
import subprocess
import sys


PAGE_SIZE = 100
MAX_PAGES = 100
MAX_BODY = 4 * 1024 * 1024
ORIGIN = "https://api.godaddy.com"
DNS_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
CHILD_ENV = {"PATH": os.environ.get("PATH", os.defpath), "LC_ALL": "C"}
SOA_DATA = re.compile(r"([ \t]*\S+[ \t]+\S+[ \t]+)([0-9]{1,10})((?:[ \t]+[0-9]{1,10}){4}[ \t]*)")


class Refusal(Exception):
    pass


def require(condition, reason):
    if not condition:
        raise Refusal(reason)


def private_read(path, limit, reason):
    try:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as file:
            info = os.fstat(file.fileno())
            require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
                    and info.st_uid == os.geteuid(), reason)
            data = file.read(limit + 1)
            require(len(data) <= limit, reason)
            return data
    except OSError:
        raise Refusal(reason) from None


class JsonFraction:
    # Keep arbitrary extra numeric fields without rounding through a binary float.
    def __init__(self, text):
        self.text = text


def decode(data, reason):
    def object_pairs(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs), reason)
        return obj

    def nonfinite(_):
        raise Refusal(reason)

    try:
        return json.loads(data, object_pairs_hook=object_pairs, parse_float=JsonFraction,
                          parse_constant=nonfinite)
    except (ValueError, RecursionError):
        raise Refusal(reason) from None


def canonical(value):
    if isinstance(value, dict):
        return "{" + ",".join(json.dumps(k) + ":" + canonical(value[k]) for k in sorted(value)) + "}"
    if isinstance(value, list):
        return "[" + ",".join(map(canonical, value)) + "]"
    if isinstance(value, JsonFraction):
        return value.text
    return json.dumps(value, separators=(",", ":"))


def configuration():
    path = os.environ.get("ZW_LIVE_ENV") or os.path.expanduser("~/.env")
    data = private_read(path, 1024 * 1024, "live environment must be an owned mode-600 regular file")

    def field(name):
        key = b"ZONEWRIGHT_LIVE_GODADDY_" + name + b"="
        values = [line[len(key):] for line in data.splitlines() if line.startswith(key)]
        require(len(values) == 1 and re.fullmatch(rb"'[^']*'", values[0]),
                "expected exactly one single-quoted GoDaddy zone, credentials, and prefix entry")
        return values[0][1:-1]

    zone = field(b"ZONE").decode("ascii").removesuffix(".").lower()
    prefix = field(b"PREFIX").decode("ascii")
    credentials = decode(field(b"CREDENTIALS"), "malformed GoDaddy credentials")
    token = credentials.get("api_token") if isinstance(credentials, dict) else None
    require(len(zone) <= 253 and re.fullmatch(rf"{DNS_LABEL}(?:\.{DNS_LABEL})+", zone),
            "GoDaddy zone is not a DNS zone name in ASCII")
    require(re.fullmatch(r"zw(?:[a-z0-9-]{0,29}[a-z0-9])?", prefix),
            "GoDaddy test prefix is not a DNS label starting with zw")
    require(isinstance(token, str) and re.fullmatch(r"[A-Za-z0-9._~+/-]+=*", token)
            and len(token) <= 8192, "malformed GoDaddy API token")
    return zone, prefix, token


def dns_answer(zone, server, kind, authoritative=False):
    error = "authoritative DNS check failed" if authoritative else "public resolver query failed"
    args = ["dig", "-r", f"@{server}", f"{zone}.", kind, "+time=3", "+tries=1",
            "+noall", "+comments", "+answer"]
    if authoritative:
        args.append("+norecurse")
    try:
        result = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=8, check=True,
                                env=CHILD_ENV)
    except (OSError, subprocess.SubprocessError):
        raise Refusal(error) from None
    text = result.stdout.decode("ascii", errors="replace")
    statuses = re.findall(r"^;; ->>HEADER<<- opcode: QUERY, status: ([A-Z]+),", text, re.M)
    headers = re.findall(r"^;; flags: ([^;]+); QUERY: 1, ANSWER: ([0-9]+),", text, re.M)
    require(len(statuses) == len(headers) == 1, error)
    flags, count = headers[0]
    flags = flags.split()
    require("qr" in flags and "tc" not in flags and (not authoritative or "aa" in flags), error)
    require(statuses[0] != "NXDOMAIN", "authoritative zone absent" if authoritative else "public DNS zone absent")
    require(statuses[0] == "NOERROR", error)
    answers = [line.split() for line in text.splitlines() if line.strip() and not line.startswith(";")]
    require(len(answers) == int(count), error)
    require(all(len(row) >= 5 and row[0].lower() == f"{zone}." and row[2:4] == ["IN", kind]
                for row in answers), error)
    return answers


def delegation(zone):
    answers = dns_answer(zone, "1.1.1.1", "NS")
    require(answers, "public DNS delegation absent")
    hosts = [row[4].lower() for row in answers]
    require(len(hosts) <= 16 and len(set(hosts)) == len(hosts) and all(
        len(row) == 5 and re.fullmatch(rf"{DNS_LABEL}\.domaincontrol\.com\.", row[4].lower())
        for row in answers), "public DNS delegation is not exclusively GoDaddy")
    for host in sorted(hosts):
        soa = dns_answer(zone, host, "SOA", authoritative=True)
        require(len(soa) == 1 and len(soa[0]) == 11, "authoritative apex SOA absent or invalid")
    return len(hosts)


def fetch_page(zone, token, number):
    url = f"{ORIGIN}/v3/domains/zones/{zone}/dns-records?page={number}&pageSize={PAGE_SIZE}&totalRequired=true"
    header = f'header = "Authorization: Bearer {token}"\n'.encode("ascii")
    args = ["curl", "-q", "--silent", "--noproxy", "*", "--proto", "=https", "--max-time", "30",
            "--max-filesize", str(MAX_BODY), "-K", "-", "-X", "GET", "-w", "\n%{http_code}", url]
    # Stream at most the allowed body plus status, even on curl versions that don't cap chunked bodies.
    try:
        with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              env=CHILD_ENV) as proc:
            proc.stdin.write(header)
            proc.stdin.close()
            output = proc.stdout.read(MAX_BODY + 5)
            if len(output) > MAX_BODY + 4:
                proc.kill()
                raise Refusal("GoDaddy API response exceeded the size limit")
            code = proc.wait()
    except OSError:
        raise Refusal("GoDaddy API request failed") from None
    require(code != 63, "GoDaddy API response exceeded the size limit")
    require(code == 0 and re.fullmatch(rb"\n[0-9]{3}", output[-4:]), "GoDaddy API request failed")
    status = int(output[-3:])
    require(status != 429, "GoDaddy API rate refused; stop and wait before any further requests")
    require(status != 404 or number != 1, "GoDaddy API zone absent (HTTP 404)")
    require(status == 200, f"GoDaddy API request failed (HTTP {status:03d})")
    return decode(output[:-4], "invalid GoDaddy DNS record page")


def inventory(zone, prefix, token):
    test_name = re.compile(rf"(?:{re.escape(prefix)}(?:-gdp)?|_?zw-live)-[0-9a-f]{{16}}")
    fingerprints, labels = {}, set()
    leftovers = 0
    totals = {}
    for number in range(1, MAX_PAGES + 1):
        page = fetch_page(zone, token, number)
        error = "invalid GoDaddy DNS record page"
        require(isinstance(page, dict), error)
        items, links = page.get("items"), page.get("links")
        require(isinstance(items, list) and len(items) <= PAGE_SIZE and isinstance(links, list)
                and all(isinstance(link, dict) and isinstance(link.get("rel"), str) for link in links), error)
        require(number == 1 or items, "GoDaddy DNS pagination returned an empty continuation")
        for field, cap in (("totalPages", MAX_PAGES), ("totalItems", MAX_PAGES * PAGE_SIZE)):
            if field in page:
                total = page[field]
                require(type(total) is int and total >= 0, error)
                require(total <= cap, "GoDaddy DNS record listing exceeded its limit")
                require(totals.setdefault(field, total) == total, "GoDaddy DNS totals changed while reading")
        for record in items:
            require(isinstance(record, dict), error)
            identifier, name, kind, data, ttl = (record.get(k) for k in ("recordId", "name", "type", "data", "ttl"))
            require(isinstance(identifier, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,200}", identifier)
                    and token not in identifier, "invalid GoDaddy DNS record identifier")
            require(identifier not in fingerprints, "duplicate GoDaddy DNS record identifier")
            require(isinstance(name, str) and isinstance(kind, str) and isinstance(data, str)
                    and type(ttl) is int and 0 <= ttl <= 0xFFFFFFFF, error)
            normalized = name.lower().removesuffix(".")
            if normalized == zone:
                normalized = "@"
            elif normalized.endswith("." + zone):
                normalized = normalized[:-(len(zone) + 1)]
            elif name.endswith("."):
                normalized = ""  # An absolute owner outside this zone is not a test owner.
            label = normalized.rsplit(".", 1)[-1]
            if test_name.fullmatch(label):
                leftovers += 1
                labels.add(label)
            # The live API can report empty SOA data. Mask only the serial in recognized SOA text;
            # the delimiters, other RDATA, and every other wire field (including ID) still count.
            serial = SOA_DATA.fullmatch(data) if normalized == "@" and kind == "SOA" else None
            if serial and int(serial[2]) <= 0xFFFFFFFF:
                record["data"] = [serial[1], serial[3]]  # Distinct from any original string.
            fingerprints[identifier] = hashlib.sha256(canonical(record).encode("ascii")).digest()
        last, total = totals.get("totalPages"), totals.get("totalItems")
        more_links = sum(link["rel"] == "next" for link in links)
        require(more_links <= 1 and (last is None or number <= last or (number == 1 and not items and last == 0))
                and not (more_links and last is not None and number >= last)
                and (total is None or len(fingerprints) <= total), error)
        more = more_links or (last is not None and number < last)
        if more:
            require(items and (total is None or len(fingerprints) < total), error)
        else:
            require(total is None or len(fingerprints) == total, "GoDaddy DNS record listing was incomplete")
            digest = hashlib.sha256()
            for identifier in sorted(fingerprints):
                digest.update(fingerprints[identifier])
            return digest.hexdigest(), len(fingerprints), leftovers, len(labels)
    raise Refusal("GoDaddy DNS record listing exceeded its page limit")


def main():
    if len(sys.argv) != 3 or sys.argv[1] not in {"capture", "compare"}:
        raise Refusal("usage: capture <new-private-file> | compare <private-file>")
    mode, path = sys.argv[1:]
    os.umask(0o077)
    zone, prefix, token = configuration()
    scope = hashlib.sha256(f"{zone}\n{prefix}".encode("ascii")).hexdigest()
    if mode == "compare":
        error = "baseline must be a matching owned mode-600 regular file"
        baseline = decode(private_read(path, 4096, error), error)
        require(isinstance(baseline, dict) and baseline.get("version") == 1 and baseline.get("scope") == scope
                and type(baseline.get("records")) is int and 0 < baseline["records"] <= MAX_PAGES * PAGE_SIZE
                and isinstance(baseline.get("fingerprint"), str)
                and re.fullmatch(r"[a-f0-9]{64}", baseline["fingerprint"]), error)
    else:
        require(not os.path.lexists(path), "baseline path already exists")
    servers = delegation(zone)
    fingerprint, records, leftovers, labels = inventory(zone, prefix, token)
    print(f"authoritative GoDaddy servers verified: {servers}; records: {records}; "
          f"test records: {leftovers}; test labels: {labels}")
    require(not leftovers, "test records are still present")
    require(records > 0, "GoDaddy managed zone is empty; expected a populated zone")
    if mode == "capture":
        baseline = dict(version=1, scope=scope, records=records, fingerprint=fingerprint)
        try:
            with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as file:
                json.dump(baseline, file)
                file.write("\n")
        except OSError:
            raise Refusal("could not create private baseline file") from None
        print("baseline captured")
    else:
        require(baseline["records"] == records and baseline["fingerprint"] == fingerprint,
                "zone records differ from the baseline")
        print("zone matches baseline")


if __name__ == "__main__":
    try:
        main()
    except Refusal as error:
        sys.exit(f"godaddy baseline: {error}")
    except (OSError, ValueError, RecursionError):
        sys.exit("godaddy baseline: malformed input or local I/O failure")
