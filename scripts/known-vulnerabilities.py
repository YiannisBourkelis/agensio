#!/usr/bin/env python3
"""The published vulnerabilities of other web servers, and which of them agensio was checked against.

Two files hold it, docs/known-vulnerabilities.md is made from them:
  tests/known-vulnerabilities/list.tsv    one line per vulnerability: id, server, published, severity, title
  tests/known-vulnerabilities/checks.tsv  one line per check, only ever added to: date, agensio version, id
                                          (or tool:NAME for a tool of tests/outside), result, how, proof

usage:
  update               download the lists, add what is new, name it, write the page
  todo [N]             the newest N (20) never checked
  check ID RESULT HOW PROOF [--version V] [--date D]
                       add a check; the version is build/agensio's unless given. A second check of the
                       same id on a later version is a second line, so the history stays
  page                 write the page
  verify               exit 1 when the page is not what the two files give, or a line is malformed

RESULT  safe     the same mistake was looked for and is not there
        fixed    it was there and is fixed since that version
        review   something was found and waits for a decision; the details stay out of the page until it is fixed
        none     agensio has nothing of the kind (a module, a platform); look again when it gets one
HOW     test (a request was sent, a test ran) or read (the code was read)
"""
import argparse
import datetime
import json
from pathlib import Path
import re
import subprocess
import sys
import time
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
LIST = ROOT / "tests/known-vulnerabilities/list.tsv"
CHECKS = ROOT / "tests/known-vulnerabilities/checks.tsv"
PAGE = ROOT / "docs/known-vulnerabilities.md"
RESULTS = {"safe": "not affected", "fixed": "was affected, fixed", "review": "under review", "none": "no such feature"}
SERVERS = ["Apache", "Caddy", "h2o", "HAProxy", "lighttpd", "nginx"]


def fetch(url):
    request = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(request, timeout=60) as answer:
        return answer.read().decode("utf-8", "replace")


def clean(text):
    """One line of plain text: these pages are written by others."""
    text = re.sub(r"\s+", " ", text or "").strip()
    return text if len(text) <= 160 else text[:157].rstrip() + "..."


def nvd(cpe):
    query = urllib.parse.urlencode({"virtualMatchString": f"cpe:2.3:a:{cpe}", "resultsPerPage": 1000})
    for v in json.loads(fetch(f"https://services.nvd.nist.gov/rest/json/cves/2.0?{query}"))["vulnerabilities"]:
        cve = v["cve"]
        metrics = [m for kind in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")
                   for m in cve.get("metrics", {}).get(kind, [])]
        severity = metrics[0]["cvssData"].get("baseSeverity") or metrics[0].get("baseSeverity", "") if metrics else ""
        text = next((d["value"] for d in cve["descriptions"] if d["lang"] == "en"), "")
        yield cve["id"], cve["published"][:10], severity.lower(), text


def nginx(known):
    """nginx.org's page has no dates: the CVE program's record gives them, asked for new entries only."""
    page = fetch("https://nginx.org/en/security_advisories.html")
    for item in re.split(r"<li>", page)[1:]:
        found = re.search(r"CVE-\d{4}-\d+", item)
        if not found:
            continue
        title = re.sub(r"<[^>]+>", "", re.split(r"<br", item)[0])
        severity = re.search(r"Severity:\s*(?:<i>)?\s*(\w+)", item)
        published = ""
        if found[0] not in known:
            try:
                record = json.loads(fetch(f"https://cveawg.mitre.org/api/cve/{found[0]}"))
                published = record["cveMetadata"].get("datePublished", "")[:10]
            except OSError:
                pass
        yield found[0], published or found[0][4:8], severity[1].lower() if severity else "", title


def apache(_):
    for r in json.loads(fetch("https://httpd.apache.org/security/vulnerabilities-httpd.json")):
        if "containers" in r:  # the CVE program's format of today
            cna = r["containers"]["cna"]
            timeline = [t["time"][:10] for t in cna.get("timeline", [])]
            severity = next((m["other"]["content"]["text"] for m in cna.get("metrics", []) if "other" in m), "")
            published = r["cveMetadata"].get("datePublished", "")[:10] or (timeline[-1] if timeline else "")
            yield r["cveMetadata"]["cveId"], published, severity, cna.get("title", "")
        else:
            meta = r["CVE_data_meta"]
            impact = r.get("impact") or [{}]
            yield meta["ID"], meta.get("DATE_PUBLIC", "")[:10], impact[0].get("other", ""), meta.get("TITLE", "")


def github(repository):
    def read(_):
        page = 1
        while True:
            found = json.loads(fetch(f"https://api.github.com/repos/{repository}/security-advisories?per_page=100&page={page}"))
            for a in found:
                yield a["cve_id"] or a["ghsa_id"], (a["published_at"] or "")[:10], a["severity"] or "", a["summary"]
            if len(found) < 100:
                return
            page += 1
    return read


SOURCES = {"nginx": nginx, "Apache": apache, "Caddy": github("caddyserver/caddy"), "h2o": github("h2o/h2o"),
           "HAProxy": lambda _: nvd("haproxy:haproxy"), "lighttpd": lambda _: nvd("lighttpd:lighttpd")}


def rows(path, fields):
    if not path.exists():
        return []
    out = []
    for number, line in enumerate(path.read_text().splitlines(), 1):
        if line.startswith("#") or not line:
            continue
        cells = line.split("\t")
        if len(cells) != fields:
            sys.exit(f"{path.relative_to(ROOT)}:{number}: {len(cells)} fields, {fields} wanted")
        out.append(cells)
    return out


def newest_first(entries):
    # A day of many entries keeps them by id, the highest number first.
    return sorted(entries, key=lambda e: (e[2], [int(n) if n.isdigit() else 0 for n in e[0].split("-")[1:3]], e[0]), reverse=True)


def update():
    listed = {(e[0], e[1]): e for e in rows(LIST, 5)}
    new = []
    for server, source in SOURCES.items():
        known = {i for i, s in listed if s == server}
        count = 0
        for ident, published, severity, title in source(known):
            count += 1
            if (ident, server) not in listed:
                entry = [ident, server, published, clean(severity).lower(), clean(title)]
                listed[(ident, server)] = entry
                new.append(entry)
        print(f"{server}: {count} published, {count - len(known) if known else count} new")
        time.sleep(1)
    LIST.write_text("# id\tserver\tpublished\tseverity\ttitle; written by scripts/known-vulnerabilities.py update\n"
                    + "".join("\t".join(e) + "\n" for e in newest_first(listed.values())))
    for e in newest_first(new)[:40]:
        print("new:", "  ".join(e))
    PAGE.write_text(page())


def cell(text):
    return text.replace("|", "\\|").replace("<", "&lt;").replace("_", "\\_").replace("*", "\\*").replace("`", "'")


def link(ident, server):
    if ident.startswith("GHSA"):
        return f"[{ident}](https://github.com/{'h2o/h2o' if server == 'h2o' else 'caddyserver/caddy'}/security/advisories/{ident})"
    return f"[{ident}](https://www.cve.org/CVERecord?id={ident})"


def page():
    entries = newest_first(rows(LIST, 5))
    checks = {}
    for c in rows(CHECKS, 6):
        if c[3] not in RESULTS or c[4] not in ("test", "read"):
            sys.exit(f"checks.tsv: {c[2]}: result {c[3]!r}, how {c[4]!r}")
        checks.setdefault(c[2], []).append(c)
    unknown = [i for i in checks if not i.startswith("tool:") and i not in {e[0] for e in entries}]
    last = lambda i: checks[i][-1][3] if i in checks else None
    out = [(ROOT / "tests/known-vulnerabilities/intro.md").read_text().rstrip(), "", "## Where it stands", "",
           "| Server | Published | " + " | ".join(RESULTS.values()) + " | not checked yet |", "|---|---" + "|---" * (len(RESULTS) + 1) + "|"]
    for name, chosen in [(s, [e for e in entries if e[1] == s]) for s in SERVERS] + [("**All**", entries)]:
        state = [last(e[0]) for e in chosen]
        out.append(f"| {name} | {len(chosen)} | " + " | ".join(str(state.count(r)) for r in RESULTS) + f" | {state.count(None)} |")
    out += ["", "## The outside tools, every run", "", "| Date | agensio | Tool | Result | What it said |", "|---|---|---|---|---|"]
    runs = [c for i, cs in checks.items() if i.startswith("tool:") for c in cs]
    out += [f"| {c[0]} | {c[1]} | {c[2][5:]} | {RESULTS[c[3]]} | {c[5]} |" for c in sorted(runs, reverse=True)] or ["| | | none yet | | |"]

    def table(title, chosen):
        out.extend(["", f"## {title}", "", "| Published | Server | Vulnerability | Severity | agensio | Checked in | Proof |", "|---|---|---|---|---|---|---|"])
        for ident, server, published, severity, text in chosen:
            cs = checks.get(ident, [])
            versions = ", ".join(f"{c[1]} ({c[0]}, {'tested' if c[4] == 'test' else 'code read'})" for c in reversed(cs))
            out.append(f"| {published} | {server} | {link(ident, server)} {cell(text)} | {severity} | "
                       f"{RESULTS[cs[-1][3]] if cs else 'not checked'} | {versions} | {cs[-1][5] if cs else ''} |")
    if unknown:
        extra = [[i, "other", i[4:8] if i.startswith("CVE") else "", "", ""] for i in unknown]
        table("Checked, of other programs", newest_first(extra))
    for year in sorted({e[2][:4] for e in entries}, reverse=True):
        table(year or "Without a date", [e for e in entries if e[2][:4] == year])
    return "\n".join(out) + "\n"


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    s = p.add_subparsers(dest="command", required=True)
    s.add_parser("update"), s.add_parser("page"), s.add_parser("verify")
    s.add_parser("todo").add_argument("count", nargs="?", type=int, default=20)
    c = s.add_parser("check")
    c.add_argument("id"), c.add_argument("result", choices=RESULTS), c.add_argument("how", choices=["test", "read"]), c.add_argument("proof")
    c.add_argument("--version"), c.add_argument("--date", default=datetime.date.today().isoformat())
    a = p.parse_args()
    if a.command == "update":
        update()
    elif a.command == "todo":
        done = {c[2] for c in rows(CHECKS, 6)}
        for e in [e for e in newest_first(rows(LIST, 5)) if e[0] not in done][:a.count]:
            print("  ".join(e))
    elif a.command == "check":
        version = a.version or subprocess.run([ROOT / "build/agensio", "--version"], capture_output=True, text=True, check=True).stdout.split()[1]
        if "\t" in a.proof or "\n" in a.proof:
            sys.exit("the proof is one line without a tab")
        with CHECKS.open("a") as f:
            f.write("\t".join([a.date, version, a.id, a.result, a.how, a.proof]) + "\n")
        PAGE.write_text(page())
    elif a.command == "page":
        PAGE.write_text(page())
    elif PAGE.read_text() != page():
        sys.exit("docs/known-vulnerabilities.md is not what its two files give: scripts/known-vulnerabilities.py page")


main()
