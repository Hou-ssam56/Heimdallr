"""Heimdallr core: the stages of the pipeline (discovery, DNS check, probing, findings, change detection).

Used by cli.py. Only the Python standard library is required. Missing external tools are skipped with a warning.
"""
import csv
import datetime
import json
import random
import re
import shutil
import socket
import string
import subprocess
import sys
import urllib.request
import urllib.error
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import urlparse

from .ui import log

HERE = Path(__file__).resolve().parent
UA = {"User-Agent": "Mozilla/5.0 (Heimdallr-student-project)"}
SOURCES = ["subfinder", "amass", "crtsh", "wayback"]
SEC_HEADERS = ["content-security-policy", "x-frame-options", "x-content-type-options", "strict-transport-security"]
FIELDS = ["id", "asset", "finding", "evidence", "impact", "likelihood", "fix"]


# ---------------------------------------------------------------- helpers
def run_tool(cmd, timeout=900):
    """Run an external tool. Returns its output, or '' if it is missing or fails."""
    if not shutil.which(cmd[0]):
        log(f"WARNING: {cmd[0]} not found, step skipped")
        return ""
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.stdout
    except subprocess.TimeoutExpired:
        log(f"WARNING: {cmd[0]} timed out")
        return ""


def http_get(url, timeout=30, limit=65536):
    req = urllib.request.Request(url, headers=UA)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read(limit).decode("utf-8", "ignore")
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read(limit).decode("utf-8", "ignore")
    except Exception:
        return None, {}, ""


def clean_names(names, domain):
    """Keep only well-formed host names that belong to the domain."""
    pat = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)*" + re.escape(domain) + r"$")
    out = set()
    for n in names:
        n = n.strip().lower().lstrip("*.").rstrip(".")
        if n and pat.match(n):
            out.add(n)
    return sorted(out)


def band(score):
    return "Critical" if score >= 20 else "High" if score >= 10 else "Medium" if score >= 6 else "Low"


def short(host, domain):
    return host if host == domain else host.split(".")[0]


# ---------------------------------------------------------------- stage 1: discovery
NOISY_SOURCES = "subdomaincenter"   # returns ~500 random names (seen with subfinder v2.17.0)


def parse_subfinder(text):
    """Parse `subfinder -cs` lines like 'host,[src1,src2]'. Returns (names, names_per_source)."""
    names, per = [], Counter()
    for line in text.splitlines():
        host, _, srcs = line.strip().partition(",")
        if not host:
            continue
        names.append(host)
        for src in srcs.strip("[]").split(","):
            if src.strip():
                per[src.strip()] += 1
    return names, per


STATUS = {}   # source -> "ok" or "failed", saved in snapshot.json


def collect(domain, run, fixtures, exclude=NOISY_SOURCES):
    raw = {}
    if fixtures:
        for s in SOURCES:
            p = Path(fixtures) / f"{s}.txt"
            raw[s] = p.read_text().split() if p.exists() else []
            STATUS[s] = "ok"
    else:
        log("running subfinder ...")
        cmd = ["subfinder", "-d", domain, "-silent", "-cs"]
        if exclude:
            cmd += ["-es", exclude]
        names, per = parse_subfinder(run_tool(cmd))
        raw["subfinder"] = names
        STATUS["subfinder"] = "ok" if names else "failed"
        if per:
            log("subfinder names per source: " + ", ".join(f"{k} {v}" for k, v in per.most_common()))
        log("running amass (up to 5 minutes) ...")
        run_tool(["amass", "enum", "-d", domain, "-timeout", "5"])
        raw["amass"] = run_tool(["amass", "subs", "-d", domain, "-names"]).split()
        STATUS["amass"] = "ok" if raw["amass"] else "failed"
        log("querying crt.sh ...")
        names = []
        try:
            _, _, body = http_get(f"https://crt.sh/?q=%25.{domain}&output=json", 60, 50_000_000)
            for item in json.loads(body or "[]"):
                names += item.get("name_value", "").split("\n")
            STATUS["crtsh"] = "ok"
        except Exception:
            STATUS["crtsh"] = "failed"
            log("WARNING: crt.sh did not answer (this is a failure, not an empty result)")
        raw["crtsh"] = names
        log("querying the Internet Archive ...")
        code, _, body = http_get(
            f"http://web.archive.org/cdx/search/cdx?url={domain}&matchType=domain"
            "&fl=original&collapse=urlkey&limit=5000", 120, 20_000_000)
        STATUS["wayback"] = "ok" if code else "failed"
        raw["wayback"] = [urlparse(u).hostname or "" for u in body.split()]
    cleaned = {}
    for s in SOURCES:
        (run / f"{s}.txt").write_text("\n".join(raw[s]) + "\n")
        cleaned[s] = clean_names(raw[s], domain)
        (run / f"{s}.clean").write_text("\n".join(cleaned[s]) + ("\n" if cleaned[s] else ""))
        log(f"{s}: {len(raw[s])} raw, {len(cleaned[s])} clean ({STATUS.get(s, 'ok')})")
        if len(cleaned[s]) > 200:
            log(f"WARNING: {s} returned {len(cleaned[s])} names, probably noisy; DNS verification will filter them")
    merged = sorted(set().union(*cleaned.values()))
    (run / "all_subs.txt").write_text("\n".join(merged) + "\n")
    log(f"merged: {len(merged)} unique names")
    return cleaned, merged


def resolve(host):
    try:
        return socket.getaddrinfo(host, None, socket.AF_INET)[0][4][0]
    except OSError:
        return None


def verify_dns(domain, merged, run, fixtures):
    """DNS verification, plus a wildcard check with two invented names."""
    if fixtures:
        dns = json.loads((Path(fixtures) / "dns.json").read_text())
        wildcard = False
    else:
        junk = ["".join(random.choices(string.ascii_lowercase, k=12)) + "." + domain for _ in range(2)]
        wildcard = any(resolve(j) for j in junk)
        if wildcard:
            log("WARNING: wildcard DNS detected, results may contain false names")
        dns = {h: ip for h in merged if (ip := resolve(h))}
    alive = dict(dns)
    (run / "alive.txt").write_text("".join(f"{h} [A] [{ip}]\n" for h, ip in sorted(alive.items())))
    log(f"{len(alive)} names exist in DNS")
    return alive, wildcard


# ---------------------------------------------------------------- stage 2: probing
def tech_from_headers(h):
    parts = [h.get("server", ""), h.get("x-powered-by", ""), h.get("x-aspnet-version", "")]
    return ";".join(p for p in parts if p)


def probe(alive, run, fixtures, active):
    web = {}
    if not active:
        log("active probing skipped (passive mode)")
    elif fixtures:
        web = json.loads((Path(fixtures) / "probe.json").read_text())
    else:
        log(f"probing {sum(1 for ip in alive.values() if not ip.startswith('127.'))} hosts (silent hosts take about 20 s each) ...")
        for host, ip in sorted(alive.items()):
            if ip.startswith("127."):
                continue
            for scheme in ("http", "https"):
                code, headers, body = http_get(f"{scheme}://{host}", 10)
                if code:
                    m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
                    web[host] = {"status": code, "title": (m.group(1).strip() if m else "")[:80],
                                 "server": headers.get("server", ""), "technologies": tech_from_headers(headers),
                                 "ip": ip, "port": "80" if scheme == "http" else "443",
                                 "headers": headers, "https": scheme == "https"}
                    break
            if host in web and not web[host]["https"]:
                code, _, _ = http_get(f"https://{host}", 6)
                web[host]["https"] = bool(code)
        # richer technology names from httpx-toolkit when available
        if shutil.which("httpx-toolkit") and web:
            (run / "hosts.txt").write_text("\n".join(web) + "\n")
            out = run_tool(["httpx-toolkit", "-l", str(run / "hosts.txt"), "-tech-detect", "-json", "-silent",
                            "-timeout", "20", "-retries", "2"])
            for line in out.splitlines():
                try:
                    j = json.loads(line)
                except ValueError:
                    continue
                h = (j.get("input") or "").lower()
                if h in web and j.get("tech"):
                    web[h]["technologies"] = ";".join(j["tech"])
    with open(run / "httpx.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["url", "status", "title", "server", "technologies", "ip", "port"])
        for h, r in sorted(web.items()):
            w.writerow([f"http://{h}", r["status"], r["title"], r["server"], r["technologies"], r["ip"], r["port"]])
    (run / "headers.json").write_text(json.dumps({h: r.get("headers", {}) for h, r in web.items()}, indent=1))
    log(f"{len(web)} hosts answered a web request")
    return web


# ---------------------------------------------------------------- stage 4: findings and scoring
def unsupported(text):
    """Return the unsupported components found in a banner / technology string."""
    found = []
    if m := re.search(r"PHP[:/ ]?(\d+)\.(\d+)(?:\.(\d+))?", text):
        if (int(m[1]), int(m[2])) < (8, 1):
            found.append("PHP " + m.group(0)[3:].strip(":/ "))
    if m := re.search(r"IIS[-:/ ]?(\d+)\.(\d+)", text):
        if (int(m[1]), int(m[2])) <= (8, 5):
            found.append(f"IIS {m[1]}.{m[2]}")
    if m := re.search(r"ASP\.NET[:/ ]*(\d+)\.(\d+)", text):
        if int(m[1]) <= 2:
            found.append(f"ASP.NET {m[1]}.{m[2]}")
    if m := re.search(r"Apache(?: HTTP Server)?[/:]\s?2\.2\.\d+", text):
        found.append(m.group(0))
    return found


def make_findings(domain, alive, web, active, manual_path):
    rows = []
    names = lambda hs: ", ".join(short(h, domain) for h in sorted(hs))
    comps, no_https, no_hdr, banners = {}, [], [], []
    for h, r in web.items():
        text = " ".join([r["server"], r["technologies"], r.get("headers", {}).get("x-powered-by", "")])
        if c := unsupported(text):
            comps[h] = c
        if not r.get("https"):
            no_https.append(h)
        if r.get("headers") and any(k not in r["headers"] for k in SEC_HEADERS):
            no_hdr.append(h)
        if re.search(r"\d", r["server"]) or re.search(r"\d", r.get("headers", {}).get("x-powered-by", "")):
            banners.append(h)
    if comps:
        uniq = sorted({c for v in comps.values() for c in v})
        rows.append(["F01", names(comps), f"Unsupported software versions ({', '.join(uniq)})",
                     "Server and technology detection", 4, 4, "Update or replace the components; isolate them until then"])
    if no_https:
        rows.append(["F02", names(no_https), "No HTTPS: pages are served over plain HTTP",
                     "http answers, https does not", 4, 3, "Enable HTTPS and redirect all traffic to it"])
    if no_hdr:
        rows.append(["F03", names(no_hdr), "No protective HTTP headers (CSP, X-Frame-Options, X-Content-Type-Options, HSTS)",
                     "Response headers", 2, 4, "Add the headers in the server configuration"])
    if banners:
        rows.append(["F04", names(banners), "Exact software versions announced in Server and X-Powered-By headers",
                     "Response headers", 1, 4, "Hide or generalize version banners"])
    loop = [h for h, ip in alive.items() if ip.startswith("127.")]
    if loop:
        rows.append(["F06", names(loop), "DNS record pointing to the loopback address 127.0.0.1",
                     "DNS", 2, 2, "Remove the record"])
    if active:
        silent = [h for h, ip in alive.items() if h not in web and not ip.startswith("127.")]
        if silent:
            ips = sorted({alive[h] for h in silent})
            asset = f"{len(silent)} hosts on {ips[0]}" if len(ips) == 1 else names(silent)
            rows.append(["F08", asset, "Names resolve in DNS but give no web response (possible forgotten or restricted assets)",
                         "Direct web requests time out", 2, 2, "Confirm the status of each host and remove unused DNS records"])
    by_ip = defaultdict(list)
    for h, ip in alive.items():
        if not ip.startswith("127."):
            by_ip[ip].append(h)
    shared = {ip: hs for ip, hs in by_ip.items() if len(hs) > 1}
    if shared:
        ev = "; ".join(f"{ip}: {len(hs)} names" for ip, hs in sorted(shared.items()))
        rows.append(["F09", "all hosts", "Several hostnames share one server, so one compromise can affect several sites",
                     "IP analysis (" + ev + ")", 2, 2, "Separate critical applications onto different servers"])
    p = Path(manual_path)
    if p.exists():  # findings from the Google dorks and other manual work
        for r in csv.DictReader(open(p, encoding="utf-8")):
            rows.append([r[k] for k in FIELDS[:4]] + [int(r["impact"]), int(r["likelihood"]), r["fix"]])
    return rows


def write_findings(rows, run):
    with open(run / "findings.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(FIELDS)
        w.writerows(rows)
    ranked = []
    for r in rows:
        score = int(r[4]) * int(r[5])
        ranked.append(r + [score, band(score)])
    ranked.sort(key=lambda r: (-r[7], r[0]))
    with open(run / "findings_ranked.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(FIELDS + ["score", "severity"])
        w.writerows(ranked)
    cnt = Counter(r[8] for r in ranked)
    log("findings: " + ", ".join(f"{cnt[k]} {k}" for k in ("Critical", "High", "Medium", "Low") if cnt[k]))
    return ranked


# ---------------------------------------------------------------- stage 6: change detection
def snapshot(domain, cleaned, alive, web, ranked, active=True):
    return {
        "domain": domain,
        "time": datetime.datetime.now().isoformat(timespec="seconds"),
        "active": bool(active),
        "sources": {s: len(v) for s, v in cleaned.items()},
        "hosts": {h: {"ip": ip, "status": "loopback" if ip.startswith("127.") else ("reachable" if h in web else ("no web response" if active else "not probed")),
                      "server": web.get(h, {}).get("server", ""), "technologies": web.get(h, {}).get("technologies", ""),
                      "https": bool(web.get(h, {}).get("https")),
                      "missing_headers": [k for k in SEC_HEADERS if h in web and k not in web[h].get("headers", {})]}
                  for h, ip in alive.items()},
        "findings": {r[0]: {"severity": r[8], "score": r[7], "asset": r[1], "finding": r[2]} for r in ranked},
    }


def scan_mode(snap):
    """True if the snapshot comes from a full (active) run. Older snapshots do not store it: infer it."""
    if "active" in snap:
        return bool(snap["active"])
    return not any(h["status"] == "not probed" for h in snap["hosts"].values())


def diff(old, new):
    ch = []
    oh, nh = old["hosts"], new["hosts"]
    for h in sorted(set(nh) - set(oh)):
        ch.append({"type": "new_host", "host": h, "text": f"New host: {h} ({nh[h]['ip']}, {nh[h]['status']})"})
    for h in sorted(set(oh) - set(nh)):
        ch.append({"type": "host_gone", "host": h, "text": f"Host no longer exists in DNS: {h}"})
    for h in sorted(set(oh) & set(nh)):
        a, b = oh[h], nh[h]
        if a["ip"] != b["ip"]:
            ch.append({"type": "ip_changed", "host": h, "text": f"{h}: IP changed {a['ip']} -> {b['ip']}"})
        if a["status"] != b["status"]:
            ch.append({"type": "status_changed", "host": h, "text": f"{h}: status changed '{a['status']}' -> '{b['status']}'"})
        ta = {t.strip() for t in (a["technologies"] or "").split(";") if t.strip()}
        tb = {t.strip() for t in (b["technologies"] or "").split(";") if t.strip()}
        if a["server"] != b["server"]:
            ch.append({"type": "software_changed", "host": h,
                       "text": f"{h}: server banner changed ({a['server'] or 'none'} -> {b['server'] or 'none'})"})
        add, rem = tb - ta, ta - tb
        # httpx sometimes reports "Name" and sometimes "Name:1.2.3" for the same software.
        # A name that only gained or lost its version number is detection noise, not a change.
        for x in list(add):
            if ":" not in x and any(r.startswith(x + ":") for r in rem):
                add.discard(x)
                rem -= {r for r in rem if r.startswith(x + ":")}
        for x in list(rem):
            if ":" not in x and any(a.startswith(x + ":") for a in add):
                rem.discard(x)
                add -= {a for a in add if a.startswith(x + ":")}
        if add or rem:   # order does not matter, only the content
            parts = []
            if add:
                parts.append("added " + ", ".join(sorted(add)))
            if rem:
                parts.append("removed " + ", ".join(sorted(rem)))
            ch.append({"type": "software_changed", "host": h,
                       "text": f"{h}: detected technologies changed ({'; '.join(parts)})"})
        if a["https"] != b["https"]:
            ch.append({"type": "https_changed", "host": h, "text": f"{h}: HTTPS {'now available' if b['https'] else 'no longer available'}"})
        added = set(a["missing_headers"]) - set(b["missing_headers"])
        lost = set(b["missing_headers"]) - set(a["missing_headers"])
        if added:
            ch.append({"type": "headers_added", "host": h, "text": f"{h}: protective headers added ({', '.join(sorted(added))})"})
        if lost:
            ch.append({"type": "headers_lost", "host": h, "text": f"{h}: protective headers removed ({', '.join(sorted(lost))})"})
    of, nf = old["findings"], new["findings"]
    for i in sorted(set(nf) - set(of)):
        ch.append({"type": "new_finding", "id": i, "text": f"New finding {i} ({nf[i]['severity']}): {nf[i]['finding']}"})
    for i in sorted(set(of) - set(nf)):
        ch.append({"type": "finding_resolved", "id": i, "text": f"Finding {i} no longer present: {of[i]['finding']}"})
    for i in sorted(set(of) & set(nf)):
        if of[i]["severity"] != nf[i]["severity"]:
            ch.append({"type": "severity_changed", "id": i, "text": f"Finding {i}: severity {of[i]['severity']} -> {nf[i]['severity']}"})
        elif of[i]["asset"] != nf[i]["asset"]:
            ch.append({"type": "assets_changed", "id": i, "text": f"Finding {i}: affected assets changed (was: {of[i]['asset']}; now: {nf[i]['asset']})"})
    return ch


# ---------------------------------------------------------------- main
class NoNames(Exception):
    """None of the discovery sources returned a name."""


MANUAL_DIR = HERE / "data" / "manual"   # notes for known targets, one <domain>.csv each


def run_pipeline(domain, runs, active=True, fixtures=None, manual=None):
    """Run the whole chain for one domain. Returns a dict with the run folder, snapshot, ranked findings and result."""
    manual = manual or (MANUAL_DIR / f"{domain}.csv")  # applies only to a target that has its own file
    base = Path(runs) / domain
    base.mkdir(parents=True, exist_ok=True)
    stamp = datetime.datetime.now().strftime("%Y-%m-%d_%H%M%S")
    run = base / stamp
    n = 1
    while run.exists():  # two runs in the same second must not collide
        n += 1
        run = base / f"{stamp}-{n}"
    run.mkdir()
    try:
        prev_file = base / "latest" / "snapshot.json"
        old = json.loads(prev_file.read_text()) if prev_file.exists() else None
        log(f"run folder: {run}")

        cleaned, merged = collect(domain, run, fixtures)
        if not merged:
            raise NoNames("no names found (check your network and tools)")
        # Passive sources are not stable from one run to the next (one source may miss a name).
        # So we always re-check the apex domain and every host seen last time directly in DNS.
        # A host is reported as gone only when DNS really stops answering for it.
        extra = {domain} | (set(old["hosts"]) if old else set())
        recheck = sorted(extra - set(merged))
        if recheck:
            log(f"re-checking {len(recheck)} known name(s) not returned by the sources: {', '.join(recheck)}")
            merged = sorted(set(merged) | extra)
        alive, wildcard = verify_dns(domain, merged, run, fixtures)
        web = probe(alive, run, fixtures, active)
        ranked = write_findings(make_findings(domain, alive, web, active, manual), run)

        report = HERE / "report.py"
        if report.exists():
            subprocess.run([sys.executable, str(report), domain], cwd=run, check=False, capture_output=True)
            log("map and report written (footprint.png, report.md)")
        else:
            log("WARNING: report.py not found, map and report skipped")

        snap = snapshot(domain, cleaned, alive, web, ranked, active)
        snap["wildcard_dns"] = wildcard
        snap["source_status"] = dict(STATUS)
        (run / "snapshot.json").write_text(json.dumps(snap, indent=1))
        # A passive run cannot see web details, so comparing it with a full run would report every host as
        # "changed". When the scan mode differs, no comparison is made and this run becomes the new baseline.
        mode_changed = old is not None and scan_mode(old) != bool(active)
        if mode_changed:
            log("scan mode differs from the previous run: comparison skipped, this run is the new baseline")
        changes = diff(old, snap) if old and not mode_changed else []
        result = {"domain": domain, "run": run.name, "baseline": old is None, "mode_changed": mode_changed,
                  "has_changes": bool(changes),
                  "previous_run": old["time"] if old else None, "changes": changes,
                  "counts": dict(Counter(r[8] for r in ranked)), "hosts": len(alive), "reachable": len(web)}
        (run / "changes.json").write_text(json.dumps(result, indent=1))
        md = [f"# Changes for {domain}", "", f"Run: {run.name}", ""]
        if old is None:
            md.append("First run: this is the baseline. Nothing to compare yet.")
        elif mode_changed:
            md.append("The previous run used another scan mode (passive or full), so no comparison was made. This run is the new baseline.")
        elif not changes:
            md.append("No change since the previous run.")
        else:
            md += [f"- {c['text']}" for c in changes]
        (run / "changes.md").write_text("\n".join(md) + "\n")

        latest = base / "latest"
        if latest.is_symlink() or latest.exists():
            latest.unlink()
        latest.symlink_to(run.name)
    except BaseException:
        shutil.rmtree(run, ignore_errors=True)  # never leave a half-written run behind
        raise
    return {"run": run, "snapshot": snap, "ranked": ranked, "result": result}
