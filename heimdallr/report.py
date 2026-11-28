#!/usr/bin/env python3
"""report.py: builds the footprint graph (footprint.png) and the Markdown report (report.md)
from the files produced in milestones 1 to 4.

Run it inside a run folder:
    python3 report.py vulnweb.com
"""
import csv
import datetime
import html
import re
import shutil
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import urlparse

domain = sys.argv[1].lower() if len(sys.argv) > 1 else "vulnweb.com"
ANSI = re.compile(r"\x1b\[[0-9;]*m")
SOURCES = ["subfinder", "amass", "crtsh", "wayback"]
SEV_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}


def safe_id(text):
    return re.sub(r"\W", "_", text)


def esc(text):
    return str(text).replace('"', "'").replace("|", "/").replace("\n", " ")


def read_alive(path="alive.txt"):
    hosts = {}
    for line in open(path, encoding="utf-8", errors="ignore"):
        line = ANSI.sub("", line).strip()
        if not line:
            continue
        ips = re.findall(r"\[(\d+\.\d+\.\d+\.\d+)\]", line)
        if ips:
            hosts[line.split()[0].lower()] = ips[0]
    return hosts


def read_rows(path):
    with open(path, encoding="utf-8") as f:
        return list(csv.DictReader(f))


def read_set(path):
    p = Path(path)
    if not p.exists():
        return set()
    return {l.strip().lower() for l in p.read_text().splitlines() if l.strip()}


alive = read_alive()
web = {}
for r in read_rows("httpx.csv"):
    web[urlparse(r["url"]).hostname.lower()] = r
findings = read_rows("findings_ranked.csv")
for r in findings:
    r["score"] = int(r["score"])
findings.sort(key=lambda r: (SEV_ORDER.get(r["severity"], 9), -r["score"]))
sources = {s: read_set(f"{s}.clean") for s in SOURCES}


def status(host):
    if alive[host].startswith("127."):
        return "loopback"
    return "reachable" if host in web else "no web response"


def targets(asset):
    """Map the free-text 'asset' column of a finding to graph node ids."""
    a = asset.lower()
    if "all hosts" in a:
        return ["dom"]
    m = re.search(r"\d+\.\d+\.\d+\.\d+", a)
    if m and "hosts on" in a:
        return ["s_" + safe_id(m.group())]
    found = []
    for tok in [t.strip() for t in a.split(",")]:
        for h in alive:
            if tok == h or tok == h.split(".")[0]:
                found.append("h_" + safe_id(h))
    return found


def host_counts(host):
    """Count the findings that name this host, by severity."""
    node = "h_" + safe_id(host)
    return Counter(f["severity"] for f in findings if node in targets(f["asset"]))


def build_graph():
    fill = {"reachable": "#d3f9d8", "no web response": "#e9ecef", "loopback": "#ffe8cc"}
    border = {"Critical": "#c92a2a", "High": "#e03131", "Medium": "#f08c00"}
    title = html.escape(domain)
    out = [
        "digraph footprint {",
        "  rankdir=TB; nodesep=0.6; pad=0.4;",
        '  graph [fontname="Helvetica", labelloc=t, fontsize=22, '
        f'label=<<b>{title}</b><br/><font point-size="13" color="#495057">'
        "External footprint: what is visible from the outside</font>>];",
        '  node [shape=plaintext, fontname="Helvetica", fontsize=12];',
    ]

    # One table per server, with the hosts that live on it listed inside.
    servers = defaultdict(list)
    for h, ip in sorted(alive.items()):
        servers[ip].append(h)

    def order(item):
        ip, hs = item
        n_web = sum(1 for h in hs if status(h) == "reachable")
        return (ip.startswith("127."), -n_web, ip)

    for i, (ip, hs) in enumerate(sorted(servers.items(), key=order)):
        name = "This computer (loopback)" if ip.startswith("127.") else f"Server {ip}"
        rows = [
            '<table border="1" color="#ced4da" cellborder="1" cellspacing="8" cellpadding="9" '
            'bgcolor="#f8f9fa" style="rounded">',
            '<tr><td border="0" bgcolor="#f8f9fa" width="250">'
            f'<b><font point-size="14">{html.escape(name)}</font></b><br/>'
            f'<font point-size="11" color="#495057">{len(hs)} name(s)</font></td></tr>',
        ]
        for h in hs:
            st = status(h)
            if h in web:
                detail = web[h]["server"]
            elif st == "loopback":
                detail = "points back to this computer"
            else:
                detail = "no web response"
            c = host_counts(h)
            risks = ", ".join(f"{c[s]} {s}" for s in ("Critical", "High", "Medium", "Low") if c.get(s))
            worst = next((s for s in ("Critical", "High", "Medium") if c.get(s)), None)
            cell = f'border="3" color="{border[worst]}"' if worst else 'border="1" color="#adb5bd"'
            text = f'<b>{html.escape(h)}</b><br/><font point-size="10" color="#495057">{html.escape(detail)}</font>'
            if risks:
                text += f'<br/><font point-size="10" color="#868e96">{html.escape(risks)}</font>'
            rows.append(f'<tr><td align="center" bgcolor="{fill[st]}" {cell}>{text}</td></tr>')
        rows.append("</table>")
        out.append(f"  srv{i} [label=<{''.join(rows)}>];")

    # Legend and summary.
    counts = Counter(f["severity"] for f in findings)
    general = [f for f in findings if all(t == "dom" or t.startswith("s_") for t in targets(f["asset"]))]
    summary = ", ".join(f"{counts[s]} {s}" for s in ("Critical", "High", "Medium", "Low") if counts.get(s))
    out.append("  legend [label=<")
    out.append('    <table border="0" cellborder="1" cellspacing="0" cellpadding="7" color="#ced4da">')
    out.append('      <tr><td align="left"><b>How to read this map</b></td></tr>')
    out.append('      <tr><td align="left" bgcolor="#d3f9d8">Green: answers on the web</td></tr>')
    out.append('      <tr><td align="left" bgcolor="#e9ecef">Grey: exists in DNS, no web response</td></tr>')
    out.append('      <tr><td align="left" bgcolor="#ffe8cc">Orange: points back to this computer</td></tr>')
    out.append('      <tr><td align="left" border="3" color="#e03131">Red border: has a High finding</td></tr>')
    out.append('      <tr><td align="left" border="3" color="#f08c00">Amber border: has a Medium finding</td></tr>')
    out.append(f'      <tr><td align="left"><b>Findings:</b> {html.escape(summary)}</td></tr>')
    out.append(
        f'      <tr><td align="left">{len(general)} finding(s) concern the whole domain<br align="left"/>'
        'or a server (see the report)<br align="left"/></td></tr>'
    )
    out.append("    </table>>];")
    out.append("}")

    Path("footprint.dot").write_text("\n".join(out) + "\n", encoding="utf-8")
    if shutil.which("dot"):
        subprocess.run(["dot", "-Tpng", "-Gdpi=150", "footprint.dot", "-o", "footprint.png"], check=True)
        print("footprint.dot and footprint.png written")
    else:
        print("footprint.dot written. Install graphviz (sudo apt install graphviz), then run:")
        print("    dot -Tpng -Gdpi=150 footprint.dot -o footprint.png")


def build_report():
    today = datetime.date.today().isoformat()
    counts = Counter(f["severity"] for f in findings)
    reachable = [h for h in alive if status(h) == "reachable"]
    all_names = set().union(*sources.values())
    L = []
    L.append(f"# External attack surface report: {domain}\n")
    L.append(f"Generated on {today} from the project files (milestones 1 to 4).\n")
    L.append("## 1. Summary\n")
    L.append(f"- Names collected from public sources: **{len(all_names)}** (after removing duplicates)")
    L.append(f"- Names that exist in DNS: **{len(alive)}**")
    L.append(f"- Hosts that answered a web request: **{len(reachable)}**")
    L.append("- Findings: " + ", ".join(f"**{counts.get(s, 0)} {s}**" for s in ["Critical", "High", "Medium", "Low"]) + "\n")
    L.append("## 2. Discovery sources\n")
    L.append("| Source | Names returned | Real (alive) | Share real |")
    L.append("|---|---|---|---|")
    for s in SOURCES:
        n = len(sources[s])
        real = len(sources[s] & set(alive))
        share = f"{round(100 * real / n)}%" if n else "n/a"
        L.append(f"| {s} | {n} | {real} | {share} |")
    L.append("")
    L.append("## 3. Asset inventory\n")
    L.append("| Host | IP | Status | Server | Technologies | Title |")
    L.append("|---|---|---|---|---|---|")
    for h, ip in sorted(alive.items()):
        r = web.get(h, {})
        L.append(
            f"| {h} | {ip} | {status(h)} | {esc(r.get('server', ''))} | "
            f"{esc(r.get('technologies', ''))} | {esc(r.get('title', ''))} |"
        )
    L.append("")
    L.append("## 4. Ranked findings\n")
    L.append("| ID | Severity | Score | Assets | Finding | Recommended action |")
    L.append("|---|---|---|---|---|---|")
    for f in findings:
        L.append(
            f"| {f['id']} | {f['severity']} | {f['score']} | {esc(f['asset'])} | "
            f"{esc(f['finding'])} | {esc(f['fix'])} |"
        )
    L.append("")
    L.append("## 5. Priority actions\n")
    top = [f for f in findings if f["severity"] in ("Critical", "High", "Medium")]
    for i, f in enumerate(top, 1):
        L.append(f"{i}. **{f['id']} ({f['severity']})**: {esc(f['fix'])}. Affects: {esc(f['asset'])}.")
    L.append("")
    if Path("footprint.png").exists():
        L.append("## 6. Footprint map\n")
        L.append("![Footprint map](footprint.png)\n")
    L.append("## Limits\n")
    L.append(
        "Results reflect what was visible from one connection at the time of testing. "
        "Ratings are judgments on a simple impact x likelihood scale. No exploitation was attempted."
    )
    Path("report.md").write_text("\n".join(L) + "\n", encoding="utf-8")
    print("report.md written")


build_graph()
build_report()
