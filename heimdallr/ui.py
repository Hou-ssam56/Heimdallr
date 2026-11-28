"""Terminal output: colors, banner, log lines and result tables. Standard library only."""
import datetime
import os
import shutil
import sys
import time

_STYLES = {"bold": "1", "dim": "2", "red": "31", "green": "32", "yellow": "33", "blue": "34",
           "magenta": "35", "cyan": "36", "grey": "90", "amber": "38;5;178"}
SEVERITY_COLOR = {"Critical": ("bold", "magenta"), "High": ("bold", "red"), "Medium": ("yellow",), "Low": ("cyan",)}

_state = {"color": False, "quiet": False, "out": sys.stdout, "t0": time.time()}


def setup(color=None, quiet=False, to_stderr=False):
    """color: True/False to force, None to detect (terminal only, and NO_COLOR is respected)."""
    out = sys.stderr if to_stderr else sys.stdout
    if color is None:
        color = out.isatty() and "NO_COLOR" not in os.environ and os.environ.get("TERM") != "dumb"
    _state.update(color=color, quiet=quiet, out=out, t0=time.time())


def elapsed():
    return time.time() - _state["t0"]


def c(text, *styles):
    if not _state["color"] or not styles:
        return str(text)
    return "\x1b[" + ";".join(_STYLES[s] for s in styles) + "m" + str(text) + "\x1b[0m"


def emit(text="", force=False):
    if force or not _state["quiet"]:
        print(text, file=_state["out"], flush=True)


def log(msg):
    """Progress line. 'WARNING:' and 'ERROR:' prefixes become [!] and [-]; everything else is [*]."""
    if msg.startswith("WARNING:"):
        tag, text, style = "[!]", msg[8:].strip(), ("yellow",)
    elif msg.startswith("ERROR:"):
        tag, text, style = "[-]", msg[6:].strip(), ("red", "bold")
    else:
        if _state["quiet"]:
            return
        tag, text, style = "[*]", msg, ("blue",)
    stamp = c(f"{elapsed():6.1f}s", "grey")
    print(f"{stamp} {c(tag, *style)} {text}", file=_state["out"], flush=True)


# The Bifrost portal: a glowing ring drawn with dense ASCII characters, inside a circle of rune-like marks.
# Plain ASCII, so it works in any terminal and font.
EMBLEM = [
    '       /|  +  |<  K',
    '      V    :*/XX+!:    Y',
    '  |\\   +&$$X&&&@M&X==%;  <|',
    '  N  !X$#M@#H$&HHH$&H&X=;  X',
    '    %$H$H&X$&!--;/%X$$$%/+',
    '^| *&M#M#&+ . .  -,;=/%$X=*^|',
    'X  =X&$X%/, .   ... /$$X%%=  N',
    '<| ;$&HH&X+ . ..  ,:*/==+/:|\\',
    '    =$H$X%%=/;,,;**/=$XX//',
    '  Y  *X%$%$&$%=X$%===/%=;  V',
    '  |>   ;/%$XXX%%%$%==!:  /|',
    '      K    ,!;!+;;;    +',
    '       |<  M  \\|  * |/',
]

WORDMARK = [
    ' _  _ ___ ___ __  __ ___   _   _    _    ___',
    '| || | __|_ _|  \\/  |   \\ /_\\ | |  | |  | _ \\',
    '| __ | _| | || |\\/| | |) / _ \\| |__| |__|   /',
    '|_||_|___|___|_|  |_|___/_/ \\_\\____|____|_|_\\',
]


def banner(version):
    info = [f"v{version}  -  external attack surface monitoring"]
    emblem_w = max(len(x) for x in EMBLEM) + 3
    if shutil.get_terminal_size((80, 24)).columns >= emblem_w + max(len(x) for x in WORDMARK) + 1:
        right = [""] * len(EMBLEM)
        for i, line in enumerate(WORDMARK + [""] + info):
            right[2 + i] = line
        for i, (left, r) in enumerate(zip(EMBLEM, right)):
            style = ("bold",) if 2 <= i <= 1 + len(WORDMARK) else ("grey",)
            emit(" " + c(left.ljust(emblem_w), "amber") + c(r, *style))
    else:  # narrow terminal: name only
        for line in WORDMARK:
            emit(" " + c(line, "bold"))
        for line in info:
            emit(" " + c(line, "grey"))
    emit()


def header(version, domain, active, run_dir):
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
    emit(f"Starting Heimdallr {version} at {now}")
    emit(f"Target: {c(domain, 'bold')}   Mode: " + (c("full (active probing)", "yellow") if active else c("passive only", "green")))
    if active:
        emit(c("[!] Active mode sends light web requests to the target. Only scan targets you are authorized to test.", "yellow"))
    emit()


def _pad(text, width):
    return str(text) + " " * max(0, width - len(str(text)))


def clip(text, width):
    text = str(text)
    return text if len(text) <= width else text[:width - 3].rstrip(" .,;:") + "..."


def table(headers, rows, styles=None):
    """rows: list of lists of strings. styles: optional function(row_index, col_index, value) -> tuple of styles."""
    widths = [max(len(str(x)) for x in col) for col in zip(headers, *rows)] if rows else [len(h) for h in headers]
    last = len(headers) - 1
    emit("  " + "  ".join(c(_pad(h, w) if k < last else h, "bold") for k, (h, w) in enumerate(zip(headers, widths))))
    for i, row in enumerate(rows):
        cells = []
        for j, (v, w) in enumerate(zip(row, widths)):
            st = styles(i, j, v) if styles else ()
            v = _pad(v, w) if j < last else str(v)
            cells.append(c(v, *st) if st else v)
        emit("  " + "  ".join(cells))


STATUS_STYLE = {"reachable": ("green",), "no web response": ("grey",), "loopback": ("yellow",), "not probed": ("grey",)}
CHANGE_MARK = {"new_host": ("+", "green"), "new_finding": ("+", "yellow"), "host_gone": ("-", "red"),
               "finding_resolved": ("-", "green")}


def summary(res, snap, ranked, run_dir, secs):
    emit()
    emit(c(f"Heimdallr report for {res['domain']}", "bold"))
    emit(c("Baseline run: nothing to compare yet." if res["baseline"] else "Not compared (scan mode changed)." if res.get("mode_changed") else f"Compared with the run of {str(res['previous_run']).replace('T', ' ')}.", "grey"))
    emit()
    hosts = snap["hosts"]
    rows = [[h, v["ip"], v["status"], clip(v["server"] or "-", 30)] for h, v in sorted(hosts.items())]
    emit(c(f"HOSTS ({len(rows)} verified in DNS, {res['reachable']} answering on the web)", "bold"))
    table(["HOST", "IP", "STATUS", "SERVER"], rows, lambda i, j, v: STATUS_STYLE.get(v, ()) if j == 2 else ())
    emit()
    counts = res["counts"]
    sev = "   ".join(c(f"{s} {counts.get(s, 0)}", *SEVERITY_COLOR[s]) for s in ("Critical", "High", "Medium", "Low"))
    emit(c("FINDINGS  ", "bold") + sev)
    top = [r for r in ranked if r[8] in ("Critical", "High", "Medium")][:5]
    if top:
        table(["ID", "SEVERITY", "ASSET", "FINDING"],
              [[r[0], r[8], clip(r[1], 34), clip(r[2], 62)] for r in top],
              lambda i, j, v: SEVERITY_COLOR.get(v, ()) if j == 1 else ())
    emit()
    if res["baseline"]:
        emit(c("CHANGES    ", "bold") + c("baseline saved", "grey"))
    elif res.get("mode_changed"):
        emit(c("CHANGES    ", "bold") + c("scan mode differs from the previous run (passive or full): not compared, new baseline saved", "yellow"))
    elif not res["changes"]:
        emit(c("CHANGES    ", "bold") + c("none since the previous run", "green"))
    else:
        emit(c(f"CHANGES ({len(res['changes'])})", "bold"))
        for ch in res["changes"]:
            mark, col = CHANGE_MARK.get(ch["type"], ("~", "yellow"))
            emit(f"  {c(mark, col, 'bold')} {ch['text']}")
    emit()
    emit(f"Saved in {run_dir}")
    emit(c(f"Heimdallr done: {len(hosts)} hosts, {res['reachable']} reachable, {sum(counts.values())} finding(s), "
           f"{len(res['changes'])} change(s) in {secs:.1f}s", "bold"))
