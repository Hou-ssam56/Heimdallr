"""Command line interface: `heimdallr example.com` (or `python3 -m heimdallr example.com`)."""
import argparse
import json
import os
import re
import sys
import textwrap
from pathlib import Path

from . import __version__, ui
from .core import NoNames, run_pipeline

EPILOG = textwrap.dedent("""\
    examples:
      heimdallr example.com                    full run (discovery + light web probing)
      heimdallr example.com --passive          passive only: nothing is sent to the target
      heimdallr example.com -o ~/heimdallr     keep the saved runs in a chosen folder
      heimdallr example.com --json             machine-readable result on stdout, logs on stderr
      heimdallr example.com --fail-on-change   exit code 1 when something changed (for scripts and CI)

    Each run is saved in <output>/<domain>/<date_time>/ and <output>/<domain>/latest points to the newest one.
    The first run is the baseline; the following runs are compared with the previous one.

    exit codes: 0 done, 1 changes found (only with --fail-on-change), 2 no names found or bad input, 130 interrupted.

    Only scan targets you are authorized to test.
""")

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def clean_domain(raw):
    """Accept 'https://Example.com/path' and return 'example.com'. Returns None if it is not a domain name."""
    d = raw.strip().lower()
    d = re.sub(r"^[a-z]+://", "", d).split("/")[0].split(":")[0].rstrip(".")
    return d if DOMAIN_RE.match(d) else None


def build_parser():
    ap = argparse.ArgumentParser(
        prog="heimdallr",
        description="Heimdallr: maps the external attack surface of a domain and reports what changed since the last run.",
        epilog=EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("domain", help="target domain, for example example.com")
    ap.add_argument("-o", "--runs", "--output", dest="runs", default="runs", metavar="DIR",
                    help="folder that holds the saved runs (default: ./runs)")
    ap.add_argument("--passive", "--no-active", dest="passive", action="store_true",
                    help="passive only: skip the direct web requests to the target")
    ap.add_argument("-q", "--quiet", action="store_true", help="print only warnings, errors and the list of changes")
    ap.add_argument("--json", action="store_true", help="print the result as JSON on stdout (logs go to stderr)")
    ap.add_argument("--no-color", action="store_true", help="disable colors (NO_COLOR is also respected)")
    ap.add_argument("--fail-on-change", action="store_true", help="exit with code 1 when changes were detected")
    ap.add_argument("--fixtures", metavar="DIR", help="replay saved data instead of using the network (tests)")
    ap.add_argument("--manual", metavar="CSV",
                    help="CSV of findings from manual work such as Google dorks (columns: id,asset,finding,evidence,impact,likelihood,fix)")
    ap.add_argument("-V", "--version", action="version", version=f"heimdallr {__version__}")
    return ap


def main(argv=None):
    a = build_parser().parse_args(argv)
    domain = clean_domain(a.domain)
    if not domain:
        print(f"heimdallr: '{a.domain}' is not a valid domain name (example: example.com)", file=sys.stderr)
        return 2
    ui.setup(color=False if a.no_color else None, quiet=a.quiet, to_stderr=a.json)
    active = not a.passive
    if not a.json:
        ui.banner(__version__)
        ui.header(__version__, domain, active, a.runs)
    try:
        out = run_pipeline(domain, a.runs, active=active, fixtures=a.fixtures, manual=Path(a.manual) if a.manual else None)
    except NoNames as e:
        ui.log(f"ERROR: {e}")
        return 2
    except KeyboardInterrupt:
        print("\nInterrupted. The unfinished run was removed.", file=sys.stderr)
        return 130
    res = out["result"]
    if a.json:
        print(json.dumps(res, indent=1))
    elif a.quiet:
        for ch in res["changes"]:
            ui.emit(f"- {ch['text']}", force=True)
    else:
        ui.summary(res, out["snapshot"], out["ranked"], out["run"], ui.elapsed())
    return 1 if (a.fail_on_change and res["has_changes"]) else 0


def entry():
    """Console entry point: exit quietly when the reader closes the pipe (for example `heimdallr x | head`)."""
    try:
        return main()
    except BrokenPipeError:
        try:
            sys.stdout = open(os.devnull, "w")
        except OSError:
            pass
        return 141


if __name__ == "__main__":
    sys.exit(entry())
