# Changelog

## 1.0.6
- New logo: an ASCII portal ring inside a circle of rune-like marks, next to the name (fits an 80-column terminal).

## 1.0.2 to 1.0.5
- Logo iterations; `heimdallr x | head` exits quietly instead of printing an error.

## 1.0.1
- Runs made with different scan modes (passive and full) are no longer compared; the new run becomes the baseline.
- Plural fix in the final summary line.

## 1.0.0
- Real command-line tool: `heimdallr <domain>`, options, exit codes, `--json`, `--quiet`, `--fail-on-change`.
- Package layout (`heimdallr/`), `pyproject.toml`, offline tests and CI.
- Manual findings apply only to the target they belong to (`vulnweb.com`).
- Two runs started in the same second no longer collide.

## Before 1.0 (pipeline script)
- v2: noisy-source warning, per-source status, progress logs.
- v3: technologies compared as sets (identical server banner no longer reported as changed).
- v4: the apex domain and every known host are re-checked in DNS before a host is reported as gone.
- v5: a technology that only gains or loses its version number is ignored.
