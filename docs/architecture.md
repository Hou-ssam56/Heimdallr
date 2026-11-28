# Architecture (Heimdallr)

```
n8n (Schedule, Monday 03:00)
   |
   v
Execute Command: docker run easm <domain> --runs /data/runs
   |        heimdallr (python3 -m heimdallr) inside the container:
   |        collect (subfinder, amass, crt.sh, wayback)
   |        -> merge + re-check known hosts in DNS
   |        -> probe (httpx) -> findings + manual_findings.csv -> scoring
   |        -> report.py (footprint.png, report.md)
   |        -> snapshot.json -> compare with latest/ -> changes.json, changes.md
   v
Execute Command: cat .../latest/changes.json
   |
   v
Code (parse JSON, build message)
   |
   v
IF has_changes ---- true ----> Send Email (SMTP)
              \--- false ----> nothing
```

## Design choices

- **Hybrid.** n8n decides *when* to run and *whom to tell*; the script decides *what the results are*.
  Long analysis logic is easier to test in Python than inside a visual workflow.
- **Repeatable.** Same steps, same order, every run. No one has to remember commands.
- **Comparison over inventory.** An alert that repeats the whole inventory is useless. Only differences are sent.
- **Silence is a feature.** A quiet run produces no message, so a message always means something.
- **Testable offline.** `--fixtures DIR` replays saved tool output, so change detection is tested without network.

## Run folder

| File | Content |
|---|---|
| `snapshot.json` | State used for the next comparison (includes `source_status`: ok or failed per source) |
| `changes.json` | `has_changes`, `changes[]`, `counts` (read by n8n) |
| `changes.md` | Human-readable list of changes |
| `findings_ranked.csv` | Findings sorted by priority |
| `footprint.png` / `.dot` | Map |
| `report.md` | Generated report |
