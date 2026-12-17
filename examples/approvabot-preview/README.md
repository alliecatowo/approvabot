# ApprovaBot Local Preview Fixtures & Usage Guide

Zero-dependency (Python 3 standard library only), strictly loopback (`127.0.0.1`) offline preview for inspecting normalized ApprovaBot defensive review reports.

> **Report-Only Notice:** This local preview is strictly read-only and informational. It never approves or merges pull requests; required human reviews and branch protections remain enforced.

## Included Normalized Fixtures

| File | Scenario | State | Highlights |
| --- | --- | --- | --- |
| `report-normal.json` | `normal` | `blocking-findings` | Exact-head verified `FAIL` (`BLOCKING_FINDINGS`) with 2 evidence-backed findings and exact-source GitHub links. |
| `report-missing-provider.json` | `missing-provider` | `unreviewed` | `provider: "none"`, `PROVIDER_DISABLED`, explicitly unreviewed state stating no model inference occurred. |
| `report-stale-head.json` | `stale-head` | `stale` | `HEAD_SHA_MISMATCH_PRE` where `expected_head_sha` lags behind `live_head_sha`, showing recovery instructions. |
| `report-fresh-recovered.json` | `fresh-recovered` | `verified-pass` | Fresh `PASS` (`APPROVED`) verified on the live head SHA from `report-stale-head.json`, with `findings: []` and explicit non-approval notice. |

## 1. Start the Loopback Preview Server

Use a writable temporary copy of a fixture as the active report so you can practice live stale-to-fresh recovery without modifying tracked fixtures:

```bash
cp examples/approvabot-preview/report-stale-head.json /tmp/approvabot-active-report.json

PYTHONPATH=src python3 -B scripts/approvabot-preview-server.py \
  --host 127.0.0.1 \
  --port 0 \
  --report /tmp/approvabot-active-report.json \
  --reports-dir examples/approvabot-preview \
  --pid-file /tmp/approvabot-preview.pid \
  --ready-file /tmp/approvabot-preview.ready.json &
```

The server rejects any non-loopback `--host` (only `127.0.0.1`, `localhost`, and `::1` are allowed) and writes `/tmp/approvabot-preview.ready.json` atomically once bound:

```bash
cat /tmp/approvabot-preview.ready.json
```

## 2. Inspect Endpoints & Scenarios

Read the bound URL from the readiness file (replace `PORT` with the reported ephemeral port):

- `GET http://127.0.0.1:PORT/` — Self-contained HTML5 report view (zero external assets or requests)
- `GET http://127.0.0.1:PORT/?scenario=normal` — Preset normal report
- `GET http://127.0.0.1:PORT/?scenario=missing-provider` — Preset unreviewed missing-provider state
- `GET http://127.0.0.1:PORT/?scenario=stale-head` — Preset stale-head warning state
- `GET http://127.0.0.1:PORT/?scenario=fresh-recovered` — Preset fresh recovered pass state
- `GET http://127.0.0.1:PORT/api/report` — Normalized JSON report with `report_sha256`, `is_stale`, `is_unreviewed`, and `banner_state`
- `GET http://127.0.0.1:PORT/healthz` — Health check with `pid` and active `report_sha256`

## 3. Stale-to-Fresh Live Recovery

While the preview server is running against `/tmp/approvabot-active-report.json` (currently showing `STALE REPORT`), atomically generate a fresh report for the live head:

```bash
PYTHONPATH=src python3 -B scripts/approvabot-preview-generate.py \
  --scenario fresh-recovered \
  --output /tmp/approvabot-active-report.json
```

Click **Reload active report** in the UI (or reload `GET /` / `GET /api/report`). Every request re-reads the active report from disk, immediately transitioning the banner from `stale` to `verified-pass` with the new head SHA and updated `report_sha256`.

## 4. Explicit Teardown & Clean Rerun

Shut the preview server down cleanly via its loopback control endpoint (or send `SIGTERM`):

```bash
curl -sS -X POST "http://127.0.0.1:PORT/__control/shutdown"
```

The server responds with `{"ok": true, "shutting_down": true}`, closes its listening socket, removes `--pid-file` and `--ready-file`, and exits with code `0`. You can then start a clean second instance immediately using the same startup command on a new ephemeral port.
