# Endpoint Monitoring and DLP Agent

A Wazuh-like endpoint agent: inventories apps and processes, detects sensitive
data (credit card, Aadhaar, PAN), and sends every event to an OpenTelemetry
Collector → Loki → Grafana stack over TLS with a bearer token.

**Status:** Steps 1–5 done (skeleton, config, agent ID, schema, app and process
collectors, delivery over TLS + token, SQLite buffer with retry). The detector
comes next.

## Layout

```
agent/
  main.py              entry point
  schema.py            fixed, versioned event envelope (schema 1.0)
  config/              config.yaml loader + persistent agent ID
  exporter/otlp.py     OTLP/HTTP sender (TLS + token), returns True only on confirmed send
  collectors/          OS-abstraction interface + build_collectors() per OS
    process_scan.py    running processes (psutil, cross-platform)
    windows/           app_inventory.py (registry Uninstall keys), registry.py
  detector/            Step 6
  buffer/              SQLite buffer (store.py) + sender thread with retry (sender.py)
server/
  certs/generate_certs.py   makes a dev CA + Collector certificate
  otelcol/config.yaml       Collector config (Option A: JSON file output)
tests/                 unit tests + a fake Collector for TLS/token tests
config.yaml            agent config
```

## Quick start (Windows, PowerShell)

Run all commands from the project folder.

**1. Python environment**
```powershell
py -3 -m venv .venv          # Python 3.10 or newer
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

**2. Run the tests**
```powershell
python -m pytest
```

**3. Create TLS certificates**
```powershell
python server\certs\generate_certs.py
# Collector on another PC? add its name/IP:  --host 192.168.1.20 --host collector-pc
```

**4. Pick a token** (same value on both sides; never commit it)
```powershell
$env:DLP_COLLECTOR_TOKEN = "change-me-long-random-string"
$env:DLP_AGENT_TOKEN     = $env:DLP_COLLECTOR_TOKEN
```
To generate a random one: `python -c "import secrets; print(secrets.token_urlsafe(32))"`

**5. Start the Collector** (separate PowerShell window, with `DLP_COLLECTOR_TOKEN` set)

Pinned version: **otelcol-contrib 0.167.0**. From the
[opentelemetry-collector-releases](https://github.com/open-telemetry/opentelemetry-collector-releases/releases)
page, open release v0.167.0, click "Show all assets" and download
`otelcol-contrib_0.167.0_windows_amd64.tar.gz` (the *contrib* build). Then:
```powershell
tar -xzf otelcol-contrib_0.167.0_windows_amd64.tar.gz      # gives otelcol-contrib.exe
Move-Item otelcol-contrib.exe server\otelcol\
cd server\otelcol
.\otelcol-contrib.exe --config config.yaml
```
Wait for "Everything is ready". It keeps running until you press Ctrl+C.

**6. Check the agent**
```powershell
python -m agent.main --print-event       # Step 2: prints an event with the agent ID
python -m agent.main --send-test-event   # Step 1: sends it to the Collector
```
The event should appear in `server\otelcol\events.json` and as a line in the
Collector window. Run it again: the agent ID stays the same.

**7. Check the wrong token is rejected**
```powershell
$env:DLP_AGENT_TOKEN = "wrong"
python -m agent.main --send-test-event   # should fail, nothing new in events.json
```

**8. Apps and processes (Step 3)**
```powershell
python -m agent.main --list-apps          # compare with Settings > Apps > Installed apps
python -m agent.main --list-processes     # compare with Task Manager > Details
python -m agent.main --send-inventory     # sends one snapshot of both to the Collector
```
Run each once as a normal user and once in an **Administrator** PowerShell,
and note the difference (see "Admin rights" below).

**9. End-to-end check (Step 4)**

Close any running Collector, then double-click `scripts\step4_check.bat` and
paste your token. It starts the Collector, sends the inventory, tries a wrong
token, and verifies `server\otelcol\events.json` with `scripts\verify_events.py`.
Expected: `RESULT: PASS`, and the wrong-token send rejected with 401.

Last run (Pookie, Windows 11): 397 events (57 apps, 340 processes), 0 malformed,
0 duplicates; wrong token rejected with 401 Unauthorized.

**10. Reliable delivery (Step 5)**

Close any running Collector, then double-click `scripts\step5_check.bat` and
paste your token. It queues 1000 numbered test events, tries to send them with
the Collector down (they stay in the buffer), starts the Collector, sends again,
and checks that all 1000 arrived exactly once. Expected: `1000/1000 received,
complete` and `RESULT: PASS`.

To run the agent continuously:
```powershell
python -m agent.main --run              # Ctrl+C to stop
python -m agent.main --buffer-status    # in another window: events waiting
```
Stop the Collector while `--run` is going: events pile up in the buffer.
Start it again: the buffer drains and nothing is lost.

## Reliable delivery: how the buffer works

- Every event is written to SQLite (`data/buffer.db`) **before** sending.
- A sender thread sends batches of `buffer.batch_size` and deletes rows only
  after the Collector confirms. A crash or restart keeps unsent events.
- On failure it retries with exponential backoff and jitter (1s, 2s, 4s ...
  up to `buffer.retry_max_seconds`, each randomised to 50-100%).
- Above `buffer.max_events`, the oldest **info** events are dropped first, then
  warning, and critical only as a last resort. Drops are logged.
- An event already in the buffer (same `event_id`) is never stored twice. If the
  Collector received a batch but its reply was lost, the batch is sent again;
  the `event_id` lets the server side spot that duplicate.

## Collectors: what they cover

**Installed apps** come from the registry Uninstall keys: HKLM 64-bit, HKLM
32-bit (WOW6432Node), and `HKEY_USERS\<SID>` for every logged-in user.
HKEY_USERS is used instead of HKCU so per-user apps are still found when the
agent runs as a Windows service (where HKCU belongs to SYSTEM). Entries that
Windows hides are skipped: no DisplayName, `SystemComponent=1`, updates
(`ParentKeyName`, `ReleaseType` Update/Hotfix).

Known differences from Settings > Installed apps:
- Microsoft Store (UWP) apps are not included (they are not in the Uninstall keys).
- Per-user apps of users who are not logged in are not included.

**Processes** come from psutil: name, PID, parent PID, exe path, user, start
time. Command lines are not collected because they can contain passwords.

`registry_view` says which registry view an app is registered in (64-bit or
32-bit/WOW6432Node). It is not always the app's own architecture: some 64-bit
apps, like Chrome, register in the 32-bit view.

Each scan is sent as a snapshot: one event per app or process, all sharing
one `snapshot_id`. Step 7 changes apps to send only changes.

**Admin rights:** as a normal user, the user of system, service and other
users' processes is empty (Access Denied); exe paths are still visible.
As Administrator or as a service, users are filled in. App inventory works
the same either way. Kernel/protected processes (System, Idle, Registry,
MemCompression, Secure System) never have an exe path.

## How an event maps to OpenTelemetry

| Event field | OTel log record |
| --- | --- |
| `timestamp` | record timestamp (event time, so a retried event is identical) |
| `severity` | severity number (INFO / WARN / FATAL) + text `info` / `warning` / `critical` |
| whole envelope | body, as JSON (one Loki log line; query with `\| json`) |
| `event_type`, `severity`, `event_id`, `schema_version` | attributes |
| agent ID, hostname, OS | resource: `agent.id`, `host.name`, `os.type`, `service.name=dlp-agent` |

## Notes

- `config.yaml` requires an `https://` endpoint; plain HTTP is refused.
- The agent always verifies the Collector with the CA in `server.ca_cert`, even
  when `REQUESTS_CA_BUNDLE` is set (common on office PCs behind a proxy).
- `data/` (agent ID, logs, later the buffer) and generated certs/keys are git-ignored.
- `agent_heartbeat` is an extra event type beyond the plan's list; it will drive
  the "agent offline" alert in Grafana.
