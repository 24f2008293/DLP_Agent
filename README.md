# Endpoint Monitoring and DLP Agent

A Wazuh-like endpoint agent: inventories apps and processes, detects sensitive
data (credit card, Aadhaar, PAN), and sends every event to an OpenTelemetry
Collector → Loki → Grafana stack over TLS with a bearer token.

**Status:** Steps 1–12 done: inventory, sensitive-data detection (incl. GST /
audit data), file and USB monitoring, app change reporting, policy file,
reliable delivery, auto-start and hardening, Loki + Grafana dashboard.

**Quick start:** download Loki and Grafana (see "Dashboard" below), then
double-click `scripts\start_all.bat`.

## Run it on a new laptop (Windows 10/11, x64)

Everything except the three server programs is in this repo. About 15 minutes:

1. **Python 3.10+** and Git installed. Then in PowerShell:
   ```powershell
   git clone https://github.com/24f2008293/DLP_Agent.git
   cd DLP_Agent
   py -3 -m venv .venv
   .\.venv\Scripts\python.exe -m pip install -r requirements.txt
   .\.venv\Scripts\python.exe -m pytest          # expect all tests passed
   ```
2. **OpenTelemetry Collector (contrib) 0.167.0:** from
   https://github.com/open-telemetry/opentelemetry-collector-releases/releases/tag/v0.167.0
   ("Show all assets") download `otelcol-contrib_0.167.0_windows_amd64.tar.gz`, then
   `tar -xzf` it and put `otelcol-contrib.exe` in `server\otelcol\`.
3. **Loki:** from https://github.com/grafana/loki/releases download
   `loki-windows-amd64.exe.zip`, extract the exe into `server\loki\`.
4. **Grafana:** from https://grafana.com/grafana/download?platform=windows download
   **Standalone Windows Binaries (64 Bit)** (`..._windows_amd64.tar.gz`, *not* ARM64)
   and extract it into `server\grafana\` (`tar -xzf <file>` inside that folder).
5. Double-click **`scripts\start_all.bat`**, paste any long random token (it is used
   for both the agent and the Collector). It creates the TLS certificates, the fake
   sample files (`data\sample_files`) and the watched folder
   (`%USERPROFILE%\Documents\DLP-Watched`), starts Loki, the Collector, Grafana and the
   agent, and opens http://localhost:3000/d/dlp-agent-overview.
6. Copy a file from `data\sample_files` into the watched folder: alerts appear on the
   dashboard within ~10 s.

Not in Git on purpose: the three server programs, certificates and keys, the
token, `data\` (agent ID, buffer, sample files) and `.venv`. Without Loki/Grafana
the agent and Collector still work; events go to `server\otelcol\events.json`.

## Layout

```
agent/
  main.py              entry point
  schema.py            fixed, versioned event envelope (schema 1.0)
  config/              config.yaml loader + persistent agent ID
  exporter/otlp.py     OTLP/HTTP sender (TLS + token), returns True only on confirmed send
  collectors/          OS-abstraction interface + build_collectors() per OS
    process_scan.py    running processes (psutil, cross-platform)
    file_monitor.py    watched folders + USB drives, debounce, scan, dedup alerts
    extract.py         text from txt/csv/json/... and Word .docx / Excel .xlsx
    app_diff.py        installed / removed / updated apps between full snapshots
    user_accounts.py   local accounts and logins (Windows and Linux)
    linux/             app_inventory.py (dpkg / rpm), usb.py (lsblk)
    windows/           app_inventory.py (registry), usb.py (drive polling), registry.py
  detector/            rules.py (13+ data types), checksums.py (Luhn, Verhoeff, GSTIN)
  policy.py            policy.yaml loader with hot reload
  buffer/              SQLite buffer (store.py) + sender thread with retry (sender.py)
server/
  certs/generate_certs.py   makes a dev CA + Collector certificate
  otelcol/config.yaml       Collector config: JSON file + Loki
  loki/loki-config.yaml     Loki config (put loki.exe here)
  grafana-config/           Grafana datasource + dashboard JSON (Grafana itself goes in server/grafana/)
  alert_mailer/             emails new DLP alerts from Loki (mailer.yaml for SMTP settings)
policy.yaml            what to watch and detect (Step 10)
config-linux.yaml, policy-linux.yaml   the same for Linux / WSL agents
scripts/linux/         start_agent.sh (Linux / WSL), dlp-agent.service (systemd)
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

## Sensitive data detected (Step 6)

| Rule | What | Validation | Default severity |
| --- | --- | --- | --- |
| credit_card_number | Card numbers, any spacing | Luhn | critical |
| aadhaar_number | Aadhaar | Verhoeff; plain 12 digits only next to an "Aadhaar/UID" label | critical |
| pan_number | PAN | 4th char = holder type | critical |
| gstin | GST registration number | state code + mod-36 check character | warning (critical in bulk) |
| tan_number | TAN | format | warning |
| cin_number | Company CIN | format incl. company type | info |
| udyam_number | MSME Udyam number | state code | info |
| ifsc_code | Bank IFSC | format | info |
| bank_account_number | Bank account number | only next to "A/c / Account No" | critical |
| passport_number | Indian passport | only next to "Passport" | critical |
| voter_id | Voter ID (EPIC) | format | warning |
| saved_password | `password: ...` in files (GST / IT portal logins) | | critical |
| private_key | PEM private keys | | critical |
| financial_document | GSTR-3B/1/9, Form 26AS, Form 3CD, Balance Sheet, P&L, Trial Balance, "Strictly Confidential" | | warning |
| email_address, phone_india | Tier 3, off by default | | info |

- **Bulk rule:** `policy.yaml -> rules.bulk_thresholds`: e.g. 10+ different GSTINs
  in one file (a client list) makes the alert critical.
- **Redaction:** only a count and up to 3 masked samples leave the detector
  (`4111-XXXX-XXXX-1111`, `XXXX XXXX 1234`, `27XXXXXXXXXX1ZV`, `password=********`).
- **Try it:** `.venv\Scripts\python.exe -m agent.main --scan-file data\sample_files\Client_Master_FY2025-26.xlsx`

## File and USB monitoring (Steps 8, 9)

- Folders in `policy.yaml -> watched_folders` (and all subfolders) are watched.
- A changed file is scanned once it has been quiet for `debounce_seconds`;
  locked files are retried; files above `max_file_mb` are logged, not scanned.
- Scanned types: text-like files, Word `.docx`, Excel `.xlsx` and PDF (text PDFs;
  scanned image-only PDFs need OCR, not included).
- Same file content + same rule alerts once per `alert_dedup_minutes`.
- USB drives are detected by polling drive letters every few seconds. When a
  drive letter appears, WMI adds the vendor, model, hardware serial number and
  PNP device ID, and also catches external USB hard disks (which Windows reports
  as fixed disks). Each produces a `usb` event (inserted / removed) and the drive
  is watched automatically. Any hit on a USB drive becomes
  `critical` and is tagged `possible_exfiltration` (best-effort: the source process is not known).

## Users on the machine

Every 5 minutes (`intervals.user_accounts_seconds`) the agent sends one
`user_account` event per local account: user name, profile folder, whether the
profile is loaded, and whether (and since when) the user is logged in; plus
`login` / `logout` events between scans. Windows reads the registry ProfileList
(real accounts only); Linux reads `/etc/passwd` (UID >= 1000). Try:
`.venv\Scripts\python.exe -m agent.main --list-users`.

To watch every user's files, use wildcards in `policy.yaml`:
`C:\Users\*\Documents` (new users are picked up within a minute).

A Linux or WSL user on the same laptop runs in its own OS / virtual machine, so
the agent also runs inside that Linux; see "Linux and WSL" below.

## Linux and WSL

The same agent runs on Linux (Ubuntu, Debian, Fedora, RHEL, ...) and inside WSL
on a Windows laptop, and reports to the same Collector and dashboard:

| | Linux source |
| --- | --- |
| Installed apps | `dpkg-query` (Debian/Ubuntu) or `rpm` (Fedora/RHEL), with change reporting |
| Processes | psutil (all users when run as root) |
| Users and logins | `/etc/passwd` (UID >= 1000) + logged-in sessions |
| Files | watched folders in `policy-linux.yaml` (default `~/DLP-Watched`; `/home/*/Documents` for all users) |
| USB drives | `lsblk`: mounted USB / removable disks with vendor, model, serial |

Run it (data and its Python environment go to `~/.dlp-agent`):
```bash
cd /path/to/DLP_Agent            # in WSL: cd /mnt/c/Users/<you>/.../DLP_Agent
bash scripts/linux/start_agent.sh
```
It asks for the token (the same one the Collector uses) and runs with
`config-linux.yaml` / `policy-linux.yaml`. Needs `python3-venv`
(`sudo apt install python3-venv`).

**WSL on the same laptop:** turn on mirrored networking so WSL can reach the
Collector on Windows' localhost: create `%USERPROFILE%\.wslconfig` with
```
[wsl2]
networkingMode=mirrored
```
then `wsl --shutdown` and reopen WSL. Inside WSL the agent reports as
`<hostname>-WSL`, so the Linux user appears as a second host next to the
Windows one on the dashboard. (USB drives are only visible inside WSL if they
are attached to it, e.g. with usbipd.)

**Start at boot on a Linux machine:** `scripts/linux/dlp-agent.service` (systemd;
install steps are in the file).

## Discovery scan (files already on disk)

The file monitor scans files when they are created or changed. To also scan
files that were already there:
- one-off report: `.venv\Scripts\python.exe -m agent.main --scan-folder C:\Users\ponma\Documents`
- on every agent start: `policy.yaml -> file_scanning.discovery_scan_on_start: true`
  (runs in the background, capped by `discovery_max_files`).

## App change reporting (Step 7)

The first scan (and one per `app_full_snapshot_seconds`, default daily) sends the
full list; scans in between send only `installed` / `removed` / `updated` events.
State is kept in `data/app_snapshot.json`.

## Policy (Step 10)

Edit `policy.yaml` while the agent runs: it is re-read within ~5 s. Enabled
rules, severities, bulk thresholds, watched folders, file types and size, dedup
window and USB settings are all there. An invalid policy is rejected (logged)
and the previous one stays in force.

## Dashboard (Step 12)

Downloads (not in Git):
- **Loki**: `loki-windows-amd64.exe.zip` from https://github.com/grafana/loki/releases -> extract into `server\loki\`
- **Grafana**: "Standalone Windows Binaries" zip from https://grafana.com/grafana/download?platform=windows -> extract into `server\grafana\`

`scripts\start_all.bat` finds both, provisions the Loki datasource and the
**DLP Agent Overview** dashboard (`server/grafana-config/dashboards/dlp-overview.json`),
and opens http://localhost:3000/d/dlp-agent-overview. Panels: critical alerts,
all alerts, USB events, agents online, alerts by rule and severity, latest
alerts (redacted), USB events, app changes, apps per host, process events,
event timeline. The "Critical DLP alerts" tile turns red when there is any.

Loki labels stay low-cardinality (`service_name`); everything else is read from
the JSON body with `| json`, e.g.
`{service_name="dlp-agent"} | json event_type="event_type", rule="details.rule" | event_type="dlp_alert"`.

## Performance (Step 13)

Start the agent (`scripts\start_all.bat`), then double-click
`scripts\measure_performance.bat`. It measures the agent's CPU and RAM at idle,
while 300 files with sensitive data are copied into the watched folder, and
after cleanup, and saves a table to `data\checks\performance.md`.

Measured on a Windows 11 laptop (16 logical CPUs, 15 GB RAM), 300 files with fake
sensitive data (txt, csv, xlsx, docx, pdf) copied in at once:

| Phase | CPU avg | CPU max | RAM avg | RAM max | Threads |
| --- | --- | --- | --- | --- | --- |
| Idle (30 s) | 0.1% | 1.7% | 52 MB | 60 MB | 7 |
| Scanning 300 files (60 s) | 0.1% | 2.6% | 49 MB | 53 MB | 7 |
| Cleanup (15 s) | 0.1% | 0.8% | 47 MB | 47 MB | 7 |

CPU is % of the whole machine. All 300 files were scanned in one pass about 2 s
after they landed (526 events, 226 DLP alerts; identical Office/PDF copies were
correctly de-duplicated), and the 300 deletions were logged as file events.

## Email alerts

`server/alert_mailer/alert_mailer.py` (started by `start_all.bat` in its own
window) checks Loki every 30 s for new DLP alerts at or above `min_severity`
(default critical) and sends **one summary email per check** (severity, time,
host, rule, count, file, masked example, USB flag). It never sends the same
alert twice, even after a restart (`data/alert_mailer_state.json`), and does
not mail old alerts on its first start. If sending fails, it retries next time.

- **No mail account yet:** emails are saved as `.eml` files in `data\outbox\`
  (double-click to open in Outlook or Mail).
- **Gmail:** turn on 2-Step Verification, create an App Password (Google Account
  -> Security -> App passwords), then in `server/alert_mailer/mailer.yaml` set
  `host: smtp.gmail.com`, `port: 587`, `username`, `to: [...]`, and before
  `start_all.bat` run `set DLP_SMTP_PASSWORD=<app password>` (never put it in a file).
- Test: `.venv\Scripts\python.exe server\alert_mailer\alert_mailer.py --test-email`

## Laptop identity: per-laptop tokens and mTLS (optional)

By default every agent uses the same token. Two optional ways to tell laptops apart:

**Per-laptop tokens.** In `server/otelcol/config.yaml`, replace `token:` with a
`tokens:` list (one entry per laptop). To block one laptop, delete its line and
restart the Collector; the others keep working.

**mTLS (mutual TLS).** The laptop also proves who it is with its own certificate.

1. Issue a certificate for the laptop (the existing CA is reused, so nothing else changes):
   ```
   python server\certs\generate_certs.py --client POOKIE
   ```
   This writes `server/certs/clients/POOKIE.crt` and `POOKIE.key`.
2. Copy both files to that laptop's `server/certs/clients/` folder. The agent picks
   them up automatically when the file name matches the computer name (or set
   `server.client_cert` / `server.client_key` in `config.yaml`).
3. In `server/otelcol/config.yaml`, uncomment `client_ca_file: ../certs/ca.crt` and
   restart the Collector. From then on, an agent without a valid certificate is
   refused even if it has the right token.

The token check still runs with mTLS on. Revoking a single certificate needs a
revocation list, which the Collector does not support, so to block one laptop
use per-laptop tokens (or issue a new CA with `--new-ca` and re-issue the rest).
Keep `ca.key` and the `clients/*.key` files private; they are ignored by git.

## Running as a service and hardening (Step 11)

In an **Administrator** PowerShell in the project folder:
```powershell
powershell -ExecutionPolicy Bypass -File scripts\install_service.ps1      # Windows service "DLP Agent"
powershell -ExecutionPolicy Bypass -File scripts\harden_permissions.ps1   # lock config, policy and data\
.venv\Scripts\python.exe scripts\audit_leaks.py                          # no full sensitive values in logs/buffer/output
```
`install_service.ps1` installs pywin32, registers the **DLP Agent** service
(`services.msc`), and starts it. The service:

- starts automatically at boot (delayed start), before anyone logs in;
- runs as LocalSystem, so it sees every user's processes and registry;
- restarts 1 minute after any failure (`sc.exe qfailure DLPAgent` shows this);
- watches the folder in **every** user's profile: as SYSTEM, `%USERPROFILE%\Documents\DLP-Watched`
  in policy.yaml means that folder for each real user under `C:\Users` (not SYSTEM's own profile);
- stops cleanly from the Services app or `Stop-Service DLPAgent` (the buffer is kept);
- reads the token from the service's own environment in the registry (admin and
  SYSTEM only), not from a machine-wide variable or from Git.

It removes the older Task Scheduler auto-start if present, so only one agent runs.
Useful commands: `Get-Service DLPAgent`, `Restart-Service DLPAgent`,
`.venv\Scripts\python.exe -m agent.winservice debug` (run the service code in the
console). Errors go to `data\agent.log` and Event Viewer → Windows Logs → Application.
Do not also run the agent from `start_all.bat` while the service is running.

Undo: `uninstall_service.ps1`, `harden_permissions.ps1 -Undo`.
Simpler alternative without pywin32: `install_autostart.ps1` (Task Scheduler as SYSTEM;
remove with `uninstall_autostart.ps1`).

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
