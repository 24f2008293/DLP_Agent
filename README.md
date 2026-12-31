# Endpoint Monitoring and DLP Agent

A Wazuh-like endpoint agent for Windows (and Linux / WSL). It inventories
installed apps, running processes, user accounts and USB drives; scans files
for sensitive data (cards, Aadhaar, PAN, GSTIN, bank accounts, passwords and
more); and sends every event over TLS with a bearer token to an OpenTelemetry
Collector, which stores it in Loki for the Grafana dashboard and email alerts.

**Status:** all 14 build-plan steps are done. 100+ automated tests pass on
Python 3.12 and 3.13. Checked on Windows 11 (performance numbers below). Not yet
checked on real hardware: a USB pen drive, and the Linux agent under WSL.

**Quick start:** download the Collector, Loki and Grafana (next section), then
double-click `scripts\start_all.bat`.

## Architecture

```mermaid
flowchart LR
  subgraph Laptop["Each laptop: DLP agent (Python, runs as a Windows service)"]
    C1[Process scan] --> B
    C2[App inventory + changes] --> B
    C3[User accounts + logins] --> B
    C4[USB drives] --> B
    F[Watched folders + USB files] --> D[Detector<br/>card, Aadhaar, PAN, GSTIN ...<br/>values redacted] --> B
    P[policy.yaml<br/>hot reload] -.-> F
    P -.-> D
    B[(SQLite buffer<br/>survives outages)] --> S[Sender thread<br/>retry + backoff]
  end
  S -- "OTLP/HTTP over TLS<br/>Bearer token (+ optional mTLS)" --> R
  subgraph Server["Server (one PC)"]
    R[OpenTelemetry Collector<br/>checks token] --> J[events.json]
    R --> Q[(disk queue)] --> L[(Loki)]
    L --> G[Grafana dashboard]
    L --> M[Alert mailer<br/>Gmail SMTP or .eml]
  end
```

How one event flows:

1. A collector or the file scanner produces an event in a fixed envelope
   (`agent/schema.py`: event ID, agent ID, host, time, type, severity, details).
   Sensitive values are masked before the event exists (e.g. `XXXX-XXXX-XXXX-1111`).
2. The event is written to the local SQLite buffer first, so nothing is lost if
   the network or the Collector is down.
3. The sender thread sends batches over OTLP/HTTP with TLS (our own CA) and the
   bearer token. A row is deleted from the buffer only after the Collector confirms.
4. The Collector rejects a wrong token (401), then writes the event to
   `events.json` and, through a disk-backed queue, to Loki.
5. Grafana queries Loki for the dashboard; the alert mailer polls Loki every
   30 s and emails a summary of new critical alerts.

| Part | Technology | Where |
|---|---|---|
| Agent | Python 3.10+, psutil, watchdog, pypdf, SQLite | `agent/` |
| Transport | OpenTelemetry OTLP/HTTP, TLS, bearer token, optional mTLS | `agent/exporter/`, `server/certs/` |
| Collector | otelcol-contrib 0.167.0 | `server/otelcol/` |
| Storage | Grafana Loki 3.7.9 | `server/loki/` |
| Dashboard | Grafana | `server/grafana-config/` |
| Alerts | Python mailer (SMTP or `.eml` files) | `server/alert_mailer/` |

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
3. **Loki 3.7.9 (stable):** download
   https://github.com/grafana/loki/releases/download/v3.7.9/loki-windows-amd64.exe.zip
   and extract the exe into `server\loki\`. Do **not** use a version marked
   "Pre-release" or `-rc` (for example 4.0.0-rc): on Windows it stored data but
   could not read back anything older than ~30 minutes, so the dashboard lost history.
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
  main.py              entry point (CLI and --run loop)
  winservice.py        Windows service wrapper (pywin32)
  schema.py            fixed, versioned event envelope (schema 1.0)
  config/              config.yaml loader + persistent agent ID
  exporter/otlp.py     OTLP/HTTP sender (TLS + token), returns True only on confirmed send
  collectors/          OS-abstraction interface + build_collectors() per OS
    process_scan.py    running processes (psutil, cross-platform)
    file_monitor.py    watched folders + USB drives, debounce, scan, dedup alerts
    extract.py         text from txt/csv/json/..., Word .docx, Excel .xlsx and PDF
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
- Each file event and DLP alert names the **user** it belongs to, with how that
  was decided (`user_source`): the profile folder in the path (`C:\Users\<name>`,
  `/home/<name>`), else the file's owner (system accounts skipped), else whoever
  is logged in. For USB drives the logged-in user comes first, because USB
  file systems usually have no owner. It is evidence, not proof: a shared or
  admin account cannot be traced to one person.
- USB drives are detected by polling drive letters every few seconds. When a
  drive letter appears, WMI adds the vendor, model, hardware serial number and
  PNP device ID, and also catches external USB hard disks (which Windows reports
  as fixed disks). Each produces a `usb` event (inserted / removed) and the drive
  is watched automatically. Any hit on a USB drive becomes
  `critical` and is tagged `possible_exfiltration` (best-effort: the source process is not known).

## Extra protections (added 31 Dec 2026)

| # | Protection | What happens | Setting in `policy.yaml` |
|---|---|---|---|
| 1 | **USB escalation** | A file already detected elsewhere that is copied to a USB drive raises a fresh **critical** alert even inside the duplicate window, marked `escalated` with the path where it was first seen. Re-saving the same USB copy does not repeat it; each new copy does. | `alert_dedup_minutes` |
| 2 | **Obfuscated data** | Identifiers hidden with invisible characters (zero-width space/joiner, word joiner, soft hyphen, direction marks), full-width look-alikes, or unusual separators (`4111.1111.1111.1111`, `A B C P D 1 2 3 4 F`, `27.AAPFU.0939F.1ZV`, non-breaking or thin spaces) are found, flagged `obfuscated`, and raised to critical. Hidden numbers must still be grouped like a real card or Aadhaar, so timestamps and version numbers are not reported. | `obfuscated_severity` |
| 3 | **Password-protected files** | An encrypted PDF, password-protected Word/Excel file or encrypted zip gives an `encrypted_file` alert (category `uninspectable`): its contents cannot be checked. Critical on a USB drive. PDFs that open without a password are still scanned. | `encrypted_file_severity` |
| 4 | **Partial PDF scans** | A PDF longer than the page limit gives a `partial_scan` alert with the total, scanned and unscanned page counts. | `max_pdf_pages`, `partial_scan_severity` |
| 5 | **Size check first** | The size limit is checked before a file is opened, so an oversized file is never read; the file event says `too_large`. Files within the limit are fingerprinted in 1 MB pieces, never loaded whole for hashing. | `max_file_mb` |

Demo of all five with the real agent code and your `policy.yaml`:
```
.venv\Scripts\python.exe scripts\demo_requirements.py          # prints PASS/FAIL for each check
.venv\Scripts\python.exe scripts\demo_requirements.py --send   # also shows the alerts on the dashboard
```
Tests: `tests/test_new_requirements.py`.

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

The first scan after the agent starts (and one per `app_full_snapshot_seconds`,
default daily) sends the full list, plus any changes since the agent last ran;
scans in between send only `installed` / `removed` / `updated` events.
State is kept in `data/app_snapshot.json`.

## Policy (Step 10)

Edit `policy.yaml` while the agent runs: it is re-read within ~5 s. Enabled
rules, severities, bulk thresholds, watched folders, file types and size, dedup
window and USB settings are all there. An invalid policy is rejected (logged)
and the previous one stays in force.

## Dashboard (Step 12)

Downloads (not in Git):
- **Loki 3.7.9**: https://github.com/grafana/loki/releases/download/v3.7.9/loki-windows-amd64.exe.zip -> extract into `server\loki\` (not a pre-release)
- **Grafana**: "Standalone Windows Binaries" zip from https://grafana.com/grafana/download?platform=windows -> extract into `server\grafana\`

`scripts\start_all.bat` finds both, provisions the Loki datasource and the
**DLP Agent Overview** dashboard (`server/grafana-config/dashboards/dlp-overview.json`),
and opens http://localhost:3000/d/dlp-agent-overview. Panels: critical alerts,
all alerts, USB events, agents online, agent status (online / offline per laptop),
alerts by rule and severity, latest alerts (redacted), USB events, app changes,
apps per host, process events, event timeline, users, and an **installed apps**
table (every app per laptop; filter by laptop or search an app from the column headers). The "Critical DLP alerts" tile turns red when there is any.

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

It also watches the agents: when a laptop sends **no heartbeat for 5 minutes**
(`agent_offline_minutes` in `mailer.yaml`, 0 = off) it emails once
"OFFLINE: <laptop>, no heartbeat since <time>", and once more when that laptop
reports again. The dashboard's **Agent status** table shows the same thing: one
row per laptop seen in the last 24 hours, green *Online* or red *OFFLINE*, with
the time of its last heartbeat.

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
- reads the token from the service's own environment in the registry; the install
  script limits that key to SYSTEM and Administrators. The token is not in Git.
- **must use the same token as the Collector** (`start_all.bat` asks for it). A different
  token gives `401 Unauthorized` in `data\agent.log`; events wait in the buffer until fixed.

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

## Configuration reference

**`config.yaml`** (how the agent runs; restart the agent after changing it)

| Key | Default | Meaning |
|---|---|---|
| `agent.id_file` | `data/agent_id` | persistent agent UUID, created on first run |
| `agent.log_file`, `agent.log_level` | `data/agent.log`, `INFO` | log file (rotates at 5 MB, 3 kept) |
| `agent.hostname` | computer name | override the reported host name (WSL adds `-WSL`) |
| `server.endpoint` | `https://localhost:4318/v1/logs` | Collector address; must be `https://` |
| `server.ca_cert` | `server/certs/ca.crt` | CA that signed the Collector certificate |
| `server.token_env` | `DLP_AGENT_TOKEN` | environment variable that holds the token |
| `server.client_cert`, `client_key` | (auto) | mTLS certificate; default `certs/clients/<host>.crt` |
| `buffer.max_events` | 100000 | buffer cap; oldest info events dropped first, critical last |
| `buffer.batch_size`, `retry_max_seconds` | 200, 300 | events per send; longest wait between retries |
| `intervals.*_seconds` | 60 / 900 / 300 / 86400 | process scan, heartbeat / apps / users / full app snapshot |
| `policy_file` | `policy.yaml` | the DLP policy below |

**`policy.yaml`** (what to watch and detect; reloaded within 5 s, an invalid file is rejected and the old policy kept)

| Key | Meaning |
|---|---|
| `watched_folders` | folders to scan, with `%VARS%` and `*` wildcards (`C:\Users\*\Documents`) |
| `rules.enabled` | detection rules to run (see "Sensitive data detected") |
| `rules.severity` | per-rule severity override: info / warning / critical |
| `rules.bulk_thresholds` | this many different values in one file makes the alert critical |
| `file_scanning.extensions`, `max_file_mb` | which files are scanned, size limit |
| `file_scanning.debounce_seconds`, `alert_dedup_minutes` | wait for a file to settle; alert once per file+rule per window |
| `file_scanning.removable_drive_severity` | severity for hits on USB drives |
| `file_scanning.discovery_scan_on_start`, `discovery_max_files` | also scan files already on disk at start |
| `usb.enabled`, `poll_seconds`, `scan_removable_drives` | USB detection and scanning |

Server side: `server/otelcol/config.yaml` (token, TLS, mTLS, outputs, disk queue),
`server/loki/loki-config.yaml`, `server/alert_mailer/mailer.yaml` (SMTP, minimum severity).

## Limitations

- **USB copies are best-effort.** The agent sees that a file appeared on a USB
  drive and scans it, but not which file it was copied from or which program
  copied it; that needs kernel-level tooling (ETW or a minifilter driver). It
  alerts and does not block the copy.
- **Detect, not block.** The agent reports; it does not stop files being copied,
  emailed or uploaded. Browser uploads, email attachments, cloud sync folders and
  the clipboard are not watched unless their folder is in `watched_folders`.
- **Text-based detection.** Scanned PDFs and images (no text layer), password-
  protected Office/PDF files and formats other than those listed are not read.
  Very large files above `max_file_mb` are skipped.
- **Pattern rules can miss or misfire.** Checksums (Luhn, Verhoeff, GSTIN) and
  label requirements keep false alarms low, but a number without its label (for
  example a bank account number alone) is not reported, and unusual formats can be missed.
- **Admin rights.** As a normal user the agent cannot see the user of system
  processes or other users' apps; run it as the Windows service (SYSTEM) for full coverage.
- **One shared token by default.** Use per-laptop tokens or mTLS (see "Laptop identity").
  A single certificate cannot be revoked (the Collector has no revocation list).
- **Single server.** Collector, Loki and Grafana run on one PC with no high
  availability. Loki keeps data on local disk.
- **Tested so far:** Windows 11 end to end. USB with a real pen drive and the
  Linux agent under WSL are built and unit-tested but not yet checked on real hardware.

## Troubleshooting

| Symptom | Likely cause and fix |
|---|---|
| `Sent 0 event(s) ... still in buffer` | Collector not running or wrong address. Events are kept; start the Collector. |
| `401 Unauthorized` in the agent log | Agent token differs from `DLP_COLLECTOR_TOKEN`. Use the same token on both. |
| `certificate verify failed` | `ca.crt` on the laptop is not the CA that signed `server.crt`, or the Collector's name/IP is not in the certificate (`generate_certs.py --host <name>`). |
| Dashboard empty | Loki not running, or the time range is too short; check `server\otelcol\events.json` has events. |
| Recent data shows but older data (30+ min) disappears | A Loki pre-release (`-rc`) is installed. Check the version at http://localhost:3100/loki/api/v1/status/buildinfo and use stable 3.7.9. |
| Grafana page does not load | First start loads plugins for up to 2 minutes; refresh. Use the amd64 build, not ARM64. |
| Files in the watched folder give no alert | Extension not in the policy, file larger than `max_file_mb`, or the same file already alerted within `alert_dedup_minutes`. Try `python -m agent.main --scan-file <file>`. |
| Two agents running / duplicate events | Run `scripts\stop_all.bat`; don't use `start_all.bat` and the service together. |
| Service will not start | See `data\agent.log` and Event Viewer → Windows Logs → Application; run `python -m agent.main --send-test-event` to check config and token. |

## Failure tests

| Test | How | Result |
|---|---|---|
| Collector down | `scripts\step5_check.bat` | 1000/1000 events delivered exactly once after restart |
| Wrong token | `scripts\step4_check.bat` | rejected with 401, nothing stored |
| Untrusted certificate / no mTLS cert | automated tests | connection refused |
| Agent stopped mid-run | Stop the service, start again | buffer kept, sent on restart |
| Loki down | stop Loki, copy a sample file, wait, start Loki | the alert reaches the dashboard after Loki is back (waits in `server\otelcol\queue`) |
| No sensitive values leak | `scripts\audit_leaks.py` | PASS: only masked values in logs, buffer and output |

## Notes

- `config.yaml` requires an `https://` endpoint; plain HTTP is refused.
- The agent always verifies the Collector with the CA in `server.ca_cert`, even
  when `REQUESTS_CA_BUNDLE` is set (common on office PCs behind a proxy).
- `data/` (agent ID, logs, buffer) and generated certificates and keys are git-ignored.
- `agent_heartbeat` is an extra event type beyond the plan's list; the dashboard
  uses it for "agents online" and the installed-app count.
