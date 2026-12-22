# Endpoint Monitoring and DLP Agent

A Wazuh-like endpoint agent: inventories apps and processes, detects sensitive
data (credit card, Aadhaar, PAN), and sends every event to an OpenTelemetry
Collector → Loki → Grafana stack over TLS with a bearer token.

**Status:** Steps 1–2 done (skeleton, config, agent ID, schema, secure OTLP
sending). Collectors, buffer and detector come next.

## Layout

```
agent/
  main.py              entry point
  schema.py            fixed, versioned event envelope (schema 1.0)
  config/              config.yaml loader + persistent agent ID
  exporter/otlp.py     OTLP/HTTP sender (TLS + token), returns True only on confirmed send
  collectors/          OS-abstraction interface (Step 3 adds Windows collectors)
  detector/            Step 6
  buffer/              Step 5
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

Download **otelcol-contrib** for `windows_amd64` from the
[opentelemetry-collector-releases](https://github.com/open-telemetry/opentelemetry-collector-releases/releases)
page (the *contrib* build, not the core one), extract `otelcol-contrib.exe`
into `server\otelcol\`, then:
```powershell
cd server\otelcol
.\otelcol-contrib.exe --config config.yaml
```
Write the version you downloaded into this README so every machine uses the same one.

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
