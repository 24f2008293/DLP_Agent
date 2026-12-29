# Demo script (5-10 minutes)

All sample data is **fake** (made by `scripts/make_test_data.py`); the numbers
only pass checksums so the detector treats them as real.

## Before the demo (once)

1. Close old windows: `scripts\stop_demo.bat`
2. Double-click `scripts\start_demo.bat`, paste a token. Four windows open
   (Loki, OTel Collector, Grafana, DLP Agent) and the dashboard opens in the browser:
   http://localhost:3000/d/dlp-agent-overview
3. Have two File Explorer windows ready:
   - `data\demo_files` (the fake files)
   - the watched folder `%USERPROFILE%\Documents\DLP-Watched` (type that in the Explorer address bar)
   - empty it first, so the dashboard starts at 0; set the dashboard to "Last 15 minutes"
4. Have a USB pen drive at hand.

## 1. The problem (30 s)

"A GST / audit firm's laptops hold client GSTINs, PANs, bank details, director
Aadhaar and portal passwords. This agent watches the laptop, detects that data,
and reports it to a central dashboard, without ever logging the full values."

## 2. Architecture (1 min)

Show the diagram in the README: agent (collectors, detector, SQLite buffer) ->
OTLP over TLS + token -> OTel Collector -> Loki -> Grafana.

## 3. Inventory (1 min)

Dashboard: "Installed apps per host", "Process events per host", "Agents online".
"Apps are read from the registry; after the first full list, only changes are sent."

## 4. Sensitive data in a watched folder (2 min)

Copy `Client_Master_FY2025-26.xlsx` into the watched folder.
Within ~10 s: "Latest DLP alerts" shows GSTIN, PAN, TAN, CIN, bank a/c, all
**critical** (15 clients = bulk rule), values redacted (`27XXXXXXXXXX1ZV`).
Then copy `Director_KYC_ABC_Pvt_Ltd.docx` (Aadhaar `XXXX XXXX 1234`, passport) and
`GST_Portal_Logins.txt` (saved passwords).
Then copy `Invoice_Register_Clean.csv`: **no alert** ("checksums stop false positives").

## 5. USB exfiltration (2 min)

Plug in the pen drive -> "USB drive events" shows *inserted* with label and serial.
Copy `Card_Payments_Dec.csv` to the pen drive -> critical alert tagged
`usb=true` (possible exfiltration). Remove the drive -> *removed* event.

## 6. Reliability (1 min)

Close the OTel Collector window. Copy another file into the watched folder.
Agent window: "Send failed ... events kept in buffer". Start the Collector again
(`start_demo.bat` or the command in the README) -> buffer drains, the alert appears.
"Nothing is lost when the server is down: events are written to SQLite first."

## 7. Policy without code changes (30 s)

Open `policy.yaml`, remove `gstin` from `rules.enabled`, save. Agent window:
"Policy loaded". New GSTIN files no longer alert. Put it back.

## 8. Security (30 s)

TLS + bearer token (wrong token -> 401), redaction in the detector,
leak audit: `.venv\Scripts\python.exe scripts\audit_leaks.py` -> PASS.

## Limitations to state honestly

- Detect-and-log only; no blocking.
- USB copy tracking is best-effort: a new file on a USB drive is scanned, but the
  source process is not known (would need ETW / a minifilter driver).
- External USB hard disks that Windows reports as fixed disks are not detected by
  drive polling; pen drives and SD cards are.
- Microsoft Store apps are not in the app inventory.
- PDF, images (OCR) and encrypted files are not scanned.
