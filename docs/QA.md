# Likely questions and answers

Short answers first; details after the dash where useful.

## The idea

**What does the project do, in one line?**
An agent on each Windows laptop inventories apps, processes, users and USB drives,
detects sensitive data (card, Aadhaar, PAN, GSTIN, bank details, passwords ...) in
files, masks it, and sends everything securely to a central Grafana dashboard.

**Is it like Wazuh?**
Same idea (endpoint agent + central server), much smaller and focused. Wazuh is a
full security platform (intrusion detection, compliance, vulnerability scanning).
Ours adds what Wazuh does not do out of the box for us: content-aware DLP for
Indian / GST data (GSTIN checksum, Aadhaar Verhoeff, PAN, TAN, CIN, Udyam) with
masking, built on the open OpenTelemetry standard.

**Does it block data leaks?**
No: detect-and-log only, by design for this phase. Blocking needs a kernel
file-system filter driver (or Windows Defender / Purview policies) and is out of scope.

## Architecture

**What is OpenTelemetry and why use it?**
An open industry standard (CNCF, same foundation as Kubernetes) for sending logs,
metrics and traces. The agent uses its SDK and protocol (OTLP); the OTel Collector
receives the data. Benefit: no vendor lock-in. To move from Loki to Splunk,
Elastic or Datadog we change the Collector config, not the agent.

**What does each server part do?**
Collector = secure entry point (TLS, token check, forwards data). Loki = log
database. Grafana = dashboard and search.

**Why not send straight from the agent to the database?**
One hardened entry point for every laptop; storage can be changed or duplicated
later without touching agents; batching and retries are handled by a tested component.

**Why Python? Is it production grade?**
Fastest to build and test in a short project. For production, Go would give a
single small binary with lower memory; the design (collectors, detector, buffer,
sender) carries over unchanged.

## Security

**How is data protected in transit?**
HTTPS (TLS) from agent to Collector, with our own CA certificate; the agent only
trusts that CA, so a fake server is rejected.

**How does the token work?**
Every request carries `Authorization: Bearer <token>`. The Collector compares it
with its own copy; wrong or missing -> 401 Unauthorized and the data is dropped.
The token is a 32-byte random value (2^256 possibilities), kept in an environment
variable, never in Git.

**Why did any token work in the demo?**
The start script gives the same token to both sides. An outsider who does not
know it is rejected (shown with the wrong-token test).

**What if a laptop is stolen or one agent must be blocked?**
Today all agents share one token, so you would rotate it. Production upgrade:
mTLS, one certificate per laptop that can be revoked individually (Tier 3).

**Does the DLP tool itself leak the sensitive data?**
No. The detector masks values before anything leaves it (only a count and up to
3 masked samples). A leak audit script searches the agent's logs, buffer and the
server output for every test value: PASS, zero found.

**Can a normal user stop or tamper with the agent?**
In auto-start mode it runs as SYSTEM via Task Scheduler and restarts on failure;
`harden_permissions.ps1` lets only SYSTEM / Administrators change its config,
policy and data. A local administrator can still stop it (true for any agent
without kernel-level self-protection).

## Detection

**How do you avoid false alarms?**
Checksums: Luhn for cards, Verhoeff for Aadhaar, the official mod-36 check
character for GSTIN, holder-type letter for PAN. Bank account, passport and plain
12-digit Aadhaar only count next to a label ("A/c No", "Passport", "Aadhaar").
The clean invoice register with 200 random numbers gives zero alerts.

**Why is a single GSTIN only a warning?**
GSTINs are printed on every invoice. Ten or more different GSTINs in one file
(a client master list) is a real risk, so the bulk rule makes it critical.
Thresholds are set in `policy.yaml`.

**Which file types are scanned?**
Text-like files (txt, csv, json, xml, log, ...) plus Word .docx and Excel .xlsx,
up to 20 MB (configurable). Not yet: PDF, images (OCR), encrypted or password-protected files, old .doc/.xls.

**Does it scan the whole drive?**
It watches the folders in `policy.yaml` (any number, wildcards such as
`C:\Users\*\Documents` for every user) plus every USB pen drive. Real DLP tools
watch user folders, not `C:\Windows`, which changes constantly. Files already on
disk can be scanned with the discovery scan (`--scan-folder`, or on every start).

**Can rules be changed without a new release?**
Yes: `policy.yaml` (rules, severities, thresholds, folders, file types, limits);
the agent reloads it within 5 seconds. An invalid policy is rejected and the old one kept.

## Monitoring

**What happens if the server is down?**
Events are written to a local SQLite buffer first and deleted only after the
Collector confirms. Tested: 1000 events during an outage, all 1000 delivered
exactly once afterwards. Retries back off from 1 s up to 5 min.

**What if the laptop is offline for days?**
The buffer holds up to 100,000 events; if full, oldest info events are dropped
first and critical alerts last. Loki accepts events up to 7 days old.

**USB: can you tell who copied a file and from where?**
Best-effort: we see that a sensitive file appeared on the pen drive (label,
serial, file, masked samples, tagged possible_exfiltration) but not which process
copied it. That needs ETW or a file-system minifilter driver (out of scope).
External USB hard disks reported by Windows as fixed disks are not detected by polling.

**Does it cover all users on one machine?**
Yes for Windows accounts: every local account, who is logged in and since when,
login/logout events, each logged-in user's apps (via HKEY_USERS) and every
user's processes (when running as SYSTEM). A Linux or WSL user lives in a separate
OS / VM, so the agent must run inside that Linux too (Linux support is Tier 3;
most components already run on Linux).

**Why don't Microsoft Store apps appear?**
They are not in the registry Uninstall keys; they would need the AppX package API
(planned improvement).

**How much CPU / memory does it use?**
To be measured in Step 13 (idle and while scanning many files). Design keeps it
low: scans on intervals, debounced file events, size limits, one scan thread.

## Scale and next steps

**How many laptops can it handle?**
The Collector and Loki handle thousands of agents on modest hardware; events are
small JSON lines; Loki indexes only a few labels. Load testing is a next step.

**What would you do next?**
1. Performance numbers and clean-machine install (Step 13). 2. mTLS per-laptop
certificates. 3. Linux / WSL agent. 4. PDF and OCR scanning. 5. Grafana alert
notifications (email / Teams) for critical alerts. 6. Optional blocking via
Windows Defender / Purview integration.
