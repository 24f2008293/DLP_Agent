"""DLP alert mailer: polls Loki for new DLP alerts and emails one summary per poll.

    python server/alert_mailer/alert_mailer.py              # run forever
    python server/alert_mailer/alert_mailer.py --once       # one check, then exit
    python server/alert_mailer/alert_mailer.py --test-email # send a test email now

Only masked values (as produced by the agent) ever appear in the email.
Without SMTP settings, emails are saved as .eml files in data/outbox/.
The last processed timestamp and recent event IDs are kept in
data/alert_mailer_state.json, so a restart never sends the same alert twice.
"""

from __future__ import annotations

import argparse
import html
import json
import logging
import os
import smtplib
import ssl
import sys
import time
from datetime import datetime, timezone
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from pathlib import Path

import requests
import yaml

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
log = logging.getLogger("alert_mailer")

SEVERITY_RANK = {"info": 0, "warning": 1, "critical": 2}


# ---- config / state ---------------------------------------------------------

def load_config(path: Path) -> dict:
    cfg = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    cfg.setdefault("loki_url", "http://localhost:3100")
    cfg.setdefault("poll_seconds", 30)
    cfg.setdefault("min_severity", "critical")
    cfg.setdefault("max_alerts_per_email", 50)
    smtp = cfg.setdefault("smtp", {})
    for k, v in {"host": "", "port": 587, "username": "", "password_env": "DLP_SMTP_PASSWORD",
                 "from_addr": "", "to": []}.items():
        smtp.setdefault(k, v)
    if cfg["min_severity"] not in SEVERITY_RANK:
        raise ValueError("min_severity must be info, warning or critical")
    return cfg


class State:
    def __init__(self, path: Path):
        self.path = path
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (FileNotFoundError, ValueError):
            data = {}
        self.last_ns: int = int(data.get("last_ns") or time.time_ns())   # first run: from now on
        self.seen: list[str] = list(data.get("seen", []))[-2000:]

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"last_ns": self.last_ns, "seen": self.seen[-2000:]}), encoding="utf-8")
        os.replace(tmp, self.path)


# ---- Loki -------------------------------------------------------------------

def fetch_alerts(loki_url: str, start_ns: int, end_ns: int, min_severity: str,
                 session: requests.Session | None = None) -> list[tuple[int, dict]]:
    """Return [(timestamp_ns, event)] for DLP alerts at or above min_severity."""
    query = ('{service_name="dlp-agent"} | json event_type="event_type", severity="severity" '
             '| event_type="dlp_alert"')
    s = session or requests
    r = s.get(f"{loki_url.rstrip('/')}/loki/api/v1/query_range", timeout=15, params={
        "query": query, "start": str(start_ns), "end": str(end_ns),
        "direction": "forward", "limit": 5000})
    r.raise_for_status()
    out = []
    for stream in r.json().get("data", {}).get("result", []):
        for ts, line in stream.get("values", []):
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            if SEVERITY_RANK.get(ev.get("severity"), 0) >= SEVERITY_RANK[min_severity]:
                out.append((int(ts), ev))
    out.sort(key=lambda x: x[0])
    return out


# ---- email ------------------------------------------------------------------

def build_email(alerts: list[dict], cfg: dict, test: bool = False) -> EmailMessage:
    smtp = cfg["smtp"]
    hosts = sorted({a.get("hostname", "?") for a in alerts}) or ["-"]
    crit = sum(a.get("severity") == "critical" for a in alerts)
    msg = EmailMessage()
    if test:
        msg["Subject"] = "[DLP] Test email from the DLP alert mailer"
    else:
        msg["Subject"] = (f"[DLP] {len(alerts)} alert(s)"
                          f"{f', {crit} critical' if crit else ''} on {', '.join(hosts)}")
    msg["From"] = smtp.get("from_addr") or smtp.get("username") or "dlp-agent@localhost"
    msg["To"] = ", ".join(smtp.get("to") or ["dlp-alerts@localhost"])
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain="dlp-agent")

    shown = alerts[: cfg["max_alerts_per_email"]]
    rows_txt, rows_html = [], []
    for a in shown:
        d = a.get("details", {})
        usb = "YES (possible exfiltration)" if d.get("removable_drive") else "no"
        when = a.get("timestamp", "")[:19].replace("T", " ") + " UTC"
        rows_txt.append(f"- [{a.get('severity')}] {when} | {a.get('hostname')} | {d.get('rule')} "
                        f"x{d.get('match_count')} | {d.get('file_path')} | e.g. {d.get('redacted_sample')} | USB: {usb}")
        rows_html.append("<tr>" + "".join(f"<td>{html.escape(str(v))}</td>" for v in (
            a.get("severity"), when, a.get("hostname"), d.get("rule"), d.get("match_count"),
            d.get("file_path"), d.get("redacted_sample"), usb)) + "</tr>")
    more = len(alerts) - len(shown)
    intro = ("This is a test email. If you can read it, alert emails will reach you."
             if test else "New data loss prevention alerts were detected. Sensitive values are masked.")
    text = "\n".join([intro, ""] + rows_txt + ([f"... and {more} more (see the Grafana dashboard)"] if more else [])
                     + ["", "Dashboard: http://localhost:3000/d/dlp-agent-overview"])
    head = "".join(f"<th align='left'>{h}</th>" for h in
                   ("Severity", "Time", "Host", "Rule", "Count", "File", "Example (masked)", "USB"))
    body_html = (f"<p>{html.escape(intro)}</p>"
                 + (f"<table border='1' cellpadding='4' cellspacing='0' style='border-collapse:collapse;"
                    f"font-family:Segoe UI,Arial;font-size:13px'><tr>{head}</tr>{''.join(rows_html)}</table>"
                    if rows_html else "")
                 + (f"<p>... and {more} more (see the dashboard)</p>" if more else "")
                 + "<p><a href='http://localhost:3000/d/dlp-agent-overview'>Open the DLP dashboard</a></p>")
    msg.set_content(text)
    msg.add_alternative(f"<html><body>{body_html}</body></html>", subtype="html")
    return msg


def deliver(msg: EmailMessage, cfg: dict, outbox: Path) -> str:
    smtp = cfg["smtp"]
    if not smtp.get("host") or not smtp.get("to"):
        outbox.mkdir(parents=True, exist_ok=True)
        path = outbox / f"dlp-alert-{datetime.now():%Y%m%d-%H%M%S-%f}.eml"
        path.write_bytes(bytes(msg))
        return f"saved {path} (no SMTP configured)"
    password = os.environ.get(smtp.get("password_env") or "", "")
    port = int(smtp.get("port") or 587)
    ctx = ssl.create_default_context()
    if port == 465:
        server = smtplib.SMTP_SSL(smtp["host"], port, context=ctx, timeout=30)
    else:
        server = smtplib.SMTP(smtp["host"], port, timeout=30)
        server.starttls(context=ctx)
    with server:
        if smtp.get("username"):
            server.login(smtp["username"], password)
        server.send_message(msg)
    return f"sent to {', '.join(smtp['to'])}"


# ---- main loop --------------------------------------------------------------

def check_once(cfg: dict, state: State, outbox: Path, session=None) -> int:
    end_ns = time.time_ns()
    alerts = fetch_alerts(cfg["loki_url"], state.last_ns + 1, end_ns, cfg["min_severity"], session)
    seen = set(state.seen)
    new = [ev for ts, ev in alerts if ev.get("event_id") not in seen]
    if new:   # deliver first: if sending fails, the state is not advanced and we retry
        result = deliver(build_email(new, cfg), cfg, outbox)
        log.info("%d new alert(s): %s", len(new), result)
        state.seen += [e.get("event_id") for e in new]
    if alerts:
        state.last_ns = max(ts for ts, _ in alerts)
    state.save()
    return len(new)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Email new DLP alerts from Loki")
    ap.add_argument("--config", default=str(HERE / "mailer.yaml"))
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--test-email", action="store_true")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    cfg = load_config(Path(args.config))
    outbox = ROOT / "data" / "outbox"
    if args.test_email:
        print(deliver(build_email([], cfg, test=True), cfg, outbox))
        return 0
    state = State(ROOT / "data" / "alert_mailer_state.json")
    mode = (f"SMTP {cfg['smtp']['host']} -> {', '.join(cfg['smtp']['to'])}"
            if cfg["smtp"]["host"] and cfg["smtp"]["to"] else f"saving to {outbox}")
    log.info("Alert mailer started (%s, min severity %s, every %ss)", mode, cfg["min_severity"], cfg["poll_seconds"])
    while True:
        try:
            check_once(cfg, state, outbox)
        except requests.RequestException as e:
            log.warning("Loki not reachable (%s); will retry", e)
        except (smtplib.SMTPException, OSError) as e:
            log.error("Could not send email: %s (alerts will be retried next poll)", e)
        if args.once:
            return 0
        time.sleep(cfg["poll_seconds"])


if __name__ == "__main__":
    sys.exit(main())
