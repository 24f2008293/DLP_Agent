"""Alert mailer: Loki polling, email building, outbox / SMTP delivery, no duplicates."""

import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server" / "alert_mailer"))
import alert_mailer as am  # noqa: E402


def alert(eid, sev="critical", rule="gstin", usb=False):
    return {"event_id": eid, "event_type": "dlp_alert", "severity": sev, "hostname": "Pookie",
            "timestamp": "2026-12-29T07:00:00.000000Z",
            "details": {"rule": rule, "match_count": 15, "file_path": r"C:\x\Client_Master.xlsx",
                        "redacted_sample": "33XXXXXXXXXX1ZY", "removable_drive": usb}}


class FakeLoki:
    def __init__(self):
        self.values = []          # [(ts_ns, event)]
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                from urllib.parse import parse_qs, urlparse
                q = parse_qs(urlparse(self.path).query)
                start, end = int(q["start"][0]), int(q["end"][0])
                vals = [[str(ts), json.dumps(ev)] for ts, ev in outer.values if start <= ts <= end]
                body = json.dumps({"status": "success", "data": {"resultType": "streams",
                                   "result": [{"stream": {"service_name": "dlp-agent"}, "values": vals}]}}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()


@pytest.fixture
def loki():
    f = FakeLoki()
    yield f
    f.close()


def cfg(loki_url, **smtp):
    c = am.load_config(Path(__file__).resolve().parents[1] / "server" / "alert_mailer" / "mailer.yaml")
    c["loki_url"] = loki_url
    c["smtp"].update(smtp)
    return c


def test_outbox_email_with_masked_values_and_no_duplicates(loki, tmp_path):
    st = am.State(tmp_path / "state.json")
    now = time.time_ns()
    loki.values = [(now + 1, alert("a1")), (now + 2, alert("a2", sev="warning")),
                   (now + 3, alert("a3", rule="credit_card_number", usb=True))]
    time.sleep(0.01)
    c = cfg(loki.url)
    assert am.check_once(c, st, tmp_path / "outbox") == 2          # warning is below min_severity
    emls = list((tmp_path / "outbox").glob("*.eml"))
    assert len(emls) == 1
    text = emls[0].read_text()
    assert "[DLP] 2 alert(s), 2 critical on Pookie" in text
    assert "33XXXXXXXXXX1ZY" in text and "possible exfiltration" in text
    assert am.check_once(c, st, tmp_path / "outbox") == 0          # nothing new
    st2 = am.State(tmp_path / "state.json")                         # restart keeps state
    assert am.check_once(c, st2, tmp_path / "outbox") == 0
    assert len(list((tmp_path / "outbox").glob("*.eml"))) == 1


def test_first_run_does_not_mail_history(loki, tmp_path):
    loki.values = [(time.time_ns() - 10**12, alert("old"))]
    assert am.check_once(cfg(loki.url), am.State(tmp_path / "s.json"), tmp_path / "o") == 0


def test_smtp_send_and_retry_after_failure(loki, tmp_path, monkeypatch):
    sent, fail = [], [True]

    class FakeSMTP:
        def __init__(self, host, port, timeout=None):
            self.host, self.port = host, port

        def starttls(self, context=None):
            pass

        def login(self, u, p):
            assert u == "me@gmail.com" and p == "app-pass"

        def send_message(self, m):
            if fail[0]:
                raise am.smtplib.SMTPServerDisconnected("down")
            sent.append(m)

        def __enter__(self):
            return self

        def __exit__(self, *a):
            pass

    monkeypatch.setattr(am.smtplib, "SMTP", FakeSMTP)
    monkeypatch.setenv("DLP_SMTP_PASSWORD", "app-pass")
    st = am.State(tmp_path / "s.json")
    loki.values = [(time.time_ns() + 1, alert("x1"))]
    time.sleep(0.01)
    c = cfg(loki.url, host="smtp.gmail.com", port=587, username="me@gmail.com", to=["sec@example.com"])
    with pytest.raises(am.smtplib.SMTPException):
        am.check_once(c, st, tmp_path / "o")
    fail[0] = False
    assert am.check_once(c, st, tmp_path / "o") == 1                # retried, not lost
    assert sent[0]["To"] == "sec@example.com" and "1 alert(s)" in sent[0]["Subject"]


def test_test_email_to_outbox(tmp_path):
    c = cfg("http://unused")
    out = am.deliver(am.build_email([], c, test=True), c, tmp_path)
    assert out.startswith("saved") and list(tmp_path.glob("*.eml"))
