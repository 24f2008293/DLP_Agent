"""Agent -> (fake) Collector over TLS with a bearer token."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

from agent.exporter import OtlpSender
from agent.schema import EventFactory, EventType, Severity
from tests.fake_collector import FakeCollector

REPO = Path(__file__).resolve().parents[1]
TOKEN = "test-token-123"


@pytest.fixture(scope="module")
def certs(tmp_path_factory):
    out = tmp_path_factory.mktemp("certs")
    subprocess.run([sys.executable, str(REPO / "server/certs/generate_certs.py"), "--out", str(out)],
                   check=True, capture_output=True)
    return out


def make_sender(collector, certs, token=TOKEN, ca=None):
    return OtlpSender(endpoint=collector.endpoint, ca_cert=str(ca or certs / "ca.crt"), token=token,
                      agent_id="agent-1", hostname="PC-101", os_name="windows", timeout=5)


def test_event_delivered_with_correct_mapping(certs):
    fac = EventFactory("agent-1", hostname="PC-101", os_name="windows")
    event = fac.make(EventType.DLP_ALERT, {"rule": "credit_card_number", "match_count": 3},
                     Severity.CRITICAL)
    with FakeCollector(str(certs / "server.crt"), str(certs / "server.key"), TOKEN) as fc:
        sender = make_sender(fc, certs)
        assert sender.send([event]) is True
        sender.shutdown()

    assert len(fc.records) == 1
    rec, res = fc.records[0], fc.resources[0]
    assert json.loads(rec.body.string_value)["event_id"] == event.event_id
    attrs = {a.key: a.value.string_value for a in rec.attributes}
    assert attrs["event_type"] == "dlp_alert" and attrs["severity"] == "critical"
    assert rec.severity_text == "critical"
    assert rec.time_unix_nano == event.timestamp_ns()   # event time, not send time
    assert res["agent.id"] == "agent-1" and res["host.name"] == "PC-101"


def test_wrong_token_rejected(certs):
    fac = EventFactory("agent-1", hostname="PC-101", os_name="windows")
    with FakeCollector(str(certs / "server.crt"), str(certs / "server.key"), TOKEN) as fc:
        sender = make_sender(fc, certs, token="wrong")
        assert sender.send([fac.make(EventType.AGENT_HEARTBEAT)]) is False
        sender.shutdown()
    assert fc.rejected >= 1 and fc.records == []


def test_untrusted_certificate_rejected(certs, tmp_path):
    other = tmp_path / "other"
    subprocess.run([sys.executable, str(REPO / "server/certs/generate_certs.py"), "--out", str(other)],
                   check=True, capture_output=True)
    fac = EventFactory("agent-1", hostname="PC-101", os_name="windows")
    with FakeCollector(str(certs / "server.crt"), str(certs / "server.key"), TOKEN) as fc:
        sender = make_sender(fc, certs, ca=other / "ca.crt")   # agent trusts a different CA
        assert sender.send([fac.make(EventType.AGENT_HEARTBEAT)]) is False
        sender.shutdown()
    assert fc.records == []


def test_collector_down_returns_false(certs):
    fac = EventFactory("agent-1", hostname="PC-101", os_name="windows")
    sender = OtlpSender(endpoint="https://localhost:1/v1/logs", ca_cert=str(certs / "ca.crt"),
                        token=TOKEN, agent_id="a", hostname="h", os_name="windows", timeout=2)
    assert sender.send([fac.make(EventType.AGENT_HEARTBEAT)]) is False
    sender.shutdown()
