"""Step 5: SQLite buffer, sender thread, retry, and no-loss during an outage."""

import json
import random
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from agent.buffer import EventBuffer, SenderThread, flush
from agent.buffer.sender import backoff_delay
from agent.exporter import OtlpSender
from agent.schema import EventFactory, EventType, Severity
from tests.fake_collector import FakeCollector

REPO = Path(__file__).resolve().parents[1]
FAC = EventFactory("agent-1", hostname="PC", os_name="windows")


def events(n, sev=Severity.INFO):
    return [FAC.make(EventType.AGENT_HEARTBEAT, {"seq": i}, sev) for i in range(n)]


class FakeSender:
    """Fails the first `fail_times` sends, then accepts everything."""

    def __init__(self, fail_times=0):
        self.fail_times = fail_times
        self.calls = 0
        self.received = []
        self.lock = threading.Lock()

    def send(self, evs):
        with self.lock:
            self.calls += 1
            if self.calls <= self.fail_times:
                return False
            self.received.extend(evs)
            return True


# ---- store ---------------------------------------------------------------

def test_put_peek_delete_in_order(tmp_path):
    b = EventBuffer(tmp_path / "b.db")
    evs = events(5)
    b.put(evs)
    batch = b.peek(3)
    assert [e.event_id for _, e in batch] == [e.event_id for e in evs[:3]]
    b.delete([r for r, _ in batch])
    assert b.count() == 2
    assert [e.event_id for _, e in b.peek(10)] == [e.event_id for e in evs[3:]]


def test_survives_restart(tmp_path):
    b = EventBuffer(tmp_path / "b.db")
    b.put(events(10))
    b.close()
    assert EventBuffer(tmp_path / "b.db").count() == 10


def test_same_event_id_not_stored_twice(tmp_path):
    b = EventBuffer(tmp_path / "b.db")
    e = events(1)
    b.put(e)
    b.put(e)
    assert b.count() == 1


def test_cap_drops_oldest_info_first_and_keeps_critical(tmp_path):
    b = EventBuffer(tmp_path / "b.db", max_events=10)
    crit = events(3, Severity.CRITICAL)
    warn = events(3, Severity.WARNING)
    b.put(crit + warn)
    info = events(8)
    dropped = b.put(info)
    assert dropped == 4 and b.count() == 10
    left = {e.event_id for _, e in b.peek(100)}
    assert all(e.event_id in left for e in crit + warn)          # all critical + warning kept
    assert all(e.event_id in left for e in info[4:])             # newest info kept
    assert not any(e.event_id in left for e in info[:4])         # oldest info dropped


def test_cap_drops_critical_only_as_last_resort(tmp_path):
    b = EventBuffer(tmp_path / "b.db", max_events=3)
    b.put(events(2, Severity.WARNING) + events(3, Severity.CRITICAL))
    assert b.counts_by_severity() == {"critical": 3}


def test_corrupt_row_is_removed_not_blocking(tmp_path):
    b = EventBuffer(tmp_path / "b.db")
    b.put(events(2))
    b._db.execute("UPDATE events SET payload='not json' WHERE id=1")
    batch = b.peek(10)
    assert len(batch) == 1 and b.count() == 1


# ---- backoff -------------------------------------------------------------

def test_backoff_grows_and_is_capped():
    rng = random.Random(1)
    delays = [backoff_delay(n, 1, 30, rng) for n in range(1, 10)]
    assert 0.5 <= delays[0] <= 1
    assert 4 <= delays[3] <= 8          # 1,2,4,8 -> 4th failure: 8s * (0.5..1)
    assert all(d <= 30 for d in delays)
    assert delays[-1] >= 15             # capped at 30, jitter 50-100%


# ---- sender thread -------------------------------------------------------

def test_rows_deleted_only_after_success(tmp_path):
    b = EventBuffer(tmp_path / "b.db")
    b.put(events(5))
    t = SenderThread(b, FakeSender(fail_times=1), batch_size=10)
    assert t.send_once() is None and b.count() == 5      # failed: nothing deleted
    assert t.send_once() == 5 and b.count() == 0         # succeeded: deleted


def test_thread_retries_until_delivered(tmp_path):
    b = EventBuffer(tmp_path / "b.db")
    evs = events(450)
    b.put(evs)
    s = FakeSender(fail_times=3)
    t = SenderThread(b, s, batch_size=200, retry_base_seconds=0.01, retry_max_seconds=0.05, seed=1)
    t.start()
    deadline = time.time() + 10
    while b.count() and time.time() < deadline:
        time.sleep(0.05)
    t.stop()
    assert b.count() == 0
    assert [e.event_id for e in s.received] == [e.event_id for e in evs]   # all, in order, once


def test_thread_picks_up_new_events_when_woken(tmp_path):
    b = EventBuffer(tmp_path / "b.db")
    s = FakeSender()
    t = SenderThread(b, s, idle_seconds=30)
    t.start()
    time.sleep(0.2)
    b.put(events(3))
    t.wake()
    deadline = time.time() + 5
    while len(s.received) < 3 and time.time() < deadline:
        time.sleep(0.05)
    t.stop()
    assert len(s.received) == 3


# ---- outage: Collector down, events queued, Collector back ---------------

@pytest.fixture(scope="module")
def certs(tmp_path_factory):
    out = tmp_path_factory.mktemp("certs")
    subprocess.run([sys.executable, str(REPO / "server/certs/generate_certs.py"), "--out", str(out)],
                   check=True, capture_output=True)
    return out


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_no_events_lost_during_collector_outage(tmp_path, certs):
    port = free_port()
    sender = OtlpSender(f"https://localhost:{port}/v1/logs", str(certs / "ca.crt"), "tok",
                        "agent-1", "PC", "windows", timeout=2)
    b = EventBuffer(tmp_path / "b.db")
    evs = events(1000)
    b.put(evs)

    # Collector is down: nothing is sent, nothing is lost
    sent, empty = flush(b, sender, batch_size=200, timeout_seconds=2)
    assert sent == 0 and not empty and b.count() == 1000

    # Collector comes back: everything arrives exactly once
    with FakeCollector(str(certs / "server.crt"), str(certs / "server.key"), "tok", port=port) as fc:
        sent, empty = flush(b, sender, batch_size=200, timeout_seconds=30)
    sender.shutdown()
    assert sent == 1000 and empty
    got = [json.loads(r.body.string_value)["event_id"] for r in fc.records]
    assert sorted(got) == sorted(e.event_id for e in evs) and len(set(got)) == 1000
