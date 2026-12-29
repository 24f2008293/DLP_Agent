"""The Windows service stops the agent through a stop event; check that path on any OS."""

import subprocess
import sys
import threading
import time
from pathlib import Path

from tests.fake_collector import FakeCollector

REPO = Path(__file__).resolve().parents[1]


def test_run_service_stops_cleanly_when_stop_event_set(tmp_path, monkeypatch):
    certs = tmp_path / "certs"
    subprocess.run([sys.executable, str(REPO / "server/certs/generate_certs.py"), "--out", str(certs)],
                   check=True, capture_output=True)
    watched = tmp_path / "watched"
    (tmp_path / "policy.yaml").write_text(
        f"watched_folders:\n  - '{watched.as_posix()}'\nusb:\n  enabled: false\n")
    with FakeCollector(str(certs / "server.crt"), str(certs / "server.key"), "tok") as fc:
        (tmp_path / "config.yaml").write_text(
            f"server:\n  endpoint: {fc.endpoint}\n  ca_cert: certs/ca.crt\n"
            "agent:\n  hostname: SVC-TEST\n")
        monkeypatch.setenv("DLP_AGENT_TOKEN", "tok")
        from agent.main import run_service
        stop = threading.Event()
        result = {}
        t = threading.Thread(target=lambda: result.setdefault("code", run_service(tmp_path / "config.yaml", stop)))
        t.start()
        deadline = time.time() + 20
        while time.time() < deadline and not fc.records:      # agent is running and sending
            time.sleep(0.2)
        assert fc.records, "agent sent nothing while running"
        started = time.time()
        stop.set()                                              # what SvcStop does
        t.join(timeout=15)
        assert not t.is_alive(), "agent did not stop"
        assert time.time() - started < 15
    import logging                                              # release agent.log (Windows locks open files)
    for h in list(logging.getLogger().handlers):
        if hasattr(h, "baseFilename"):
            h.close()
            logging.getLogger().removeHandler(h)
    assert result["code"] == 0
    assert watched.is_dir()                                     # watched folder created on start
    assert (tmp_path / "data" / "agent.log").read_text().count("Stop requested") == 1
