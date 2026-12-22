import json
import uuid
from pathlib import Path

import pytest

from agent.config import ConfigError, get_or_create_agent_id, load_config
from agent.schema import SCHEMA_VERSION, EventFactory, EventType, Severity

REPO = Path(__file__).resolve().parents[1]

MINIMAL = """
server:
  endpoint: https://localhost:4318/v1/logs
  ca_cert: certs/ca.crt
"""


def write(tmp_path, text):
    p = tmp_path / "config.yaml"
    p.write_text(text, encoding="utf-8")
    return p


# ---- config -------------------------------------------------------------

def test_repo_config_is_valid():
    cfg = load_config(REPO / "config.yaml")
    assert cfg.server.endpoint.startswith("https://")


def test_defaults_and_relative_paths(tmp_path):
    cfg = load_config(write(tmp_path, MINIMAL))
    assert cfg.intervals.app_inventory_seconds == 900
    assert cfg.resolve(cfg.server.ca_cert) == (tmp_path / "certs/ca.crt").resolve()
    assert cfg.resolve(cfg.agent.id_file) == (tmp_path / "data/agent_id").resolve()


def test_http_endpoint_rejected(tmp_path):
    with pytest.raises(ConfigError, match="https"):
        load_config(write(tmp_path, MINIMAL.replace("https://", "http://")))


def test_missing_server_section(tmp_path):
    with pytest.raises(ConfigError):
        load_config(write(tmp_path, "agent:\n  log_level: INFO\n"))


def test_bad_yaml(tmp_path):
    with pytest.raises(ConfigError, match="YAML"):
        load_config(write(tmp_path, "server: [unclosed"))


def test_missing_file(tmp_path):
    with pytest.raises(ConfigError, match="not found"):
        load_config(tmp_path / "nope.yaml")


def test_bad_log_level(tmp_path):
    with pytest.raises(ConfigError):
        load_config(write(tmp_path, MINIMAL + "agent:\n  log_level: LOUD\n"))


def test_token_env_wins_over_file(tmp_path, monkeypatch):
    cfg = load_config(write(tmp_path, MINIMAL + "  token: from-file\n"))
    monkeypatch.setenv("DLP_AGENT_TOKEN", "from-env")
    assert cfg.get_token() == "from-env"
    monkeypatch.delenv("DLP_AGENT_TOKEN")
    assert cfg.get_token() == "from-file"


def test_missing_token(tmp_path, monkeypatch):
    monkeypatch.delenv("DLP_AGENT_TOKEN", raising=False)
    cfg = load_config(write(tmp_path, MINIMAL))
    with pytest.raises(ConfigError, match="DLP_AGENT_TOKEN"):
        cfg.get_token()


# ---- agent ID -----------------------------------------------------------

def test_agent_id_persists(tmp_path):
    f = tmp_path / "data" / "agent_id"
    first = get_or_create_agent_id(f)
    assert uuid.UUID(first)
    assert get_or_create_agent_id(f) == first


def test_corrupt_agent_id_is_replaced(tmp_path):
    f = tmp_path / "agent_id"
    f.write_text("garbage")
    new = get_or_create_agent_id(f)
    assert uuid.UUID(new)
    assert f.read_text().strip() == new


# ---- schema -------------------------------------------------------------

def test_event_envelope():
    fac = EventFactory("11111111-1111-1111-1111-111111111111", hostname="PC-101", os_name="windows")
    e = fac.make(EventType.DLP_ALERT, {"rule": "pan"}, Severity.CRITICAL)
    d = json.loads(e.to_json())
    assert set(d) == {"schema_version", "agent_id", "hostname", "os", "timestamp",
                      "event_type", "severity", "event_id", "details"}
    assert d["schema_version"] == SCHEMA_VERSION
    assert d["event_type"] == "dlp_alert" and d["severity"] == "critical"
    assert d["timestamp"].endswith("Z")
    assert uuid.UUID(d["event_id"])


def test_event_ids_unique_and_timestamp_ns():
    fac = EventFactory("x", hostname="h", os_name="windows")
    a, b = fac.make(EventType.PROCESS), fac.make(EventType.PROCESS)
    assert a.event_id != b.event_id
    assert a.timestamp_ns() > 1_700_000_000 * 10**9
