"""mTLS: laptop certificates issued by our CA, required by the Collector."""

import subprocess
import sys
from pathlib import Path

import pytest

from agent.exporter import OtlpSender
from agent.schema import EventFactory, EventType
from tests.fake_collector import FakeCollector

REPO = Path(__file__).resolve().parents[1]
GEN = str(REPO / "server/certs/generate_certs.py")
FAC = EventFactory("a1", hostname="POOKIE", os_name="windows")


def gen(out, *args):
    return subprocess.run([sys.executable, GEN, "--out", str(out), *args],
                          check=True, capture_output=True, text=True).stdout


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    out = tmp_path_factory.mktemp("pki")
    gen(out)
    gen(out, "--client", "POOKIE")
    return out


def send(fc, pki, crt=None, key=None):
    s = OtlpSender(fc.endpoint, str(pki / "ca.crt"), "tok", "a1", "POOKIE", "windows", timeout=3,
                   client_cert=crt, client_key=key)
    ok = s.send([FAC.make(EventType.AGENT_HEARTBEAT)])
    s.shutdown()
    return ok


def test_ca_is_reused_not_replaced(pki):
    before = (pki / "ca.crt").read_bytes()
    assert "Using existing CA" in gen(pki, "--client", "OTHER")
    assert (pki / "ca.crt").read_bytes() == before
    assert (pki / "clients" / "OTHER.crt").exists()


def test_mtls_accepts_laptop_certificate(pki):
    with FakeCollector(str(pki / "server.crt"), str(pki / "server.key"), "tok", client_ca=str(pki / "ca.crt")) as fc:
        assert send(fc, pki, str(pki / "clients/POOKIE.crt"), str(pki / "clients/POOKIE.key"))
    assert len(fc.records) == 1


def test_mtls_rejects_agent_without_certificate(pki):
    with FakeCollector(str(pki / "server.crt"), str(pki / "server.key"), "tok", client_ca=str(pki / "ca.crt")) as fc:
        assert not send(fc, pki)                    # right token, but no laptop certificate
    assert fc.records == []


def test_mtls_rejects_certificate_from_another_ca(pki, tmp_path):
    gen(tmp_path)
    gen(tmp_path, "--client", "INTRUDER")
    with FakeCollector(str(pki / "server.crt"), str(pki / "server.key"), "tok", client_ca=str(pki / "ca.crt")) as fc:
        assert not send(fc, pki, str(tmp_path / "clients/INTRUDER.crt"), str(tmp_path / "clients/INTRUDER.key"))
    assert fc.records == []


def test_agent_finds_its_certificate_by_hostname(pki, tmp_path):
    import shutil
    from agent.config import load_config
    from agent.main import client_cert_paths
    d = tmp_path / "proj"
    (d / "certs").mkdir(parents=True)
    shutil.copy(pki / "ca.crt", d / "certs")
    shutil.copytree(pki / "clients", d / "certs" / "clients")
    (d / "config.yaml").write_text("server:\n  endpoint: https://localhost:4318/v1/logs\n  ca_cert: certs/ca.crt\n")
    cfg = load_config(d / "config.yaml")
    crt, key = client_cert_paths(cfg, "POOKIE")
    assert crt.endswith("POOKIE.crt") and key.endswith("POOKIE.key")
    assert client_cert_paths(cfg, "NOBODY") == (None, None)       # no cert -> token-only mode
