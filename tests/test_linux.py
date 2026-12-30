"""Linux pieces: dpkg/rpm inventory, lsblk USB parsing, WSL host name, Linux config."""

import json
from pathlib import Path

from agent.collectors.linux.app_inventory import LinuxAppInventoryCollector, parse_dpkg, parse_rpm
from agent.collectors.linux.usb import parse_lsblk
from agent.collectors.windows.usb import UsbMonitor
from agent.schema import EventFactory

REPO = Path(__file__).resolve().parents[1]
FAC = EventFactory("a", hostname="h", os_name="linux")


def test_parse_dpkg(tmp_path):
    (tmp_path / "git.list").write_text("x")
    out = ("git\t1:2.43.0-1ubuntu7\tUbuntu Developers <u@x>\tinstalled\tamd64\n"
           "oldpkg\t1.0\tSomeone <s@x>\tconfig-files\tamd64\n"
           "libc6\t2.39-0ubuntu8\tUbuntu Developers <u@x>\tinstalled\tamd64\n")
    apps = parse_dpkg(out, str(tmp_path))
    assert [a["name"] for a in apps] == ["git", "libc6"]          # removed (config-files) skipped
    assert apps[0]["publisher"] == "Ubuntu Developers" and apps[0]["install_date"]
    assert apps[1]["install_date"] is None


def test_parse_rpm():
    out = "bash\t5.2.26-3.fc40\tFedora Project\t1735600000\tx86_64\ngpg-pubkey\tx\t(none)\t1\t(none)\n"
    apps = parse_rpm(out)
    assert len(apps) == 1 and apps[0]["version"] == "5.2.26-3.fc40" and apps[0]["install_date"]


def test_linux_collector_uses_rpm_when_no_dpkg():
    c = LinuxAppInventoryCollector(FAC, runner=lambda cmd: "vim\t9.1-1\tFedora\t1735600000\tx86_64\n",
                                   which=lambda name: name == "rpm")
    apps = c.scan()
    assert apps[0]["registry_key"] == "rpm:vim" and apps[0]["scope"] == "machine"


LSBLK = json.dumps({"blockdevices": [
    {"name": "loop0", "type": "loop", "mountpoint": "/snap/core", "rm": False},
    {"name": "nvme0n1", "type": "disk", "tran": "nvme", "rm": False, "children": [
        {"name": "nvme0n1p2", "path": "/dev/nvme0n1p2", "type": "part", "mountpoint": "/"}]},
    {"name": "sdb", "type": "disk", "tran": "usb", "rm": True, "vendor": "SanDisk ", "model": "Ultra",
     "serial": "4C53000123", "children": [
        {"name": "sdb1", "path": "/dev/sdb1", "type": "part", "mountpoint": "/media/alice/PEN",
         "label": "PEN", "fstype": "vfat", "size": 31000000000}]},
    {"name": "sdc", "type": "disk", "tran": "usb", "rm": False, "vendor": "WD", "model": "Elements",
     "serial": "WX1", "mountpoint": "/run/media/alice/WD", "label": "WD", "size": 1000000000000},
    {"name": "sr0", "type": "rom", "rm": True, "mountpoint": "/media/cdrom"},
]})


def test_parse_lsblk_finds_pen_drive_and_usb_disk_only():
    drives = parse_lsblk(LSBLK)
    assert set(drives) == {"/media/alice/PEN", "/run/media/alice/WD"}
    pen = drives["/media/alice/PEN"]
    assert pen["vendor"] == "SanDisk" and pen["hardware_serial"] == "4C53000123" and pen["drive_type"] == "removable"
    assert drives["/run/media/alice/WD"]["drive_type"] == "fixed"


def test_usb_monitor_with_linux_lister():
    state = {"out": "{}"}
    usb = UsbMonitor(FAC, lister=lambda: parse_lsblk(state["out"]))
    usb.poll()
    state["out"] = LSBLK
    events, added, _ = usb.poll()
    assert "/media/alice/PEN" in added and events[0].details["action"] == "inserted"


def test_wsl_hostname(monkeypatch):
    import agent.main as m
    from agent.config import load_config
    cfg = load_config(REPO / "config-linux.yaml")
    monkeypatch.setattr(m, "running_in_wsl", lambda: True)
    monkeypatch.setattr("socket.gethostname", lambda: "Pookie")
    assert m.agent_hostname(cfg) == "Pookie-WSL"
    cfg.agent.hostname = "custom"
    assert m.agent_hostname(cfg) == "custom"


def test_linux_config_and_policy_valid():
    from agent.config import load_config
    from agent.policy import load_policy
    cfg = load_config(REPO / "config-linux.yaml")
    assert ".dlp-agent" in str(cfg.resolve(cfg.buffer.path))
    pol = load_policy(REPO / "policy-linux.yaml")
    assert pol.watched_folders == ["~/DLP-Watched"] and "gstin" in pol.rules.enabled


class _P:
    def __init__(self, **info):
        self.info = info


def test_linux_sessions_uses_login_records_when_present():
    from agent.collectors.user_accounts import linux_sessions
    rec = object()
    assert linux_sessions(users=lambda: [rec], process_iter=lambda attrs: []) == [rec]


def test_linux_sessions_falls_back_to_terminals_in_wsl():
    from agent.collectors.user_accounts import linux_sessions
    procs = [
        _P(username="pon", terminal="/dev/pts/0", create_time=200.0),
        _P(username="pon", terminal="/dev/pts/1", create_time=100.0),   # earliest -> login time
        _P(username="pon", terminal=None, create_time=50.0),            # background, no terminal
        _P(username="root", terminal="/dev/pts/2", create_time=10.0),   # root ignored
        _P(username="daemon", terminal=None, create_time=5.0),
    ]
    s = linux_sessions(users=lambda: [], process_iter=lambda attrs: procs)
    assert [(x.name, x.started) for x in s] == [("pon", 100.0)]


def test_wsl_user_reported_logged_in():
    from agent.collectors.user_accounts import UserAccountsCollector, linux_sessions
    from agent.schema import EventFactory
    procs = [_P(username="pon", terminal="/dev/pts/0", create_time=1_700_000_000.0)]
    c = UserAccountsCollector(
        EventFactory("a", hostname="Pookie-WSL", os_name="linux"),
        account_lister=lambda: [{"username": "pon", "uid": 1000, "profile_path": "/home/pon", "profile_loaded": None}],
        session_lister=lambda: linux_sessions(users=lambda: [], process_iter=lambda attrs: procs))
    (pon,) = c.scan()
    assert pon["logged_in"] is True and pon["login_time"].startswith("2023-11-14")
