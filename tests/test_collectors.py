import os

from agent.collectors.process_scan import ProcessScanCollector
from agent.collectors.windows.app_inventory import (
    PROFILE_LIST,
    UNINSTALL,
    USER_UNINSTALL,
    AppInventoryCollector,
    format_install_date,
    parse_entry,
)
from agent.schema import EventFactory, EventType

SID = "S-1-5-21-111-222-333-1001"


class FakeRegistry:
    """data[(hive, view)][path] = {value_name: data}; subkeys derived from paths."""

    def __init__(self, data):
        self.data = data

    def _view(self, hive, view):
        return self.data.get((hive, view), {})

    def subkeys(self, hive, path, view="64"):
        prefix = (path + "\\") if path else ""
        out = []
        for p in self._view(hive, view):
            if p.startswith(prefix):
                child = p[len(prefix):].split("\\")[0]
                if child and child not in out:
                    out.append(child)
        return out

    def values(self, hive, path, view="64"):
        return dict(self._view(hive, view).get(path, {}))


def fake_registry():
    u = UNINSTALL + "\\"
    uu = SID + "\\" + USER_UNINSTALL + "\\"
    return FakeRegistry({
        ("HKLM", "64"): {
            u + "Chrome": {"DisplayName": "Google Chrome", "DisplayVersion": "131.0",
                           "Publisher": "Google LLC", "InstallDate": "20261201"},
            u + "Hidden": {"DisplayName": "Some Runtime", "SystemComponent": 1},
            u + "KB123": {"DisplayName": "Update for X", "ParentKeyName": "Office"},
            u + "Patch": {"DisplayName": "Security Update", "ReleaseType": "Security Update"},
            u + "NoName": {"DisplayVersion": "1.0"},
            PROFILE_LIST + "\\" + SID: {"ProfileImagePath": r"C:\Users\ponma"},
        },
        ("HKLM", "32"): {
            u + "7zip": {"DisplayName": "7-Zip 24.08", "DisplayVersion": "24.08",
                         "InstallDate": "garbage"},
        },
        ("HKU", "64"): {
            uu + "VSCode": {"DisplayName": "Microsoft Visual Studio Code (User)",
                            "DisplayVersion": "1.96", "Publisher": "Microsoft"},
            "S-1-5-18\\Software\\x": {},                    # SYSTEM, ignored
            SID + "_Classes\\x": {},                       # classes hive, ignored
        },
    })


def test_install_date():
    assert format_install_date("20261201") == "2026-12-01"
    assert format_install_date("garbage") is None
    assert format_install_date(None) is None
    assert format_install_date("00000000") is None


def test_parse_entry_filters():
    assert parse_entry({"DisplayName": "  "}) is None
    assert parse_entry({"DisplayName": "X", "SystemComponent": 1}) is None
    assert parse_entry({"DisplayName": "X", "ParentKeyName": "Y"}) is None
    assert parse_entry({"DisplayName": "X", "ReleaseType": "Hotfix"}) is None
    assert parse_entry({"DisplayName": "X"})["name"] == "X"


def test_app_inventory_scan():
    fac = EventFactory("a", hostname="PC", os_name="windows")
    apps = AppInventoryCollector(fac, registry=fake_registry()).scan()
    names = [a["name"] for a in apps]
    assert names == ["7-Zip 24.08", "Google Chrome", "Microsoft Visual Studio Code (User)"]
    by = {a["name"]: a for a in apps}
    assert by["Google Chrome"]["registry_view"] == "64-bit" and by["Google Chrome"]["install_date"] == "2026-12-01"
    assert by["7-Zip 24.08"]["registry_view"] == "32-bit" and by["7-Zip 24.08"]["install_date"] is None
    vs = by["Microsoft Visual Studio Code (User)"]
    assert vs["scope"] == "user" and vs["user"] == "ponma"


def test_same_key_in_both_views_is_deduplicated():
    # 32-bit Windows has no WOW6432Node, so both views return the same key
    reg = fake_registry()
    chrome = reg.data[("HKLM", "64")][UNINSTALL + "\\Chrome"]
    reg.data[("HKLM", "32")][UNINSTALL + "\\Chrome"] = chrome
    # a real separate 32-bit install has its own key and must be kept
    reg.data[("HKLM", "32")][UNINSTALL + "\\Chrome32"] = chrome
    fac = EventFactory("a", hostname="PC", os_name="windows")
    apps = AppInventoryCollector(fac, registry=reg).scan()
    assert sorted(a["registry_key"] for a in apps if a["name"] == "Google Chrome") == ["Chrome", "Chrome32"]


def test_app_events_share_snapshot_id():
    fac = EventFactory("a", hostname="PC", os_name="windows")
    events = AppInventoryCollector(fac, registry=fake_registry()).collect()
    assert len(events) == 3
    assert all(e.event_type == EventType.APP_INVENTORY for e in events)
    assert len({e.details["snapshot_id"] for e in events}) == 1
    assert all(e.details["action"] == "snapshot" for e in events)


def test_process_scan_finds_this_process():
    fac = EventFactory("a", hostname="PC", os_name="windows")
    procs = ProcessScanCollector(fac).scan()
    me = [p for p in procs if p["pid"] == os.getpid()]
    assert me and me[0]["name"] and me[0]["start_time"].endswith("Z")
    assert "cmdline" not in me[0]          # never collected


def test_clean_exe():
    from agent.collectors.process_scan import _clean_exe
    assert _clean_exe(r"C:\Windows\System32\svchost.exe") == r"C:\Windows\System32\svchost.exe"
    assert _clean_exe("Registry") is None
    assert _clean_exe("MemCompression") is None
    assert _clean_exe("") is None and _clean_exe(None) is None


def test_process_events():
    fac = EventFactory("a", hostname="PC", os_name="windows")
    events = ProcessScanCollector(fac).collect()
    assert events and all(e.event_type == EventType.PROCESS for e in events)
    assert len({e.details["snapshot_id"] for e in events}) == 1
