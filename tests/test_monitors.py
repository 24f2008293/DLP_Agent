"""Steps 7-10: app diff, file monitor (incl. live watchdog), USB polling, policy."""

import subprocess
import sys
import time
from pathlib import Path

import pytest

from agent.collectors.app_diff import AppDiffCollector, diff_apps
from agent.collectors.extract import UnsupportedFile, decode_text, extract_text
from agent.collectors.file_monitor import FileMonitor
from agent.collectors.windows.usb import UsbMonitor
from agent.policy import Policy, PolicyManager
from agent.schema import EventFactory, EventType

REPO = Path(__file__).resolve().parents[1]
FAC = EventFactory("agent-1", hostname="PC", os_name="windows")
CARD = "4111 1111 1111 1111"


@pytest.fixture(scope="module")
def testdata(tmp_path_factory):
    out = tmp_path_factory.mktemp("td")
    subprocess.run([sys.executable, str(REPO / "scripts/make_test_data.py"), str(out)],
                   check=True, capture_output=True)
    return out


def alerts(events):
    return {e.details["rule"]: e for e in events if e.event_type == EventType.DLP_ALERT}


# ---- extraction ------------------------------------------------------------

def test_decode_utf16_and_cp1252():
    assert decode_text("PAN ABCPE1234F".encode("utf-16")) == "PAN ABCPE1234F"
    assert decode_text("caf\xe9".encode("cp1252")) == "caf\xe9"


def test_xlsx_and_docx_extraction(testdata):
    x = extract_text(testdata / "Client_Master_FY2025-26.xlsx", 10**7)
    assert "GSTIN" in x and "A/c No" in x and len(x.splitlines()) == 16
    d = extract_text(testdata / "Director_KYC_ABC_Pvt_Ltd.docx", 10**7)
    assert "Aadhaar" in d and "Passport No" in d


def test_size_limit_and_binary(tmp_path):
    big = tmp_path / "big.txt"
    big.write_text("x" * 100)
    with pytest.raises(UnsupportedFile):
        extract_text(big, 10)
    b = tmp_path / "b.txt"
    b.write_bytes(b"\x00\x01\x02" * 10)
    with pytest.raises(UnsupportedFile):
        extract_text(b, 10**6)


# ---- file monitor ------------------------------------------------------------

def test_scan_sample_files(testdata):
    fm = FileMonitor(FAC, Policy(rules={"bulk_thresholds": {"gstin": 10}}))
    master = alerts(fm.scan_now(testdata / "Client_Master_FY2025-26.xlsx"))
    assert master["gstin"].severity.value == "critical"        # bulk rule
    assert {"pan_number", "bank_account_number", "tan_number"} <= master.keys()
    assert "aadhaar_number" in alerts(fm.scan_now(testdata / "Director_KYC_ABC_Pvt_Ltd.docx"))
    assert "saved_password" in alerts(fm.scan_now(testdata / "GST_Portal_Logins.txt"))
    assert alerts(fm.scan_now(testdata / "Invoice_Register_Clean.csv")) == {}


def test_alert_dedup_same_content(tmp_path):
    f = tmp_path / "a.txt"
    f.write_text(f"card {CARD}")
    fm = FileMonitor(FAC, Policy())
    assert alerts(fm.scan_now(f))
    assert not alerts(fm.scan_now(f))                 # same content, same rule: no second alert
    f.write_text(f"card {CARD} changed")
    assert alerts(fm.scan_now(f))                     # new content: alert again


def test_removable_drive_escalates_and_tags(tmp_path):
    f = tmp_path / "gst.txt"
    f.write_text("GSTIN 27AAPFU0939F1ZV")
    events = FileMonitor(FAC, Policy()).scan_now(f, removable=True)
    a = alerts(events)["gstin"]
    assert a.severity.value == "critical" and a.details["possible_exfiltration"] is True


def test_no_full_values_in_events(tmp_path):
    f = tmp_path / "a.txt"
    f.write_text(f"card {CARD} pan ABCPE1234F password: Secret123")
    dump = repr([e.to_json() for e in FileMonitor(FAC, Policy()).scan_now(f)])
    assert "4111111111111111" not in dump and CARD not in dump
    assert "ABCPE1234F" not in dump and "Secret123" not in dump


def test_debounce_and_office_temp_files_ignored(tmp_path):
    fm = FileMonitor(FAC, Policy(file_scanning={"debounce_seconds": 2}))
    f = tmp_path / "a.txt"
    f.write_text(f"card {CARD}")
    fm.note(str(f), "file_created", False)
    fm.note(str(f), "file_modified", False)
    fm.note(str(tmp_path / "~$Book1.xlsx"), "file_created", False)
    assert fm.process_due(time.monotonic()) == []                    # not quiet long enough
    events = fm.process_due(time.monotonic() + 3)
    assert len([e for e in events if e.event_type == EventType.FILE_EVENT]) == 1
    assert events[0].details["action"] == "file_created"
    assert "credit_card_number" in alerts(events)


def test_live_watchdog_detects_new_file(tmp_path):
    fm = FileMonitor(FAC, Policy(file_scanning={"debounce_seconds": 0.3}))
    fm.start()
    try:
        fm.set_folders([tmp_path])
        time.sleep(0.5)
        (tmp_path / "leak.csv").write_text(f"name,card\nx,{CARD}\n")
        got = []
        deadline = time.time() + 10
        while time.time() < deadline and "credit_card_number" not in alerts(got):
            time.sleep(0.3)
            got += fm.process_due()
        assert "credit_card_number" in alerts(got)
    finally:
        fm.stop()


# ---- USB ---------------------------------------------------------------------

def test_usb_insert_and_remove():
    drives = {}
    usb = UsbMonitor(FAC, lister=lambda: dict(drives))
    assert usb.poll() == ([], [], [])
    drives["E:\\"] = {"drive": "E:\\", "label": "SANDISK", "volume_serial": "1A2B3C4D"}
    events, added, removed = usb.poll()
    assert added == ["E:\\"] and events[0].details["action"] == "inserted"
    assert events[0].details["label"] == "SANDISK"
    del drives["E:\\"]
    events, added, removed = usb.poll()
    assert removed == ["E:\\"] and events[0].details["action"] == "removed"


def test_usb_already_present_at_start():
    usb = UsbMonitor(FAC, lister=lambda: {"F:\\": {"drive": "F:\\"}})
    assert usb.poll()[0][0].details["action"] == "already_present"


# ---- app diff -------------------------------------------------------------------

class FakeInventory:
    def __init__(self, apps):
        self.apps = apps

    def scan(self):
        return list(self.apps)


def app(name, version):
    return {"name": name, "version": version, "scope": "machine", "user": None, "registry_key": name}


def test_diff_apps():
    old = {"a": app("A", "1"), "b": app("B", "1")}
    new = {"a": app("A", "2"), "c": app("C", "1")}
    got = {(act, a["name"]) for act, a in diff_apps(old, new)}
    assert got == {("updated", "A"), ("installed", "C"), ("removed", "B")}


def test_app_diff_collector(tmp_path):
    inv = FakeInventory([app("Git", "2.4"), app("Chrome", "130")])
    c = AppDiffCollector(FAC, inv, tmp_path / "snap.json", full_snapshot_seconds=3600)
    first = c.collect()
    assert len(first) == 2 and all(e.details["action"] == "snapshot" for e in first)
    assert c.collect() == []                                    # nothing changed
    inv.apps = [app("Git", "2.5"), app("Chrome", "130"), app("Zoom", "6")]
    changes = {(e.details["action"], e.details["name"]) for e in c.collect()}
    assert changes == {("updated", "Git"), ("installed", "Zoom")}
    inv.apps = [app("Git", "2.5"), app("Chrome", "130")]
    assert [(e.details["action"], e.details["name"]) for e in c.collect()] == [("removed", "Zoom")]


def test_restart_sends_changes_then_full_list(tmp_path):
    inv = FakeInventory([app("Git", "2.4"), app("Chrome", "130")])
    AppDiffCollector(FAC, inv, tmp_path / "snap.json", full_snapshot_seconds=3600).collect()
    # agent restarts later; meanwhile Zoom was installed
    inv.apps = [app("Git", "2.4"), app("Chrome", "130"), app("Zoom", "6")]
    c = AppDiffCollector(FAC, inv, tmp_path / "snap.json", full_snapshot_seconds=3600)
    ev = [(e.details["action"], e.details["name"]) for e in c.collect()]
    assert ev[0] == ("installed", "Zoom")                               # change reported
    assert sorted(n for a, n in ev if a == "snapshot") == ["Chrome", "Git", "Zoom"]  # then full list
    assert c.collect() == []                                            # later: changes only
    off = AppDiffCollector(FAC, inv, tmp_path / "snap.json", full_snapshot_seconds=3600,
                           snapshot_on_start=False)
    assert off.collect() == []


def test_app_renamed_on_update_is_one_update(tmp_path):
    a = {"name": "Ollama version 0.40.25", "version": "0.40.25", "scope": "machine",
         "user": None, "registry_view": "64-bit", "registry_key": "Ollama_is1"}
    inv = FakeInventory([a])
    c = AppDiffCollector(FAC, inv, tmp_path / "snap.json", full_snapshot_seconds=3600)
    c.collect()
    inv.apps = [{**a, "name": "Ollama version 0.40.26", "version": "0.40.26"}]
    ev = c.collect()
    assert [(e.details["action"], e.details["previous_version"]) for e in ev] == [("updated", "0.40.25")]
    assert c.app_count == 1


# ---- policy ----------------------------------------------------------------------

def test_repo_policy_is_valid():
    pm = PolicyManager(REPO / "policy.yaml")
    assert "gstin" in pm.policy.rules.enabled and pm.policy.rules.bulk_thresholds["gstin"] == 10


def test_policy_reload_and_bad_policy_kept_out(tmp_path):
    p = tmp_path / "policy.yaml"
    p.write_text("rules:\n  enabled: [pan_number]\n")
    pm = PolicyManager(p)
    assert pm.policy.rules.enabled == ["pan_number"]
    time.sleep(0.05)
    p.write_text("rules:\n  enabled: [no_such_rule]\n")
    import os
    os.utime(p, (time.time() + 5, time.time() + 5))
    assert pm.reload_if_changed() is False and pm.policy.rules.enabled == ["pan_number"]
    p.write_text("rules:\n  enabled: [gstin]\n")
    os.utime(p, (time.time() + 10, time.time() + 10))
    assert pm.reload_if_changed() is True and pm.policy.rules.enabled == ["gstin"]


def test_policy_changes_detection_without_code_change(tmp_path):
    f = tmp_path / "a.txt"
    f.write_text("PAN ABCPE1234F")
    assert alerts(FileMonitor(FAC, Policy()).scan_now(f))
    assert not alerts(FileMonitor(FAC, Policy(rules={"enabled": ["gstin"]})).scan_now(f))


# ---- users, wildcard folders, discovery scan ---------------------------------------

def test_windows_accounts_from_profile_list():
    from collections import namedtuple
    from agent.collectors.user_accounts import PROFILE_LIST, UserAccountsCollector, windows_accounts
    from tests.test_collectors import FakeRegistry
    a, b = "S-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-1002"
    reg = FakeRegistry({
        ("HKLM", "64"): {PROFILE_LIST + "\\" + a: {"ProfileImagePath": r"C:\Users\ponma"},
                         PROFILE_LIST + "\\" + b: {"ProfileImagePath": r"C:\Users\alice"},
                         PROFILE_LIST + "\\S-1-5-18": {"ProfileImagePath": r"C:\Windows\system32\config\systemprofile"}},
        ("HKU", "64"): {a + "\\x": {}},
    })
    S = namedtuple("S", "name terminal host started pid")
    sessions = [S("POOKIE\\ponma", None, None, 1_798_000_000.0, 1)]
    c = UserAccountsCollector(FAC, account_lister=lambda: windows_accounts(reg),
                              session_lister=lambda: list(sessions))
    users = {u["username"]: u for u in c.scan()}
    assert set(users) == {"alice", "ponma"}                    # SYSTEM profile skipped
    assert users["ponma"]["logged_in"] and users["ponma"]["profile_loaded"]
    assert not users["alice"]["logged_in"]
    first = c.collect()
    assert {e.details["action"] for e in first} == {"snapshot"}
    sessions.append(S("alice", None, None, 1_798_000_100.0, 2))
    acts = [(e.details["action"], e.details["username"]) for e in c.collect() if e.details["action"] != "snapshot"]
    assert acts == [("login", "alice")]
    sessions.pop(0)
    acts = [(e.details["action"], e.details["username"]) for e in c.collect() if e.details["action"] != "snapshot"]
    assert acts == [("logout", "ponma")]


def test_wildcard_watched_folders(tmp_path):
    for u in ("alice", "bob"):
        (tmp_path / u / "Documents").mkdir(parents=True)
    (tmp_path / "carol").mkdir()                                   # no Documents folder
    pol = Policy(watched_folders=[str(tmp_path / "*" / "Documents"), str(tmp_path / "plain")])
    names = [p.parent.name if p.name == "Documents" else p.name for p in pol.folders()]
    assert names == ["alice", "bob", "plain"]
    assert pol.creatable_folders() == [tmp_path / "plain"]        # only non-wildcard paths are created


def test_discovery_scan_finds_existing_files(testdata):
    fm = FileMonitor(FAC, Policy())
    results = list(fm.discover(testdata))
    hits = {ev[0].details["file_path"].split("/")[-1].split("\\")[-1]
            for ev in results if any(e.event_type == EventType.DLP_ALERT for e in ev)}
    assert "Client_Master_FY2025-26.xlsx" in hits and "Invoice_Register_Clean.csv" not in hits
    assert all(ev[0].details["action"] == "discovery_scan" for ev in results)


def test_discovery_respects_max_files(testdata):
    fm = FileMonitor(FAC, Policy(file_scanning={"discovery_max_files": 2}))
    assert len(list(fm.discover(testdata))) == 2


def test_background_discovery_results_come_out_of_process_due(testdata):
    fm = FileMonitor(FAC, Policy())
    fm.start_discovery([testdata])
    got, deadline = [], time.time() + 10
    while time.time() < deadline and "gstin" not in alerts(got):
        time.sleep(0.1)
        got += fm.process_due()
    assert "gstin" in alerts(got)


def test_parse_wmi_usb_output():
    from agent.collectors.windows.usb import parse_wmi_usb
    one = ('{"drive":"E:","model":"SanDisk Ultra USB Device","serial":"4C530001230512108432",'
           '"pnp_device_id":"USBSTOR\\\\DISK&VEN_SANDISK&PROD_ULTRA&REV_1.00\\\\4C53&0","media_type":"Removable Media","disk_size":31000000000}')
    got = parse_wmi_usb(one)
    assert got["E:\\"]["vendor"] == "SANDISK" and got["E:\\"]["hardware_serial"] == "4C530001230512108432"
    assert got["E:\\"]["model"] == "SanDisk Ultra USB Device"
    two = "[" + one + ',{"drive":"F:","model":"WD Elements 2620 USB Device","serial":"WX12","pnp_device_id":"USBSTOR\\\\DISK&VEN_WD&PROD_ELEMENTS\\\\1","media_type":"External hard disk media"}]'
    assert set(parse_wmi_usb(two)) == {"E:\\", "F:\\"}
    assert parse_wmi_usb("") == {} and parse_wmi_usb("[]") == {}


def test_usb_wmi_details_and_external_hdd():
    drives, wmi_calls = {}, []
    wmi_data = {}
    mask = [0]
    def wmi():
        wmi_calls.append(1)
        return {k: dict(v) for k, v in wmi_data.items()}
    usb = UsbMonitor(FAC, lister=lambda: {k: dict(v) for k, v in drives.items()}, wmi=wmi, mask=lambda: mask[0])
    usb.poll()
    # pen drive (removable) + external HDD (fixed, only WMI knows it is USB)
    drives["E:\\"] = {"drive": "E:\\", "label": "PEN"}
    wmi_data.update({"E:\\": {"vendor": "SANDISK", "hardware_serial": "S1"},
                     "F:\\": {"vendor": "WD", "model": "WD Elements", "hardware_serial": "W1"}})
    mask[0] = 0b110000
    events, added, _ = usb.poll()
    assert sorted(added) == ["E:\\", "F:\\"]
    by = {e.details["drive"]: e.details for e in events}
    assert by["E:\\"]["vendor"] == "SANDISK" and by["F:\\"]["model"] == "WD Elements"
    n = len(wmi_calls)
    usb.poll(); usb.poll()
    assert len(wmi_calls) == n                      # no drive change -> no WMI call


def test_pdf_scanning(testdata):
    fm = FileMonitor(FAC, Policy())
    got = alerts(fm.scan_now(testdata / "Form_26AS_Summary.pdf"))
    assert {"pan_number", "tan_number", "bank_account_number"} <= got.keys()


def test_corrupt_pdf_is_skipped_not_crashing(tmp_path):
    f = tmp_path / "broken.pdf"
    f.write_bytes(b"%PDF-1.4 this is not really a pdf")
    events = FileMonitor(FAC, Policy()).scan_now(f)
    assert "scan_skipped" in events[0].details and not alerts(events)


def test_userprofile_folder_expands_to_every_user_when_running_as_system(tmp_path, monkeypatch):
    from agent.policy import Policy
    users = tmp_path / "Users"
    for name in ("ponma", "linuxuser", "Public", "Default"):
        (users / name).mkdir(parents=True)
        (users / name / "NTUSER.DAT").write_text("x")
    (users / "notaprofile").mkdir()                    # no NTUSER.DAT -> ignored
    monkeypatch.setenv("PUBLIC", str(users / "Public"))
    monkeypatch.setenv("USERPROFILE", r"C:\Windows\system32\config\systemprofile")
    p = Policy(watched_folders=["%USERPROFILE%\\Documents\\DLP-Watched", str(tmp_path / "Shared")])
    got = [str(f) for f in p.creatable_folders()]
    assert any("linuxuser" in g for g in got) and any("ponma" in g for g in got)
    assert not any(x in g for g in got for x in ("Public", "Default", "notaprofile", "systemprofile"))
    assert str(tmp_path / "Shared") in got                # absolute paths unchanged


def test_userprofile_folder_normal_when_running_as_user(tmp_path, monkeypatch):
    from agent.policy import Policy
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "me"))
    monkeypatch.setenv("HOME", str(tmp_path / "me"))
    p = Policy(watched_folders=["~/Documents/DLP-Watched"])
    assert p.creatable_folders() == [tmp_path / "me" / "Documents" / "DLP-Watched"]


# ---- which user a file belongs to ------------------------------------------------

def test_profile_user_from_path():
    from agent.collectors.file_user import profile_user
    assert profile_user(r"C:\Users\ponma\Documents\DLP-Watched\a.txt") == "ponma"
    assert profile_user("c:/users/Alice/Desktop/x.csv") == "Alice"
    assert profile_user(r"C:\Users\Public\Documents\x.txt") is None
    assert profile_user("/home/pon/DLP-Watched/GST.txt") == "pon"
    assert profile_user("/root/x") == "root"
    assert profile_user(r"E:\copy.txt") is None and profile_user("/media/usb/x") is None


def test_file_user_order():
    from agent.collectors.file_user import file_user
    owner = lambda p: "bob"
    who = lambda: "ponma"
    assert file_user(r"C:\Users\ponma\Documents\a.txt", owner=owner, logged_in=who) == ("ponma", "profile folder")
    assert file_user(r"D:\Shared\a.txt", owner=owner, logged_in=who) == ("bob", "file owner")
    assert file_user(r"D:\Shared\a.txt", owner=lambda p: None, logged_in=who) == ("ponma", "logged-in user")
    # USB: whoever is logged in comes first (FAT/exFAT drives have no owner)
    assert file_user(r"E:\a.txt", removable=True, owner=owner, logged_in=who) == ("ponma", "logged-in user")
    assert file_user(r"E:\a.txt", removable=True, owner=lambda p: None, logged_in=lambda: None) == (None, None)


def test_dlp_alert_carries_user(tmp_path):
    from agent.policy import Policy
    home = tmp_path / "home" / "pon"
    home.mkdir(parents=True)
    f = home / "cards.txt"
    f.write_text("card 4111 1111 1111 1111 and 5500 0000 0000 0004")
    fm = FileMonitor(FAC, Policy(watched_folders=[str(home)]))
    ev = fm.scan_now(f)
    alerts = [e for e in ev if e.event_type.value == "dlp_alert"]
    assert alerts and all("user" in a.details and "user_source" in a.details for a in alerts)
    assert ev[0].details["user_source"] in ("profile folder", "file owner", "logged-in user", None)
