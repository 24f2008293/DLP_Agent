"""Tests for the five requirements added on 31 Dec 2026:
1 USB escalation, 2 obfuscated data, 3 password-protected files,
4 partial PDF scans, 5 size check before reading."""

import shutil
import sys
import zipfile
from pathlib import Path

import pytest

from agent.collectors.extract import EncryptedFile, TooLarge, extract
from agent.collectors.file_monitor import FileMonitor
from agent.detector import detect
from agent.policy import Policy
from agent.schema import EventFactory

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from make_test_data import write_pdf  # noqa: E402
from tests.test_detector import aadhaar  # noqa: E402

FAC = EventFactory("a1", hostname="Pookie", os_name="windows")
CARD = "4111 1111 1111 1111"


def monitor(folder, **scan):
    return FileMonitor(FAC, Policy(watched_folders=[str(folder)], file_scanning=scan))


def alerts(events):
    return [e for e in events if e.event_type.value == "dlp_alert"]


# ---- helpers that make test files -------------------------------------------

def encrypted_pdf(path: Path, user_password="secret"):
    from pypdf import PdfReader, PdfWriter
    plain = path.with_suffix(".plain.pdf")
    write_pdf(plain, ["PAN ABCPD1234F card " + CARD])
    w = PdfWriter(clone_from=PdfReader(str(plain)))
    w.encrypt(user_password=user_password, owner_password="owner")
    with open(path, "wb") as f:
        w.write(f)
    plain.unlink()


def encrypted_zip(path: Path):
    """A zip whose entries are marked encrypted (bit 0 of the flags), like a
    7-Zip / WinZip archive created with a password."""
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("clients.txt", "PAN ABCPD1234F")
    data = bytearray(path.read_bytes())
    for sig, off in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):     # local + central header flags
        i = data.find(sig)
        data[i + off] |= 0x01
    path.write_bytes(bytes(data))


def encrypted_office(path: Path):
    """Password-protected .docx/.xlsx files are stored as an OLE container, not a zip."""
    path.write_bytes(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 4096)


# ---- 1. USB escalation --------------------------------------------------------

def test_usb_copy_of_already_detected_file_alerts_again_as_critical(tmp_path):
    src, usb = tmp_path / "docs", tmp_path / "E_drive"
    src.mkdir(); usb.mkdir()
    f = src / "Cards.txt"
    f.write_text(f"customer card {CARD}")
    fm = monitor(src, alert_dedup_minutes=60, removable_drive_severity="warning")
    first = alerts(fm.scan_now(f))
    assert len(first) == 1 and first[0].severity.value == "critical"
    assert alerts(fm.scan_now(f)) == []                      # normal duplicate: suppressed

    copy = usb / "Cards.txt"
    shutil.copy(f, copy)
    usb_alerts = alerts(fm.scan_now(copy, removable=True))   # inside the dedup window
    assert len(usb_alerts) == 1
    a = usb_alerts[0]
    assert a.severity.value == "critical"                    # even though USB severity is "warning"
    assert a.details["escalated"] is True and a.details["possible_exfiltration"] is True
    assert a.details["previously_detected_path"] == str(f)

    assert alerts(fm.scan_now(copy, removable=True)) == []   # same copy re-saved: no spam
    copy2 = usb / "Cards (2).txt"
    shutil.copy(f, copy2)
    assert len(alerts(fm.scan_now(copy2, removable=True))) == 1   # another copy: alerts again


def test_usb_first_sighting_uses_usb_severity_without_escalation_flag(tmp_path):
    f = tmp_path / "x.txt"
    f.write_text(f"card {CARD}")
    (a,) = alerts(monitor(tmp_path).scan_now(f, removable=True))
    assert a.severity.value == "critical" and "escalated" not in a.details


# ---- 2. obfuscated identifiers ------------------------------------------------

@pytest.mark.parametrize("text,rule", [
    ("card 4111\u200b1111\u200b1111\u200b1111", "credit_card_number"),     # zero-width space
    ("card 4111\u200d1111\u2060 1111 1111", "credit_card_number"),         # joiner + word joiner
    ("card 4111.1111.1111.1111", "credit_card_number"),                    # dots
    ("card 4111/1111/1111/1111", "credit_card_number"),                    # slashes
    ("card 4111 - 1111 - 1111 - 1111", "credit_card_number"),              # spaced dashes
    ("card 3782.822463.10005", "credit_card_number"),                      # Amex 4-6-5
    ("PAN: A B C P D 1 2 3 4 F", "pan_number"),                            # spaced letters
    ("PAN ABCPD_1234_F", "pan_number"),                                    # underscores
    ("PAN ＡＢＣＰＤ１２３４Ｆ", "pan_number"),                                # full-width
    ("GSTIN 27.AAPFU.0939F.1ZV", "gstin"),
    ("GSTIN 29AAGCB\u00ad7383J1Z4", "gstin"),                              # soft hyphen
    ("GSTIN 27AAPFU\u200e0939F1ZV", "gstin"),                              # left-to-right mark
])
def test_obfuscated_identifiers_are_found_and_flagged(text, rule):
    m = {x.rule: x for x in detect(text)}
    assert rule in m and m[rule].obfuscated == 1
    assert "XX" in m[rule].redacted_sample                  # still masked


def test_obfuscated_aadhaar_with_odd_spaces_and_bullets():
    a = aadhaar()
    for sep in ("\u00a0", "\u2009", "•", "·", "."):
        m = {x.rule: x for x in detect(f"{a[:4]}{sep}{a[4:8]}{sep}{a[8:]}")}
        assert m["aadhaar_number"].obfuscated == 1, repr(sep)


def test_plain_values_are_not_reported_as_obfuscated():
    (m,) = [x for x in detect(f"card {CARD}") if x.rule == "credit_card_number"]
    assert m.obfuscated == 0 and m.count == 1


def test_same_value_plain_and_hidden_counts_once_as_plain():
    (m,) = [x for x in detect(f"{CARD} and again 4111\u200b1111\u200b1111\u200b1111")
            if x.rule == "credit_card_number"]
    assert m.count == 1 and m.obfuscated == 0


def test_no_false_alarms_on_log_style_numbers():
    lines = ["2026-03-14 12:30:45.123456 2026-03-14 12:31:02.654321 2026-03-14 12:32:11.987654",
             "version 10.0.19045.3803 build 22631.4602.1.1", "ip 192.168.10.254 and 10.0.0.1",
             "Invoice 2024.12.01 amount 1,500.00 ref 12/34/5678 A B C report"]
    for line in lines:
        assert [x for x in detect(line) if x.obfuscated] == [], line


def test_obfuscated_alert_is_raised_to_critical_and_flagged(tmp_path):
    f = tmp_path / "hidden.txt"
    f.write_text("PAN A B C P D 1 2 3 4 F", encoding="utf-8")
    fm = monitor(tmp_path)
    fm.policy.rules.severity["pan_number"] = "warning"
    (a,) = [e for e in alerts(fm.scan_now(f)) if e.details["rule"] == "pan_number"]
    assert a.severity.value == "critical" and a.details["obfuscated"] is True
    assert a.details["obfuscated_count"] == 1


# ---- 3. password-protected files ----------------------------------------------

@pytest.mark.parametrize("name,maker,kind", [
    ("Locked.pdf", encrypted_pdf, "PDF"),
    ("Payroll.xlsx", encrypted_office, "Excel workbook"),
    ("Director_KYC.docx", encrypted_office, "Word document"),
    ("Clients.zip", encrypted_zip, "zip archive"),
])
def test_password_protected_file_gives_security_alert(tmp_path, name, maker, kind):
    f = tmp_path / name
    maker(f)
    with pytest.raises(EncryptedFile) as e:
        extract(f, 10**8)
    assert e.value.kind == kind
    ev = monitor(tmp_path).scan_now(f)
    assert ev[0].details["encrypted"] is True
    (a,) = alerts(ev)
    assert a.details["rule"] == "encrypted_file" and a.details["encrypted_kind"] == kind
    assert a.details["category"] == "uninspectable" and a.severity.value == "warning"


def test_password_protected_file_on_usb_is_critical(tmp_path):
    f = tmp_path / "Locked.pdf"
    encrypted_pdf(f)
    (a,) = alerts(monitor(tmp_path).scan_now(f, removable=True))
    assert a.details["rule"] == "encrypted_file" and a.severity.value == "critical"


def test_owner_password_only_pdf_is_still_scanned(tmp_path):
    f = tmp_path / "OwnerOnly.pdf"
    encrypted_pdf(f, user_password="")          # opens without a password: not "protected"
    rules = {a.details["rule"] for a in alerts(monitor(tmp_path).scan_now(f))}
    assert "encrypted_file" not in rules and "pan_number" in rules


def test_normal_zip_is_not_an_encrypted_alert(tmp_path):
    f = tmp_path / "ok.zip"
    with zipfile.ZipFile(f, "w") as z:
        z.writestr("a.txt", "hello")
    ev = monitor(tmp_path).scan_now(f)
    assert alerts(ev) == [] and "archive" in ev[0].details["scan_skipped"]


# ---- 4. partial PDF scans -------------------------------------------------------

def test_pdf_over_page_limit_flags_partial_scan(tmp_path):
    f = tmp_path / "Annual_Report.pdf"
    pages = [[f"page {i}"] for i in range(2, 251)]
    pages[-1] = ["page 250 PAN ABCPD1234F"]           # beyond the limit: not seen
    write_pdf(f, ["page 1 card " + CARD], pages)      # 250 pages
    ex = extract(f, 10**8, 200)
    assert ex.pages_total == 250 and ex.pages_scanned == 200 and ex.partial
    ev = monitor(tmp_path).scan_now(f)
    assert ev[0].details["partial_scan"] is True and ev[0].details["pages_total"] == 250
    rules = {a.details["rule"]: a for a in alerts(ev)}
    p = rules["partial_scan"]
    assert p.details["pages_unscanned"] == 50 and p.details["pages_scanned"] == 200
    assert "50 not scanned" in p.details["reason"] and p.severity.value == "warning"
    assert "credit_card_number" in rules and "pan_number" not in rules   # page 250 was skipped


def test_page_limit_comes_from_policy(tmp_path):
    f = tmp_path / "r.pdf"
    write_pdf(f, ["p1"], [["p2"], ["p3"]])
    (p,) = alerts(monitor(tmp_path, max_pdf_pages=2).scan_now(f))
    assert p.details["pages_unscanned"] == 1


def test_pdf_within_limit_has_no_partial_alert(tmp_path):
    f = tmp_path / "short.pdf"
    write_pdf(f, ["p1"], [["p2"]])
    ev = monitor(tmp_path).scan_now(f)
    assert alerts(ev) == [] and "partial_scan" not in ev[0].details


# ---- 5. size limit checked before reading ----------------------------------------

def test_oversized_file_is_never_read(tmp_path, monkeypatch):
    f = tmp_path / "huge.txt"
    with open(f, "wb") as h:                     # 60 MB sparse file: no real disk use
        h.seek(60 * 1024 * 1024 - 1)
        h.write(b"\0")
    import agent.collectors.file_monitor as fmod

    def boom(*a, **k):
        raise AssertionError("oversized file was read")
    monkeypatch.setattr(fmod, "_sha256", boom)
    monkeypatch.setattr(fmod, "extract", boom)
    monkeypatch.setattr(Path, "read_bytes", boom)
    ev = monitor(tmp_path, max_file_mb=50).scan_now(f)
    assert ev[0].details["too_large"] is True and "larger than limit" in ev[0].details["scan_skipped"]
    assert alerts(ev) == []


def test_extract_raises_too_large_before_opening(tmp_path, monkeypatch):
    f = tmp_path / "big.csv"
    f.write_bytes(b"x" * 2048)
    import builtins
    real_open = builtins.open

    def guarded(p, *a, **k):
        if str(p) == str(f):
            raise AssertionError("opened oversized file")
        return real_open(p, *a, **k)
    monkeypatch.setattr(builtins, "open", guarded)
    with pytest.raises(TooLarge):
        extract(f, 1024)


def test_hash_is_streamed_in_chunks(tmp_path, monkeypatch):
    import hashlib
    import agent.collectors.file_monitor as fmod
    f = tmp_path / "f.bin"
    f.write_bytes(b"a" * (3 * 1024 * 1024 + 5))
    assert fmod._sha256(f) == hashlib.sha256(f.read_bytes()).hexdigest()
    reads = []
    real = fmod.open if hasattr(fmod, "open") else open

    class Spy:
        def __init__(self, p, mode):
            self.f = real(p, mode)
        def __enter__(self):
            return self
        def __exit__(self, *a):
            self.f.close()
        def read(self, n=-1):
            reads.append(n)
            return self.f.read(n)
    monkeypatch.setattr(fmod, "open", Spy, raising=False)
    fmod._sha256(f)
    assert reads and all(0 < n <= 1024 * 1024 for n in reads)     # never one whole-file read
