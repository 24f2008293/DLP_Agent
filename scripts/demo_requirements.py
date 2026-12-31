"""Demonstrate the five requirements added on 31 Dec 2026, using the real agent code
and the real policy.yaml:

  1. USB alert escalation      - an already-detected file copied to USB alerts again, critical
  2. Obfuscated data detection - identifiers hidden with invisible characters / odd separators
  3. Password-protected files  - a security alert for files the agent cannot inspect
  4. Partial PDF scans         - PDFs over the page limit, with the number of unscanned pages
  5. Size check before reading - oversized files are never loaded into memory

    .venv\\Scripts\\python.exe scripts\\demo_requirements.py           # print results
    .venv\\Scripts\\python.exe scripts\\demo_requirements.py --send    # also show them on the dashboard

--send puts the alerts into the agent's buffer (data\\buffer.db); the running agent
(Windows service) delivers them to the Collector within a few seconds. Run it from an
Administrator prompt if data\\ was locked with harden_permissions.ps1.

Test files are written to data\\demo_requirements\\ (all values are fake). The USB drive
is simulated with a folder: the agent code is the same one used for real USB drives.
"""

from __future__ import annotations

import argparse
import shutil
import sys
import tracemalloc
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from make_test_data import write_pdf  # noqa: E402

from agent.collectors.file_monitor import FileMonitor  # noqa: E402
from agent.config import load_config  # noqa: E402
from agent.config.identity import get_or_create_agent_id  # noqa: E402
from agent.main import agent_hostname  # noqa: E402
from agent.policy import load_policy  # noqa: E402
from agent.schema import EventFactory  # noqa: E402

CARD = "4111 1111 1111 1111"          # standard test card number (passes Luhn, not a real card)
results: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str) -> None:
    results.append((name, ok, detail))
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}: {detail}")


def alerts(events):
    return [e for e in events if e.event_type.value == "dlp_alert"]


def make_files(d: Path) -> dict[str, Path]:
    if d.exists():
        shutil.rmtree(d)
    (d / "USB_drive_E").mkdir(parents=True)
    f = {}
    f["cards"] = d / "Customer_Cards.txt"
    f["cards"].write_text(f"Customer card on file: {CARD}\n", encoding="utf-8")

    f["hidden"] = d / "Hidden_Identifiers.txt"
    f["hidden"].write_text(
        "Card with zero-width spaces: 4111\u200b1111\u200b1111\u200b1111\n"
        "PAN spelled out: A B C P D 1 2 3 4 F\n"
        "GSTIN with dots: 27.AAPFU.0939F.1ZV\n"
        "GSTIN with a soft hyphen: 29AAGCB\u00ad7383J1Z4\n", encoding="utf-8")

    from pypdf import PdfReader, PdfWriter
    plain = d / "_plain.pdf"
    write_pdf(plain, ["Salary statement  PAN ABCPD1234F"])
    w = PdfWriter(clone_from=PdfReader(str(plain)))
    w.encrypt(user_password="Secret@123", owner_password="Owner@123")
    f["locked_pdf"] = d / "Salary_Statement_Locked.pdf"
    with open(f["locked_pdf"], "wb") as h:
        w.write(h)
    plain.unlink()

    f["locked_zip"] = d / "Client_Files_Locked.zip"
    with zipfile.ZipFile(f["locked_zip"], "w") as z:
        z.writestr("clients.txt", "PAN ABCPD1234F")
    data = bytearray(f["locked_zip"].read_bytes())
    for sig, off in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):   # mark entries as password-protected
        i = data.find(sig)
        data[i + off] |= 0x01
    f["locked_zip"].write_bytes(bytes(data))

    f["locked_xlsx"] = d / "Payroll_Protected.xlsx"       # protected Office files are OLE containers
    f["locked_xlsx"].write_bytes(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 4096)

    f["long_pdf"] = d / "Annual_Report_250_pages.pdf"
    pages = [[f"Annual report page {i}"] for i in range(2, 251)]
    write_pdf(f["long_pdf"], ["Annual report page 1  card " + CARD], pages)

    f["huge"] = d / "Full_Database_Export.csv"
    with open(f["huge"], "wb") as h:                        # sparse: big on paper, no disk used
        h.seek(int(1.5 * 1024 ** 3) - 1)                    # 1.5 GB
        h.write(b"\n")
    return f


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", default=str(ROOT / "config.yaml"))
    ap.add_argument("--send", action="store_true", help="put the alerts into the agent buffer for the dashboard")
    args = ap.parse_args()

    cfg = load_config(args.config)
    policy = load_policy(cfg.resolve(cfg.policy_file))
    agent_id = get_or_create_agent_id(cfg.resolve(cfg.agent.id_file))
    factory = EventFactory(agent_id, hostname=agent_hostname(cfg))
    fs = policy.file_scanning
    print(f"Policy: max_file_mb={fs.max_file_mb}, max_pdf_pages={fs.max_pdf_pages}, "
          f"dedup={fs.alert_dedup_minutes} min\n")

    demo_dir = cfg.resolve(Path("data/demo_requirements"))
    f = make_files(demo_dir)
    policy.watched_folders = [str(demo_dir)]
    fm = FileMonitor(factory, policy, ignore_dirs=[])
    sent = []

    print("1. USB alert escalation")
    first = alerts(fm.scan_now(f["cards"]))
    again = alerts(fm.scan_now(f["cards"]))
    usb_copy = demo_dir / "USB_drive_E" / f["cards"].name
    shutil.copy(f["cards"], usb_copy)
    usb = alerts(fm.scan_now(usb_copy, removable=True))
    sent += first + usb
    check("first detection", len(first) == 1, f"{len(first)} alert(s), {first[0].severity.value if first else '-'}")
    check("re-save in the same folder suppressed", again == [], f"{len(again)} alert(s) inside the dedup window")
    ok = (len(usb) == 1 and usb[0].severity.value == "critical" and usb[0].details.get("escalated"))
    check("copy to USB alerts again", bool(ok),
          f"{usb[0].severity.value} | escalated={usb[0].details.get('escalated')} | first seen at "
          f"{usb[0].details.get('previously_detected_path')}" if usb else "no alert")

    print("\n2. Obfuscated data detection")
    hidden = alerts(fm.scan_now(f["hidden"]))
    sent += hidden
    by_rule = {a.details["rule"]: a for a in hidden}
    for rule, label in (("credit_card_number", "card with zero-width spaces"),
                        ("pan_number", "PAN spelled out with spaces"), ("gstin", "GSTINs with dots / soft hyphen")):
        a = by_rule.get(rule)
        check(label, bool(a and a.details.get("obfuscated")),
              f"{a.severity.value} | hidden={a.details.get('obfuscated_count')} | e.g. {a.details['redacted_sample']}"
              if a else "not found")

    print("\n3. Password-protected files")
    for key, label in (("locked_pdf", "encrypted PDF"), ("locked_zip", "encrypted zip"),
                       ("locked_xlsx", "protected Excel workbook")):
        a = [x for x in alerts(fm.scan_now(f[key])) if x.details["rule"] == "encrypted_file"]
        sent += a
        check(label, len(a) == 1, f"{a[0].severity.value} | {a[0].details['encrypted_kind']} | "
                                  f"{a[0].details['reason']}" if a else "no alert")

    print("\n4. Partial PDF scans")
    ev = fm.scan_now(f["long_pdf"])
    p = [x for x in alerts(ev) if x.details["rule"] == "partial_scan"]
    sent += alerts(ev)
    check("250-page PDF flagged", len(p) == 1,
          f"{p[0].severity.value} | {p[0].details['reason']}" if p else "no alert")

    print("\n5. Size limit checked before reading")
    import psutil
    proc = psutil.Process()
    rss_before = proc.memory_info().rss
    tracemalloc.start()
    ev = fm.scan_now(f["huge"])
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    rss_after = proc.memory_info().rss
    d = ev[0].details
    check("1.5 GB file skipped without reading", bool(d.get("too_large")) and peak < 5 * 1024 ** 2,
          f"{d.get('scan_skipped')} | Python memory used while handling it: {peak / 1024:.0f} KB "
          f"| process memory change: {(rss_after - rss_before) / 1024 ** 2:+.1f} MB")
    sent += ev[:1]

    passed = sum(ok for _, ok, _ in results)
    print(f"\nResult: {passed}/{len(results)} checks passed")

    if args.send:
        from agent.buffer.store import EventBuffer
        buf = EventBuffer(cfg.resolve(cfg.buffer.path), cfg.buffer.max_events)
        buf.put(sent)
        print(f"Put {len(sent)} event(s) into {cfg.resolve(cfg.buffer.path)}; the running agent "
              "sends them within seconds. Open the dashboard -> Latest DLP alerts.")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
