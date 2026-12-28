"""Removable drive detection (plan Tier 1 USB): poll drive letters.

Every poll lists drives Windows reports as REMOVABLE (USB pen drives, SD
cards). A new one produces a usb "inserted" event with drive letter, volume
label, volume serial and size, and is added to the file monitor; a vanished
one produces "removed". External USB hard disks often report as FIXED and are
not detected this way (documented limitation; WMI events are the Tier 2 path).
"""

from __future__ import annotations

import ctypes
import logging
import string
from typing import Callable

from agent.schema import Event, EventFactory, EventType, Severity

log = logging.getLogger(__name__)

DRIVE_REMOVABLE = 2


def _windows_removable_drives() -> dict[str, dict]:
    k32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
    mask = k32.GetLogicalDrives()
    drives = {}
    for i, letter in enumerate(string.ascii_uppercase):
        if not mask & (1 << i):
            continue
        root = f"{letter}:\\"
        if k32.GetDriveTypeW(ctypes.c_wchar_p(root)) != DRIVE_REMOVABLE:
            continue
        label = ctypes.create_unicode_buffer(261)
        fs = ctypes.create_unicode_buffer(261)
        serial = ctypes.c_ulong(0)
        ok = k32.GetVolumeInformationW(ctypes.c_wchar_p(root), label, 261, ctypes.byref(serial),
                                       None, None, fs, 261)
        total = ctypes.c_ulonglong(0)
        free = ctypes.c_ulonglong(0)
        k32.GetDiskFreeSpaceExW(ctypes.c_wchar_p(root), None, ctypes.byref(total), ctypes.byref(free))
        if not ok:          # card reader slot with no media
            continue
        drives[root] = {
            "drive": root,
            "label": label.value or None,
            "volume_serial": f"{serial.value:08X}",
            "filesystem": fs.value or None,
            "total_bytes": total.value,
            "free_bytes": free.value,
        }
    return drives


class UsbMonitor:
    name = "usb_monitor"

    def __init__(self, factory: EventFactory,
                 lister: Callable[[], dict[str, dict]] | None = None):
        self.factory = factory
        self._list = lister or _windows_removable_drives
        self.known: dict[str, dict] = {}
        self._first = True

    def poll(self) -> tuple[list[Event], list[str], list[str]]:
        """Returns (events, drives added, drives removed)."""
        try:
            now = self._list()
        except Exception:
            log.exception("Could not list removable drives")
            return [], [], []
        events: list[Event] = []
        added = [d for d in now if d not in self.known]
        removed = [d for d in self.known if d not in now]
        for d in added:
            details = {"action": "already_present" if self._first else "inserted", **now[d]}
            events.append(self.factory.make(EventType.USB, details, Severity.WARNING))
            log.info("Removable drive %s: %s (%s)", details["action"], d, now[d].get("label"))
        for d in removed:
            events.append(self.factory.make(EventType.USB, {"action": "removed", **self.known[d]},
                                            Severity.INFO))
            log.info("Removable drive removed: %s", d)
        self.known = now
        self._first = False
        return events, added, removed
