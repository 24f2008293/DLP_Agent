"""USB drive detection.

Tier 1: every poll lists drives Windows reports as REMOVABLE (pen drives, SD
cards) with drive letter, volume label, volume serial and size.

Tier 2: whenever the set of drive letters changes, WMI is asked which disks
are attached over USB (Win32_DiskDrive InterfaceType=USB -> partitions ->
logical disks). That adds vendor/model, the hardware serial number and PNP
device ID, and also catches external USB hard disks, which Windows reports as
FIXED drives. WMI runs only on a change, so the 3-second poll stays cheap.

A new drive produces a usb "inserted" event and is added to the file monitor;
a vanished one produces "removed".
"""

from __future__ import annotations

import ctypes
import json
import logging
import string
import subprocess
from typing import Callable

from agent.schema import Event, EventFactory, EventType, Severity

log = logging.getLogger(__name__)

DRIVE_REMOVABLE = 2

# PowerShell: USB disks -> their drive letters, as JSON (no extra Python package needed)
_WMI_USB_PS = (
    "$ErrorActionPreference='SilentlyContinue';"
    "$out=@(); Get-CimInstance Win32_DiskDrive -Filter \"InterfaceType='USB'\" | ForEach-Object {"
    " $d=$_; Get-CimAssociatedInstance -InputObject $d -ResultClassName Win32_DiskPartition | ForEach-Object {"
    " Get-CimAssociatedInstance -InputObject $_ -ResultClassName Win32_LogicalDisk | ForEach-Object {"
    " $out += [pscustomobject]@{drive=$_.DeviceID; model=$d.Model; serial=$d.SerialNumber;"
    " pnp_device_id=$d.PNPDeviceID; media_type=$d.MediaType; disk_size=$d.Size} } } };"
    " ConvertTo-Json -InputObject $out -Compress"
)


def parse_wmi_usb(output: str) -> dict[str, dict]:
    """PowerShell JSON -> {"E:\\": {vendor details}}."""
    output = (output or "").strip()
    if not output:
        return {}
    data = json.loads(output)
    if isinstance(data, dict):
        data = [data]
    out = {}
    for d in data or []:
        letter = (d.get("drive") or "").rstrip("\\")
        if not letter:
            continue
        pnp = d.get("pnp_device_id") or ""
        vendor = None
        if "VEN_" in pnp:                       # USBSTOR\DISK&VEN_SANDISK&PROD_ULTRA&REV_1.00\...
            vendor = pnp.split("VEN_", 1)[1].split("&", 1)[0].replace("_", " ").strip() or None
        out[letter + "\\"] = {
            "model": (d.get("model") or "").strip() or None,
            "vendor": vendor,
            "hardware_serial": (d.get("serial") or "").strip() or None,
            "pnp_device_id": pnp or None,
            "media_type": d.get("media_type"),
            "connection": "usb",
        }
    return out


def _windows_wmi_usb() -> dict[str, dict]:
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", _WMI_USB_PS],
                           capture_output=True, text=True, timeout=20,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return parse_wmi_usb(r.stdout)
    except (OSError, subprocess.SubprocessError, ValueError) as e:
        log.warning("WMI USB query failed (basic drive info still used): %s", e)
        return {}


def _windows_drive_mask() -> int:
    return ctypes.windll.kernel32.GetLogicalDrives()  # type: ignore[attr-defined]


def _windows_removable_drives(extra: set[str] | None = None) -> dict[str, dict]:
    """Removable drives, plus any roots in `extra` (USB disks WMI found)."""
    k32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
    mask = k32.GetLogicalDrives()
    extra = extra or set()
    drives = {}
    for i, letter in enumerate(string.ascii_uppercase):
        if not mask & (1 << i):
            continue
        root = f"{letter}:\\"
        drive_type = k32.GetDriveTypeW(ctypes.c_wchar_p(root))
        if drive_type != DRIVE_REMOVABLE and root not in extra:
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
            "drive_type": "removable" if drive_type == DRIVE_REMOVABLE else "fixed",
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
                 lister: Callable[[], dict[str, dict]] | None = None,
                 wmi: Callable[[], dict[str, dict]] | None = None,
                 mask: Callable[[], int] | None = None):
        self.factory = factory
        self.known: dict[str, dict] = {}
        self._first = True
        if lister is not None:                  # tests: plain lister, optional fake WMI
            self._list = lister
            self._wmi = wmi or (lambda: {})
            self._mask = mask or (lambda: 0)
        else:
            self._list = None
            self._wmi = wmi or _windows_wmi_usb
            self._mask = mask or _windows_drive_mask
        self._last_mask: int | None = None
        self._usb_details: dict[str, dict] = {}

    def _current(self) -> dict[str, dict]:
        m = self._mask()
        if m != self._last_mask:                # a drive letter came or went: ask WMI (slow, rare)
            self._last_mask = m
            self._usb_details = self._wmi()
        if self._list is not None:
            drives = self._list()
            for root, extra in self._usb_details.items():
                drives.setdefault(root, {"drive": root, "drive_type": "fixed"})
        else:
            drives = _windows_removable_drives(set(self._usb_details))
        for root, info in drives.items():
            info.update(self._usb_details.get(root, {}))
        return drives

    def poll(self) -> tuple[list[Event], list[str], list[str]]:
        """Returns (events, drives added, drives removed)."""
        try:
            now = self._current()
        except Exception:
            log.exception("Could not list removable drives")
            return [], [], []
        events: list[Event] = []
        added = [d for d in now if d not in self.known]
        removed = [d for d in self.known if d not in now]
        for d in added:
            details = {"action": "already_present" if self._first else "inserted", **now[d]}
            events.append(self.factory.make(EventType.USB, details, Severity.WARNING))
            log.info("USB drive %s: %s (%s %s)", details["action"], d, now[d].get("label") or "",
                     now[d].get("model") or "")
        for d in removed:
            events.append(self.factory.make(EventType.USB, {"action": "removed", **self.known[d]},
                                            Severity.INFO))
            log.info("Removable drive removed: %s", d)
        self.known = now
        self._first = False
        return events, added, removed
