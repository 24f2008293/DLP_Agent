"""USB drives on Linux, from `lsblk` (util-linux, present on every mainstream distro).

A mounted partition whose disk is on the USB bus (TRAN=usb) or marked
removable (RM=1, excluding optical drives and loop devices) counts as a USB
drive. Its mount point is what the file monitor watches. Vendor, model and
hardware serial come from lsblk too. The result plugs into UsbMonitor as a
lister, so events look the same as on Windows.
"""

from __future__ import annotations

import json
import logging
import subprocess

log = logging.getLogger(__name__)

LSBLK_CMD = ["lsblk", "-J", "-b", "-o",
             "NAME,PATH,TYPE,TRAN,RM,MOUNTPOINT,LABEL,FSTYPE,SIZE,VENDOR,MODEL,SERIAL"]


def parse_lsblk(output: str) -> dict[str, dict]:
    data = json.loads(output or "{}")
    drives: dict[str, dict] = {}

    def walk(dev: dict, disk: dict | None):
        disk = dev if dev.get("type") == "disk" else disk
        mp = dev.get("mountpoint")
        if mp and disk is not None:
            usb = (disk.get("tran") == "usb")
            removable = str(disk.get("rm")).lower() in ("1", "true")
            if (usb or removable) and not mp.startswith(("/boot", "[SWAP]")) and mp != "/":
                drives[mp] = {
                    "drive": mp,
                    "device": dev.get("path"),
                    "drive_type": "removable" if removable else "fixed",
                    "label": dev.get("label"),
                    "filesystem": dev.get("fstype"),
                    "total_bytes": int(dev.get("size") or 0),
                    "vendor": (disk.get("vendor") or "").strip() or None,
                    "model": (disk.get("model") or "").strip() or None,
                    "hardware_serial": (disk.get("serial") or "").strip() or None,
                    "connection": "usb" if usb else "removable",
                }
        for child in dev.get("children") or []:
            walk(child, disk)

    for dev in data.get("blockdevices", []):
        if dev.get("type") in ("loop", "rom"):
            continue
        walk(dev, None)
    return drives


def linux_usb_drives() -> dict[str, dict]:
    try:
        out = subprocess.run(LSBLK_CMD, capture_output=True, text=True, timeout=10).stdout
        return parse_lsblk(out)
    except (OSError, subprocess.SubprocessError, ValueError) as e:
        log.warning("lsblk failed: %s", e)
        return {}
