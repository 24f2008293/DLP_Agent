"""Installed applications on Windows, read from the registry Uninstall keys.

Sources:
  HKLM ...\\Uninstall  (64-bit view)   machine-wide 64-bit apps
  HKLM ...\\Uninstall  (32-bit view)   machine-wide 32-bit apps (WOW6432Node)
  HKU\\<SID>\\...\\Uninstall           per-user apps, for every loaded user profile

HKEY_USERS is used instead of HKCU on purpose: when the agent runs as a
Windows service, HKCU is the SYSTEM account's hive and per-user apps would
silently disappear.

Not covered (documented limitation): Microsoft Store (UWP) apps, and per-user
apps of users who are not logged in (their registry hive is not loaded).
WMI Win32_Product is never used: it is slow and can trigger MSI repairs.
"""

from __future__ import annotations

import logging
import ntpath
import re
import uuid
from typing import Any

from agent.collectors.base import Collector
from agent.collectors.windows.registry import Registry
from agent.schema import Event, EventFactory, EventType

log = logging.getLogger(__name__)

UNINSTALL = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
USER_UNINSTALL = r"Software\Microsoft\Windows\CurrentVersion\Uninstall"
PROFILE_LIST = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"

# Real user accounts have SIDs like S-1-5-21-xxxx-xxxx-xxxx-1001
_USER_SID = re.compile(r"^S-1-5-21-\d+-\d+-\d+-\d+$")
_SKIP_RELEASE_TYPES = {"update", "hotfix", "security update", "service pack"}


def format_install_date(raw: Any) -> str | None:
    """Registry InstallDate is usually 'YYYYMMDD'; return 'YYYY-MM-DD' or None."""
    s = str(raw or "").strip()
    if re.fullmatch(r"\d{8}", s) and "19000101" < s < "21000101":
        return f"{s[:4]}-{s[4:6]}-{s[6:]}"
    return None


def parse_entry(values: dict[str, Any]) -> dict[str, Any] | None:
    """Turn one Uninstall subkey into an app record, or None if Windows'
    Installed Apps list would hide it (no name, system component, update)."""
    name = str(values.get("DisplayName") or "").strip()
    if not name:
        return None
    if str(values.get("SystemComponent", 0)) == "1":
        return None
    if values.get("ParentKeyName"):
        return None
    if str(values.get("ReleaseType") or "").strip().lower() in _SKIP_RELEASE_TYPES:
        return None
    return {
        "name": name,
        "version": str(values.get("DisplayVersion") or "").strip() or None,
        "publisher": str(values.get("Publisher") or "").strip() or None,
        "install_date": format_install_date(values.get("InstallDate")),
    }


class AppInventoryCollector(Collector):
    name = "app_inventory"

    def __init__(self, factory: EventFactory, registry: Registry | None = None):
        super().__init__(factory)
        if registry is None:
            from agent.collectors.windows.registry import WinRegistry
            registry = WinRegistry()
        self.reg = registry

    # --- helpers -----------------------------------------------------------

    def _user_sids(self) -> list[str]:
        return [s for s in self.reg.subkeys("HKU", "") if _USER_SID.match(s)]

    def _username(self, sid: str) -> str | None:
        path = self.reg.values("HKLM", PROFILE_LIST + "\\" + sid).get("ProfileImagePath")
        return ntpath.basename(str(path)) if path else None

    def _read(self, hive: str, path: str, view: str, base: dict) -> list[dict]:
        apps = []
        for sub in self.reg.subkeys(hive, path, view):
            rec = parse_entry(self.reg.values(hive, path + "\\" + sub, view))
            if rec:
                rec.update(base)
                rec["registry_key"] = sub
                apps.append(rec)
        return apps

    # --- public ------------------------------------------------------------

    def scan(self) -> list[dict]:
        apps: list[dict] = []
        apps += self._read("HKLM", UNINSTALL, "64", {"scope": "machine", "registry_view": "64-bit", "user": None})
        apps += self._read("HKLM", UNINSTALL, "32", {"scope": "machine", "registry_view": "32-bit", "user": None})
        for sid in self._user_sids():
            apps += self._read("HKU", sid + "\\" + USER_UNINSTALL, "64",
                               {"scope": "user", "registry_view": None, "user": self._username(sid) or sid})

        # On 32-bit Windows both views are the same key: drop exact duplicates
        seen, unique = set(), []
        for a in apps:
            k = (a["name"].lower(), a["version"], a["scope"], a["user"], a["registry_key"])
            if k not in seen:
                seen.add(k)
                unique.append(a)
        unique.sort(key=lambda a: a["name"].lower())
        log.debug("app_inventory found %d apps", len(unique))
        return unique

    def collect(self) -> list[Event]:
        snapshot_id = str(uuid.uuid4())
        return [
            self.factory.make(EventType.APP_INVENTORY,
                              {"action": "snapshot", "snapshot_id": snapshot_id, **app})
            for app in self.scan()
        ]
