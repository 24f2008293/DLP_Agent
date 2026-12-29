"""Installed packages on Linux: dpkg (Debian/Ubuntu, incl. WSL) or rpm (RHEL/Fedora/SUSE).

Returns the same record shape as the Windows collector, so app diff
reporting, events and the dashboard work unchanged. `registry_key` holds
"dpkg:<name>" / "rpm:<name>" as the stable identity across updates.
"""

from __future__ import annotations

import logging
import os
import shutil
import subprocess
from datetime import datetime, timezone

from agent.collectors.base import Collector
from agent.schema import Event, EventFactory, EventType

log = logging.getLogger(__name__)

# dpkg-query / rpm expand \\t and \\n in their format strings themselves
DPKG_FORMAT = "${Package}\\t${Version}\\t${Maintainer}\\t${db:Status-Status}\\t${Architecture}\\n"
RPM_FORMAT = "%{NAME}\\t%{VERSION}-%{RELEASE}\\t%{VENDOR}\\t%{INSTALLTIME}\\t%{ARCH}\\n"


def _date(ts: float | None) -> str | None:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d") if ts else None


def parse_dpkg(output: str, info_dir: str = "/var/lib/dpkg/info") -> list[dict]:
    apps = []
    for line in output.splitlines():
        parts = line.split("\t")
        if len(parts) < 4 or parts[3] != "installed":
            continue
        name, version, maintainer, _status = parts[:4]
        arch = parts[4] if len(parts) > 4 else ""
        installed = None
        for cand in (f"{name}.list", f"{name}:{arch}.list"):   # file list mtime = install/upgrade time
            try:
                installed = os.path.getmtime(os.path.join(info_dir, cand))
                break
            except OSError:
                continue
        apps.append({"name": name, "version": version or None,
                     "publisher": maintainer.split("<")[0].strip() or None,
                     "install_date": _date(installed), "source": "dpkg"})
    return apps


def parse_rpm(output: str) -> list[dict]:
    apps = []
    for line in output.splitlines():
        parts = line.split("\t")
        if len(parts) < 4 or parts[0] == "gpg-pubkey":
            continue
        name, version, vendor, itime = parts[:4]
        try:
            ts = float(itime)
        except ValueError:
            ts = None
        apps.append({"name": name, "version": version or None,
                     "publisher": None if vendor in ("", "(none)") else vendor,
                     "install_date": _date(ts), "source": "rpm"})
    return apps


class LinuxAppInventoryCollector(Collector):
    name = "app_inventory"

    def __init__(self, factory: EventFactory, runner=None, which=shutil.which):
        super().__init__(factory)
        self._run = runner or (lambda cmd: subprocess.run(cmd, capture_output=True, text=True,
                                                          timeout=60).stdout)
        self._which = which

    def scan(self) -> list[dict]:
        if self._which("dpkg-query"):
            apps = parse_dpkg(self._run(["dpkg-query", "-W", "-f", DPKG_FORMAT]) or "")
        elif self._which("rpm"):
            apps = parse_rpm(self._run(["rpm", "-qa", "--qf", RPM_FORMAT]) or "")
        else:
            log.warning("No dpkg or rpm found: Linux app inventory is empty")
            apps = []
        for a in apps:
            a.update({"scope": "machine", "registry_view": None, "user": None,
                      "registry_key": f"{a['source']}:{a['name']}"})
        apps.sort(key=lambda a: a["name"].lower())
        return apps

    def collect(self) -> list[Event]:
        import uuid
        snapshot_id = str(uuid.uuid4())
        return [self.factory.make(EventType.APP_INVENTORY,
                                  {"action": "snapshot", "snapshot_id": snapshot_id, **a})
                for a in self.scan()]
