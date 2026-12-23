"""Running processes, via psutil (works on Windows and Linux).

Command lines are deliberately NOT collected: they can contain passwords or
tokens, and a DLP agent must not leak secrets into its own logs.

As a normal user, the username of system, service and other users'
processes comes back empty (Access Denied); exe paths are still readable.
As administrator or as a service (LocalSystem) usernames are filled in.
"""

from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone

import psutil

from agent.collectors.base import Collector
from agent.schema import Event, EventType

log = logging.getLogger(__name__)

_ATTRS = ["pid", "ppid", "name", "exe", "username", "create_time"]


def _iso(ts: float | None) -> str | None:
    if not ts:
        return None
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _clean_exe(exe: str | None) -> str | None:
    """Kernel pseudo-processes (Registry, MemCompression) report their name
    instead of a path; keep real paths only."""
    if exe and ("\\" in exe or "/" in exe):
        return exe
    return None


class ProcessScanCollector(Collector):
    name = "process_scan"

    def scan(self) -> list[dict]:
        procs = []
        for p in psutil.process_iter(attrs=_ATTRS, ad_value=None):
            i = p.info
            procs.append({
                "pid": i["pid"],
                "ppid": i["ppid"],
                # Windows hides the name of the protected "Secure System" process
                "name": i["name"] or "(protected)",
                "exe": _clean_exe(i["exe"]),
                "user": i["username"],
                "start_time": _iso(i["create_time"]),
            })
        procs.sort(key=lambda r: (r["name"].lower(), r["pid"]))
        no_user = sum(1 for r in procs if r["user"] is None)
        log.debug("process_scan found %d processes (%d without user)", len(procs), no_user)
        return procs

    def collect(self) -> list[Event]:
        snapshot_id = str(uuid.uuid4())
        return [
            self.factory.make(EventType.PROCESS,
                              {"action": "snapshot", "snapshot_id": snapshot_id, **proc})
            for proc in self.scan()
        ]
