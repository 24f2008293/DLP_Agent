"""Diff reporting for installed apps (plan Step 7).

Keeps the last known app list in a local JSON file. Each scan emits one event
per change (installed / removed / updated) instead of the whole list, plus a
full snapshot on a slower interval (and on first run) so the server can
recover from missed events.
"""

from __future__ import annotations

import json
import logging
import os
import time
import uuid
from pathlib import Path

from agent.schema import Event, EventFactory, EventType

log = logging.getLogger(__name__)


def app_key(a: dict) -> str:
    """Identity of an installed app across scans.

    The registry key stays the same when an app updates, while the display
    name often changes (e.g. "Ollama version 0.40.26"), so the key is used,
    not the name. The name is only a fallback for entries without a key.
    """
    ident = a.get("registry_key") or a.get("name") or ""
    return "|".join(str(x or "") for x in (a.get("scope"), a.get("user"),
                                            a.get("registry_view"), ident)).lower()


def diff_apps(old: dict[str, dict], new: dict[str, dict]) -> list[tuple[str, dict]]:
    """Return (action, app) pairs. updated apps carry previous_version."""
    changes = []
    for k, a in new.items():
        if k not in old:
            changes.append(("installed", a))
        elif ((a.get("version") or "") != (old[k].get("version") or "")
              or a.get("name") != old[k].get("name")):
            changes.append(("updated", {**a, "previous_version": old[k].get("version"),
                                        "previous_name": old[k].get("name")}))
    for k, a in old.items():
        if k not in new:
            changes.append(("removed", a))
    return changes


class AppDiffCollector:
    name = "app_inventory"

    def __init__(self, factory: EventFactory, inventory, state_file: Path,
                 full_snapshot_seconds: float = 86400, snapshot_on_start: bool = True):
        self.factory = factory
        self._start_snapshot = snapshot_on_start   # full list on the first collect after start
        self.inventory = inventory          # anything with .scan() -> list[dict]
        self.state_file = Path(state_file)
        self.full_every = full_snapshot_seconds
        self.app_count: int | None = len(self._load()[0]) or None   # shown in heartbeats

    def _load(self) -> tuple[dict[str, dict], float]:
        try:
            data = json.loads(self.state_file.read_text(encoding="utf-8"))
            # re-key on load, so a change in app_key() never looks like "everything changed"
            return {app_key(a): a for a in data["apps"].values()}, float(data["last_full"])
        except (FileNotFoundError, KeyError, ValueError):
            return {}, 0.0

    def _save(self, apps: dict[str, dict], last_full: float) -> None:
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.state_file.with_suffix(".tmp")
        tmp.write_text(json.dumps({"apps": apps, "last_full": last_full}), encoding="utf-8")
        os.replace(tmp, self.state_file)

    def collect(self) -> list[Event]:
        current = {app_key(a): a for a in self.inventory.scan()}
        self.app_count = len(current)
        old, last_full = self._load()
        now = time.time()
        if not old or now - last_full >= self.full_every or self._start_snapshot:
            # changes since the agent last ran are still reported, then the full list
            changes = diff_apps(old, current) if old else []
            events = [self.factory.make(EventType.APP_INVENTORY, {"action": action, **a})
                      for action, a in changes]
            snapshot_id = str(uuid.uuid4())
            events += [self.factory.make(EventType.APP_INVENTORY,
                                         {"action": "snapshot", "snapshot_id": snapshot_id, **a})
                       for a in current.values()]
            self._save(current, now)
            self._start_snapshot = False
            log.info("App inventory: full snapshot of %d apps%s", len(current),
                     f" (+{len(changes)} change(s) since last run)" if changes else "")
            return events
        changes = diff_apps(old, current)
        self._save(current, last_full)
        if changes:
            log.info("App inventory: %d change(s)", len(changes))
        return [self.factory.make(EventType.APP_INVENTORY, {"action": action, **a})
                for action, a in changes]
