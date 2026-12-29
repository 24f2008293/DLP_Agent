"""Collectors and the per-OS factory (plan Section 1.1).

build_collectors() picks the right implementation for this OS; the rest of
the agent only sees the Collector interface.
"""

from __future__ import annotations

import logging

from agent.schema import EventFactory

from .base import Collector
from .process_scan import ProcessScanCollector
from .user_accounts import UserAccountsCollector

log = logging.getLogger(__name__)


def build_collectors(factory: EventFactory) -> dict[str, Collector]:
    collectors: dict[str, Collector] = {
        "process_scan": ProcessScanCollector(factory),
        "user_accounts": UserAccountsCollector(factory),
    }
    if factory.os == "windows":
        from .windows.app_inventory import AppInventoryCollector
        collectors["app_inventory"] = AppInventoryCollector(factory)
    elif factory.os == "linux":
        from .linux.app_inventory import LinuxAppInventoryCollector
        collectors["app_inventory"] = LinuxAppInventoryCollector(factory)
    else:
        log.warning("app_inventory is not implemented for %s", factory.os)
    return collectors


__all__ = ["Collector", "build_collectors"]
