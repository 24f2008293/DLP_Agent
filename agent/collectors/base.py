"""OS-abstraction layer (plan Section 1.1).

Each collector is one interface with one implementation per OS. The rest of
the agent (detector, buffer, exporter) only ever sees this interface, so Linux
can be added later without touching them.
"""

from __future__ import annotations

from abc import ABC, abstractmethod

from agent.schema import Event, EventFactory


class Collector(ABC):
    #: short name used in logs and config, e.g. "app_inventory"
    name: str = "collector"

    def __init__(self, factory: EventFactory):
        self.factory = factory

    @abstractmethod
    def collect(self) -> list[Event]:
        """Run one scan and return the events it produced."""
