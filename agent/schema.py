"""The fixed, versioned event envelope (plan Section 3).

Every collector builds events through EventFactory, so all events share the
same envelope and the agent ID / hostname / OS are always filled in.
"""

from __future__ import annotations

import platform
import socket
import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field

SCHEMA_VERSION = "1.0"


class EventType(str, Enum):
    APP_INVENTORY = "app_inventory"
    PROCESS = "process"
    USB = "usb"
    FILE_EVENT = "file_event"
    DLP_ALERT = "dlp_alert"
    AGENT_HEARTBEAT = "agent_heartbeat"  # agent is alive; used for "agent offline" alerts
    USER_ACCOUNT = "user_account"        # local accounts and who is logged in


class Severity(str, Enum):
    INFO = "info"
    WARNING = "warning"
    CRITICAL = "critical"


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class Event(BaseModel):
    schema_version: str = SCHEMA_VERSION
    agent_id: str
    hostname: str
    os: str
    timestamp: str = Field(default_factory=_utc_now)
    event_type: EventType
    severity: Severity = Severity.INFO
    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    details: dict[str, Any] = {}

    def to_json(self) -> str:
        return self.model_dump_json()

    def timestamp_ns(self) -> int:
        dt = datetime.strptime(self.timestamp, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
        return int(dt.timestamp()) * 1_000_000_000 + dt.microsecond * 1_000


class EventFactory:
    """Stamps every event with this machine's identity."""

    def __init__(self, agent_id: str, hostname: str | None = None, os_name: str | None = None):
        self.agent_id = agent_id
        self.hostname = hostname or socket.gethostname()
        self.os = os_name or platform.system().lower()  # "windows", "linux"

    def make(self, event_type: EventType, details: dict[str, Any] | None = None,
             severity: Severity = Severity.INFO) -> Event:
        return Event(
            agent_id=self.agent_id,
            hostname=self.hostname,
            os=self.os,
            event_type=event_type,
            severity=severity,
            details=details or {},
        )
