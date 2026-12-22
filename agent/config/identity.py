"""Persistent agent ID: created once on first run, then reused forever."""

from __future__ import annotations

import logging
import os
import uuid
from pathlib import Path

log = logging.getLogger(__name__)


def get_or_create_agent_id(id_file: Path) -> str:
    """Return the agent UUID stored in id_file, creating it on first run.

    A missing, empty or corrupted file gets a fresh UUID (and a warning),
    so the agent never fails to start because of this file.
    """
    if id_file.is_file():
        text = id_file.read_text(encoding="utf-8").strip()
        try:
            return str(uuid.UUID(text))
        except ValueError:
            log.warning("Agent ID file %s is invalid; creating a new ID", id_file)

    agent_id = str(uuid.uuid4())
    id_file.parent.mkdir(parents=True, exist_ok=True)
    tmp = id_file.with_suffix(".tmp")
    tmp.write_text(agent_id + "\n", encoding="utf-8")
    os.replace(tmp, id_file)  # atomic, so a crash never leaves half a file
    try:
        os.chmod(id_file, 0o600)  # full ACL hardening on Windows comes in Step 11
    except OSError:
        pass
    log.info("Created new agent ID %s", agent_id)
    return agent_id
