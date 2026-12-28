"""Local SQLite buffer: every event is written here FIRST (plan Step 5).

Rows are deleted only after the Collector confirms a batch, so events survive
a Collector outage, a network cut, and an agent restart or crash.

Size cap: when the buffer holds more than max_events, the oldest events are
dropped in this order: info first, then warning, and critical only as a last
resort. Every drop is logged.
"""

from __future__ import annotations

import logging
import sqlite3
import threading
import time
from pathlib import Path

from agent.schema import Event

log = logging.getLogger(__name__)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id   TEXT    NOT NULL UNIQUE,
    severity   TEXT    NOT NULL,
    created_at REAL    NOT NULL,
    payload    TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_severity ON events(severity, id);
"""

_DROP_ORDER = ("info", "warning", "critical")


class EventBuffer:
    def __init__(self, path: Path, max_events: int = 100_000):
        self.path = Path(path)
        self.max_events = max_events
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        # one connection shared by the collector side and the sender thread, guarded by a lock
        self._db = sqlite3.connect(str(self.path), check_same_thread=False, isolation_level=None)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=NORMAL")
        self._db.executescript(_SCHEMA)

    # --- writing -----------------------------------------------------------

    def put(self, events: list[Event]) -> int:
        """Store events. Returns how many were dropped to stay under the cap.
        An event_id already in the buffer is ignored (no duplicates)."""
        if not events:
            return 0
        rows = [(e.event_id, e.severity.value, time.time(), e.to_json()) for e in events]
        with self._lock:
            self._db.execute("BEGIN")
            self._db.executemany(
                "INSERT OR IGNORE INTO events(event_id, severity, created_at, payload) VALUES (?,?,?,?)",
                rows)
            dropped = self._enforce_cap()
            self._db.execute("COMMIT")
        if dropped:
            log.warning("Buffer full (%d max): dropped %d oldest event(s)", self.max_events, dropped)
        return dropped

    def _enforce_cap(self) -> int:
        over = self._count() - self.max_events
        dropped = 0
        for sev in _DROP_ORDER:
            if over <= 0:
                break
            cur = self._db.execute(
                "DELETE FROM events WHERE id IN "
                "(SELECT id FROM events WHERE severity=? ORDER BY id LIMIT ?)", (sev, over))
            dropped += cur.rowcount
            over -= cur.rowcount
        return dropped

    # --- reading / deleting ------------------------------------------------

    def peek(self, limit: int) -> list[tuple[int, Event]]:
        """Oldest events first, without removing them."""
        with self._lock:
            rows = self._db.execute(
                "SELECT id, payload FROM events ORDER BY id LIMIT ?", (limit,)).fetchall()
        out, bad = [], []
        for row_id, payload in rows:
            try:
                out.append((row_id, Event.model_validate_json(payload)))
            except ValueError:
                bad.append(row_id)
        if bad:  # a corrupt row would block the queue forever; remove it
            log.error("Removing %d unreadable buffered event(s)", len(bad))
            self.delete(bad)
        return out

    def delete(self, row_ids: list[int]) -> None:
        if not row_ids:
            return
        with self._lock:
            self._db.execute("BEGIN")
            self._db.executemany("DELETE FROM events WHERE id=?", [(i,) for i in row_ids])
            self._db.execute("COMMIT")

    # --- status ------------------------------------------------------------

    def _count(self) -> int:
        return self._db.execute("SELECT COUNT(*) FROM events").fetchone()[0]

    def count(self) -> int:
        with self._lock:
            return self._count()

    def counts_by_severity(self) -> dict[str, int]:
        with self._lock:
            rows = self._db.execute(
                "SELECT severity, COUNT(*) FROM events GROUP BY severity").fetchall()
        return {sev: n for sev, n in rows}

    def close(self) -> None:
        with self._lock:
            self._db.close()
