"""Sender thread: reads batches from the SQLite buffer, exports them, and
deletes rows only after the Collector confirms (plan Step 5).

On failure it retries with exponential backoff and jitter (1s, 2s, 4s ...
up to retry_max_seconds, each randomised to 50-100%), so many agents do not
all hammer a Collector at the same moment when it comes back.
"""

from __future__ import annotations

import logging
import random
import threading
import time
from typing import Protocol, Sequence

from agent.buffer.store import EventBuffer
from agent.schema import Event

log = logging.getLogger(__name__)


class Sender(Protocol):
    def send(self, events: Sequence[Event]) -> bool: ...


def backoff_delay(failures: int, base: float, maximum: float, rng: random.Random) -> float:
    """Delay before the next attempt after `failures` consecutive failures."""
    capped = min(maximum, base * (2 ** max(0, failures - 1)))
    return capped * rng.uniform(0.5, 1.0)


class SenderThread(threading.Thread):
    def __init__(self, buffer: EventBuffer, sender: Sender, batch_size: int = 200,
                 retry_base_seconds: float = 1.0, retry_max_seconds: float = 300.0,
                 idle_seconds: float = 5.0, seed: int | None = None):
        super().__init__(name="sender", daemon=True)
        self.buffer = buffer
        self.sender = sender
        self.batch_size = batch_size
        self.retry_base = retry_base_seconds
        self.retry_max = retry_max_seconds
        self.idle_seconds = idle_seconds
        self._rng = random.Random(seed)
        self._stop_event = threading.Event()
        self._wake_event = threading.Event()
        self.failures = 0
        self.sent_total = 0

    def wake(self) -> None:
        """Call after putting new events in the buffer to send them now."""
        self._wake_event.set()

    def stop(self, timeout: float = 10) -> None:
        self._stop_event.set()
        self._wake_event.set()
        self.join(timeout)

    def send_once(self) -> int | None:
        """Try one batch. Returns events sent, 0 if the buffer is empty, None on failure."""
        batch = self.buffer.peek(self.batch_size)
        if not batch:
            return 0
        row_ids = [r for r, _ in batch]
        events = [e for _, e in batch]
        try:
            ok = self.sender.send(events)
        except Exception:  # never let one bad send kill the thread
            log.exception("Unexpected error while sending")
            ok = False
        if not ok:
            return None
        self.buffer.delete(row_ids)
        self.sent_total += len(events)
        return len(events)

    def run(self) -> None:
        log.info("Sender started (%d event(s) waiting in buffer)", self.buffer.count())
        while not self._stop_event.is_set():
            result = self.send_once()
            if result is None:
                self.failures += 1
                delay = backoff_delay(self.failures, self.retry_base, self.retry_max, self._rng)
                log.warning("Send failed (%d in a row); %d event(s) kept in buffer; retrying in %.1fs",
                            self.failures, self.buffer.count(), delay)
                self._stop_event.wait(delay)
                continue
            if self.failures:
                log.info("Collector reachable again after %d failed attempt(s)", self.failures)
                self.failures = 0
            if result == 0:  # buffer empty: sleep until woken or idle timeout
                self._wake_event.wait(self.idle_seconds)
                self._wake_event.clear()
        log.info("Sender stopped (%d event(s) still buffered, kept for next start)",
                 self.buffer.count())


def flush(buffer: EventBuffer, sender: Sender, batch_size: int = 200,
          timeout_seconds: float = 60) -> tuple[int, bool]:
    """Send everything in the buffer, retrying until empty or timeout.
    Returns (events sent, buffer empty)."""
    t = SenderThread(buffer, sender, batch_size=batch_size, retry_max_seconds=10)
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        result = t.send_once()
        if result == 0:
            return t.sent_total, True
        if result is None:
            t.failures += 1
            time.sleep(min(backoff_delay(t.failures, 1, 10, t._rng),
                           max(0.0, deadline - time.monotonic())))
    return t.sent_total, buffer.count() == 0
