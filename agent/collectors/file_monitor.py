"""File monitoring with content scanning (plan Step 8).

watchdog reports file changes in watched folders and on removable drives.
Each path is debounced (scanned only after it has been quiet for
debounce_seconds), retried if locked, size-limited, converted to text and
passed to the detector. Alerts are de-duplicated per (file hash, rule) within
a time window, so a file saved ten times gives one alert, not ten.

On removable drives every hit is raised to the policy's removable-drive
severity and tagged possible_exfiltration (best-effort: watchdog cannot tell
which process copied the file or where it came from; see plan 5.3).
"""

from __future__ import annotations

import hashlib
import logging
import os
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from agent.collectors.extract import EncryptedFile, TooLarge, UnsupportedFile, extract
from agent.collectors.file_user import file_user
from agent.detector import detect
from agent.policy import Policy
from agent.schema import Event, EventFactory, EventType, Severity

log = logging.getLogger(__name__)

_IGNORE_PREFIXES = ("~$", ".~lock", "~WRL")
_IGNORE_SUFFIXES = (".tmp", ".crdownload", ".part", ".partial")
_MAX_RETRIES = 3
_SEV_ORDER = {"info": 0, "warning": 1, "critical": 2}


def _max_sev(a: str, b: str) -> str:
    return a if _SEV_ORDER[a] >= _SEV_ORDER[b] else b


def _sha256(path: Path, chunk: int = 1024 * 1024) -> str:
    """Hash a file in 1 MB pieces so memory use stays flat whatever the file size."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while block := f.read(chunk):
            h.update(block)
    return h.hexdigest()


@dataclass
class _Special:
    """One finding to alert on: a detector match or a can't-inspect condition."""
    rule: str
    category: str
    severity: str
    extra: dict


@dataclass
class _Pending:
    action: str
    last: float
    removable: bool
    retries: int = 0


class _Handler(FileSystemEventHandler):
    def __init__(self, monitor: "FileMonitor", removable: bool):
        self.monitor, self.removable = monitor, removable

    def on_created(self, e):
        if not e.is_directory:
            self.monitor.note(e.src_path, "file_created", self.removable)

    def on_modified(self, e):
        if not e.is_directory:
            self.monitor.note(e.src_path, "file_modified", self.removable)

    def on_moved(self, e):
        if not e.is_directory:
            self.monitor.note(e.dest_path, "file_moved", self.removable, src=e.src_path)

    def on_deleted(self, e):
        if not e.is_directory:
            self.monitor.note(e.src_path, "file_deleted", self.removable)


class FileMonitor:
    name = "file_monitor"

    def __init__(self, factory: EventFactory, policy: Policy, ignore_dirs: list[Path] | None = None):
        self.factory = factory
        self.policy = policy
        self.ignore_dirs = [p.resolve() for p in (ignore_dirs or [])]
        self._observer = Observer()
        self._observer.daemon = True
        self._watches: dict[str, tuple[object, bool]] = {}
        self._pending: dict[str, _Pending] = {}
        self._moved_from: dict[str, str] = {}
        self._lock = threading.Lock()
        self._recent_alerts: dict[tuple, float] = {}
        self._first_seen: dict[tuple, tuple[str, bool]] = {}   # (hash, rule) -> (first path, was on USB)
        self._discovered: list[Event] = []
        self._started = False

    # --- watches -----------------------------------------------------------

    def start(self) -> None:
        if not self._started:
            self._observer.start()
            self._started = True

    def stop(self) -> None:
        if self._started:
            self._observer.stop()
            self._observer.join(5)

    def watch(self, folder: Path, removable: bool = False) -> bool:
        key = str(folder)
        if key in self._watches:
            return True
        if not folder.is_dir():
            log.warning("Watched folder does not exist: %s", folder)
            return False
        w = self._observer.schedule(_Handler(self, removable), key, recursive=True)
        self._watches[key] = (w, removable)
        log.info("Watching %s%s", folder, " (removable drive)" if removable else "")
        return True

    def unwatch(self, folder: Path) -> None:
        entry = self._watches.pop(str(folder), None)
        if entry:
            try:
                self._observer.unschedule(entry[0])
            except (KeyError, ValueError):
                pass
            log.info("Stopped watching %s", folder)

    def set_folders(self, folders: list[Path]) -> None:
        """Make the non-removable watches match the policy's folder list."""
        wanted = {str(f) for f in folders}
        for key, (_, removable) in list(self._watches.items()):
            if not removable and key not in wanted:
                self.unwatch(Path(key))
        for f in folders:
            self.watch(f)

    def watched(self) -> list[str]:
        return list(self._watches)

    # --- events from watchdog (called on watchdog's thread) -----------------

    def _ignored(self, path: Path) -> bool:
        if path.name.startswith(_IGNORE_PREFIXES) or path.name.lower().endswith(_IGNORE_SUFFIXES):
            return True
        try:
            rp = path.resolve()
        except OSError:
            return False
        return any(rp == d or d in rp.parents for d in self.ignore_dirs)

    def note(self, path: str, action: str, removable: bool, src: str | None = None) -> None:
        p = Path(path)
        if self._ignored(p):
            return
        with self._lock:
            prev = self._pending.get(path)
            # keep the most meaningful action: created beats modified
            if prev and prev.action in ("file_created", "file_moved") and action == "file_modified":
                action = prev.action
            self._pending[path] = _Pending(action, time.monotonic(), removable)
            if src:
                self._moved_from[path] = src

    # --- processing (called from the agent's main loop) ---------------------

    def process_due(self, now: float | None = None) -> list[Event]:
        now = time.monotonic() if now is None else now
        debounce = self.policy.file_scanning.debounce_seconds
        with self._lock:
            due = {p: v for p, v in self._pending.items() if now - v.last >= debounce}
            for p in due:
                del self._pending[p]
        with self._lock:
            events, self._discovered = self._discovered, []
        for path, pend in due.items():
            events += self._handle(Path(path), pend)
        return events

    def discover(self, folder: Path, removable: bool = False, max_files: int | None = None):
        """Discovery scan: scan files ALREADY in a folder (not only new/changed ones).
        Yields event lists file by file, so callers can stream results."""
        fs = self.policy.file_scanning
        limit = max_files or fs.discovery_max_files
        exts = set(fs.extensions)
        n = 0
        for root, dirs, names in os.walk(folder):
            dirs[:] = [d for d in dirs if not self._ignored(Path(root) / d)]
            for name in names:
                p = Path(root) / name
                if p.suffix.lower() not in exts or self._ignored(p):
                    continue
                n += 1
                if n > limit:
                    log.warning("Discovery scan of %s stopped at %d files (discovery_max_files)", folder, limit)
                    return
                yield self._handle(p, _Pending("discovery_scan", 0, removable))

    def start_discovery(self, folders: list[Path]) -> None:
        """Run a discovery scan in the background; results come out of process_due()."""
        def run():
            for f in folders:
                log.info("Discovery scan started: %s", f)
                count = 0
                for events in self.discover(f):
                    count += 1
                    with self._lock:
                        self._discovered.extend(events)
                log.info("Discovery scan finished: %s (%d files)", f, count)
        threading.Thread(target=run, name="discovery", daemon=True).start()

    def scan_now(self, path: Path, removable: bool = False) -> list[Event]:
        """Scan one file immediately (used by --scan-file and tests)."""
        return self._handle(Path(path), _Pending("file_scanned", 0, removable))

    def _handle(self, path: Path, pend: _Pending) -> list[Event]:
        src = self._moved_from.pop(str(path), None)
        base = {"file_path": str(path), "action": pend.action, "removable_drive": pend.removable}
        if src:
            base["moved_from"] = src
        if pend.action == "file_deleted" or not path.exists():
            if pend.action == "file_deleted":
                return [self.factory.make(EventType.FILE_EVENT, base)]
            return []
        fs = self.policy.file_scanning
        try:
            size = path.stat().st_size
        except OSError:
            return []
        base["size_bytes"] = size
        base["user"], base["user_source"] = file_user(path, pend.removable)
        sev = Severity.WARNING if pend.removable else Severity.INFO
        if pend.removable:
            base["possible_exfiltration"] = True
        events = [self.factory.make(EventType.FILE_EVENT, dict(base), sev)]

        if path.suffix.lower() not in fs.extensions:
            return events
        if pend.removable and not self.policy.usb.scan_removable_drives:
            return events
        limit = int(fs.max_file_mb * 1024 * 1024)
        if size > limit:                      # checked BEFORE reading: big files are never loaded
            events[0].details.update(scan_skipped=f"larger than limit ({size} > {limit} bytes)",
                                     too_large=True)
            log.info("Not scanning %s: %d bytes > limit %d", path, size, limit)
            return events
        try:
            data_hash = _sha256(path)          # streamed in 1 MB chunks
            ext = extract(path, limit, fs.max_pdf_pages)
        except PermissionError:
            if pend.retries < _MAX_RETRIES:      # locked (e.g. still being written): try again later
                with self._lock:
                    self._pending[str(path)] = _Pending(pend.action, time.monotonic(),
                                                        pend.removable, pend.retries + 1)
            else:
                log.warning("Could not read %s (locked)", path)
            return events
        except EncryptedFile as e:
            events[0].details.update(scan_skipped=str(e), encrypted=True)
            sev = fs.removable_drive_severity if pend.removable else fs.encrypted_file_severity
            events += self._alerts(path, pend, base, data_hash, [_Special(
                "encrypted_file", "uninspectable", sev,
                {"encrypted_kind": e.kind,
                 "reason": "password-protected: the agent cannot see what is inside"})])
            return events
        except TooLarge as e:                  # file grew between stat() and reading
            events[0].details.update(scan_skipped=str(e), too_large=True)
            return events
        except UnsupportedFile as e:
            events[0].details["scan_skipped"] = str(e)
            return events
        except OSError as e:
            log.warning("Could not read %s: %s", path, e)
            return events

        r = self.policy.rules
        matches = detect(ext.text, r.enabled, r.severity, r.bulk_thresholds)
        events[0].details["scanned"] = True
        events[0].details["dlp_matches"] = len(matches)
        found = []
        for m in matches:
            sev = m.severity
            extra = {"match_count": m.count, "redacted_sample": m.redacted_sample,
                     "redacted_samples": m.samples}
            if m.obfuscated:
                extra.update(obfuscated=True, obfuscated_count=m.obfuscated,
                             obfuscation="invisible characters or unusual separators")
                sev = _max_sev(sev, fs.obfuscated_severity)
            if pend.removable:
                sev = fs.removable_drive_severity
            found.append(_Special(m.rule, m.category, sev, extra))
        if ext.partial:
            events[0].details.update(partial_scan=True, pages_total=ext.pages_total,
                                     pages_scanned=ext.pages_scanned)
            unscanned = ext.pages_total - ext.pages_scanned
            found.append(_Special("partial_scan", "uninspectable", fs.partial_scan_severity, {
                "pages_total": ext.pages_total, "pages_scanned": ext.pages_scanned,
                "pages_unscanned": unscanned,
                "reason": f"PDF has {ext.pages_total} pages; only the first {ext.pages_scanned} "
                          f"were scanned, {unscanned} not scanned"}))
        events += self._alerts(path, pend, base, data_hash, found)
        return events

    def _alerts(self, path: Path, pend: "_Pending", base: dict, data_hash: str | None,
                found: list["_Special"]) -> list[Event]:
        """Turn findings into dlp_alert events, applying duplicate suppression.

        Duplicates (same file content + rule) are suppressed for alert_dedup_minutes,
        EXCEPT a copy onto a USB drive: that always alerts again, as critical, and
        says when/where the same content was detected before."""
        fs = self.policy.file_scanning
        window = fs.alert_dedup_minutes * 60
        now = time.monotonic()
        out = []
        for f in found:
            key = (data_hash or str(path), f.rule)
            last = self._recent_alerts.get(key)
            severity = f.severity
            details = {
                "rule": f.rule,
                "category": f.category,
                "file_path": str(path),
                "file_name": path.name,
                "action": pend.action,
                "file_sha256": data_hash,
                "removable_drive": pend.removable,
                "user": base["user"],
                "user_source": base["user_source"],
                **f.extra,
            }
            if pend.removable:
                details["possible_exfiltration"] = True
                usb_key = key + ("usb", str(path))
                if usb_key in self._recent_alerts and now - self._recent_alerts[usb_key] < window:
                    continue                      # same file on the same USB path: already alerted
                self._recent_alerts[usb_key] = now
                prev = self._first_seen.get(key)
                if prev and not prev[1]:          # first detected outside USB, now copied to USB
                    details.update(escalated=True, previously_detected_path=prev[0],
                                   escalation="sensitive file copied to a USB drive after earlier detection")
                    severity = "critical"
            elif last is not None and now - last < window:
                continue
            self._recent_alerts[key] = now
            self._first_seen.setdefault(key, (str(path), pend.removable))
            out.append(self.factory.make(EventType.DLP_ALERT, details, Severity(severity)))
        self._prune_alerts(now, window)
        return out

    def _prune_alerts(self, now: float, window: float) -> None:
        if len(self._recent_alerts) > 10_000:
            self._recent_alerts = {k: t for k, t in self._recent_alerts.items() if now - t < window}
        if len(self._first_seen) > 50_000:
            self._first_seen.clear()
