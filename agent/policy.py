"""policy.yaml: controls DLP behaviour without code changes (plan Step 10).

The agent checks the file's modification time every few seconds and reloads
it when it changes. An invalid policy is rejected and the previous one is kept.
"""

from __future__ import annotations

import glob
import logging
import os
from pathlib import Path

import yaml
from pydantic import BaseModel, Field, ValidationError, field_validator

from agent.detector import DEFAULT_ENABLED, RULES

log = logging.getLogger(__name__)

SEVERITIES = {"info", "warning", "critical"}


class RulesPolicy(BaseModel):
    enabled: list[str] = Field(default_factory=lambda: list(DEFAULT_ENABLED))
    severity: dict[str, str] = {}
    bulk_thresholds: dict[str, int] = {}

    @field_validator("enabled")
    @classmethod
    def _known_rules(cls, v: list[str]) -> list[str]:
        unknown = [r for r in v if r not in RULES]
        if unknown:
            raise ValueError(f"unknown rule(s): {unknown}. Known: {sorted(RULES)}")
        return v

    @field_validator("severity")
    @classmethod
    def _known_severities(cls, v: dict[str, str]) -> dict[str, str]:
        bad = {k: s for k, s in v.items() if k not in RULES or s not in SEVERITIES}
        if bad:
            raise ValueError(f"invalid severity entries: {bad}")
        return v


class FileScanPolicy(BaseModel):
    extensions: list[str] = [".txt", ".csv", ".tsv", ".log", ".json", ".xml", ".md", ".ini",
                             ".yaml", ".yml", ".sql", ".html", ".docx", ".xlsx", ".pdf", ".zip"]
    max_file_mb: float = Field(default=20, gt=0, le=500)
    max_pdf_pages: int = Field(default=200, ge=1, le=10000)   # longer PDFs get a partial-scan alert
    encrypted_file_severity: str = "warning"     # password-protected file the agent cannot inspect
    partial_scan_severity: str = "warning"       # PDF longer than max_pdf_pages
    obfuscated_severity: str = "critical"        # identifiers hidden with invisible chars / odd separators
    debounce_seconds: float = Field(default=2, ge=0, le=60)
    alert_dedup_minutes: float = Field(default=60, ge=0)
    removable_drive_severity: str = "critical"
    discovery_scan_on_start: bool = False      # also scan files already in watched folders
    discovery_max_files: int = Field(default=5000, ge=1)

    @field_validator("removable_drive_severity", "encrypted_file_severity",
                     "partial_scan_severity", "obfuscated_severity")
    @classmethod
    def _severity(cls, v: str) -> str:
        if v not in SEVERITIES:
            raise ValueError(f"severity must be one of {sorted(SEVERITIES)}")
        return v

    @field_validator("extensions")
    @classmethod
    def _lower_dot(cls, v: list[str]) -> list[str]:
        return [e.lower() if e.startswith(".") else "." + e.lower() for e in v]


class UsbPolicy(BaseModel):
    enabled: bool = True
    poll_seconds: float = Field(default=3, ge=1, le=60)
    scan_removable_drives: bool = True


class Policy(BaseModel):
    watched_folders: list[str] = []
    rules: RulesPolicy = RulesPolicy()
    file_scanning: FileScanPolicy = FileScanPolicy()
    usb: UsbPolicy = UsbPolicy()

    def folders(self) -> list[Path]:
        """Watched folders with %VARS% expanded and * wildcards matched, e.g.
        C:\\Users\\*\\Documents = every user's Documents folder."""
        out: list[Path] = []
        for entry in self.watched_folders:
            for f in expand_folder(entry):
                if any(c in f for c in "*?["):
                    out += [Path(m) for m in sorted(glob.glob(f)) if os.path.isdir(m)]
                else:
                    out.append(Path(f))
        seen, unique = set(), []
        for p in out:
            k = str(p).lower()
            if k not in seen:
                seen.add(k)
                unique.append(p)
        return unique

    def creatable_folders(self) -> list[Path]:
        """Plain (non-wildcard) folders, which the agent may create if missing."""
        return [Path(f) for entry in self.watched_folders for f in expand_folder(entry)
                if not any(c in f for c in "*?[")]


def load_policy(path: Path) -> Policy:
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    return Policy(**raw)


_NOT_USERS = {"public", "default", "default user", "all users", "defaultapppool"}


def running_as_service_account() -> bool:
    """True under SYSTEM / LocalService etc., whose 'home' is not a real person's profile."""
    home = (os.environ.get("USERPROFILE") or os.path.expanduser("~")).lower()
    return "systemprofile" in home or "serviceprofiles" in home


def real_user_profiles() -> list[Path]:
    """Every real user's profile folder (C:\\Users\\<name> that has an NTUSER.DAT)."""
    base = Path(os.environ.get("PUBLIC", r"C:\Users\Public")).parent
    try:
        return sorted(p for p in base.iterdir()
                      if p.is_dir() and p.name.lower() not in _NOT_USERS and (p / "NTUSER.DAT").exists())
    except OSError:
        return []


def expand_folder(entry: str) -> list[str]:
    """%VARS% and ~ expanded. When the agent runs as a service (SYSTEM), a path under the
    user's home (%USERPROFILE%, ~, %HOMEPATH%) means: that path in EVERY real user's profile."""
    if running_as_service_account():
        for prefix in ("%USERPROFILE%", "~", "%HOMEDRIVE%%HOMEPATH%"):
            if entry[:len(prefix)].upper() == prefix.upper():
                rest = entry[len(prefix):].lstrip("\\/")
                return [os.path.expandvars(str(prof / rest) if rest else str(prof))
                        for prof in real_user_profiles()]
    return [os.path.expandvars(os.path.expanduser(entry))]


class PolicyManager:
    """Holds the current policy and reloads it when policy.yaml changes."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self._mtime: float | None = None
        self.policy = Policy()
        self.reload_if_changed(force=True)

    def reload_if_changed(self, force: bool = False) -> bool:
        try:
            mtime = self.path.stat().st_mtime
        except FileNotFoundError:
            if force:
                log.warning("No policy file at %s; using built-in defaults", self.path)
            return False
        if not force and mtime == self._mtime:
            return False
        self._mtime = mtime
        try:
            self.policy = load_policy(self.path)
        except (ValidationError, yaml.YAMLError, ValueError) as e:
            log.error("policy.yaml is invalid; keeping the previous policy:\n%s", e)
            return False
        log.info("Policy loaded: %d rule(s), %d watched folder(s)",
                 len(self.policy.rules.enabled), len(self.policy.watched_folders))
        return True
