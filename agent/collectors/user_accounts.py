"""User accounts on this machine and who is logged in.

Windows: every user profile from the registry ProfileList (real accounts only,
SIDs S-1-5-21-...), plus the sessions Windows reports as logged in.
Linux: accounts from /etc/passwd with UID >= 1000 and a login shell, plus
logged-in sessions. Same events on both, so the dashboard works for either.

Each scan sends one user_account event per account (action "snapshot") and,
between scans, "login" / "logout" events when someone's logged-in state changes.
"""

from __future__ import annotations

import logging
import ntpath
import os
import re
from datetime import datetime, timezone

import psutil

from agent.collectors.base import Collector
from agent.schema import Event, EventFactory, EventType, Severity

log = logging.getLogger(__name__)

PROFILE_LIST = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"
_USER_SID = re.compile(r"^S-1-5-21-\d+-\d+-\d+-\d+$")


def _iso(ts: float | None) -> str | None:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if ts else None


def windows_accounts(registry=None) -> list[dict]:
    if registry is None:
        from agent.collectors.windows.registry import WinRegistry
        registry = WinRegistry()
    loaded = set(registry.subkeys("HKU", ""))
    out = []
    for sid in registry.subkeys("HKLM", PROFILE_LIST):
        if not _USER_SID.match(sid):
            continue
        path = registry.values("HKLM", PROFILE_LIST + "\\" + sid).get("ProfileImagePath")
        if not path:
            continue
        path = os.path.expandvars(str(path))
        out.append({"username": ntpath.basename(path), "sid": sid, "profile_path": path,
                    "profile_loaded": sid in loaded})
    return out


def linux_accounts() -> list[dict]:
    import pwd  # only on Linux / macOS
    out = []
    for p in pwd.getpwall():
        if p.pw_uid >= 1000 and not p.pw_shell.endswith(("nologin", "false")) and p.pw_uid != 65534:
            out.append({"username": p.pw_name, "uid": p.pw_uid, "profile_path": p.pw_dir,
                        "profile_loaded": None})
    return out


class _Session:
    def __init__(self, name: str, started: float, terminal: str | None = None):
        self.name, self.started, self.terminal = name, started, terminal


def linux_sessions(users=psutil.users, process_iter=psutil.process_iter) -> list:
    """Login sessions on Linux. Normally from the login records (utmp). WSL and some
    containers open terminals without writing login records, so when there are none,
    a user who has a terminal open (a shell attached to a tty/pty) counts as logged in."""
    found = list(users())
    if found:
        return found
    by_user: dict[str, _Session] = {}
    for proc in process_iter(["username", "terminal", "create_time"]):
        info = proc.info
        name, tty, started = info.get("username"), info.get("terminal"), info.get("create_time")
        if not name or not tty or name == "root" or started is None:
            continue
        cur = by_user.get(name)
        if cur is None or started < cur.started:
            by_user[name] = _Session(name, started, tty)
    return list(by_user.values())


class UserAccountsCollector(Collector):
    name = "user_accounts"

    def __init__(self, factory: EventFactory, account_lister=None, session_lister=None):
        super().__init__(factory)
        if account_lister is None:
            account_lister = windows_accounts if factory.os == "windows" else linux_accounts
        self._accounts = account_lister
        if session_lister is None:
            session_lister = psutil.users if factory.os == "windows" else linux_sessions
        self._sessions = session_lister
        self._last_logged_in: set[str] | None = None

    def scan(self) -> list[dict]:
        sessions: dict[str, list] = {}
        for s in self._sessions():
            name = s.name.split("\\")[-1].lower()
            sessions.setdefault(name, []).append(s)
        accounts = self._accounts()
        known = {a["username"].lower() for a in accounts}
        for a in accounts:
            ss = sessions.get(a["username"].lower(), [])
            a["logged_in"] = bool(ss)
            a["sessions"] = len(ss)
            a["login_time"] = _iso(min(s.started for s in ss)) if ss else None
        for name, ss in sessions.items():        # logged in but no local profile (e.g. domain user)
            if name not in known:
                accounts.append({"username": ss[0].name, "profile_path": None, "profile_loaded": None,
                                 "logged_in": True, "sessions": len(ss),
                                 "login_time": _iso(min(s.started for s in ss))})
        return sorted(accounts, key=lambda a: a["username"].lower())

    def collect(self) -> list[Event]:
        accounts = self.scan()
        now_in = {a["username"].lower() for a in accounts if a["logged_in"]}
        events = [self.factory.make(EventType.USER_ACCOUNT, {"action": "snapshot", **a})
                  for a in accounts]
        if self._last_logged_in is not None:
            by_name = {a["username"].lower(): a for a in accounts}
            for name in sorted(now_in - self._last_logged_in):
                events.append(self.factory.make(EventType.USER_ACCOUNT,
                                                {"action": "login", **by_name[name]}, Severity.INFO))
            for name in sorted(self._last_logged_in - now_in):
                a = by_name.get(name, {"username": name})
                events.append(self.factory.make(EventType.USER_ACCOUNT,
                                                {**a, "action": "logout", "logged_in": False}, Severity.INFO))
        self._last_logged_in = now_in
        log.debug("user_accounts: %d account(s), %d logged in", len(accounts), len(now_in))
        return events
