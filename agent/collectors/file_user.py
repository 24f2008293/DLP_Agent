"""Which user a file event belongs to.

Order of evidence (first one that works wins):
1. Profile folder in the path: C:\\Users\\<name>\\... or /home/<name>/...  ("profile folder")
2. The file's owner from the file system, skipping system accounts      ("file owner")
3. Whoever is logged in on the machine right now                          ("logged-in user")
For USB drives the owner is usually meaningless (FAT/exFAT has none), so the
logged-in user is used first there.
"""

from __future__ import annotations

import os
import re
from pathlib import Path, PurePath

_NOT_USERS = {"public", "default", "default user", "all users", "defaultapppool"}
_SYSTEM_OWNERS = {"system", "administrators", "trustedinstaller", "root", "nt authority\\system",
                  "builtin\\administrators", "nt service\\trustedinstaller"}
_WIN_PROFILE = re.compile(r"^[A-Za-z]:[\\/]+Users[\\/]+([^\\/]+)", re.IGNORECASE)
_NIX_PROFILE = re.compile(r"^/home/([^/]+)")


def profile_user(path: str | PurePath) -> str | None:
    p = str(path)
    m = _WIN_PROFILE.match(p) or _NIX_PROFILE.match(p)
    if m and m.group(1).lower() not in _NOT_USERS:
        return m.group(1)
    if p == "/root" or p.startswith("/root/"):
        return "root"
    return None


def owner_user(path: str | Path) -> str | None:
    try:
        if os.name == "nt":
            import win32security  # pywin32; installed with the Windows service
            sd = win32security.GetFileSecurity(str(path), win32security.OWNER_SECURITY_INFORMATION)
            name, domain, _ = win32security.LookupAccountSid(None, sd.GetSecurityDescriptorOwner())
            full = f"{domain}\\{name}" if domain else name
            if name.lower() in _SYSTEM_OWNERS or full.lower() in _SYSTEM_OWNERS:
                return None
            return name
        import pwd
        name = pwd.getpwuid(os.stat(path).st_uid).pw_name
        return None if name.lower() in _SYSTEM_OWNERS else name
    except Exception:
        return None


def logged_in_users(sessions=None) -> str | None:
    try:
        if sessions is None:
            import psutil
            sessions = psutil.users() if os.name == "nt" else None
            if sessions is None:
                from agent.collectors.user_accounts import linux_sessions
                sessions = linux_sessions()
        names = sorted({s.name.split("\\")[-1] for s in sessions if getattr(s, "name", None)})
        return ", ".join(names) or None
    except Exception:
        return None


def file_user(path: str | Path, removable: bool = False, owner=owner_user, logged_in=logged_in_users) -> tuple[str | None, str | None]:
    """(user, how we know) for a file."""
    steps = ([("logged-in user", logged_in), ("file owner", lambda: owner(path))] if removable else
             [("profile folder", lambda: profile_user(path)), ("file owner", lambda: owner(path)),
              ("logged-in user", logged_in)])
    for source, fn in steps:
        user = fn()
        if user:
            return user, source
    return None, None
