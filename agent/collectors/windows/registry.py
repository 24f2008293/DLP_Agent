"""Small wrapper around winreg so the app-inventory logic can be unit tested
with a fake registry on any machine.

Hives are passed as short names ("HKLM", "HKU") and views as "64" / "32".
The 64/32 view flags make the agent read the right registry even when a
32-bit Python runs on 64-bit Windows.
"""

from __future__ import annotations

from typing import Any, Protocol


class Registry(Protocol):
    def subkeys(self, hive: str, path: str, view: str = "64") -> list[str]: ...
    def values(self, hive: str, path: str, view: str = "64") -> dict[str, Any]: ...


class WinRegistry:
    def __init__(self) -> None:
        import winreg  # only exists on Windows
        self._w = winreg
        self._hives = {"HKLM": winreg.HKEY_LOCAL_MACHINE, "HKU": winreg.HKEY_USERS}
        self._views = {"64": winreg.KEY_WOW64_64KEY, "32": winreg.KEY_WOW64_32KEY}

    def _open(self, hive: str, path: str, view: str):
        return self._w.OpenKey(self._hives[hive], path, 0, self._w.KEY_READ | self._views[view])

    def subkeys(self, hive: str, path: str, view: str = "64") -> list[str]:
        try:
            key = self._open(hive, path, view)
        except OSError:
            return []
        names = []
        with key:
            i = 0
            while True:
                try:
                    names.append(self._w.EnumKey(key, i))
                except OSError:
                    break
                i += 1
        return names

    def values(self, hive: str, path: str, view: str = "64") -> dict[str, Any]:
        try:
            key = self._open(hive, path, view)
        except OSError:
            return {}
        out: dict[str, Any] = {}
        with key:
            i = 0
            while True:
                try:
                    name, data, _type = self._w.EnumValue(key, i)
                except OSError:
                    break
                out[name] = data
                i += 1
        return out
