"""Step 11 leak audit: make sure no FULL sensitive value from the test data ever
appears in the agent's own logs, buffer, or the Collector's output.

    python scripts/audit_leaks.py [TEST_DATA_FOLDER]     (default data/sample_files)

It extracts every raw value the detector would match in the test files, then
searches agent logs, the SQLite buffer, app snapshot and events.json for them.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agent.collectors.extract import extract_text  # noqa: E402
from agent.detector import RULES  # noqa: E402

LONG_ENOUGH = 8   # ignore short values (e.g. "GSTR-3B" document markers are not secrets)


def raw_values(folder: Path) -> set[str]:
    values: set[str] = set()
    for f in folder.iterdir():
        try:
            text = extract_text(f, 50 * 1024 * 1024)
        except Exception:
            continue
        for rule in RULES.values():
            if rule.category == "document":
                continue
            for m in rule.pattern.finditer(text):
                v = m.group(rule.group)
                if rule.validate(v):
                    values.add(v)
                    values.add(v.replace(" ", "").replace("-", ""))
            for pattern, group in rule.alt:
                values.update(m.group(group) for m in pattern.finditer(text))
    # passwords: audit the secret itself, not the "password:" label
    secrets = {v.split(":", 1)[-1].split("=", 1)[-1].strip() for v in values if "assword" in v.lower()}
    return {v for v in values | secrets if len(v) >= LONG_ENOUGH}


def main() -> int:
    folder = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "data" / "sample_files"
    if not folder.is_dir():
        print(f"Test data folder not found: {folder}")
        return 2
    values = raw_values(folder)
    targets = [p for p in (ROOT / "data").glob("agent.log*")]
    targets += [ROOT / "data" / n for n in ("buffer.db", "buffer.db-wal", "app_snapshot.json")]
    targets += [ROOT / "server" / "otelcol" / n for n in ("events.json", "events.previous.json")]
    targets = [t for t in targets if t.exists()]

    print(f"Sensitive test values: {len(values)} (from {folder})")
    print("Searched:")
    leaks = 0
    for t in targets:
        data = t.read_bytes()
        found = [v for v in values if v.encode() in data or v.encode("utf-16-le") in data]
        leaks += len(found)
        status = "OK" if not found else f"LEAK: {len(found)} value(s), e.g. {found[0][:4]}..."
        print(f"  {t.relative_to(ROOT)}  ({len(data)} bytes)  {status}")
    print("\nRESULT:", "PASS - no full sensitive values found" if leaks == 0 else f"FAIL - {leaks} leak(s)")
    return 0 if leaks == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
