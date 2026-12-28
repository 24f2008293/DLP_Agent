"""Check what reached the Collector: read its events.json and summarise.

    python scripts/verify_events.py server/otelcol/events.json

events.json is written by the Collector's file exporter: one OTLP JSON
batch per line. Each log record body holds one agent event as JSON.
Exits with code 1 if any event is malformed or duplicated.
"""

from __future__ import annotations

import json
import sys
from collections import Counter

REQUIRED = {"schema_version", "agent_id", "hostname", "os", "timestamp",
            "event_type", "severity", "event_id", "details"}


def main(path: str) -> int:
    by_type: Counter[str] = Counter()
    agents: Counter[str] = Counter()
    seen: set[str] = set()
    duplicates = malformed = mismatched = total = batches = 0
    samples: dict[str, dict] = {}
    test_runs: dict[str, dict] = {}   # test_run -> {"total": N, "seqs": set()}

    try:
        lines = open(path, encoding="utf-8").read().splitlines()
    except FileNotFoundError:
        print(f"FAIL: {path} not found (did the Collector receive anything?)")
        return 1

    for line in lines:
        if not line.strip():
            continue
        batches += 1
        for rl in json.loads(line).get("resourceLogs", []):
            res = {a["key"]: a["value"].get("stringValue")
                   for a in rl.get("resource", {}).get("attributes", [])}
            for sl in rl.get("scopeLogs", []):
                for rec in sl.get("logRecords", []):
                    total += 1
                    try:
                        ev = json.loads(rec["body"]["stringValue"])
                    except (KeyError, ValueError):
                        malformed += 1
                        continue
                    if not REQUIRED <= ev.keys():
                        malformed += 1
                        continue
                    if ev["event_id"] in seen:
                        duplicates += 1
                    seen.add(ev["event_id"])
                    if res.get("agent.id") != ev["agent_id"]:
                        mismatched += 1
                    by_type[ev["event_type"]] += 1
                    agents[f'{ev["hostname"]} ({ev["agent_id"]})'] += 1
                    samples.setdefault(ev["event_type"], ev)
                    d = ev["details"]
                    if "test_run" in d:
                        tr = test_runs.setdefault(d["test_run"], {"total": d.get("total"), "seqs": set()})
                        tr["seqs"].add(d.get("seq"))

    print(f"File: {path}")
    print(f"Batches: {batches}   Events: {total}")
    print("\nEvents by type:")
    for t, n in sorted(by_type.items()):
        print(f"  {t:<16} {n}")
    print("\nEvents by agent:")
    for a, n in agents.items():
        print(f"  {a}: {n}")
    print(f"\nMalformed: {malformed}   Duplicate event_id: {duplicates}   "
          f"Resource/agent_id mismatch: {mismatched}")

    missing_any = False
    if test_runs:
        print("\nTest runs (--queue-test-events):")
        for run, tr in test_runs.items():
            total = tr["total"] or 0
            missing = sorted(set(range(1, total + 1)) - tr["seqs"])
            missing_any |= bool(missing)
            status = "complete" if not missing else f"MISSING {len(missing)}: {missing[:20]}"
            print(f"  {run}: {len(tr['seqs'])}/{total} received, {status}")

    for t in ("app_inventory", "process"):
        if t in samples:
            print(f"\nSample {t} event:")
            print(json.dumps(samples[t], indent=2))

    ok = total > 0 and malformed == 0 and duplicates == 0 and mismatched == 0 and not missing_any
    print("\nRESULT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "server/otelcol/events.json"))
