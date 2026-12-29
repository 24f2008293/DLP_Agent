"""Step 13: measure the running agent's CPU and memory, at idle and while scanning.

    1. Start the agent first (scripts\\start_all.bat, or python -m agent.main --run)
    2. python scripts\\measure_performance.py [--files 300] [--idle 30] [--load 60]

Phases:
    idle    - agent running normally (process scan, heartbeats)
    load    - N fake sensitive files are copied into the watched folder at once,
              so the agent must debounce, read, detect and buffer them all
    cleanup - the test files are removed again

Writes a Markdown summary to data\\checks\\performance.md and prints it.
"""

from __future__ import annotations

import argparse
import os
import platform
import shutil
import statistics
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

import psutil

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agent.policy import PolicyManager  # noqa: E402


def find_agents() -> list[psutil.Process]:
    found = []
    for p in psutil.process_iter(["pid", "name", "cmdline"]):
        name = (p.info["name"] or "").lower()
        cmd = p.info["cmdline"] or []
        # only Python processes (not the cmd / shell window that started them)
        if name.startswith("python") and "agent.main" in cmd and "--run" in cmd:
            found.append(p)
    # a venv python.exe launcher starts the real interpreter as a child: measure the child
    pids = {p.pid for p in found}
    return [p for p in found if not any(c.pid in pids for c in p.children())] or found


def sample(proc: psutil.Process, seconds: float, label: str) -> dict:
    cpu, rss, threads = [], [], []
    proc.cpu_percent(None)
    end = time.time() + seconds
    while time.time() < end:
        time.sleep(1)
        try:
            cpu.append(proc.cpu_percent(None) / psutil.cpu_count())   # % of the whole machine
            rss.append(proc.memory_info().rss / 1024 / 1024)
            threads.append(proc.num_threads())
        except psutil.NoSuchProcess:
            break
        print(f"  {label:<8} cpu {cpu[-1]:5.1f}%   ram {rss[-1]:6.1f} MB", end="\r")
    print()
    if not cpu:
        return {"label": label, "n": 0}
    return {"label": label, "n": len(cpu), "cpu_avg": statistics.mean(cpu), "cpu_max": max(cpu),
            "ram_avg": statistics.mean(rss), "ram_max": max(rss), "threads": max(threads)}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--files", type=int, default=300, help="test files to copy in the load phase")
    ap.add_argument("--idle", type=float, default=30, help="seconds of idle measurement")
    ap.add_argument("--load", type=float, default=60, help="seconds of load measurement")
    args = ap.parse_args()

    agents = find_agents()
    if not agents:
        print("No running agent found. Start it first: scripts\\start_all.bat")
        return 1
    if len(agents) > 1:
        print(f"WARNING: {len(agents)} agent processes are running (pids "
              f"{[p.pid for p in agents]}). Stop the extra ones for clean numbers.")
    proc = agents[0]

    pm = PolicyManager(ROOT / "policy.yaml")
    folders = pm.policy.creatable_folders() or pm.policy.folders()
    if not folders:
        print("policy.yaml has no watched folder")
        return 1
    target = folders[0] / "_perf_test"
    samples_dir = ROOT / "data" / "sample_files"
    if not samples_dir.exists():
        subprocess.run([sys.executable, str(ROOT / "scripts" / "make_test_data.py"), str(samples_dir)], check=True)
    sources = [p for p in samples_dir.iterdir() if p.is_file()]

    print(f"Measuring agent pid {proc.pid} on {platform.node()} ({psutil.cpu_count()} logical CPUs)")
    results = [sample(proc, args.idle, "idle")]

    print(f"Copying {args.files} sensitive test files into {target} ...")
    target.mkdir(parents=True, exist_ok=True)
    t0 = time.time()
    for i in range(args.files):
        src = sources[i % len(sources)]
        dst = target / f"{src.stem}_{i:04d}{src.suffix}"
        shutil.copyfile(src, dst)
        if dst.suffix in (".txt", ".csv"):          # make content unique so dedup does not skip it
            with open(dst, "a", encoding="utf-8") as f:
                f.write(f"\ncopy {i}\n")
    copy_s = time.time() - t0
    results.append(sample(proc, args.load, "load"))

    shutil.rmtree(target, ignore_errors=True)
    results.append(sample(proc, 15, "cleanup"))

    lines = [
        f"# Agent performance ({datetime.now():%Y-%m-%d %H:%M})",
        "",
        f"Machine: {platform.node()}, {platform.system()} {platform.release()}, "
        f"{psutil.cpu_count()} logical CPUs, {psutil.virtual_memory().total / 2**30:.1f} GB RAM",
        f"Load phase: {args.files} files with fake sensitive data copied in {copy_s:.1f} s "
        "(txt, csv, xlsx, docx, pdf).",
        "CPU is % of the whole machine (all cores).",
        "",
        "| Phase | Samples | CPU avg | CPU max | RAM avg | RAM max | Threads |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for r in results:
        if r["n"]:
            lines.append(f"| {r['label']} | {r['n']} s | {r['cpu_avg']:.1f}% | {r['cpu_max']:.1f}% | "
                         f"{r['ram_avg']:.0f} MB | {r['ram_max']:.0f} MB | {r['threads']} |")
    text = "\n".join(lines) + "\n"
    out = ROOT / "data" / "checks" / "performance.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8")
    print("\n" + text + f"\nSaved to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
