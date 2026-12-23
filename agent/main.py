"""Agent entry point.

    python -m agent.main --print-event       # Step 2: print one sample event
    python -m agent.main --send-test-event   # Step 1: send it to the Collector
    python -m agent.main --list-apps         # Step 3: print installed apps
    python -m agent.main --list-processes    # Step 3: print running processes
    python -m agent.main --send-inventory    # Step 3/4: send apps + processes to the Collector

Add --config path\\to\\config.yaml if config.yaml is not in the current folder.
"""

from __future__ import annotations

import argparse
import ctypes
import logging
import logging.handlers
import sys

from agent import __version__
from agent.config import ConfigError, get_or_create_agent_id, load_config
from agent.schema import EventFactory, EventType

log = logging.getLogger("agent")

SEND_BATCH = 500


def setup_logging(level: str, log_file) -> None:
    log_file.parent.mkdir(parents=True, exist_ok=True)
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    file_handler = logging.handlers.RotatingFileHandler(
        log_file, maxBytes=5_000_000, backupCount=3, encoding="utf-8")
    file_handler.setFormatter(fmt)
    console = logging.StreamHandler()
    console.setFormatter(fmt)
    root = logging.getLogger()
    root.setLevel(level)
    root.handlers[:] = [file_handler, console]


def is_admin() -> bool | None:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except AttributeError:
        return None  # not Windows


def make_sender(cfg, factory):
    from agent.exporter import OtlpSender
    return OtlpSender(
        endpoint=cfg.server.endpoint,
        ca_cert=str(cfg.resolve(cfg.server.ca_cert)),
        token=cfg.get_token(),
        agent_id=factory.agent_id,
        hostname=factory.hostname,
        os_name=factory.os,
        timeout=cfg.server.timeout_seconds,
    )


def send_events(cfg, factory, events) -> bool:
    try:
        sender = make_sender(cfg, factory)
    except ConfigError as e:
        log.error("%s", e)
        return False
    ok = True
    for i in range(0, len(events), SEND_BATCH):
        if not sender.send(events[i:i + SEND_BATCH]):
            ok = False
            break
    sender.shutdown()
    return ok


def print_apps(apps: list[dict]) -> None:
    print(f"{'NAME':<50} {'VERSION':<20} {'PUBLISHER':<30} {'INSTALLED':<10}  SCOPE")
    for a in apps:
        scope = a["scope"] if a["scope"] == "machine" else f"user:{a['user']}"
        if a["registry_view"] == "32-bit":
            scope += " (32-bit registry)"
        print(f"{a['name'][:50]:<50} {(a['version'] or '')[:20]:<20} "
              f"{(a['publisher'] or '')[:30]:<30} {a['install_date'] or '':<10}  {scope}")
    print(f"\nTotal: {len(apps)} apps "
          f"({sum(a['scope'] == 'machine' for a in apps)} machine-wide, "
          f"{sum(a['scope'] == 'user' for a in apps)} per-user)")


def print_processes(procs: list[dict]) -> None:
    print(f"{'NAME':<32} {'PID':>7} {'PPID':>7} {'USER':<28} {'STARTED (UTC)':<20}  EXE")
    for p in procs:
        print(f"{(p['name'] or '')[:32]:<32} {p['pid']:>7} {p['ppid'] or 0:>7} "
              f"{(p['user'] or '-')[:28]:<28} {p['start_time'] or '':<20}  {p['exe'] or '-'}")
    no_user = sum(p["user"] is None for p in procs)
    no_exe = sum(p["exe"] is None for p in procs)
    print(f"\nTotal: {len(procs)} processes "
          f"({no_user} without user: access denied, run as admin to see them; "
          f"{no_exe} without exe path: kernel/protected)")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Endpoint monitoring and DLP agent")
    parser.add_argument("--config", default="config.yaml", help="path to config.yaml")
    parser.add_argument("--print-event", action="store_true", help="print one sample event and exit")
    parser.add_argument("--send-test-event", action="store_true",
                        help="send one test event to the Collector and exit")
    parser.add_argument("--list-apps", action="store_true", help="print installed applications")
    parser.add_argument("--list-processes", action="store_true", help="print running processes")
    parser.add_argument("--send-inventory", action="store_true",
                        help="send one app + process snapshot to the Collector")
    args = parser.parse_args(argv)

    try:
        cfg = load_config(args.config)
    except ConfigError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 2

    setup_logging(cfg.agent.log_level, cfg.resolve(cfg.agent.log_file))
    agent_id = get_or_create_agent_id(cfg.resolve(cfg.agent.id_file))
    factory = EventFactory(agent_id)
    log.info("Agent %s starting (id=%s, host=%s, os=%s, admin=%s)",
             __version__, agent_id, factory.hostname, factory.os, is_admin())

    if args.print_event:
        event = factory.make(EventType.AGENT_HEARTBEAT, {"agent_version": __version__})
        print(event.model_dump_json(indent=2))
        return 0

    if args.send_test_event:
        event = factory.make(EventType.AGENT_HEARTBEAT,
                             {"agent_version": __version__, "message": "test event from agent"})
        if send_events(cfg, factory, [event]):
            log.info("Test event %s delivered to %s", event.event_id, cfg.server.endpoint)
            return 0
        log.error("Test event was NOT delivered. Check the Collector is running, the token, "
                  "and that ca_cert matches the Collector's certificate.")
        return 1

    if args.list_apps or args.list_processes or args.send_inventory:
        from agent.collectors import build_collectors
        collectors = build_collectors(factory)

        if args.list_apps:
            if "app_inventory" not in collectors:
                print("App inventory is only available on Windows for now.")
            else:
                print_apps(collectors["app_inventory"].scan())
        if args.list_processes:
            print_processes(collectors["process_scan"].scan())

        if args.send_inventory:
            events = []
            for name, c in collectors.items():
                found = c.collect()
                log.info("%s: %d events", name, len(found))
                events += found
            if send_events(cfg, factory, events):
                log.info("Sent %d inventory events to %s", len(events), cfg.server.endpoint)
                return 0
            log.error("Inventory was NOT delivered (no buffer yet; Step 5 adds it)")
            return 1
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
