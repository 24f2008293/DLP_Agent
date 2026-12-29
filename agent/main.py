"""Agent entry point.

    python -m agent.main --print-event       # Step 2: print one sample event
    python -m agent.main --send-test-event   # Step 1: send it to the Collector
    python -m agent.main --list-apps         # Step 3: print installed apps
    python -m agent.main --list-processes    # Step 3: print running processes
    python -m agent.main --send-inventory    # Step 3/4: collect apps + processes, buffer, send
    python -m agent.main --run               # Step 5: run continuously (collect on intervals, buffer, send)
    python -m agent.main --buffer-status     # Step 5: how many events are waiting in the buffer
    python -m agent.main --queue-test-events 1000   # Step 5: put numbered test events in the buffer
    python -m agent.main --flush             # Step 5: send everything in the buffer, then exit
    python -m agent.main --scan-file X.xlsx  # Step 6/8: scan one file and print what it contains
    python -m agent.main --scan-folder DIR   # discovery scan of files already in a folder
    python -m agent.main --list-users        # local accounts and who is logged in

Add --config path\\to\\config.yaml if config.yaml is not in the current folder.
"""

from __future__ import annotations

import argparse
import ctypes
import logging
import logging.handlers
import sys
import time
import uuid
from pathlib import Path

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


def running_in_wsl() -> bool:
    try:
        return "microsoft" in open("/proc/version", encoding="utf-8").read().lower()
    except OSError:
        return False


def agent_hostname(cfg) -> str:
    """config agent.hostname if set; inside WSL the Windows host name + "-WSL",
    so a Linux user on the same laptop shows up as a separate host."""
    import socket
    if cfg.agent.hostname:
        return cfg.agent.hostname
    name = socket.gethostname()
    return f"{name}-WSL" if running_in_wsl() else name


def is_admin() -> bool | None:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except AttributeError:
        return None  # not Windows


def client_cert_paths(cfg, hostname: str) -> tuple[str | None, str | None]:
    """mTLS certificate for this laptop: from config, or clients/<hostname>.crt next to the CA."""
    if cfg.server.client_cert and cfg.server.client_key:
        return str(cfg.resolve(cfg.server.client_cert)), str(cfg.resolve(cfg.server.client_key))
    cdir = cfg.resolve(cfg.server.ca_cert).parent / "clients"
    for name in (hostname, hostname.upper(), hostname.lower()):
        crt, key = cdir / f"{name}.crt", cdir / f"{name}.key"
        if crt.is_file() and key.is_file():
            return str(crt), str(key)
    return None, None


def make_sender(cfg, factory):
    from agent.exporter import OtlpSender
    crt, key = client_cert_paths(cfg, factory.hostname)
    if crt:
        log.info("mTLS: using client certificate %s", crt)
    return OtlpSender(
        endpoint=cfg.server.endpoint,
        ca_cert=str(cfg.resolve(cfg.server.ca_cert)),
        token=cfg.get_token(),
        agent_id=factory.agent_id,
        hostname=factory.hostname,
        os_name=factory.os,
        timeout=cfg.server.timeout_seconds,
        client_cert=crt,
        client_key=key,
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


def open_buffer(cfg):
    from agent.buffer import EventBuffer
    return EventBuffer(cfg.resolve(cfg.buffer.path), cfg.buffer.max_events)


def flush_buffer(cfg, factory, buffer, timeout: float = 60) -> bool:
    from agent.buffer import flush
    try:
        sender = make_sender(cfg, factory)
    except ConfigError as e:
        log.error("%s", e)
        return False
    sent, empty = flush(buffer, sender, cfg.buffer.batch_size, timeout_seconds=timeout)
    sender.shutdown()
    if empty:
        log.info("Sent %d event(s); buffer is empty", sent)
    else:
        log.error("Sent %d event(s); %d still in buffer (Collector unreachable?). "
                  "They are kept and will be sent later.", sent, buffer.count())
    return empty


def run_forever(cfg, factory, stop_event=None) -> int:
    """Collect on intervals, watch files and USB drives, buffer, send in the background.

    Runs until Ctrl+C, or until stop_event is set (used by the Windows service)."""
    import threading
    stop_event = stop_event or threading.Event()
    from agent.buffer import SenderThread
    from agent.collectors import build_collectors
    from agent.collectors.app_diff import AppDiffCollector
    from agent.collectors.file_monitor import FileMonitor
    from agent.policy import PolicyManager

    try:
        sender = make_sender(cfg, factory)
    except ConfigError as e:
        log.error("%s", e)
        return 2
    buffer = open_buffer(cfg)
    thread = SenderThread(buffer, sender, batch_size=cfg.buffer.batch_size,
                          retry_max_seconds=cfg.buffer.retry_max_seconds)
    thread.start()

    pm = PolicyManager(cfg.resolve(cfg.policy_file))
    collectors = build_collectors(factory)
    if "app_inventory" in collectors:          # Step 7: report only changes between full snapshots
        collectors["app_inventory"] = AppDiffCollector(
            factory, collectors["app_inventory"], cfg.resolve(cfg.agent.id_file).parent / "app_snapshot.json",
            cfg.intervals.app_full_snapshot_seconds)

    data_dir = cfg.resolve(cfg.buffer.path).parent
    files = FileMonitor(factory, pm.policy, ignore_dirs=[data_dir, cfg.config_dir / "server"])
    files.start()

    def apply_policy():
        files.policy = pm.policy
        for f in pm.policy.creatable_folders():
            if not f.exists():
                try:
                    f.mkdir(parents=True, exist_ok=True)
                    log.info("Created watched folder %s", f)
                except OSError as e:
                    log.warning("Cannot create watched folder %s: %s", f, e)
        files.set_folders(pm.policy.folders())
    apply_policy()
    if pm.policy.file_scanning.discovery_scan_on_start:
        files.start_discovery(pm.policy.folders())

    usb = None
    if factory.os == "windows":
        from agent.collectors.windows.usb import UsbMonitor
        usb = UsbMonitor(factory)
    elif factory.os == "linux":
        from agent.collectors.linux.usb import linux_usb_drives
        from agent.collectors.windows.usb import UsbMonitor
        usb = UsbMonitor(factory, lister=linux_usb_drives)

    intervals = {
        "process_scan": cfg.intervals.process_scan_seconds,
        "app_inventory": cfg.intervals.app_inventory_seconds,
        "heartbeat": cfg.intervals.heartbeat_seconds,
        "user_accounts": cfg.intervals.user_accounts_seconds,
        "folders": 60,          # pick up new folders matching wildcards (e.g. a new user)
        "policy": 5,
        "usb": pm.policy.usb.poll_seconds,
    }
    next_due = {name: 0.0 for name in intervals}
    log.info("Running. Intervals: %s. Press Ctrl+C to stop.", intervals)

    def store(name, events):
        if not events:
            return
        buffer.put(events)
        alerts = sum(e.event_type == EventType.DLP_ALERT for e in events)
        log.info("%s: %d event(s)%s buffered (buffer now %d)", name, len(events),
                 f", {alerts} DLP alert(s)," if alerts else "", buffer.count())
        thread.wake()

    try:
        while not stop_event.is_set():
            now = time.monotonic()
            for name in list(next_due):
                if now < next_due[name]:
                    continue
                next_due[name] = now + intervals[name]
                try:
                    if name == "heartbeat":
                        store(name, [factory.make(EventType.AGENT_HEARTBEAT, {
                            "agent_version": __version__,
                            "buffered_events": buffer.count(),
                            "watched_folders": files.watched(),
                            "installed_apps": getattr(collectors.get("app_inventory"), "app_count", None),
                        })])
                    elif name == "folders":
                        files.set_folders(pm.policy.folders())
                    elif name == "policy":
                        if pm.reload_if_changed():
                            apply_policy()
                            intervals["usb"] = pm.policy.usb.poll_seconds
                    elif name == "usb":
                        if usb and pm.policy.usb.enabled:
                            events, added, removed = usb.poll()
                            for d in added:
                                files.watch(Path(d), removable=True)
                            for d in removed:
                                files.unwatch(Path(d))
                            store("usb", events)
                    elif name in collectors:
                        store(name, collectors[name].collect())
                except Exception:
                    log.exception("%s failed; will retry next interval", name)
            try:
                store("file_monitor", files.process_due())
            except Exception:
                log.exception("file monitor failed")
            stop_event.wait(1)
        log.info("Stop requested, shutting down...")
    except KeyboardInterrupt:
        log.info("Stopping...")
    finally:
        files.stop()
        thread.stop()
        sender.shutdown()
        buffer.close()
    return 0


def run_service(config_path, stop_event) -> int:
    """Entry point for the Windows service: same as --run, stops when stop_event is set."""
    cfg = load_config(config_path)
    setup_logging(cfg.agent.log_level, cfg.resolve(cfg.agent.log_file))
    agent_id = get_or_create_agent_id(cfg.resolve(cfg.agent.id_file))
    factory = EventFactory(agent_id, hostname=agent_hostname(cfg))
    log.info("Agent %s starting as Windows service (id=%s, host=%s, admin=%s)",
             __version__, agent_id, factory.hostname, is_admin())
    return run_forever(cfg, factory, stop_event)


def scan_file(cfg, factory, path: str) -> int:
    """Scan one file with the current policy and print what was found (no sending)."""
    from agent.collectors.file_monitor import FileMonitor
    from agent.policy import PolicyManager
    pm = PolicyManager(cfg.resolve(cfg.policy_file))
    events = FileMonitor(factory, pm.policy).scan_now(Path(path))
    alerts = [e for e in events if e.event_type == EventType.DLP_ALERT]
    info = events[0].details if events else {}
    print(f"File: {path}")
    if "scan_skipped" in info:
        print(f"Not scanned: {info['scan_skipped']}")
    print(f"DLP alerts: {len(alerts)}")
    for e in alerts:
        d = e.details
        print(f"  [{e.severity.value:<8}] {d['rule']:<22} x{d['match_count']:<4} e.g. {', '.join(d['redacted_samples'])}")
    return 0


def scan_folder(cfg, factory, path: str) -> int:
    """Discovery scan of one folder: list every file that contains sensitive data."""
    from agent.collectors.file_monitor import FileMonitor
    from agent.policy import PolicyManager
    pm = PolicyManager(cfg.resolve(cfg.policy_file))
    fm = FileMonitor(factory, pm.policy)
    files = hits = 0
    for events in fm.discover(Path(path)):
        files += 1
        alerts = [e for e in events if e.event_type == EventType.DLP_ALERT]
        if alerts:
            hits += 1
            worst = "critical" if any(a.severity.value == "critical" for a in alerts) else alerts[0].severity.value
            rules = ", ".join(f"{a.details['rule']} x{a.details['match_count']}" for a in alerts)
            print(f"[{worst:<8}] {events[0].details['file_path']}\n           {rules}")
    print(f"\nScanned {files} file(s); {hits} contain sensitive data.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Endpoint monitoring and DLP agent")
    parser.add_argument("--config", default="config.yaml", help="path to config.yaml")
    parser.add_argument("--print-event", action="store_true", help="print one sample event and exit")
    parser.add_argument("--send-test-event", action="store_true",
                        help="send one test event to the Collector and exit")
    parser.add_argument("--list-apps", action="store_true", help="print installed applications")
    parser.add_argument("--list-processes", action="store_true", help="print running processes")
    parser.add_argument("--send-inventory", action="store_true",
                        help="collect one app + process snapshot, buffer it and send it")
    parser.add_argument("--run", action="store_true",
                        help="run continuously: collect on intervals, buffer, send in background")
    parser.add_argument("--buffer-status", action="store_true",
                        help="show how many events are waiting in the local buffer")
    parser.add_argument("--queue-test-events", type=int, metavar="N",
                        help="put N numbered test events in the buffer (no sending)")
    parser.add_argument("--flush", action="store_true",
                        help="send everything in the buffer, then exit")
    parser.add_argument("--scan-file", metavar="PATH",
                        help="scan one file for sensitive data and print the result")
    parser.add_argument("--scan-folder", metavar="PATH",
                        help="discovery scan: list every file in a folder that has sensitive data")
    parser.add_argument("--list-users", action="store_true",
                        help="print local user accounts and who is logged in")
    parser.add_argument("--flush-timeout", type=float, default=60, metavar="SECONDS",
                        help="give up flushing after this many seconds (default 60)")
    args = parser.parse_args(argv)

    try:
        cfg = load_config(args.config)
    except ConfigError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 2

    setup_logging(cfg.agent.log_level, cfg.resolve(cfg.agent.log_file))
    agent_id = get_or_create_agent_id(cfg.resolve(cfg.agent.id_file))
    factory = EventFactory(agent_id, hostname=agent_hostname(cfg))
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
                print(f"App inventory is not available on {factory.os}.")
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
            buffer = open_buffer(cfg)
            buffer.put(events)
            log.info("Buffered %d inventory events", len(events))
            ok = flush_buffer(cfg, factory, buffer)
            buffer.close()
            return 0 if ok else 1
        return 0

    if args.run:
        return run_forever(cfg, factory)

    if args.scan_file:
        return scan_file(cfg, factory, args.scan_file)

    if args.scan_folder:
        return scan_folder(cfg, factory, args.scan_folder)

    if args.list_users:
        from agent.collectors.user_accounts import UserAccountsCollector
        users = UserAccountsCollector(factory).scan()
        print(f"{'USER':<24} {'LOGGED IN':<10} {'SINCE (UTC)':<22} PROFILE")
        for u in users:
            print(f"{u['username'][:24]:<24} {'yes' if u['logged_in'] else 'no':<10} "
                  f"{u.get('login_time') or '':<22} {u.get('profile_path') or ''}")
        print(f"\nTotal: {len(users)} account(s), {sum(u['logged_in'] for u in users)} logged in")
        return 0

    if args.buffer_status:
        buffer = open_buffer(cfg)
        print(f"Buffer: {buffer.path}")
        print(f"Events waiting: {buffer.count()}  {buffer.counts_by_severity()}")
        buffer.close()
        return 0

    if args.queue_test_events:
        n = args.queue_test_events
        run_id = str(uuid.uuid4())[:8]
        buffer = open_buffer(cfg)
        buffer.put([factory.make(EventType.AGENT_HEARTBEAT,
                                 {"test_run": run_id, "seq": i, "total": n})
                    for i in range(1, n + 1)])
        log.info("Queued %d test events (test_run=%s). Buffer now holds %d.",
                 n, run_id, buffer.count())
        buffer.close()
        return 0

    if args.flush:
        buffer = open_buffer(cfg)
        ok = flush_buffer(cfg, factory, buffer, timeout=args.flush_timeout)
        buffer.close()
        return 0 if ok else 1

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
