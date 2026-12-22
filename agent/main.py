"""Agent entry point.

    python -m agent.main --config config.yaml --print-event      # Step 2 check
    python -m agent.main --config config.yaml --send-test-event  # Step 1 check
"""

from __future__ import annotations

import argparse
import logging
import logging.handlers
import sys

from agent import __version__
from agent.config import ConfigError, get_or_create_agent_id, load_config
from agent.schema import EventFactory, EventType

log = logging.getLogger("agent")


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


def heartbeat_details() -> dict:
    return {"agent_version": __version__, "message": "test event from agent"}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Endpoint monitoring and DLP agent")
    parser.add_argument("--config", default="config.yaml", help="path to config.yaml")
    parser.add_argument("--print-event", action="store_true",
                        help="print one sample event and exit")
    parser.add_argument("--send-test-event", action="store_true",
                        help="send one test event to the Collector and exit")
    args = parser.parse_args(argv)

    try:
        cfg = load_config(args.config)
    except ConfigError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 2

    setup_logging(cfg.agent.log_level, cfg.resolve(cfg.agent.log_file))
    agent_id = get_or_create_agent_id(cfg.resolve(cfg.agent.id_file))
    factory = EventFactory(agent_id)
    log.info("Agent %s starting (id=%s, host=%s, os=%s)",
             __version__, agent_id, factory.hostname, factory.os)

    event = factory.make(EventType.AGENT_HEARTBEAT, heartbeat_details())

    if args.print_event:
        print(event.model_dump_json(indent=2))
        return 0

    if args.send_test_event:
        from agent.exporter import OtlpSender
        try:
            token = cfg.get_token()
        except ConfigError as e:
            log.error("%s", e)
            return 2
        sender = OtlpSender(
            endpoint=cfg.server.endpoint,
            ca_cert=str(cfg.resolve(cfg.server.ca_cert)),
            token=token,
            agent_id=agent_id,
            hostname=factory.hostname,
            os_name=factory.os,
            timeout=cfg.server.timeout_seconds,
        )
        ok = sender.send([event])
        sender.shutdown()
        if ok:
            log.info("Test event %s delivered to %s", event.event_id, cfg.server.endpoint)
            return 0
        log.error("Test event was NOT delivered. Check the Collector is running, the token, "
                  "and that ca_cert matches the Collector's certificate.")
        return 1

    log.info("Nothing to do yet: collectors and the run loop arrive in Steps 3-5. "
             "Use --print-event or --send-test-event.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
