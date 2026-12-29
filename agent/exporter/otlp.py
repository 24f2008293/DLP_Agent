"""Send events to the OpenTelemetry Collector over OTLP/HTTP with TLS and a bearer token.

send() returns True only when the Collector confirmed the batch. The SQLite
sender thread (Step 5) will delete buffered rows only after a True result.
We call the exporter directly instead of using BatchLogRecordProcessor,
because the batch processor keeps data in memory and hides send failures.

How an Event maps onto an OTel log record:
  timestamp          -> event time (not send time), so a retried event is identical
  severity           -> OTel severity number + our text (info/warning/critical)
  body               -> the full event envelope as JSON (one Loki log line)
  attributes         -> event_type, severity, event_id, schema_version
  resource           -> service.name, agent.id, host.name, os.type
"""

from __future__ import annotations

import logging
from typing import Sequence

import requests
from opentelemetry.exporter.otlp.proto.http.log_exporter import OTLPLogExporter
from opentelemetry.logs import LogRecord, SeverityNumber
from opentelemetry.sdk.logs import ReadableLogRecord
from opentelemetry.sdk.logs.export import LogRecordExportResult
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.util.instrumentation import InstrumentationScope

from agent import __version__
from agent.schema import Event, Severity

log = logging.getLogger(__name__)

_SEVERITY_MAP = {
    Severity.INFO: SeverityNumber.INFO,
    Severity.WARNING: SeverityNumber.WARN,
    Severity.CRITICAL: SeverityNumber.FATAL,
}


class _PinnedCASession(requests.Session):
    """Always verify the Collector against OUR CA file.

    Plain requests lets the REQUESTS_CA_BUNDLE / CURL_CA_BUNDLE environment
    variables override the CA we configured, which is common on office PCs
    behind a corporate proxy and would break TLS to the Collector.
    Proxy settings from the environment are still honoured.
    """

    def __init__(self, ca_cert: str):
        super().__init__()
        self._ca_cert = ca_cert
        self.verify = ca_cert

    def merge_environment_settings(self, url, proxies, stream, verify, cert):
        settings = super().merge_environment_settings(url, proxies, stream, verify, cert)
        settings["verify"] = self._ca_cert
        return settings


class OtlpSender:
    def __init__(self, endpoint: str, ca_cert: str, token: str, agent_id: str,
                 hostname: str, os_name: str, timeout: float = 10,
                 client_cert: str | None = None, client_key: str | None = None):
        session = _PinnedCASession(ca_cert)
        if client_cert and client_key:          # mTLS: prove which laptop this is
            session.cert = (client_cert, client_key)
        self._exporter = OTLPLogExporter(
            endpoint=endpoint,
            certificate_file=ca_cert,
            client_certificate_file=client_cert,
            client_key_file=client_key,
            session=session,
            headers={"Authorization": f"Bearer {token}"},
            timeout=timeout,
        )
        self._resource = Resource.create({
            "service.name": "dlp-agent",
            "service.version": __version__,
            "agent.id": agent_id,
            "host.name": hostname,
            "os.type": os_name,
        })
        self._scope = InstrumentationScope("dlp-agent", __version__)

    def _to_record(self, event: Event) -> ReadableLogRecord:
        record = LogRecord(
            timestamp=event.timestamp_ns(),
            severity_text=event.severity.value,
            severity_number=_SEVERITY_MAP[event.severity],
            body=event.to_json(),
            attributes={
                "event_type": event.event_type.value,
                "severity": event.severity.value,
                "event_id": event.event_id,
                "schema_version": event.schema_version,
            },
            event_name=event.event_type.value,
        )
        return ReadableLogRecord(record, resource=self._resource, instrumentation_scope=self._scope)

    def send(self, events: Sequence[Event]) -> bool:
        if not events:
            return True
        result = self._exporter.export([self._to_record(e) for e in events])
        ok = result == LogRecordExportResult.SUCCESS
        if ok:
            log.debug("Sent %d event(s)", len(events))
        else:
            log.warning("Collector did not accept %d event(s)", len(events))
        return ok

    def shutdown(self) -> None:
        self._exporter.shutdown()
