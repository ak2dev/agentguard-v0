"""Optional local trace export; submitted contents and credentials are never attributes."""
import logging
import os
import threading

_lock = threading.Lock()
_configured = False


def configure():
    global _configured
    with _lock:
        if _configured:
            return
        logging.getLogger("agentguard").setLevel(logging.INFO)
        if not logging.getLogger("agentguard").handlers:
            handler = logging.StreamHandler()
            handler.setFormatter(logging.Formatter("%(message)s"))
            logging.getLogger("agentguard").addHandler(handler)
            logging.getLogger("agentguard").propagate = False
        if os.getenv("AGENTGUARD_TRACE_CONSOLE") == "1":
            from opentelemetry import trace
            from opentelemetry.sdk.trace import TracerProvider
            from opentelemetry.sdk.trace.export import SimpleSpanProcessor, ConsoleSpanExporter
            from opentelemetry.sdk.resources import Resource
            provider = TracerProvider(resource=Resource.create({"service.name":"agentguard-worker"}))
            provider.add_span_processor(SimpleSpanProcessor(ConsoleSpanExporter()))
            trace.set_tracer_provider(provider)
        _configured = True
