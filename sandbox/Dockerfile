FROM node:22-bookworm-slim@sha256:48e4b67d85f87bd551df43704e24d252f56cc5f8e9718841aace50f19948f0f9

LABEL org.agentguard.sandbox="2"
LABEL org.agentguard.mcp-probe="1"
LABEL org.opencontainers.image.description="AgentGuard restricted runtime observer; build only from trusted AgentGuard source"

RUN apt-get update \
    && apt-get install --yes --no-install-recommends python3 strace ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && ln -s /usr/local/bin/node /usr/bin/node \
    && mkdir -p /opt/agentguard /sample /control /run/agentguard \
    && chmod 755 /opt/agentguard /sample /control \
    && chmod 700 /run/agentguard

COPY monitor.py /opt/agentguard/monitor.py
COPY python_runner.py /opt/agentguard/python_runner.py
COPY target_launcher.py /opt/agentguard/target_launcher.py
COPY mcp_probe.py /opt/agentguard/mcp_probe.py
RUN chmod 0400 /opt/agentguard/monitor.py /opt/agentguard/target_launcher.py \
    && chmod 0444 /opt/agentguard/python_runner.py /opt/agentguard/mcp_probe.py

USER 0:0
WORKDIR /sample
ENTRYPOINT ["/usr/bin/python3", "-I", "-S", "/opt/agentguard/monitor.py"]
