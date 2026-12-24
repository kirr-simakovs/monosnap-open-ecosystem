# Copyright (c) 2026 Kirr Simakovs / FractalOps.ai (https://fractalops.ai) & Monosnap.ai (https://monosnap.ai). All Rights Reserved.
# Zero-Trust non-root Glama & Official MCP Registry introspection container (stdlib Python only, 0 pip deps, 0 network sockets).
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    MONOSNAP_CAPTURE_ROOT=/var/empty_captures

RUN mkdir -p /app /var/empty_captures && \
    chmod 0555 /var/empty_captures

WORKDIR /app
COPY --chown=65534:65534 modules/monosnap-mcp/monosnap_mcp_server.py /app/monosnap_mcp_server.py
COPY --chown=65534:65534 modules/monosnap-mcp/server.json /app/server.json

USER 65534:65534

ENTRYPOINT ["python3", "/app/monosnap_mcp_server.py"]
