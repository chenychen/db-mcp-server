FROM python:3.11-slim-bookworm

ENV PYTHONUNBUFFERED=1 \
    PYTHONUTF8=1 \
    DB_MCP_TRANSPORT=http \
    DB_MCP_HOST=0.0.0.0 \
    DB_MCP_PORT=8095 \
    DB_MCP_AUTH=on

WORKDIR /app

# libaio1 + libnsl2 are needed when mounting Oracle 19c Instant Client for thick mode (Oracle 11g/19c)
RUN apt-get update && apt-get install -y --no-install-recommends \
      libaio1 libnsl2 ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt /app/
RUN pip install --no-cache-dir -r requirements.txt

COPY server.py /app/
COPY db_mcp /app/db_mcp
COPY config /app/config

RUN mkdir -p /app/logs /app/data \
    && useradd -r -u 10001 -s /sbin/nologin dbmcp \
    && chown -R dbmcp:dbmcp /app

USER dbmcp
EXPOSE 8095

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8095/healthz || exit 1

ENTRYPOINT ["python", "/app/server.py"]
CMD ["--transport", "http", "--host", "0.0.0.0", "--port", "8095"]
