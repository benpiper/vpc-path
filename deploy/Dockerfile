FROM python:3.12-slim

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8080 \
    VPC_PATH_STORE=/data/results.jsonl

COPY src/ /app/src/
COPY evals/scenarios/demo-network.json /app/evals/scenarios/demo-network.json
COPY webapp/ /app/webapp/
COPY mcp_server/ /app/mcp_server/
COPY policies/ /app/policies/

RUN mkdir -p /data && useradd --create-home --uid 10001 app && chown -R app /data
USER app

EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD python3 -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8080/healthz')"

# web demo by default; override the command to run the stdio MCP server instead
CMD ["python3", "webapp/server.py"]
