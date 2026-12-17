FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SCG_HOST=0.0.0.0 \
    SCG_PORT=8000

WORKDIR /app

# Create unprivileged user for least-privilege container execution
RUN groupadd --system appgroup && useradd --system --gid appgroup --create-home appuser

COPY requirements.txt pyproject.toml ./
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

COPY src/ ./src/
COPY web/ ./web/
COPY data/ ./data/
COPY scripts/ ./scripts/

RUN pip install --no-cache-dir --no-deps . && \
    mkdir -p /app/.keys /app/data/cloud_archive && \
    chown -R appuser:appgroup /app

USER appuser

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=3)" || exit 1

CMD ["python", "-m", "supplychainguard", "serve", "--host", "0.0.0.0", "--port", "8000"]
