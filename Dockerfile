FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DATA_DIR=/data \
    SLOT_COUNT=12 \
    HOST=0.0.0.0 \
    PORT=8000

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app

# Segment data lives on a volume so recorded footage and active holds survive
# container restarts and recreation.
VOLUME ["/data"]
EXPOSE 8000

RUN adduser --system --uid 10001 --group recorder \
 && mkdir -p /data \
 && chown -R recorder:recorder /data /app
USER recorder

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3)"

CMD ["python", "-m", "app"]
