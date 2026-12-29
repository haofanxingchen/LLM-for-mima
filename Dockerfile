FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SYMAGENT_ROOT=/app

WORKDIR /app

COPY requirements.txt pyproject.toml README.md ./
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

COPY configs ./configs
COPY kb ./kb
COPY src ./src
COPY scripts ./scripts
COPY data/explorer_cache ./data/explorer_cache
COPY data/platform_research_benchmarks.json data/symagent_eval_ablation.json ./data/
COPY docs ./docs

RUN pip install --no-cache-dir --no-deps -e . && \
    symagent init

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=3)" || exit 1

CMD ["sh", "-c", "if [ ! -f /app/data/symagent.sqlite3 ]; then symagent init; fi && exec symagent web --host 0.0.0.0 --port 8000 --no-browser"]
