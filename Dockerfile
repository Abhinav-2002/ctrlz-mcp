FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN useradd --create-home --shell /usr/sbin/nologin ctrlz \
    && mkdir -p /data/.ctrlz \
    && chown -R ctrlz:ctrlz /data

COPY pyproject.toml README.md LICENSE ./
COPY src ./src

RUN pip install --no-cache-dir ".[postgres]" \
    && chown -R ctrlz:ctrlz /app

USER ctrlz

ENV CTRLZ_JOURNAL=/data/.ctrlz/journal.db

EXPOSE 8787

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8787/api/health', timeout=3)" || exit 1

ENTRYPOINT ["ctrlz"]
CMD ["--help"]
