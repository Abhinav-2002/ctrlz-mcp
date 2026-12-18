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

ENV CTRLZ_DIALECT=sqlite \
    CTRLZ_DSN=/data/sandbox.db \
    CTRLZ_JOURNAL=/data/.ctrlz/journal.db

EXPOSE 8787

ENTRYPOINT ["ctrlz"]
CMD ["mcp"]
