FROM python:3.13-slim

COPY --from=ghcr.io/astral-sh/uv:latest /uv /uvx /usr/local/bin/

WORKDIR /app

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    UV_LINK_MODE=copy \
    SKILL_CLEANER_CISCO_BIN=/app/.cisco-venv/bin/skill-scanner \
    PORT=8080

# Cache the isolated Cisco AI Defense verifier layer independently of app code edits
RUN uv venv --python 3.13 /app/.cisco-venv \
    && uv pip install --python /app/.cisco-venv/bin/python --no-cache cisco-ai-skill-scanner

# Install core skill-scanner + FastAPI web workspace dependencies
COPY pyproject.toml uv.lock README.md LICENSE ./
COPY src/ ./src/
COPY web/ ./web/
RUN uv sync --package skill-scanner-web --frozen --no-dev --no-cache

RUN useradd --create-home --shell /bin/sh appuser \
    && chown -R appuser:appuser /app

USER appuser

EXPOSE 8080

CMD ["sh", "-c", "exec /app/.venv/bin/uvicorn api.index:app --app-dir web --host 0.0.0.0 --port ${PORT:-8080}"]
