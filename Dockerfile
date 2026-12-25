# Offline-friendly image for the Risk-Based Vulnerability Prioritisation Engine
FROM python:3.11-slim

WORKDIR /app

# System deps
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

COPY pyproject.toml README.md Makefile ./
COPY config/ config/
COPY src/ src/
COPY data/synthetic/ data/synthetic/
COPY docs/ docs/
COPY tests/ tests/

RUN pip install --no-cache-dir -e ".[dev]"

ENV PYTHONPATH=/app/src
EXPOSE 8000 8501

# Default: run API (override with docker-compose)
CMD ["python", "-m", "uvicorn", "vpe.api.main:app", "--host", "0.0.0.0", "--port", "8000"]
