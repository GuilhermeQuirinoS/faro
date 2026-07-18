# FARO — Forensic Analysis & Reproducible Observatory
# Container image for the API gateway + deterministic engine + agent.
#
# Build:  docker build -t faro .
# Run:    docker run -p 8000:8000 --env-file .env \
#             -v "$PWD/data:/app/data" -v "$PWD/evidence:/app/evidence" \
#             -v "$PWD/reports:/app/reports" faro
#
# Or just: docker compose up
#
# The image contains ONLY the application (src/faro + scripts). Activity
# deliverables (notebooks, slides, diagrams, plan, docs) are NOT shipped — they
# live in deliverables/ and are excluded via .dockerignore.

FROM python:3.11-slim AS runtime

# Faster, quieter, reproducible Python in a container.
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# 1) Dependencies first (better layer caching).
COPY requirements.txt pyproject.toml ./
RUN pip install --no-cache-dir -r requirements.txt

# 2) Application source only.
COPY src/ ./src/
COPY scripts/ ./scripts/
RUN pip install --no-cache-dir -e .

# 3) Runtime directories (datasets + evidence are mounted as volumes;
#    reports are generated at runtime and kept inside the app).
RUN mkdir -p data/raw evidence reports

# 4) Non-root user (CIS Docker Benchmark 4.1).
RUN useradd --create-home --shell /bin/bash faro \
    && chown -R faro:faro /app
USER faro

# Let the user pick which dataset to process via the API instead of
# auto-processing a default one on startup. Override with FARO_NO_BOOTSTRAP=0.
ENV FARO_NO_BOOTSTRAP=1

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://localhost:8000/health').status==200 else 1)"

CMD ["uvicorn", "faro.api.main:app", "--host", "0.0.0.0", "--port", "8000"]
