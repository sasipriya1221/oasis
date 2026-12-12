FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Create a dedicated non-root user and group (UID/GID 10001)
RUN groupadd --gid 10001 oasis \
    && useradd --uid 10001 --gid 10001 --shell /usr/sbin/nologin --create-home oasis

# Install pinned Python dependencies first for better Docker layer caching
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

# Copy only required runtime application modules and scoped runbooks (never .env)
COPY main.py scanners.py lc_scanners.py gateway_graph.py auth.py retriever.py \
     mitre_mappings.json dashboard.html /app/
COPY sample_docs/ /app/sample_docs/

RUN chown -R oasis:oasis /app

USER oasis

EXPOSE 8001

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import sys, urllib.request; r = urllib.request.urlopen('http://127.0.0.1:8001/health', timeout=3); sys.exit(0 if r.status == 200 else 1)"

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8001"]
