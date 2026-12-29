FROM python:3.12-slim
LABEL org.opencontainers.image.source="https://github.com/davidtaylor462/CyberShield-AI"
COPY --from=ghcr.io/astral-sh/uv:0.9 /uv /usr/local/bin/uv
WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev
# The embedding model is part of the image, so a running system never downloads it.
ENV MODEL_CACHE=/app/.models
RUN /app/.venv/bin/python -c "from fastembed import TextEmbedding; TextEmbedding('BAAI/bge-small-en-v1.5', cache_dir='/app/.models')" && chmod -R a+rX /app/.models
ENV MODEL_OFFLINE=true
COPY . .
# A numbered user, so Kubernetes can see it is not root.
RUN useradd --uid 1000 --no-create-home appuser && mkdir /state && chown appuser /state
USER 1000
ENV PATH="/app/.venv/bin:$PATH" PYTHONUNBUFFERED=1
CMD ["uvicorn", "--factory", "apps.api.main:create_app", "--host", "0.0.0.0", "--port", "8000"]
