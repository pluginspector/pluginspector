# PluginSpector container image. Build from the repository root:
#   docker build -f packaging/docker/Dockerfile -t pluginspector:dev .
# Run on a read-only root with no network (the scanner never executes what it scans):
#   docker run --rm --read-only --network none --tmpfs /tmp -v "$PWD:/scan:ro" \
#     ghcr.io/pluginspector/pluginspector:<version> scan /scan
# Base images are pinned by multi-arch index digest; bump them together.

FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14 AS build
COPY --from=ghcr.io/astral-sh/uv:0.12.4@sha256:d0a6eca6c669dc7e9c51218707b8438a3d30402733d739dcc00adb3e213e8f5c /uv /usr/local/bin/uv
WORKDIR /src
COPY shared/ shared/
COPY python/ python/
RUN uv build --wheel --out-dir /dist python \
 && uv export --project python --frozen --no-dev --extra mcp --no-emit-project \
      --format requirements-txt --output-file /dist/requirements.txt

FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14
ARG VERSION=dev
LABEL org.opencontainers.image.title="PluginSpector" \
      org.opencontainers.image.description="Static security scanner for AI agent plugins" \
      org.opencontainers.image.source="https://github.com/pluginspector/pluginspector" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}"
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PLUGINSPECTOR_CACHE_DIR=/tmp/pluginspector-cache
COPY --from=build /dist/ /tmp/dist/
# Dependencies exactly as locked in python/uv.lock, with hashes; then the wheel alone.
RUN set -eu; \
    pip install --no-cache-dir --require-hashes --only-binary :all: -r /tmp/dist/requirements.txt; \
    pip install --no-cache-dir --no-deps /tmp/dist/pluginspector-*.whl; \
    rm -rf /tmp/dist
USER 10001:10001
WORKDIR /scan
ENTRYPOINT ["pluginspector"]
CMD ["--help"]
