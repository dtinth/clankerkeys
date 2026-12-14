# syntax=docker/dockerfile:1
FROM python:3.13-slim AS build
RUN pip install --no-cache-dir --root-user-action=ignore uv==0.11.32
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PROJECT_ENVIRONMENT=/app/.venv UV_PYTHON_DOWNLOADS=never
WORKDIR /app
COPY server/pyproject.toml server/uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project
COPY server/ ./
RUN rm -rf .venv/lib/python*/site-packages/*.dist-info/RECORD \
 && CLANKERKEYS_MASTER_KEY=$(python -c 'import base64,os; print(base64.b64encode(os.urandom(32)).decode())') \
    CLANKERKEYS_PUBLIC_URL=http://build.invalid \
    /app/.venv/bin/python manage.py collectstatic --noinput -v0

FROM python:3.13-slim
ARG VERSION=dev
LABEL org.opencontainers.image.source="https://github.com/dtinth/clankerkeys" \
      org.opencontainers.image.description="clankerkeys keyring server" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${VERSION}"
ENV PATH=/app/.venv/bin:$PATH PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 \
    CLANKERKEYS_DB_PATH=/data/clankerkeys.sqlite3 CLANKERKEYS_VERSION=${VERSION}
RUN useradd --system --uid 10001 --home-dir /app --shell /usr/sbin/nologin clankerkeys \
 && mkdir /data && chown clankerkeys:clankerkeys /data
WORKDIR /app
COPY --from=build /app /app
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
USER clankerkeys
VOLUME /data
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=4)"
ENTRYPOINT ["docker-entrypoint.sh"]
CMD ["serve"]
