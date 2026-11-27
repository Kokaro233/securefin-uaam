# syntax=docker/dockerfile:1
FROM python:3.13-alpine@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e

ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PIP_NO_CACHE_DIR=1
WORKDIR /srv/api

COPY pyproject.toml alembic.ini requirements.lock ./
RUN apk add --no-cache --upgrade "libcrypto3>=3.5.9-r1" "libssl3>=3.5.9-r1" "zlib>=1.4-r0" \
    && python -m pip install --only-binary :all: --require-hashes -r requirements.lock
COPY app ./app
COPY alembic ./alembic
RUN python -m pip install --no-deps --no-build-isolation . \
    && python -m pip uninstall -y pip setuptools wheel

USER 10001:10001
EXPOSE 8080
CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080", "--no-proxy-headers", "--no-access-log"]
