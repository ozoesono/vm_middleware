# syntax=docker/dockerfile:1.14
ARG PYTHON_BUILD_IMAGE=dhi.io/python:3.14-debian13-dev
ARG PYTHON_RUNTIME_IMAGE=dhi.io/python:3.14-debian13

FROM ${PYTHON_BUILD_IMAGE} AS builder

USER 0
WORKDIR /build

COPY pyproject.toml README.md ./
COPY src ./src

# Install the application and production dependencies using the builder's pip.
# The copied virtual environment contains no pip or build toolchain.
RUN python -m venv --without-pip /opt/venv \
    && python -m pip --python /opt/venv/bin/python install --no-cache-dir .

FROM ${PYTHON_RUNTIME_IMAGE} AS runtime

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    CONFIG_DIR=/srv/config \
    PATH="/opt/venv/bin:$PATH"

WORKDIR /srv

COPY --from=builder /opt/venv /opt/venv
COPY --chown=0:65532 --chmod=u=rwX,g=rX,o= config ./config
COPY --chown=0:65532 --chmod=u=rwX,g=rX,o= db ./db
COPY --chown=0:65532 --chmod=u=rwX,g=rX,o= scripts ./scripts
USER 65532:65532

# Exercise the packaged configuration with the same permissions as the worker.
RUN ["python", "/srv/scripts/exclusions.py", "validate"]

# Permit Compose to select worker, Beat or Alembic without a shell wrapper.
ENTRYPOINT []
CMD ["python", "-m", "celery", "--quiet", "-A", "src.celery_app:celery_app", "worker", "--loglevel=info"]
