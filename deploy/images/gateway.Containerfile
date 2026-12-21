# Office gateway-side image: agentgateway, the gate (ExtMcp gRPC) and keyproxy, each run as its own non-root user
# by its own quadlet unit (deploy/quadlet/office-gateway.pod and friends). Build from the repo root:
#   podman build -f deploy/images/gateway.Containerfile -t localhost/office-gateway:latest .
#
# No credentials are baked in: policies, the JWKS, the agentgateway config, the gate DB, keyproxy configs and keys
# are all mounted (or passed as podman secrets) at run time.
# Built with podman 6.1.3 on 21 Dec 2026 (287 MB); hadolint-clean. linux/amd64 only as written. Pin the base image by
# digest when deploying.
FROM docker.io/library/debian:13-slim

# agentgateway: the release binary the live smoke ran against (tests/test_live_agentgateway.py), checksum-verified.
ARG AGENTGATEWAY_VERSION=1.8.1
ARG AGENTGATEWAY_SHA256=69ed119d794b772eaeab84e7384043a8557c3b336c7a1988284ad682549bb191
# The gate's only third-party dependencies (the versions the tests run with).
ARG GRPCIO_VERSION=1.86.1
ARG PROTOBUF_VERSION=7.37.1

SHELL ["/bin/bash", "-o", "pipefail", "-c"]

# hadolint ignore=DL3008
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3 python3-venv ca-certificates curl \
 && rm -rf /var/lib/apt/lists/*

RUN curl -fsSL -o /usr/local/bin/agentgateway \
      "https://github.com/agentgateway/agentgateway/releases/download/v${AGENTGATEWAY_VERSION}/agentgateway-linux-amd64" \
 && echo "${AGENTGATEWAY_SHA256}  /usr/local/bin/agentgateway" | sha256sum -c - \
 && chmod 0755 /usr/local/bin/agentgateway

RUN python3 -m venv /opt/office/venv \
 && /opt/office/venv/bin/pip install --no-cache-dir \
      "grpcio==${GRPCIO_VERSION}" "grpcio-tools==${GRPCIO_VERSION}" "protobuf==${PROTOBUF_VERSION}"

COPY gate /opt/office/gate
COPY keyproxy /opt/office/keyproxy
COPY constitution /opt/office/constitution
COPY deploy/__init__.py deploy/check_config.py /opt/office/deploy/
WORKDIR /opt/office
# gRPC stubs are generated at build time from the vendored proto (never committed).
RUN rm -rf gate/_gen \
 && /opt/office/venv/bin/python -m gate.build_stubs \
 && find /opt/office -name __pycache__ -prune -exec rm -rf {} + \
 && useradd --uid 1101 --user-group --no-create-home --shell /usr/sbin/nologin agw \
 && useradd --uid 1102 --user-group --no-create-home --shell /usr/sbin/nologin gate \
 && useradd --uid 1103 --user-group --no-create-home --shell /usr/sbin/nologin keyproxy \
 && mkdir -p /var/lib/office \
 && chown gate:gate /var/lib/office \
 && chmod 0700 /var/lib/office

ENV PATH=/opt/office/venv/bin:/usr/local/bin:/usr/bin:/bin \
    PYTHONPATH=/opt/office \
    PYTHONDONTWRITEBYTECODE=1

# Each unit sets its own User= and Exec=; this default is the least privileged one.
USER 1103:1103
CMD ["python", "-m", "keyproxy.server", "--config", "/etc/office/keyproxy.toml"]
