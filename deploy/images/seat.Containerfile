# Office seat image (SPEC section 4). Build from the repo root:
#   podman build -f deploy/images/seat.Containerfile -t localhost/office-seat:latest .
#
# No credentials are baked in: logins live in the seat folder (/seat/home, a volume), model keys stay in keyproxy,
# and the seat JWT is mounted at run time. Two users:
#   - root runs `office-runner` (podman exec seat-X office-runner run "..."), with only the capabilities the
#     quadlet adds, and keeps its state in /run/office-runner, a volume the seat user cannot write;
#   - `seat` (uid 1000) runs the harness and office.bash: the runner drops to it (--harness-user), which also
#     clears every capability (capabilities(7): a 0 -> non-zero uid change empties all sets).
# Built with podman 6.1.3 on 21 Dec 2026 (1.71 GB); hadolint-clean. Pin the base image by digest when deploying.
FROM docker.io/library/debian:13-slim

# Harness versions. codex 0.179.0 and opencode 2.6.6 were checked (launchers/README.md); claude 2.1.353 installs from
# npm as below (`claude --version` in the built image: 2.1.353), and the launcher flags were checked against it.
ARG CODEX_VERSION=0.179.0
ARG CLAUDE_VERSION=2.1.353
ARG OPENCODE_VERSION=2.6.6
ARG OPENCODE_SHA256=66c939505a2f03124afbe472501be419ab12c41458563ae09932c8bc6aa5072e

SHELL ["/bin/bash", "-o", "pipefail", "-c"]

# hadolint ignore=DL3008
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      python3 ca-certificates curl nodejs npm bash coreutils procps \
 && rm -rf /var/lib/apt/lists/*

# codex: the npm wrapper plus its platform package; office-launch execs the native binary behind it (PDEATHSIG).
# --ignore-scripts is enough for 0.179.0: the native binary ships in the optional dependency.
RUN npm install -g --ignore-scripts --no-audit --no-fund "@openai/codex@${CODEX_VERSION}" \
 && npm cache clean --force
# claude: installed with its install script (checked 21 Dec 2026; whether it is needed was not tested).
RUN npm install -g --no-audit --no-fund "@anthropic-ai/claude-code@${CLAUDE_VERSION}" \
 && npm cache clean --force
# opencode: the official release binary (the npm package lags behind), checksum-verified.
RUN curl -fsSL -o /tmp/opencode.tar.gz \
      "https://github.com/anomalyco/opencode/releases/download/v${OPENCODE_VERSION}/opencode-linux-x64.tar.gz" \
 && echo "${OPENCODE_SHA256}  /tmp/opencode.tar.gz" | sha256sum -c - \
 && tar -xzf /tmp/opencode.tar.gz -C /usr/local/bin opencode \
 && chmod 0755 /usr/local/bin/opencode \
 && rm -f /tmp/opencode.tar.gz

# Office: stdlib only inside a seat (office_bash, runner, launchers). Root-owned, read-only at run time.
COPY office_bash /opt/office/office_bash
COPY runner /opt/office/runner
COPY launchers /opt/office/launchers
RUN install -m 0755 /opt/office/office_bash/office /usr/local/bin/office \
 && ln -s /opt/office/launchers/office-launch /usr/local/bin/office-launch \
 && ln -s /opt/office/launchers/office-seat-login /usr/local/bin/office-seat-login \
 && printf '#!/bin/sh\ncd / || exit 70\nexec python3 -s -P -m runner "$@"\n' > /usr/local/bin/office-runner \
 && chmod 0755 /usr/local/bin/office-runner /opt/office/launchers/office-launch /opt/office/launchers/office-seat-login \
 && find /opt/office -name __pycache__ -prune -exec rm -rf {} + \
 && useradd --uid 1000 --user-group --home-dir /seat/home --no-create-home --shell /bin/bash seat \
 && mkdir -p /seat /run/office /run/office-runner \
 && chmod 0700 /run/office-runner

# Debian's /etc/profile resets PATH for `bash -l` (office.bash), so everything the seat calls is in /usr/local/bin.
# PYTHONSAFEPATH / PYTHONNOUSERSITE: python must never import from the working directory or the user site. The
# runner is root, started by `podman exec` in WORKDIR /seat with HOME=/seat/home, both seat-writable: a planted
# /seat/runner/, or a .pth / usercustomize.py in /seat/home/.local/lib/python3.*/site-packages (which `-P` alone
# does not stop; checked with Debian's python3.13), would otherwise run as root. office-runner also passes -s -P.
ENV PYTHONPATH=/opt/office \
    PYTHONSAFEPATH=1 \
    PYTHONNOUSERSITE=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    OFFICE_SEAT_ROOT=/seat \
    HOME=/seat/home \
    OFFICE_HARNESS_USER=seat \
    OFFICE_RUNNER_STATE_DIR=/run/office-runner \
    OFFICE_ENGINES_FILE=/run/office/engines.toml

WORKDIR /seat
# The container's own process only waits; root here, so that `podman exec` (also root) is the runner. It holds no
# secrets and runs nothing else. Jobs: podman exec seat-X office-runner run "<prompt>".
# hadolint ignore=DL3002
USER 0:0
CMD ["office-launch", "idle"]
