# Deadend CLI + RPC server need glibc >= 2.38; Ubuntu 22.04 (2.35) cannot run the prebuilt binary.
# Ubuntu 24.04 satisfies glibc 2.39.
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive

# Playwright Chromium system libraries + Docker CLI (deadend uses docker for shell_sandbox/pgvector)
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    ca-certificates \
    bash \
    # Playwright / Chromium headless deps
    libglib2.0-0 \
    libnss3 \
    libatk1.0-0 \
    libatk-bridge2.0-0 \
    libcups2 \
    libdrm2 \
    libxkbcommon0 \
    libxcomposite1 \
    libxdamage1 \
    libxfixes3 \
    libxrandr2 \
    libgbm1 \
    libasound2t64 \
    # Additional Chromium deps
    libx11-6 \
    libx11-xcb1 \
    libxcb1 \
    libxext6 \
    # Docker CLI (client-only — communicates with host daemon via mounted socket)
    docker.io \
    && rm -rf /var/lib/apt/lists/*

# Official installer: ~/.local/bin/deadend and ~/.cache/deadend/server
RUN curl -fsSL https://raw.githubusercontent.com/xoxruns/deadend-cli/main/install.sh | bash

ENV PATH="/root/.local/bin:${PATH}"
WORKDIR /work
