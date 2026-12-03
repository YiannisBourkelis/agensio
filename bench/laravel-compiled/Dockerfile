# The toolchains Laravel Rust and Laravel Go ask for, in one image, for bench/laravel-compiled/setup.sh:
# Rust 1.99 or later, Go 1.27 or later, Node.js (the frontend build), Git, and Laravel's own command
# line tool, which creates the applications. Debian trixie, as the devbox the binaries then run in.
# Used to build the two applications; nothing of it runs during a measurement.
FROM golang:1.27-trixie AS go
FROM node:26-trixie-slim AS node
FROM rust:1-trixie
COPY --from=go /usr/local/go /usr/local/go
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
 && ln -s ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx \
 && apt-get update && apt-get install -y --no-install-recommends sqlite3 xz-utils && rm -rf /var/lib/apt/lists/*
# Laravel's CLI, the release its installer (https://laravel.com/install.sh, read on 2026-12-03) names for
# this machine, with the checksum that installer lists for it. Pinned: a new CLI is a change to make here.
ARG LARAVEL_CLI=0.4.0
ARG LARAVEL_CLI_SHA256=1f5b658c8b9b73755fe495a35da54fb8e2e5b69d3ad50d3eed693f5aae3e92af
RUN curl -fsSL -o /tmp/cli.tar.xz \
      https://github.com/laravel/cli-releases/releases/download/v${LARAVEL_CLI}/laravel-cli-x86_64-unknown-linux-gnu.tar.xz \
 && echo "${LARAVEL_CLI_SHA256}  /tmp/cli.tar.xz" | sha256sum -c - \
 && mkdir /tmp/cli && tar -xJf /tmp/cli.tar.xz -C /tmp/cli \
 && install -m 0755 "$(find /tmp/cli -type f -name laravel | head -1)" /usr/local/bin/laravel \
 && rm -rf /tmp/cli /tmp/cli.tar.xz
ENV PATH=/usr/local/go/bin:/usr/local/cargo/bin:$PATH
