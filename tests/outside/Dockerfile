# The outside checks' tools, each at a fixed version, one image a tool (tests/outside/run.sh builds them:
# docker build --target TOOL -t agensio-outside:TOOL tests/outside). Nothing of them is in the server.
FROM debian:trixie-slim AS fetch
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates curl && rm -rf /var/lib/apt/lists/*

# Http11Probe (MIT): malformed, ambiguous and oversized HTTP/1.1 requests judged by RFC 9110 and 9112.
FROM fetch AS http11probe-src
RUN git clone -q https://github.com/http-arena/Http11Probe /src && git -C /src checkout -q 1cd3c3d38899d0fa082e58740dca35f0919b4ed7
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS http11probe-build
COPY --from=http11probe-src /src /src
RUN dotnet publish /src/src/Http11Probe.Cli -c Release -o /probe
FROM mcr.microsoft.com/dotnet/runtime:10.0 AS http11probe
COPY --from=http11probe-build /probe /probe
RUN echo "1cd3c3d (2026-12-23)" > /version

# testssl.sh (GPL-2.0): the protocols, cipher suites and known weaknesses of a TLS listener.
FROM fetch AS testssl
RUN apt-get update && apt-get install -y --no-install-recommends bash bsdextrautils openssl procps dnsutils && rm -rf /var/lib/apt/lists/*
RUN git clone -q --branch v3.2.5 --depth 1 https://github.com/testssl/testssl.sh /testssl \
 && test "$(git -C /testssl rev-parse HEAD)" = 4f17be931a9d60f3f987975aea8221f1a8eaf7aa && echo "3.2.5" > /version

# h3spec (BSD-3): the error cases of QUIC and HTTP/3 (RFC 9000, 9001, 9114, 9204).
FROM fetch AS h3spec
RUN curl -sSfL -o /usr/local/bin/h3spec https://github.com/kazu-yamamoto/h3spec/releases/download/v0.1.15/h3spec-linux-x86_64 \
 && echo "c3c5f497153f4ba81f82023791ba7f9a4bc46d4141211e614196f141c5996830  /usr/local/bin/h3spec" | sha256sum -c \
 && chmod 755 /usr/local/bin/h3spec && echo "0.1.15" > /version

# slowhttptest (Apache-2.0): clients that send or read a byte at a time.
FROM fetch AS slowhttptest
RUN apt-get update && apt-get install -y --no-install-recommends g++ make autoconf automake libssl-dev && rm -rf /var/lib/apt/lists/*
RUN git clone -q --branch v1.10.0 --depth 1 https://github.com/shekyan/slowhttptest /src \
 && test "$(git -C /src rev-parse HEAD)" = 868f0b31353293b2360e6b3e7728d65fa58d9528 \
 && cd /src && autoreconf -fi >/dev/null 2>&1 && ./configure >/dev/null && make -s -j4 install && echo "1.10.0" > /version

# HTTP Garden (GPL-3.0): the same odd bytes to several servers, and what each one took them for. Its own tools
# parse and compare; garden.py drives them. They ask Docker for the servers' addresses, which run.sh gives instead
# (external-services.yml), so nothing here is handed the Docker socket: the module of that name is an empty one.
FROM fetch AS http-garden
RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-yaml python3-tqdm && rm -rf /var/lib/apt/lists/*
RUN git clone -q https://github.com/narfindustries/http-garden /garden && git -C /garden checkout -q b417e806c1b15e8ea0b9312f81a91fbdcbc7a83e \
 && mkdir -p /stub/docker/models && echo 'from . import errors, models' > /stub/docker/__init__.py \
 && printf 'def from_env():\n    raise errors.NotFound("run.sh gives the addresses")\n' >> /stub/docker/__init__.py \
 && printf 'class NotFound(Exception):\n    pass\n' > /stub/docker/errors.py && echo 'from . import containers' > /stub/docker/models/__init__.py \
 && printf 'class Container:\n    pass\n' > /stub/docker/models/containers.py && echo "b417e80 (2026-05-27)" > /version
ENV PYTHONPATH=/stub:/garden/tools
