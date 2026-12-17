# The devbox with the servers bench/rewrite/run.sh compares (docs/design-rewrite.md 9, decision 16):
#   docker build -t agensio-devbox:rewrite -f bench/rewrite/Dockerfile bench/rewrite
# agensio-devbox:apache (bench/laravel-compiled/Dockerfile.apache) holds nginx, Apache httpd, Caddy
# and wrk; this adds lighttpd (mod_rewrite is in its core package), and strace and valgrind for the
# system calls and the allocations a request makes (bench/rewrite/calls.sh).
FROM agensio-devbox:apache
USER root
RUN apt-get update && apt-get install -y --no-install-recommends lighttpd strace valgrind && rm -rf /var/lib/apt/lists/*
USER dev
