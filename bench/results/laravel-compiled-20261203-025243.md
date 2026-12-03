# Laravel Rust and Laravel Go behind each front, 20261203-025243

- machine: x86_64, AMD Ryzen 9 9900X 12-Core Processor, Linux 6.12.118+deb13-amd64, 24 threads
- commit: af5db181
- rust application: laravel_cli=Laravel CLI 0.4.0; framework=laravel-rust 0.1.4; toolchain=rustc 1.100.0 (0ef1bc386 2026-11-09); build=cargo build --release (the starter's profile); node=v26.14.0; binary=target/release/rust 70309416 bytes
- fronts: agensio 0.1.0-alpha.152; caddy v2.11.7; one worker each (agensio workers = 1, nginx worker_processes 1, Caddy GOMAXPROCS=1, Apache one event-MPM process of 256 threads)
- CPUs: application 0,1, front 2,3, load 4-11; wrk debian/4.1.0-4+b1 and h2load nghttp2/1.70.0, 4 threads
- 3 round(s) of 6 s a row; in a round every front runs every row, the application started fresh for each front; a cell is the median of its rounds, and the CPU columns add the lowest and highest round
- command: `bench/laravel-compiled/run.sh -a rust -s agensio caddy -m 0 -u h1:/api/version:64 -u h1z:/:64 -u h2:/api/version:64:10`
- agensio's sites: proxy = { buffering = false }; response_compression = true
- Caddy's reverse_proxy block also has: transport http {
        keepalive_idle_conns_per_host 256
      }
- every front: forwards to the application on 127.0.0.1:8000 over kept connections, serves public/build/ from disk, compresses (agensio: zstd, brotli, gzip, a file's copies made once; nginx: gzip at its own level 1, per request; Caddy: zstd, gzip, per request; Apache: brotli, gzip, at the modules' own levels, per request), ends TLS with one self-signed certificate. `direct` is the application alone: plain HTTP/1.1, its own static file serving, no compression.
- a row is kind path c=connections [m=streams]; a z after the kind sends `Accept-Encoding: gzip, deflate, br, zstd`; front and app us/req are the CPU time each used during the row over the row's requests; app conns is how many connections the application accepted during the row (for direct, the load generator's own); p50 and p99 are the load tool's (wrk for h1 and tls rows, h2load for h2 and h3)

## rust

The page is `/`, the starter's welcome page; the script is /build/assets/app-CGjcm8qN.js, 344827 bytes on disk.

| front | row | req/s | p50 | p99 | front us/req | app us/req | bytes/answer | app conns | errors |
|---|---|---|---|---|---|---|---|---|---|
| agensio | h1 /api/version c=64 | 126029 | 510.00us | 1.11ms | 7.6 (7.4 to 7.7) | 10.3 (9.9 to 10.4) | 422 | 1 | - |
| caddy | h1 /api/version c=64 | 27839 | 1.91ms | 5.06ms | 35.9 (35.6 to 36.4) | 10.7 (10.7 to 11.0) | 354 | 2 | - |
| agensio | h1z / c=64 | 50147 | 1.31ms | 1.95ms | 14.5 (14.5 to 15.4) | 39.9 (39.1 to 40.1) | 2097 | 1 | - |
| caddy | h1z / c=64 | 21040 | 2.59ms | 6.40ms | 47.6 (47.5 to 47.9) | 43.2 (42.6 to 43.5) | 2053 | 1 | - |
| agensio | h2 /api/version c=64 m=10 | 119710 | 5.28ms | 9.54ms | 7.6 (7.3 to 7.9) | 10.4 (10.2 to 10.6) | 453 | 0 | - |
| caddy | h2 /api/version c=64 m=10 | 13773 | 44.51ms | 86.32ms | 72.5 (72.1 to 73.3) | 15.4 (15.0 to 16.3) | 85 | 4584 | - |

Memory, MB resident (a front's processes together). Peak is the highest during the last round's rows; the others are at rest after them and with 0 idle kept connections that each made one request:

| front | front peak | app peak | front at rest | front, 0 idle | app at rest | app, 0 idle |
|---|---|---|---|---|---|---|
| agensio | 33.6 | 41.9 | - | - | - | - |
| caddy | 119.9 | 57.4 | - | - | - | - |

