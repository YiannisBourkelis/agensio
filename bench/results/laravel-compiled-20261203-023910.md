# Laravel Rust and Laravel Go behind each front, 20261203-023910

- machine: x86_64, AMD Ryzen 9 9900X 12-Core Processor, Linux 6.12.118+deb13-amd64, 24 threads
- commit: af5db181
- rust application: laravel_cli=Laravel CLI 0.4.0; framework=laravel-rust 0.1.4; toolchain=rustc 1.100.0 (0ef1bc386 2026-11-09); build=cargo build --release (the starter's profile); node=v26.14.0; binary=target/release/rust 70309416 bytes
- fronts: agensio 0.1.0-alpha.152; agensio2 (agensio with: # answers buffered, agensio's default; response_compression = true); nginx/1.26.3; one worker each (agensio workers = 1, nginx worker_processes 1, Caddy GOMAXPROCS=1, Apache one event-MPM process of 256 threads)
- CPUs: application 0,1, front 2,3, load 4-11; wrk debian/4.1.0-4+b1 and h2load nghttp2/1.70.0, 4 threads
- 3 round(s) of 6 s a row; in a round every front runs every row, the application started fresh for each front; a cell is the median of its rounds, and the CPU columns add the lowest and highest round
- command: `bench/laravel-compiled/run.sh -a rust -s agensio agensio2 nginx -m 0 -u h1:/up:64 -u h1:/api/version:64 -u tls:/api/version:64 -u h2:/api/version:64:10`
- agensio's sites: proxy = { buffering = false }; response_compression = true
- every front: forwards to the application on 127.0.0.1:8000 over kept connections, serves public/build/ from disk, compresses (agensio: zstd, brotli, gzip, a file's copies made once; nginx: gzip at its own level 1, per request; Caddy: zstd, gzip, per request; Apache: brotli, gzip, at the modules' own levels, per request), ends TLS with one self-signed certificate. `direct` is the application alone: plain HTTP/1.1, its own static file serving, no compression.
- a row is kind path c=connections [m=streams]; a z after the kind sends `Accept-Encoding: gzip, deflate, br, zstd`; front and app us/req are the CPU time each used during the row over the row's requests; app conns is how many connections the application accepted during the row (for direct, the load generator's own); p50 and p99 are the load tool's (wrk for h1 and tls rows, h2load for h2 and h3)

## rust

The page is `/`, the starter's welcome page; the script is /build/assets/app-CGjcm8qN.js, 344827 bytes on disk.

| front | row | req/s | p50 | p99 | front us/req | app us/req | bytes/answer | app conns | errors |
|---|---|---|---|---|---|---|---|---|---|
| agensio | h1 /up c=64 | 161391 | 385.00us | 559.00us | 6.2 (6.1 to 7.3) | 5.2 (5.1 to 5.2) | 467 | 1 | - |
| agensio2 | h1 /up c=64 | 152112 | 386.00us | 631.00us | 6.6 (6.5 to 6.7) | 5.2 (5.1 to 5.2) | 467 | 1 | - |
| nginx | h1 /up c=64 | 147422 | 456.00us | 531.00us | 6.8 (6.4 to 7.4) | 5.2 (5.2 to 5.4) | 454 | 1 | - |
| agensio | h1 /api/version c=64 | 114230 | 580.00us | 1.40ms | 8.3 (7.3 to 8.6) | 10.0 (10.0 to 10.1) | 422 | 1 | - |
| agensio2 | h1 /api/version c=64 | 135510 | 444.00us | 753.00us | 7.1 (6.5 to 7.6) | 10.4 (10.3 to 10.5) | 422 | 1 | - |
| nginx | h1 /api/version c=64 | 147532 | 372.00us | 727.00us | 6.4 (6.2 to 7.7) | 10.3 (10.1 to 10.5) | 415 | 1 | - |
| agensio | tls /api/version c=64 | 114451 | 585.00us | 1.39ms | 8.6 (7.7 to 8.8) | 10.2 (10.0 to 10.4) | 453 | 1 | - |
| agensio2 | tls /api/version c=64 | 115561 | 581.00us | 1.27ms | 8.4 (8.1 to 8.4) | 10.2 (10.2 to 10.3) | 453 | 1 | - |
| nginx | tls /api/version c=64 | 116314 | 578.00us | 1.10ms | 8.5 (7.8 to 9.3) | 10.4 (10.1 to 10.6) | 415 | 1 | - |
| agensio | h2 /api/version c=64 m=10 | 117818 | 5.48ms | 9.80ms | 7.7 (7.3 to 7.8) | 10.3 (10.1 to 10.3) | 453 | 0 | - |
| agensio2 | h2 /api/version c=64 m=10 | 121519 | 5.21ms | 9.50ms | 7.9 (6.8 to 8.3) | 10.3 (9.7 to 10.6) | 453 | 0 | - |
| nginx | h2 /api/version c=64 m=10 | 101975 | 5.74ms | 12.09ms | 9.8 (9.6 to 10.5) | 11.4 (11.2 to 11.6) | 277 | 32062 | - |

Memory, MB resident (a front's processes together). Peak is the highest during the last round's rows; the others are at rest after them and with 0 idle kept connections that each made one request:

| front | front peak | app peak | front at rest | front, 0 idle | app at rest | app, 0 idle |
|---|---|---|---|---|---|---|
| agensio | 35.9 | 42.1 | - | - | - | - |
| agensio2 | 34.2 | 42.3 | - | - | - | - |
| nginx | 30.4 | 55.3 | - | - | - | - |

