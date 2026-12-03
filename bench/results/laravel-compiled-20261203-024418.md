# Laravel Rust and Laravel Go behind each front, 20261203-024418

- machine: x86_64, AMD Ryzen 9 9900X 12-Core Processor, Linux 6.12.118+deb13-amd64, 24 threads
- commit: af5db181
- rust application: laravel_cli=Laravel CLI 0.4.0; framework=laravel-rust 0.1.4; toolchain=rustc 1.100.0 (0ef1bc386 2026-11-09); build=cargo build --release (the starter's profile); node=v26.14.0; binary=target/release/rust 70309416 bytes
- go application: laravel_cli=Laravel CLI 0.4.0; framework=go.laravel.com v0.1.0; toolchain=go version go1.27.4 linux/amd64; build=go build -o app .; node=v26.14.0; binary=app 52612711 bytes
- fronts: agensio 0.1.0-alpha.152; agensio2 (agensio with: proxy = { buffering = false, max_idle = 256 }; response_compression = true); nginx/1.26.3; one worker each (agensio workers = 1, nginx worker_processes 1, Caddy GOMAXPROCS=1, Apache one event-MPM process of 256 threads)
- CPUs: application 0,1, front 2,3, load 4-11; wrk debian/4.1.0-4+b1 and h2load nghttp2/1.70.0, 4 threads
- 3 round(s) of 6 s a row; in a round every front runs every row, the application started fresh for each front; a cell is the median of its rounds, and the CPU columns add the lowest and highest round
- command: `bench/laravel-compiled/run.sh -s agensio agensio2 nginx -m 0 -u h3:/api/version:64:10 -u h3:/:64:10 -u h2:/api/version:64:10`
- agensio's sites: proxy = { buffering = false }; response_compression = true
- every front: forwards to the application on 127.0.0.1:8000 over kept connections, serves public/build/ from disk, compresses (agensio: zstd, brotli, gzip, a file's copies made once; nginx: gzip at its own level 1, per request; Caddy: zstd, gzip, per request; Apache: brotli, gzip, at the modules' own levels, per request), ends TLS with one self-signed certificate. `direct` is the application alone: plain HTTP/1.1, its own static file serving, no compression.
- a row is kind path c=connections [m=streams]; a z after the kind sends `Accept-Encoding: gzip, deflate, br, zstd`; front and app us/req are the CPU time each used during the row over the row's requests; app conns is how many connections the application accepted during the row (for direct, the load generator's own); p50 and p99 are the load tool's (wrk for h1 and tls rows, h2load for h2 and h3)

## rust

The page is `/`, the starter's welcome page; the script is /build/assets/app-CGjcm8qN.js, 344827 bytes on disk.

| front | row | req/s | p50 | p99 | front us/req | app us/req | bytes/answer | app conns | errors |
|---|---|---|---|---|---|---|---|---|---|
| agensio | h3 /api/version c=64 m=10 | 104315 | 5.05ms | 28.43ms | 9.4 (8.9 to 9.6) | 11.8 (11.1 to 12.1) | 181 | 54442 | - |
| agensio2 | h3 /api/version c=64 m=10 | 122391 | 4.39ms | 12.03ms | 8.2 (8.0 to 8.4) | 10.4 (10.2 to 10.4) | 181 | 303 | - |
| nginx | h3 /api/version c=64 m=10 | 58439 | 2.95ms | 170.25ms | 16.8 (13.4 to 17.9) | 13.4 (13.1 to 13.6) | 260 | 82391 | - |
| agensio | h3 / c=64 m=10 | 50056 | 12.85ms | 16.80ms | 17.6 (17.3 to 17.6) | 40.0 (39.4 to 40.9) | 2189 | 397 | - |
| agensio2 | h3 / c=64 m=10 | 50236 | 12.83ms | 16.72ms | 17.6 (17.3 to 17.8) | 40.0 (39.5 to 40.0) | 2189 | 263 | - |
| nginx | h3 / c=64 m=10 | 48326 | 10.09ms | 34.94ms | 17.6 (16.9 to 17.6) | 41.5 (39.5 to 42.0) | 2272 | 1838 | - |
| agensio | h2 /api/version c=64 m=10 | 136375 | 4.06ms | 8.95ms | 6.7 (6.6 to 7.4) | 10.6 (10.5 to 10.8) | 453 | 38 | - |
| agensio2 | h2 /api/version c=64 m=10 | 124730 | 5.17ms | 9.34ms | 7.3 (7.2 to 8.0) | 10.6 (10.5 to 11.0) | 453 | 45 | - |
| nginx | h2 /api/version c=64 m=10 | 103497 | 5.61ms | 26.19ms | 9.7 (9.6 to 9.8) | 11.3 (11.3 to 11.4) | 277 | 31088 | - |

Memory, MB resident (a front's processes together). Peak is the highest during the last round's rows; the others are at rest after them and with 0 idle kept connections that each made one request:

| front | front peak | app peak | front at rest | front, 0 idle | app at rest | app, 0 idle |
|---|---|---|---|---|---|---|
| agensio | 46.0 | 49.1 | - | - | - | - |
| agensio2 | 46.7 | 47.6 | - | - | - | - |
| nginx | 52.5 | 62.7 | - | - | - | - |

## go

The page is `/`, the starter's welcome page; the script is /build/assets/app-CXFMMH4r.js, 357283 bytes on disk.

| front | row | req/s | p50 | p99 | front us/req | app us/req | bytes/answer | app conns | errors |
|---|---|---|---|---|---|---|---|---|---|
| agensio | h3 /api/version c=64 m=10 | 106296 | 5.32ms | 27.99ms | 9.3 (9.2 to 9.4) | 18.2 (18.0 to 18.4) | 142 | 2332 | - |
| agensio2 | h3 /api/version c=64 m=10 | 108092 | 5.13ms | 30.53ms | 9.1 (9.1 to 9.1) | 17.9 (17.7 to 17.9) | 142 | 405 | - |
| nginx | h3 /api/version c=64 m=10 | 72008 | 5.28ms | 63.71ms | 13.4 (11.8 to 14.5) | 22.3 (22.1 to 23.3) | 200 | 80272 | - |
| agensio | h3 / c=64 m=10 | 30733 | 16.53ms | 85.43ms | 20.0 (19.8 to 21.1) | 64.4 (64.3 to 65.1) | 2245 | 431 | - |
| agensio2 | h3 / c=64 m=10 | 30271 | 16.80ms | 85.72ms | 20.0 (19.5 to 20.4) | 65.3 (63.6 to 65.5) | 2245 | 401 | - |
| nginx | h3 / c=64 m=10 | 29604 | 7.60ms | 260.45ms | 19.6 (19.2 to 19.7) | 67.5 (66.7 to 71.3) | 2328 | 985 | - |
| agensio | h2 /api/version c=64 m=10 | 112586 | 5.35ms | 14.52ms | 6.8 (6.8 to 7.0) | 16.5 (16.3 to 16.7) | 366 | 59 | - |
| agensio2 | h2 /api/version c=64 m=10 | 114327 | 5.37ms | 14.29ms | 6.9 (6.8 to 7.1) | 16.5 (16.2 to 16.5) | 366 | 51 | - |
| nginx | h2 /api/version c=64 m=10 | 86204 | 5.22ms | 46.64ms | 11.3 (11.1 to 11.4) | 21.2 (20.9 to 21.9) | 217 | 41238 | - |

Memory, MB resident (a front's processes together). Peak is the highest during the last round's rows; the others are at rest after them and with 0 idle kept connections that each made one request:

| front | front peak | app peak | front at rest | front, 0 idle | app at rest | app, 0 idle |
|---|---|---|---|---|---|---|
| agensio | 44.8 | 62.6 | - | - | - | - |
| agensio2 | 45.2 | 60.7 | - | - | - | - |
| nginx | 53.2 | 110.1 | - | - | - | - |

