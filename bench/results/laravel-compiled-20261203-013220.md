# Laravel Rust and Laravel Go behind each front, 20261203-013220

- machine: x86_64, AMD Ryzen 9 9900X 12-Core Processor, Linux 6.12.118+deb13-amd64, 24 threads
- commit: af5db181
- rust application: laravel_cli=Laravel CLI 0.4.0; framework=laravel-rust 0.1.4; toolchain=rustc 1.100.0 (0ef1bc386 2026-11-09); build=cargo build --release (the starter's profile); node=v26.14.0; binary=target/release/rust 70309416 bytes
- go application: laravel_cli=Laravel CLI 0.4.0; framework=go.laravel.com v0.1.0; toolchain=go version go1.27.4 linux/amd64; build=go build -o app .; node=v26.14.0; binary=app 52612711 bytes
- fronts: the application alone; agensio 0.1.0-alpha.152; nginx/1.26.3; caddy v2.11.7; one worker each (agensio workers = 1, nginx worker_processes 1, Caddy GOMAXPROCS=1)
- CPUs: application 0,1, front 2,3, load 4-11; wrk debian/4.1.0-4+b1 and h2load nghttp2/1.70.0, 4 threads
- 3 round(s) of 6 s a row; in a round every front runs every row, the application started fresh for each front; a cell is the median of its rounds, and the CPU columns add the lowest and highest round
- command: `bench/laravel-compiled/run.sh `
- agensio's sites: proxy = { buffering = false }; response_compression = true
- every front: forwards to the application on 127.0.0.1:8000 over kept connections, serves public/build/ from disk, compresses (agensio: zstd, brotli, gzip, a file's copies made once; nginx: gzip at its own level 1, per request; Caddy: zstd, gzip, per request), ends TLS with one self-signed certificate. `direct` is the application alone: plain HTTP/1.1, its own static file serving, no compression.
- a row is kind path c=connections [m=streams]; a z after the kind sends `Accept-Encoding: gzip, deflate, br, zstd`; front and app us/req are the CPU time each used during the row over the row's requests; p50 and p99 are the load tool's (wrk for h1 and tls rows, h2load for h2 and h3)

## rust

The page is `/`, the starter's welcome page; the script is /build/assets/app-CGjcm8qN.js, 344827 bytes on disk.

| front | row | req/s | p50 | p99 | front us/req | app us/req | bytes/answer | errors |
|---|---|---|---|---|---|---|---|---|
| direct | h1 /up c=64 | 357856 | 171.00us | 376.00us | - | 5.4 (4.6 to 5.7) | 377 | - |
| agensio | h1 /up c=64 | 125121 | 513.00us | 736.00us | 8.0 (6.5 to 8.1) | 5.2 (5.1 to 5.2) | 467 | - |
| nginx | h1 /up c=64 | 132697 | 490.00us | 584.00us | 7.5 (5.9 to 7.7) | 5.3 (5.0 to 5.3) | 454 | - |
| caddy | h1 /up c=64 | 25796 | 1.99ms | 5.76ms | 38.8 (36.0 to 39.1) | 9.4 (9.4 to 9.4) | 393 | - |
| direct | h1 /api/version c=64 | 182747 | 346.00us | 560.00us | - | 10.9 (10.1 to 11.4) | 338 | - |
| agensio | h1 /api/version c=64 | 136978 | 429.00us | 837.00us | 7.0 (6.5 to 7.1) | 10.4 (10.4 to 10.6) | 422 | - |
| nginx | h1 /api/version c=64 | 148786 | 377.00us | 743.00us | 6.3 (5.9 to 8.1) | 10.2 (10.2 to 10.3) | 415 | - |
| caddy | h1 /api/version c=64 | 24596 | 2.02ms | 6.08ms | 40.7 (38.2 to 40.9) | 14.7 (14.6 to 14.9) | 354 | - |
| direct | h1z / c=64 | 49972 | 1.32ms | 1.94ms | - | 39.8 (39.8 to 40.0) | 2533 | - |
| agensio | h1z / c=64 | 50366 | 1.30ms | 2.01ms | 14.6 (13.8 to 15.1) | 39.6 (39.6 to 40.1) | 2097 | - |
| nginx | h1z / c=64 | 50112 | 1.28ms | 2.23ms | 18.8 (17.7 to 19.3) | 39.5 (38.8 to 39.8) | 2096 | - |
| caddy | h1z / c=64 | 19768 | 2.65ms | 7.23ms | 50.6 (50.6 to 51.4) | 46.2 (45.6 to 46.6) | 2053 | - |
| direct | h1z /build/assets/app-CGjcm8qN.js c=64 | 17533 | 3.42ms | 8.35ms | - | 104.5 (101.7 to 115.8) | 345172 | - |
| agensio | h1z /build/assets/app-CGjcm8qN.js c=64 | 92517 | 628.00us | 1.77ms | 10.8 (9.6 to 13.7) | 0.0 (0.0 to 0.0) | 92352 | - |
| nginx | h1z /build/assets/app-CGjcm8qN.js c=64 | 473 | 133.62ms | 138.79ms | 2119.1 (2098.7 to 2120.3) | 0.0 (0.0 to 0.0) | 126405 | - |
| caddy | h1z /build/assets/app-CGjcm8qN.js c=64 | 614 | 105.51ms | 126.38ms | 1627.6 (1624.5 to 1656.6) | 0.0 (0.0 to 0.0) | 112662 | - |
| agensio | tls /api/version c=64 | 110549 | 590.00us | 1.35ms | 8.7 (7.6 to 8.7) | 10.1 (9.9 to 10.2) | 453 | - |
| nginx | tls /api/version c=64 | 112258 | 584.00us | 1.04ms | 8.7 (8.1 to 9.0) | 10.2 (10.1 to 10.2) | 415 | - |
| caddy | tls /api/version c=64 | 24556 | 1.98ms | 6.34ms | 40.7 (39.9 to 41.6) | 14.8 (14.7 to 14.9) | 387 | - |
| agensio | tlsz / c=64 | 50078 | 1.30ms | 1.98ms | 15.9 (15.3 to 16.1) | 39.8 (39.3 to 40.0) | 2128 | - |
| nginx | tlsz / c=64 | 50198 | 1.28ms | 2.19ms | 19.0 (19.0 to 19.1) | 39.2 (38.6 to 39.6) | 2096 | - |
| caddy | tlsz / c=64 | 19197 | 2.69ms | 7.46ms | 52.1 (50.4 to 53.1) | 47.4 (46.8 to 47.5) | 2086 | - |
| agensio | h2 /api/version c=64 m=10 | 123998 | 5.23ms | 8.38ms | 7.3 (7.0 to 8.3) | 10.5 (10.3 to 10.7) | 453 | - |
| nginx | h2 /api/version c=64 m=10 | 106311 | 5.31ms | 18.66ms | 9.4 (9.3 to 9.9) | 11.1 (11.0 to 11.2) | 277 | - |
| caddy | h2 /api/version c=64 m=10 | 10824 | 58.90ms | 111.00ms | 91.8 (90.0 to 92.1) | 28.5 (27.9 to 28.8) | 85 | - |
| agensio | h2z / c=64 m=10 | 49408 | 12.91ms | 16.99ms | 14.6 (14.3 to 15.5) | 40.5 (39.6 to 40.6) | 2128 | - |
| nginx | h2z / c=64 m=10 | 48220 | 10.62ms | 36.43ms | 20.1 (20.0 to 20.3) | 41.5 (40.5 to 41.9) | 1738 | - |
| caddy | h2z / c=64 m=10 | 9233 | 68.15ms | 119.81ms | 109.6 (105.9 to 110.3) | 63.4 (60.3 to 65.7) | 1609 | - |
| agensio | h3 /api/version c=64 m=10 | 105171 | 5.05ms | 15.11ms | 9.4 (9.1 to 9.6) | 11.4 (11.3 to 11.8) | 181 | - |
| nginx | h3 /api/version c=64 m=10 | 46899 | 4.70ms | 202.14ms | 20.4 (19.1 to 21.1) | 14.1 (13.8 to 14.4) | 260 | - |
| caddy | h3 /api/version c=64 m=10 | 10419 | 56.51ms | 120.12ms | 96.8 (96.3 to 98.1) | 32.3 (31.8 to 32.4) | 162 | - |

Memory, MB resident (a front's processes together). Peak is the highest during the last round's rows; the others are at rest after them and with 2000 idle kept connections that each made one request:

| front | front peak | app peak | front at rest | front, 2000 idle | app at rest | app, 2000 idle |
|---|---|---|---|---|---|---|
| direct | - | 141.4 | - | - | 138.6 | 184.3 |
| agensio | 46.4 | 48.6 | 22.1 | 47.5 | 47.6 | 47.6 |
| nginx | 53.8 | 64.5 | 51.1 | 51.1 | 50.3 | 45.2 |
| caddy | 869.3 | 62.0 | 226.0 | 267.7 | 51.1 | 48.9 |

## go

The page is `/`, the starter's welcome page; the script is /build/assets/app-CXFMMH4r.js, 357283 bytes on disk.

| front | row | req/s | p50 | p99 | front us/req | app us/req | bytes/answer | errors |
|---|---|---|---|---|---|---|---|---|
| direct | h1 /up c=64 | 170102 | 342.00us | 2.85ms | - | 10.6 (10.4 to 11.1) | 377 | - |
| agensio | h1 /up c=64 | 133460 | 438.00us | 2.35ms | 6.9 (6.5 to 7.3) | 10.2 (9.9 to 10.2) | 467 | - |
| nginx | h1 /up c=64 | 137821 | 443.00us | 1.99ms | 6.6 (6.0 to 6.8) | 9.7 (9.6 to 9.8) | 454 | - |
| caddy | h1 /up c=64 | 24963 | 2.01ms | 6.44ms | 39.9 (38.1 to 42.0) | 18.3 (18.0 to 18.6) | 393 | - |
| direct | h1 /api/version c=64 | 114266 | 438.00us | 8.58ms | - | 16.4 (16.2 to 17.4) | 251 | - |
| agensio | h1 /api/version c=64 | 106338 | 506.00us | 4.80ms | 7.5 (6.9 to 8.1) | 16.7 (16.7 to 16.8) | 335 | - |
| nginx | h1 /api/version c=64 | 113909 | 478.00us | 4.15ms | 7.1 (6.9 to 7.1) | 16.2 (16.0 to 16.3) | 328 | - |
| caddy | h1 /api/version c=64 | 25037 | 1.97ms | 6.23ms | 39.9 (38.9 to 40.8) | 26.1 (24.5 to 26.3) | 267 | - |
| direct | h1z / c=64 | 29641 | 1.72ms | 29.79ms | - | 63.9 (63.7 to 65.2) | 2577 | - |
| agensio | h1z / c=64 | 29464 | 1.72ms | 25.98ms | 15.4 (14.9 to 16.0) | 64.1 (62.4 to 64.9) | 2116 | - |
| nginx | h1z / c=64 | 29786 | 1.74ms | 21.79ms | 21.8 (19.8 to 21.8) | 64.3 (63.0 to 64.7) | 2105 | - |
| caddy | h1z / c=64 | 18197 | 2.98ms | 9.33ms | 54.3 (52.3 to 57.7) | 77.2 (77.2 to 80.0) | 2064 | - |
| direct | h1z /build/assets/app-CXFMMH4r.js c=64 | 25106 | 2.40ms | 11.00ms | - | 72.7 (67.8 to 73.0) | 357573 | - |
| agensio | h1z /build/assets/app-CXFMMH4r.js c=64 | 84765 | 649.00us | 1.83ms | 11.8 (10.7 to 13.6) | 0.0 (0.0 to 0.0) | 95410 | - |
| nginx | h1z /build/assets/app-CXFMMH4r.js c=64 | 460 | 137.65ms | 145.66ms | 2176.3 (2153.3 to 2188.1) | 0.0 (0.0 to 0.0) | 130615 | - |
| caddy | h1z /build/assets/app-CXFMMH4r.js c=64 | 586 | 111.28ms | 132.92ms | 1710.0 (1695.2 to 1721.9) | 0.0 (0.0 to 0.0) | 116111 | - |
| agensio | tls /api/version c=64 | 107559 | 545.00us | 3.44ms | 8.2 (7.4 to 9.0) | 16.5 (16.4 to 17.2) | 366 | - |
| nginx | tls /api/version c=64 | 104201 | 551.00us | 4.23ms | 8.6 (8.0 to 8.7) | 16.6 (16.6 to 16.7) | 328 | - |
| caddy | tls /api/version c=64 | 23649 | 2.09ms | 6.65ms | 42.1 (41.4 to 42.7) | 26.7 (26.6 to 27.0) | 300 | - |
| agensio | tlsz / c=64 | 29485 | 1.74ms | 25.19ms | 15.9 (15.6 to 16.9) | 65.3 (64.6 to 65.3) | 2163 | - |
| nginx | tlsz / c=64 | 29940 | 1.77ms | 22.34ms | 21.6 (20.9 to 21.6) | 64.2 (63.4 to 64.5) | 2121 | - |
| caddy | tlsz / c=64 | 17977 | 2.98ms | 8.67ms | 55.4 (54.5 to 55.5) | 75.8 (75.6 to 79.4) | 2113 | - |
| agensio | h2 /api/version c=64 m=10 | 113379 | 5.50ms | 13.85ms | 7.1 (6.9 to 7.5) | 16.8 (16.7 to 17.1) | 366 | - |
| nginx | h2 /api/version c=64 m=10 | 85221 | 6.82ms | 30.44ms | 11.4 (11.2 to 11.5) | 21.5 (20.9 to 21.6) | 217 | - |
| caddy | h2 /api/version c=64 m=10 | 10875 | 58.77ms | 109.52ms | 91.8 (90.8 to 96.1) | 41.6 (40.8 to 41.7) | 83 | - |
| agensio | h2z / c=64 m=10 | 29311 | 19.37ms | 64.38ms | 16.0 (16.0 to 17.2) | 65.0 (63.8 to 65.5) | 2163 | - |
| nginx | h2z / c=64 m=10 | 29341 | 7.42ms | 282.49ms | 22.8 (22.3 to 24.4) | 68.0 (65.1 to 68.1) | 1759 | - |
| caddy | h2z / c=64 m=10 | 8755 | 72.28ms | 121.69ms | 115.7 (110.4 to 121.0) | 93.7 (88.8 to 98.5) | 1632 | - |
| agensio | h3 /api/version c=64 m=10 | 105082 | 5.46ms | 29.76ms | 9.4 (9.1 to 9.6) | 18.3 (17.6 to 18.8) | 142 | - |
| nginx | h3 /api/version c=64 m=10 | 70114 | 5.85ms | 62.75ms | 13.9 (13.2 to 14.9) | 22.9 (22.7 to 24.4) | 200 | - |
| caddy | h3 /api/version c=64 m=10 | 10146 | 58.14ms | 125.95ms | 99.7 (98.4 to 102.5) | 46.4 (45.3 to 46.7) | 124 | - |

Memory, MB resident (a front's processes together). Peak is the highest during the last round's rows; the others are at rest after them and with 2000 idle kept connections that each made one request:

| front | front peak | app peak | front at rest | front, 2000 idle | app at rest | app, 2000 idle |
|---|---|---|---|---|---|---|
| direct | - | 44.5 | - | - | 37.5 | 72.0 |
| agensio | 44.9 | 50.7 | 22.1 | 47.7 | 42.4 | 35.6 |
| nginx | 52.9 | 123.1 | 50.1 | 50.1 | 58.1 | 54.4 |
| caddy | 866.2 | 85.6 | 223.1 | 232.8 | 72.9 | 67.7 |

