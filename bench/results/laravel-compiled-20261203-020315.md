# Laravel Rust and Laravel Go behind each front, 20261203-020315

- machine: x86_64, AMD Ryzen 9 9900X 12-Core Processor, Linux 6.12.118+deb13-amd64, 24 threads
- commit: af5db181
- rust application: laravel_cli=Laravel CLI 0.4.0; framework=laravel-rust 0.1.4; toolchain=rustc 1.100.0 (0ef1bc386 2026-11-09); build=cargo build --release (the starter's profile); node=v26.14.0; binary=target/release/rust 70309416 bytes
- go application: laravel_cli=Laravel CLI 0.4.0; framework=go.laravel.com v0.1.0; toolchain=go version go1.27.4 linux/amd64; build=go build -o app .; node=v26.14.0; binary=app 52612711 bytes
- fronts: the application alone; agensio 0.1.0-alpha.152; nginx/1.26.3; caddy v2.11.7; Apache/2.4.71 (Debian); one worker each (agensio workers = 1, nginx worker_processes 1, Caddy GOMAXPROCS=1, Apache one event-MPM process of 256 threads)
- CPUs: application 0,1, front 2,3, load 4-11; wrk debian/4.1.0-4+b1 and h2load nghttp2/1.70.0, 4 threads
- 3 round(s) of 6 s a row; in a round every front runs every row, the application started fresh for each front; a cell is the median of its rounds, and the CPU columns add the lowest and highest round
- command: `bench/laravel-compiled/run.sh `
- agensio's sites: proxy = { buffering = false }; response_compression = true
- every front: forwards to the application on 127.0.0.1:8000 over kept connections, serves public/build/ from disk, compresses (agensio: zstd, brotli, gzip, a file's copies made once; nginx: gzip at its own level 1, per request; Caddy: zstd, gzip, per request; Apache: brotli, gzip, at the modules' own levels, per request), ends TLS with one self-signed certificate. `direct` is the application alone: plain HTTP/1.1, its own static file serving, no compression.
- a row is kind path c=connections [m=streams]; a z after the kind sends `Accept-Encoding: gzip, deflate, br, zstd`; front and app us/req are the CPU time each used during the row over the row's requests; app conns is how many connections the application accepted during the row (for direct, the load generator's own); p50 and p99 are the load tool's (wrk for h1 and tls rows, h2load for h2 and h3)

## rust

The page is `/`, the starter's welcome page; the script is /build/assets/app-CGjcm8qN.js, 344827 bytes on disk.

| front | row | req/s | p50 | p99 | front us/req | app us/req | bytes/answer | app conns | errors |
|---|---|---|---|---|---|---|---|---|---|
| direct | h1 /up c=64 | 399442 | 152.00us | 343.00us | - | 4.7 (4.6 to 5.6) | 377 | 65 | - |
| agensio | h1 /up c=64 | 134172 | 503.00us | 613.00us | 7.4 (6.5 to 8.2) | 5.3 (5.2 to 5.3) | 467 | 1 | - |
| nginx | h1 /up c=64 | 141402 | 483.00us | 550.00us | 7.0 (6.4 to 7.4) | 5.3 (5.3 to 5.3) | 454 | 1 | - |
| caddy | h1 /up c=64 | 24803 | 2.06ms | 6.11ms | 40.3 (40.1 to 40.7) | 9.9 (9.7 to 10.0) | 393 | 27175 | - |
| apache | h1 /up c=64 | 113742 | 532.00us | 1.53ms | 17.0 (16.8 to 17.3) | 6.0 (6.0 to 6.0) | 446 | 1 | - |
| direct | h1 /api/version c=64 | 177572 | 358.00us | 575.00us | - | 11.0 (10.1 to 11.2) | 338 | 65 | - |
| agensio | h1 /api/version c=64 | 120506 | 528.00us | 1.35ms | 8.0 (7.1 to 8.0) | 10.4 (10.3 to 10.5) | 422 | 1 | - |
| nginx | h1 /api/version c=64 | 131115 | 472.00us | 1.07ms | 7.1 (6.6 to 8.2) | 10.2 (10.2 to 10.5) | 415 | 1 | - |
| caddy | h1 /api/version c=64 | 23955 | 2.08ms | 6.34ms | 41.7 (40.5 to 42.5) | 14.9 (14.8 to 15.8) | 354 | 24524 | - |
| apache | h1 /api/version c=64 | 102584 | 628.00us | 2.11ms | 17.8 (17.7 to 18.3) | 10.9 (10.8 to 11.0) | 399 | 1 | - |
| direct | h1z / c=64 | 50434 | 1.29ms | 2.02ms | - | 39.6 (39.0 to 39.9) | 2533 | 65 | - |
| agensio | h1z / c=64 | 49861 | 1.32ms | 1.98ms | 15.3 (14.9 to 15.3) | 40.0 (39.5 to 40.5) | 2097 | 1 | - |
| nginx | h1z / c=64 | 47959 | 1.31ms | 2.40ms | 20.4 (19.3 to 21.2) | 40.0 (39.0 to 40.9) | 2096 | 1 | - |
| caddy | h1z / c=64 | 18747 | 2.78ms | 7.47ms | 53.4 (52.1 to 54.3) | 47.7 (46.8 to 48.5) | 2053 | 19431 | - |
| apache | h1z / c=64 | 43584 | 1.42ms | 3.30ms | 42.5 (40.4 to 42.6) | 43.1 (42.5 to 43.4) | 1945 | 1 | - |
| direct | h1 /build/assets/app-CGjcm8qN.js c=64 | 17019 | 3.56ms | 8.35ms | - | 107.9 (107.3 to 117.3) | 345147 | 65 | - |
| agensio | h1 /build/assets/app-CGjcm8qN.js c=64 | 44847 | 1.81ms | 4.69ms | 21.3 (17.0 to 28.0) | 0.0 (0.0 to 0.0) | 345237 | 1 | - |
| nginx | h1 /build/assets/app-CGjcm8qN.js c=64 | 44830 | 1.39ms | 4.36ms | 21.4 (17.5 to 22.7) | 0.0 (0.0 to 0.0) | 345142 | 1 | - |
| caddy | h1 /build/assets/app-CGjcm8qN.js c=64 | 7181 | 9.28ms | 56.47ms | 139.4 (116.9 to 146.4) | 0.0 (0.0 to 0.0) | 345103 | 1 | - |
| apache | h1 /build/assets/app-CGjcm8qN.js c=64 | 28744 | 2.24ms | 6.99ms | 60.7 (60.0 to 61.9) | 0.0 (0.0 to 0.0) | 345217 | 1 | - |
| direct | h1z /build/assets/app-CGjcm8qN.js c=64 | 17858 | 3.41ms | 8.22ms | - | 101.2 (100.4 to 105.3) | 345198 | 65 | - |
| agensio | h1z /build/assets/app-CGjcm8qN.js c=64 | 85756 | 641.00us | 1.82ms | 11.7 (9.9 to 14.3) | 0.0 (0.0 to 0.0) | 92355 | 1 | - |
| nginx | h1z /build/assets/app-CGjcm8qN.js c=64 | 474 | 133.84ms | 135.99ms | 2113.5 (2093.4 to 2125.6) | 0.0 (0.0 to 0.0) | 126413 | 1 | - |
| caddy | h1z /build/assets/app-CGjcm8qN.js c=64 | 599 | 108.70ms | 132.54ms | 1671.7 (1661.6 to 1702.3) | 0.0 (0.0 to 0.0) | 112649 | 1 | - |
| apache | h1z /build/assets/app-CGjcm8qN.js c=64 | 351 | 89.60ms | 1.03s | 5679.4 (5618.9 to 5685.3) | 0.0 (0.0 to 0.0) | 101694 | 1 | - |
| agensio | tls /api/version c=64 | 118818 | 571.00us | 1.07ms | 8.0 (7.7 to 8.1) | 10.3 (10.1 to 10.6) | 453 | 1 | - |
| nginx | tls /api/version c=64 | 115066 | 565.00us | 1.41ms | 8.6 (7.8 to 9.7) | 10.5 (10.3 to 10.5) | 415 | 1 | - |
| caddy | tls /api/version c=64 | 23351 | 2.13ms | 6.79ms | 42.8 (40.8 to 43.7) | 15.2 (15.0 to 15.6) | 387 | 23455 | - |
| apache | tls /api/version c=64 | 95583 | 645.00us | 1.91ms | 20.0 (19.5 to 20.1) | 11.2 (11.1 to 11.3) | 399 | 65 | - |
| agensio | tlsz / c=64 | 49463 | 1.32ms | 2.16ms | 15.0 (14.8 to 16.1) | 40.3 (39.6 to 40.6) | 2128 | 1 | - |
| nginx | tlsz / c=64 | 47700 | 1.30ms | 2.49ms | 19.5 (18.6 to 20.1) | 39.9 (39.1 to 41.2) | 2096 | 1 | - |
| caddy | tlsz / c=64 | 18473 | 2.78ms | 8.08ms | 54.1 (53.0 to 57.8) | 48.0 (47.6 to 49.0) | 2086 | 18497 | - |
| apache | tlsz / c=64 | 8365 | 5.43ms | 51.54ms | 231.6 (227.7 to 247.4) | 53.0 (52.7 to 54.9) | 1945 | 1 | - |
| agensio | h2 /api/version c=64 m=10 | 136638 | 4.12ms | 8.01ms | 6.9 (6.9 to 7.5) | 10.8 (10.7 to 10.8) | 453 | 0 | - |
| nginx | h2 /api/version c=64 m=10 | 100839 | 4.84ms | 19.10ms | 9.9 (9.7 to 10.1) | 11.3 (11.3 to 11.5) | 277 | 27657 | - |
| caddy | h2 /api/version c=64 m=10 | 10700 | 59.29ms | 113.66ms | 92.4 (91.0 to 94.9) | 28.7 (28.2 to 29.2) | 85 | 39352 | - |
| apache | h2 /api/version c=64 m=10 | 30242 | 16.77ms | 66.42ms | 61.1 (60.6 to 62.0) | 12.4 (12.3 to 12.6) | 79 | 69 | - |
| agensio | h2z / c=64 m=10 | 50106 | 12.74ms | 16.38ms | 15.1 (14.1 to 15.2) | 40.1 (39.5 to 41.2) | 2128 | 0 | - |
| nginx | h2z / c=64 m=10 | 47644 | 12.42ms | 30.98ms | 20.8 (20.8 to 21.2) | 41.9 (41.5 to 43.0) | 1738 | 2595 | - |
| caddy | h2z / c=64 m=10 | 8726 | 71.54ms | 122.66ms | 115.8 (113.0 to 118.3) | 64.3 (63.6 to 66.6) | 1609 | 35497 | - |
| apache | h2z / c=64 m=10 | 5037 | 105.11ms | 308.66ms | 337.8 (336.5 to 339.7) | 53.9 (52.2 to 58.7) | 1454 | 0 | - |
| agensio | h3 /api/version c=64 m=10 | 104114 | 5.14ms | 15.61ms | 9.5 (9.3 to 9.9) | 11.6 (11.5 to 11.8) | 181 | 50182 | - |
| nginx | h3 /api/version c=64 m=10 | 43487 | 6.34ms | 212.72ms | 22.9 (17.5 to 30.7) | 16.9 (14.1 to 17.2) | 260 | 92054 | - |
| caddy | h3 /api/version c=64 m=10 | 9896 | 60.62ms | 126.72ms | 102.7 (101.2 to 103.4) | 33.6 (33.5 to 33.7) | 162 | 49382 | - |
| apache | h3 /api/version c=64 m=10 | - | - | - | - | - | - | - | no HTTP/3 answer |

Memory, MB resident (a front's processes together). Peak is the highest during the last round's rows; the others are at rest after them and with 2000 idle kept connections that each made one request:

| front | front peak | app peak | front at rest | front, 2000 idle | app at rest | app, 2000 idle |
|---|---|---|---|---|---|---|
| direct | - | 201.1 | - | - | 180.0 | 223.9 |
| agensio | 46.9 | 48.6 | 22.0 | 47.5 | 47.4 | 45.3 |
| nginx | 53.6 | 63.6 | 52.6 | 52.6 | 48.4 | 43.8 |
| caddy | 849.2 | 56.0 | 219.9 | 231.4 | 52.6 | 45.7 |
| apache | 735.0 | 43.1 | 131.1 | 199.7 | 43.1 | 43.1 |

## go

The page is `/`, the starter's welcome page; the script is /build/assets/app-CXFMMH4r.js, 357283 bytes on disk.

| front | row | req/s | p50 | p99 | front us/req | app us/req | bytes/answer | app conns | errors |
|---|---|---|---|---|---|---|---|---|---|
| direct | h1 /up c=64 | 186917 | 311.00us | 2.47ms | - | 9.7 (9.7 to 9.9) | 377 | 65 | - |
| agensio | h1 /up c=64 | 141649 | 403.00us | 1.86ms | 6.6 (6.3 to 6.7) | 9.9 (9.8 to 9.9) | 467 | 1 | - |
| nginx | h1 /up c=64 | 146829 | 388.00us | 2.03ms | 6.2 (6.0 to 7.0) | 9.7 (9.4 to 9.9) | 454 | 1 | - |
| caddy | h1 /up c=64 | 25429 | 1.98ms | 6.02ms | 39.3 (39.3 to 39.4) | 17.4 (17.2 to 17.5) | 393 | 27160 | - |
| apache | h1 /up c=64 | 107084 | 539.00us | 3.21ms | 16.9 (16.8 to 16.9) | 11.5 (11.3 to 11.6) | 446 | 1 | - |
| direct | h1 /api/version c=64 | 114509 | 432.00us | 8.87ms | - | 16.3 (15.8 to 16.3) | 251 | 65 | - |
| agensio | h1 /api/version c=64 | 112815 | 494.00us | 4.29ms | 7.1 (6.9 to 7.3) | 16.6 (16.5 to 16.7) | 335 | 1 | - |
| nginx | h1 /api/version c=64 | 112676 | 477.00us | 5.43ms | 6.8 (6.4 to 6.9) | 16.4 (16.1 to 16.5) | 328 | 1 | - |
| caddy | h1 /api/version c=64 | 25432 | 1.96ms | 5.97ms | 39.3 (37.1 to 40.6) | 24.7 (24.4 to 25.3) | 267 | 25495 | - |
| apache | h1 /api/version c=64 | 91769 | 589.00us | 4.35ms | 18.0 (17.6 to 18.1) | 18.2 (18.0 to 18.4) | 313 | 1 | - |
| direct | h1z / c=64 | 29003 | 1.78ms | 28.57ms | - | 65.4 (64.3 to 65.7) | 2577 | 65 | - |
| agensio | h1z / c=64 | 30574 | 1.69ms | 25.74ms | 15.8 (15.5 to 16.2) | 63.0 (62.5 to 63.4) | 2116 | 1 | - |
| nginx | h1z / c=64 | 30723 | 1.70ms | 24.39ms | 19.5 (19.2 to 21.5) | 62.8 (62.7 to 62.9) | 2105 | 1 | - |
| caddy | h1z / c=64 | 19001 | 2.91ms | 9.93ms | 52.0 (50.4 to 54.1) | 76.9 (76.9 to 79.1) | 2064 | 13736 | - |
| apache | h1z / c=64 | 28326 | 1.91ms | 19.61ms | 47.6 (45.7 to 48.2) | 67.8 (66.9 to 69.9) | 1955 | 1 | - |
| direct | h1 /build/assets/app-CXFMMH4r.js c=64 | 27292 | 2.22ms | 10.56ms | - | 65.8 (65.0 to 79.5) | 357611 | 65 | - |
| agensio | h1 /build/assets/app-CXFMMH4r.js c=64 | 45215 | 1.38ms | 4.34ms | 21.7 (19.9 to 22.6) | 0.0 (0.0 to 0.0) | 357671 | 1 | - |
| nginx | h1 /build/assets/app-CXFMMH4r.js c=64 | 48965 | 1.83ms | 4.49ms | 18.9 (17.9 to 26.2) | 0.0 (0.0 to 0.0) | 357589 | 1 | - |
| caddy | h1 /build/assets/app-CXFMMH4r.js c=64 | 7173 | 9.18ms | 50.63ms | 139.6 (120.2 to 140.7) | 0.0 (0.0 to 0.0) | 357666 | 1 | - |
| apache | h1 /build/assets/app-CXFMMH4r.js c=64 | 29290 | 2.21ms | 6.99ms | 60.5 (59.6 to 60.7) | 0.0 (0.0 to 0.0) | 357652 | 1 | - |
| direct | h1z /build/assets/app-CXFMMH4r.js c=64 | 25125 | 2.36ms | 11.58ms | - | 71.3 (66.0 to 87.1) | 357562 | 65 | - |
| agensio | h1z /build/assets/app-CXFMMH4r.js c=64 | 57380 | 1.19ms | 2.08ms | 17.5 (15.6 to 18.8) | 0.0 (0.0 to 0.0) | 95406 | 1 | - |
| nginx | h1z /build/assets/app-CXFMMH4r.js c=64 | 462 | 137.11ms | 144.24ms | 2162.8 (2153.3 to 2170.8) | 0.0 (0.0 to 0.0) | 130625 | 1 | - |
| caddy | h1z /build/assets/app-CXFMMH4r.js c=64 | 582 | 111.72ms | 130.04ms | 1718.9 (1701.8 to 1729.6) | 0.0 (0.0 to 0.0) | 116134 | 1 | - |
| apache | h1z /build/assets/app-CXFMMH4r.js c=64 | 344 | 86.13ms | 1.08s | 5791.0 (5770.5 to 5799.6) | 0.0 (0.0 to 0.0) | 104918 | 1 | connect 0, read 0, write 0, timeout 1 |
| agensio | tls /api/version c=64 | 104930 | 526.00us | 5.03ms | 7.8 (7.5 to 8.2) | 16.9 (16.6 to 17.1) | 366 | 1 | - |
| nginx | tls /api/version c=64 | 111000 | 492.00us | 3.96ms | 7.8 (7.8 to 7.9) | 16.3 (16.2 to 16.4) | 328 | 6 | - |
| caddy | tls /api/version c=64 | 23493 | 2.11ms | 6.64ms | 42.4 (40.8 to 43.7) | 25.9 (25.3 to 25.9) | 300 | 24213 | - |
| apache | tls /api/version c=64 | 83121 | 655.00us | 4.37ms | 20.2 (20.0 to 20.4) | 17.9 (17.8 to 18.0) | 313 | 65 | - |
| agensio | tlsz / c=64 | 30059 | 1.72ms | 24.39ms | 16.5 (15.8 to 17.7) | 63.5 (63.5 to 64.5) | 2163 | 1 | - |
| nginx | tlsz / c=64 | 29984 | 1.72ms | 23.65ms | 20.5 (19.4 to 20.9) | 63.5 (63.3 to 64.2) | 2121 | 1 | - |
| caddy | tlsz / c=64 | 17922 | 3.00ms | 8.86ms | 55.0 (54.0 to 56.1) | 74.7 (74.4 to 77.0) | 2113 | 15382 | - |
| apache | tlsz / c=64 | 8528 | 5.72ms | 50.92ms | 228.6 (222.8 to 236.7) | 84.9 (83.8 to 89.2) | 1971 | 1 | - |
| agensio | h2 /api/version c=64 m=10 | 112864 | 5.49ms | 14.83ms | 6.9 (6.8 to 7.0) | 16.7 (16.5 to 16.9) | 366 | 0 | - |
| nginx | h2 /api/version c=64 m=10 | 89369 | 4.96ms | 40.52ms | 10.9 (10.6 to 11.3) | 21.1 (20.7 to 21.4) | 217 | 39892 | - |
| caddy | h2 /api/version c=64 m=10 | 11014 | 58.29ms | 104.98ms | 90.5 (90.2 to 91.1) | 39.9 (39.6 to 40.3) | 83 | 41283 | - |
| apache | h2 /api/version c=64 m=10 | 30807 | 16.55ms | 62.85ms | 60.0 (59.9 to 60.8) | 21.6 (21.2 to 22.3) | 77 | 39 | - |
| agensio | h2z / c=64 m=10 | 30645 | 18.42ms | 64.01ms | 15.4 (15.0 to 15.8) | 63.1 (62.6 to 64.2) | 2163 | 0 | - |
| nginx | h2z / c=64 m=10 | 30234 | 8.54ms | 274.13ms | 23.4 (22.2 to 23.5) | 66.0 (65.1 to 67.0) | 1759 | 689 | - |
| caddy | h2z / c=64 m=10 | 8982 | 70.65ms | 119.84ms | 112.8 (112.5 to 112.8) | 92.3 (91.7 to 93.8) | 1632 | 36195 | - |
| apache | h2z / c=64 m=10 | 5211 | 102.70ms | 291.23ms | 327.2 (318.2 to 328.3) | 86.2 (85.6 to 90.5) | 1476 | 0 | - |
| agensio | h3 /api/version c=64 m=10 | 106341 | 5.40ms | 28.79ms | 9.3 (9.0 to 9.4) | 18.2 (17.6 to 18.5) | 142 | 1125 | - |
| nginx | h3 /api/version c=64 m=10 | 71432 | 5.45ms | 57.72ms | 13.6 (12.1 to 13.8) | 22.6 (22.2 to 23.0) | 200 | 83919 | - |
| caddy | h3 /api/version c=64 m=10 | 10428 | 56.88ms | 120.56ms | 97.2 (96.7 to 97.2) | 45.1 (43.6 to 45.1) | 124 | 51726 | - |
| apache | h3 /api/version c=64 m=10 | - | - | - | - | - | - | - | no HTTP/3 answer |

Memory, MB resident (a front's processes together). Peak is the highest during the last round's rows; the others are at rest after them and with 2000 idle kept connections that each made one request:

| front | front peak | app peak | front at rest | front, 2000 idle | app at rest | app, 2000 idle |
|---|---|---|---|---|---|---|
| direct | - | 42.2 | - | - | 37.0 | 72.0 |
| agensio | 45.0 | 48.4 | 22.0 | 47.6 | 45.1 | 34.1 |
| nginx | 53.8 | 86.3 | 49.4 | 49.4 | 55.9 | 51.9 |
| caddy | 856.9 | 75.9 | 226.2 | 238.1 | 69.1 | 60.8 |
| apache | 748.9 | 40.2 | 131.4 | 200.1 | 37.8 | 37.3 |

