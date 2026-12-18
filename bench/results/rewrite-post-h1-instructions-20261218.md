# Instructions a request on the plain 100 KB and 10 MB rows, a no_file rule asked for POST, 2026-12-18

- Machine: AMD Ryzen 9 9900X 12-Core Processor; Debian 13 (trixie) container, kernel 6.12.121+deb13-amd64
- Base: `bench/tmp/ab/9059f442/build/agensio` (commit 9059f442, built by `bench/ab.sh`); new: `build/agensio`,
  9059f442 with the working tree's change (`StaticHandler::rules_alone` in `src/handlers/static_methods.cpp`)
- Why: the A/B `ab-20261218-034731.md` read `http /style.css` 1.065 and `http /big.bin` 1.056; the
  same rows read 0.990 and 1.058 with HEAD against itself (`ab-20261218-024714.md`), and the change
  adds nothing to a GET. This count tells work from the rows' swing.
- Command: `bench/tmp/h1instr-post.sh` (copied as `h1.sh` into the raw directory), as root in
  agensio-devbox-perf with `--cap-add SYS_ADMIN --cap-add PERFMON`; the A/B's configuration
  (`bench/tmp/ab-agensio.toml`), one worker, wrk 4 threads, 64 connections (16 for `/big.bin`),
  1 s of warm-up and 4 s counted, base and new alternated, three rounds
- Counted with `perf stat -e instructions:u,cycles:u,L1-icache-load-misses:u,instructions:k,cycles:k
  -p <server>` around wrk, divided by wrk's requests; raw in
  `bench/results/raw/rewrite-post-h1-instructions-20261218/`

| row, round | user instructions, base / new | user cycles, base / new | L1i misses, base / new | kernel cycles, base / new |
|---|---|---|---|---|
| /style.css r1 | 4,960 / 4,963 | 2,823 / 2,849 | 80.0 / 80.2 | 37,277 / 35,356 |
| /style.css r2 | 4,960 / 4,962 | 2,963 / 2,856 | 90.0 / 80.1 | 39,221 / 34,720 |
| /style.css r3 | 4,959 / 4,964 | 2,801 / 2,854 | 79.6 / 81.6 | 35,077 / 34,666 |
| /big.bin r1 | 6,830 / 6,986 | 7,436 / 6,444 | 168.8 / 142.8 | 1,811,694 / 1,714,779 |
| /big.bin r2 | 6,918 / 6,981 | 6,908 / 6,779 | 155.8 / 159.5 | 1,698,094 / 1,709,433 |
| /big.bin r3 | 6,916 / 6,916 | 6,182 / 6,536 | 149.2 / 139.2 | 1,790,785 / 1,747,019 |

The same work and the same layout: 3 to 5 user instructions more on the 100 KB file (of 4,960), its
user cycles within each other's range and the kernel's lower; on the 10 MB stream the user counts
vary with the response's sendfile calls on both sides, the kernel's 3.4 M instructions the same. The
A/B's two rows were their swing.
