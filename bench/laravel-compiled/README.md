# Laravel Rust and Laravel Go: the test bed

One Laravel Rust application and one Laravel Go application, measured alone and behind agensio,
nginx, Apache httpd and Caddy. The research behind it, what the two frameworks are, and what the
first sessions measured (its section 12) are in `reports/Laravel Rust and Laravel Go.md`.

## The applications

Each is what `laravel new NAME --rust` and `laravel new NAME --go` create (Laravel's own command
line tool, pinned in the `Dockerfile` by version and checksum), built the way its deployment guide
says: `npm run build`, then `cargo build --release` or `go build -o app .`. Nothing of them is in
this repository: `setup.sh` creates them under `apps/` and keeps the toolchains' downloads under
`cache/`, both ignored by git.

`setup.sh` changes four things after `laravel new`, each named at the top of the script with its
reason: SQLite in place of PostgreSQL, sessions in the cookie in place of the database, the proxy
at `127.0.0.1` trusted, and the production environment (`APP_ENV`, `APP_DEBUG`, `LOG_LEVEL`,
`APP_URL`). No row of the measurement touches the database. It also adds four routes of the bed's own
to the stateless `api` group, which only `tests/laravel-compiled.sh` asks (below): `/api/bed/ip` (the
client's address, whether the request was secure, and the origin as the application believes them),
`/api/bed/slow` (three seconds), `/api/bed/events` (three server-sent events a second apart) and
`POST /api/bed/upload` (a form with one file, `file`, read through the framework's own upload type,
answered with its size).

`laravel new` takes the newest starter and framework, and both are betas that publish often
(Laravel Go went from 0.1.0 to 0.1.1 within the first day of measuring). The versions an
application was built with are in its `.bed-versions`, and every result names them in its header.

The starter gives four things to ask for, the same in both frameworks:

| Path | What it is |
|---|---|
| `/up` | the health route: the least a request can cost |
| `/api/version` | a JSON answer from the stateless `api` group |
| `/` | the welcome page: the `web` group, so a session and a CSRF token, each an encrypted cookie |
| `/build/assets/app-*.js` | the built frontend's largest script, about 350 KB |

## Run it

```sh
bench/laravel-compiled/setup.sh            # once: the image, the two applications (about ten minutes)
docker build -t agensio-devbox:apache -f bench/laravel-compiled/Dockerfile.apache bench/laravel-compiled
docker run --rm --init --ulimit nofile=65536:65536 -u "$(id -u):$(id -g)" -e HOME=/home/dev \
  -v "$PWD:$PWD" -w "$PWD" agensio-devbox:apache bench/laravel-compiled/run.sh
```

`run.sh` needs wrk, h2load (one built with QUIC for the HTTP/3 rows), nginx and caddy, which the
devbox image has, and `build/agensio`; `agensio-devbox:apache` is the devbox with Debian's
`apache2`, and in the plain devbox the run leaves Apache out. Its options are at the top of the
file. The default is three rounds of six seconds a row, about 45 minutes with five fronts, and it
must have the machine to itself.

## What a run measures

- **Five fronts.** `direct` is the application alone on its own port. The other four each forward
  to it over kept connections, serve `public/build/` from disk, compress, end TLS and speak HTTP/2
  and, but for Apache, HTTP/3. The configurations are written by `run.sh` and say the same thing
  in each server's words; the agensio one is the site of the report's section 7. Each server
  compresses with what it has: agensio zstd, brotli and gzip with a file's copies made once;
  nginx gzip; Apache brotli and gzip; Caddy zstd and gzip; the last three per request, at their
  own default levels. Caddy keeps its default of 32 idle connections to an origin (`CADDY_PROXY`
  gives it other settings).
- **One worker each**, the convention of this repository's harnesses: agensio `workers = 1`, nginx
  `worker_processes 1`, Caddy `GOMAXPROCS=1`, Apache one event-MPM process of 256 threads. The
  application runs on two CPUs, the front on two others, the load generator on eight more.
- **CPU apart.** For every row, the CPU time the front's processes used and the CPU time the
  application's process used, each over the row's requests. A front that serves a file itself
  shows as application CPU of zero.
- **Connections to the application.** How many the application accepted during the row (the
  kernel's count of accepted TCP connections in the container, less the load generator's own):
  a front that keeps its connections opens none, one that does not opens thousands, and the
  application pays for each.
- **Two settings of one server.** The front `agensio2` is agensio with `AGENSIO_SITE2` in place
  of its site's settings, so a change is measured against the setting before it in one session.
- **Rounds.** In a round every front runs every row, one front after the other, so drift over the
  half hour falls on all of them. A cell is the median of its rounds, and the CPU columns carry
  the lowest and highest round, because single rows here differ by ten per cent and more between
  runs of the same binary.
- **Memory.** Peak resident memory of the front and of the application over the last round, and
  both again with 2,000 idle kept connections held open.

## Counting one request: profile.sh

`run.sh` compares the servers; `profile.sh` says where one request's cost goes, for one row of the bed,
which is what a change to agensio is judged by (`docs/design-proxy-cost.md`):

```sh
docker run --rm --privileged --init --ulimit nofile=65536:65536 --user root \
  -e AGENSIO_BASE=$PWD/path/to/an/earlier/agensio \
  -v "$PWD:$PWD" -w "$PWD" agensio-devbox-perf bench/laravel-compiled/profile.sh
```

Per request on the front's worker: CPU time, cycles, instructions, context switches and L1
instruction-cache misses (perf stat, three runs, the median), system calls by name (tracepoints), heap
allocations (uprobes on libc's `malloc` and `free`, removed at the end), and the memory one idle kept
connection holds (2,000 of them). The fronts are agensio (`build/agensio`), nginx, and with
`AGENSIO_BASE` an earlier agensio binary called `base`; the row is `h1 /api/version` at 64 connections
unless `-u` names another. It needs perf with tracepoints, hence the privileged container; the
application and the servers run as the owner of the tree. Instructions and system calls are steady
from one session to the next; CPU time is not (the same binary read 6.70 and 7.67 us an hour apart), so a
change's CPU is the A/B's to settle (`bench/ab.sh`).

## Behind agensio as a managed site: tests/laravel-compiled.sh

The bed's two applications are also what the presets `laravel-rust` and `laravel-go`
(`docs/design-site-operations.md` 28, `docs/configuration.md` 4g) are held to. The suite makes of each
the release its deployment guide puts on a server, installs it through the control plane alone, starts
its units, and checks over HTTP/1.1, HTTP/2 and HTTP/3 what the guides promise behind a proxy that ends
TLS: the health route and the pages, the built frontend from disk, the client's address and `https`,
an event stream passed as written, a 10 MB upload reaching the application, a restart that lets a
request finish, the queue worker and the scheduler, a new binary waiting for a person's approval, and
the application's port closed to the host's other accounts. It needs root and systemd as PID 1:

```sh
docker run -d --name agensio-lc --privileged --tmpfs /run --tmpfs /run/lock -v "$PWD:$PWD" -w "$PWD" agensio-devbox:systemd
docker exec -w "$PWD" agensio-lc tests/laravel-compiled.sh build/agensio
docker stop agensio-lc; docker container rm agensio-lc
```

`LC_ONLY=rust` or `LC_ONLY=go` runs one kind; `LC_KEEP=1` leaves the sites, the units and the server
running for a look by hand (the directory is printed).

## What it does not measure

- **The database.** Every row is free of it on purpose: the fronts differ by microseconds, and a
  query costs hundreds. Laravel's own benchmark
  (`github.com/laravel/laravel-framework-benchmarking-2026`) measures the frameworks with one.
- **Restarts, uploads, event streams, WebSockets.** Rows to add; `tests/laravel-compiled.sh` checks the
  first three work, not what they cost.
- **More than one worker.** One front worker against a two-CPU application: several rows are
  bound by the front, which is what makes its CPU per request readable.
