# Laravel Rust and Laravel Go: what was released, and where agensio fits

Research of 2026-12-03, two days after Laravel Rust's first beta and one day after Laravel Go's,
with the measurements of the same day (section 12, the test bed in `bench/laravel-compiled/`). No
preset is built or decided: section 8 is a proposal and section 11 lists what the owner has to
decide before any of it starts.

## 1. The short answer

Laravel released two new frameworks that keep Laravel's conventions and drop PHP: Laravel Rust
(beta, 2026-12-01, on Axum and Tokio) and Laravel Go (beta, 2026-12-02, on Go's `net/http`). An
application of either kind compiles to one binary that serves plain HTTP on `127.0.0.1:8000`.

Both deployment guides say the same thing about production: "Most production servers sit behind a
load balancer that handles HTTPS", and the binary should run "under a process manager, such as
systemd". Neither guide names a web server, and neither gives a configuration for one. Across the
134 documentation pages of the two frameworks, nginx, Caddy and Apache are not mentioned once.
Everything past that sentence points to Laravel Cloud, Laravel's own hosting platform.

So a developer who takes the documented alternative, "deploy your compiled binary on your own
servers", is told to put something in front and is not told what or how. That front is what
agensio is:

- **It works today, without new code.** The existing `proxy` preset serves such an application
  now: automatic certificates, HTTP/2 and HTTP/3 to the browser, the built frontend from disk,
  compression, WebSocket tunnels, event streams. Section 7 has the configuration, and section 12
  what it measured in front of a real application of each kind.
- **Measured against nginx, Apache and Caddy** (section 12): agensio serves the compressed
  frontend at a hundred times less CPU than any of them, because it compresses a file once and
  they compress it for every request; it carries HTTP/2 at two thirds of nginx's CPU, opening
  no new connection to the application where the others open thousands, and HTTP/3 at 40 to
  70 % of nginx's; and it rests at 22 MB. On plain HTTP/1.1 and on TLS with small answers it is
  level with nginx, not ahead.
- **A preset would close the rest.** Units for the server and the queue worker, the deployment
  commands as named tasks, the environment file, the scheduler, the health check. Section 8.
- **agensio lacks some things Laravel Cloud gives.** No restart of a single process without a
  short gap, no active health check, no start and stop of services from the control plane, no
  proxy cache, no wildcard certificates. Section 9.

What was verified and how:

- The two deployment guides were read in full from the pages themselves, and the other 132
  documentation pages were downloaded and searched. Quotes from the documentation are exact.
- The six posts were read through a tool that returns an extraction of each page. Their facts
  agree with the documentation wherever both speak, but a quote from a post should be checked
  against the page before it is repeated in public.
- The published source of Laravel Rust 0.1.4 was read for what its HTTP server does, and the
  benchmark's repository for how it was run.
- Laravel Go's source was not read: what is said about it comes from its documentation.
- One application of each kind was created with Laravel's own tool, built as the deployment
  guides say, and measured alone and behind agensio, nginx, Apache and Caddy (section 12).

## 2. What was released

| | Laravel Rust | Laravel Go |
|---|---|---|
| Announced | 2026-12-01, Taylor Otwell | 2026-12-02, Taylor Otwell |
| Status | first beta; "stable after about six to eight weeks of feedback" | first beta; no date for stable |
| Built on | Axum and Tokio | `net/http` and goroutines, "no third-party web framework underneath" |
| Package | crate `laravel-rust`, 0.1.4 on 2026-12-01 (five releases in three days) | not named in the pages read |
| Licence, source | MIT, `github.com/laravel/rust-framework` | not stated in the pages read |
| Needs | Rust 1.99 or later, Node.js, Git | Go 1.27 or later, Node.js, Git |
| New application | `laravel new example-app --rust` | `laravel new example-app --go` |
| Production build | `cargo build --release`, then `npm run build` | `npm run build`, then `go build -o app .` |
| Cold build on Laravel Cloud (median) | 3 min 1 s | not published (Beego, also Go: 1 min 6 s) |

Both come with the same new `laravel` command line tool (installed to `~/.laravel/bin`). Laravel
Rust calls itself "near feature parity to Laravel PHP"; Laravel Go says it delivers "equivalent
capabilities" without copying either syntax. Both list routing, validation, typed models and
migrations, queues, durable workflows, scheduling, mail, broadcasting, Inertia with React and
OpenTelemetry tracing. New applications ship with instructions and skills for coding agents.

Why Laravel did it, in Otwell's letter to the community: he asks "how many ambitious, net-new
projects in 2027 and beyond are going to choose PHP?", and says cloud agents let him "reimagine
Laravel in two months instead of fifteen years". He also writes that "Laravel PHP is not going
anywhere, and it is not entering maintenance mode", and that "programming languages are an
implementation detail". On choosing between the two: Laravel Go "trades a bit of the 'magic'
syntax, macros, and raw top-end speed (barely!)" for "super fast compile times, much less disk
space usage".

The same week Laravel Cloud opened to other frameworks (Symfony, Rails, Django, FastAPI, Flask,
Express, NestJS, Hono, Next.js, Nuxt, TanStack Start, and any Go or Rust application). It has an
MCP server of its own for agents.

## 3. How an application runs in production

The two deployment guides are the same page with the language swapped. What they prescribe:

**On the server, next to the binary:**

- `public/`: the frontend that `npm run build` wrote to `public/build/`, and files served as they
  are (`favicon.ico`).
- `storage/`: what the application writes (uploads, log files).
- `resources/views/`: Laravel Rust only. Laravel Go compiles its views into the binary.
- `bootstrap/ssr/`: only with Inertia's server-side rendering.

The binary is started from that directory, or `APP_BASE_PATH` names it. Migrations are compiled
in, so no source is needed on the server.

**Processes to keep running:**

| Process | Command | What the guide says |
|---|---|---|
| The server | `./example-app` (no arguments) | under a process manager; "To deploy a new version, replace the binary and restart the process" |
| Queue worker | `./example-app queue:work` | one at least; the queues guide prints a systemd unit for it (`KillSignal=SIGTERM`, `TimeoutStopSec=150`) |
| Scheduler | `./example-app schedule:run` | one cron entry, every minute |
| SSR | `node bootstrap/ssr/app.js` | only with `INERTIA_SSR=true`; the application falls back to client rendering when it is down |
| WebSockets | `laravel reverb:start`, on `0.0.0.0:8080` | "for local development"; see below |

**Around a deploy:** `./example-app migrate --force` before the new version serves;
`queue:restart` so workers exit after their current job (it signals them through the cache store,
so that store must be shared); `schedule:interrupt` when the schedule has sub-minute tasks.

**Settings the server reads from the environment or `.env`:**

| Variable | Default | Meaning |
|---|---|---|
| `SERVER_HOST`, `SERVER_PORT` | `127.0.0.1`, `8000` | where it listens |
| `SERVER_SHUTDOWN_TIMEOUT` | 20 s | on `SIGTERM` it stops accepting, lets requests finish for this long, then answers the rest `503` |
| `SERVER_MAX_CONNECTIONS` | 8,192 | open TCP connections, idle ones and event streams included; beyond it new connections wait |
| `APP_URL` | | the public origin; in production only this host and its subdomains are answered, any other `Host` gets `400` |
| `APP_KEY`, `APP_ENV`, `APP_DEBUG`, `DATABASE_URL` | | the minimum the guide lists |
| `LOG_CHANNEL`, `LOG_FORMAT` | `stderr`, `text` | `json` is offered for production |

**Behind a proxy.** The application ignores `X-Forwarded-*` unless the peer is listed:
`middleware.trust_proxies(["10.0.0.0/8"])` in Rust, `m.Proxies = []string{"10.0.0.0/8"}` in Go.
Without it, the client's address is the proxy's and generated URLs start with `http://`. The
health check is `GET /up`, which answers `200` once the application has started.

**WebSockets are the one place the guides close the door on self-hosting.** Both frameworks
include a Reverb server (the Pusher protocol, for Laravel Echo), and both say of it: "The
`reverb:start` server is for local development. It runs in a single process, keeps all
connections and channel state in memory, and does not scale across multiple servers. In
production, use managed Reverb on Laravel Cloud." A self-hoster who wants broadcasting has to run
that local server anyway, on one host, or run another Pusher-compatible server.

## 4. What the binary's own HTTP server does, and what it leaves out

For Laravel Rust this is from the source of `laravel-rust` and `laravel-rust-http` 0.1.4. For
Laravel Go it is from the documentation only, and its Laravel Cloud page says the same in one
line: "Your binary speaks plain HTTP. Cloud handles TLS, DDoS protection, and the firewall."

| | What the binary does |
|---|---|
| Protocol | Plain HTTP/1.1 over TCP. `axum::serve` on a `tokio::net::TcpListener`; Axum's `http2` feature is not enabled; no TLS; no unix socket. |
| Static files | After the router finds no route, the matching file under `public/` (`tower-http`'s `ServeDir`). The frontend's hashed files in `public/build/` go this way too, through the application. |
| Compression | None. `tower-http` is built with `cors` and `fs` only; the middleware guide shows how a developer may add a compression layer. |
| Security headers | `X-Frame-Options: SAMEORIGIN` and `X-Content-Type-Options: nosniff` on every response, static files included. The guide says to remove the middleware "if your reverse proxy or CDN already manages security headers". |
| Request bodies | 2 MB for a body read into memory, 16 MB for a form with files, 20 files; `413` above. |
| Forwarded headers | From a trusted peer: `X-Forwarded-For` (read from the right, the first address that is not a trusted proxy), `X-Forwarded-Proto`, `X-Forwarded-Host`. From anyone else all of them are removed. |
| Slow or many clients | The connection cap. Nothing else is documented. |
| Streaming | Streamed responses and server-sent events (`EventStream`); open event streams are closed at shutdown so browsers reconnect. |

Read against agensio, every row but the last two is something a server in front either has to
add (TLS, HTTP/2, HTTP/3, compression, timeouts) or can take off the application (the static
files).

## 5. The benchmark, read for what it says about the web layer

"Laravel Rust: 18× the throughput of Laravel PHP" (Sam Rose, 2026-12-01), with its repository,
`github.com/laravel/laravel-framework-benchmarking-2026`.

Ramp from 1 to 2,000 requests a second over 20 minutes; the best 10-second window without errors:

| Framework | req/s | p50 ms | p99 ms | RAM |
|---|---|---|---|---|
| Laravel Rust 0.1.0 | 1,774 | 65 | 137 | 179 MB |
| Rocket 0.5 (Rust) | 1,623 | 110 | 213 | 146 MB |
| Beego 2 (Go) | 1,596 | 275 | 940 | 159 MB |
| Rails 8.1, Puma | 253 | 121 | 283 | 252 MB |
| Django 5.2, Gunicorn | 183 | 689 | 987 | 147 MB |
| Laravel 13, Octane on FrankenPHP | 97 | 1,995 | 2,707 | 481 MB |

At a steady 50 requests a second Laravel Rust used 4.2 % of the CPU and 16 MB; Laravel PHP 52.4 %
and 134 MB. Laravel Go is not in the benchmark: it was released a day later.

What matters here:

- **Each application had one virtual CPU** (4 GiB) and its own MySQL. The work per request is a
  paginated database read. At 1,774 requests a second on one saturated CPU, a request costs the
  application about 560 microseconds of CPU.
- **The traffic went through Laravel Cloud's edge**, over HTTPS, with Cloud's gzip compression
  on and its edge cache set to bypass (the README has the reader confirm `Content-Encoding: gzip`
  and names the header `CF-Cache-Status: BYPASS`). So the published numbers already include a
  proxy in front; the binary was never measured bare.
- **The front costs little next to that.** Measured here (section 12): agensio spends 7 to 8
  microseconds of CPU on a small proxied request, on cores of its own, so a request that costs
  the application 560 has a front of about one and a half per cent. A file agensio serves from
  disk costs the application nothing.

## 6. What Laravel Cloud gives, and what a self-hoster gets from agensio instead

Laravel Cloud is the path every guide recommends, and it is a good one. This table is for the
developer who has a server of their own, for cost, for data location, or because the application
sits beside others that are already there.

| Laravel Cloud | On your own server with agensio |
|---|---|
| HTTPS and certificates, "nothing to configure" | `tls = "auto"`: certificates ordered and renewed by agensio. Not for wildcard names (section 9). |
| An edge network that speaks to browsers | HTTP/1.1, HTTP/2 and HTTP/3 to the browser from one process; the binary keeps speaking HTTP/1.1 on loopback. |
| gzip at the edge | zstd, brotli and gzip, chosen per request, once the site turns compression on (it is off by default); for the built frontend, compressed copies made once and kept. |
| CDN and edge caching | The files under `public/` served from agensio's cache. No cache for the application's own answers (section 9). |
| DDoS protection and a firewall | Timeouts, a header and body limit, a connection ceiling per worker and protocol budgets in agensio; per-address limits rendered for nftables and fail2ban for root to install. |
| Rollout "with no downtime" | Two instances of the binary and a restart of one at a time: no request lost. One instance: a gap of a moment at each restart (section 9). |
| Health checks | Passive only: an instance that refuses connections is skipped. `/up` is not asked (section 9). |
| Scale to zero, autoscaling | No. A Laravel Rust process idles at about 16 MB, so many small applications fit one server without it. |
| Managed queues, a scheduler | The scheduler as a systemd timer that agensio renders and that runs the site's `schedule:run` each minute: this exists for Laravel PHP sites today. A unit for the queue worker would be new; agensio renders an application's unit for Rails, Django and Node today. |
| Managed WebSockets (Reverb) | The framework's own Reverb server behind a WebSocket tunnel with TLS, on one host, against Laravel's advice for production. |
| Logs and metrics | Access and error logs per site, queried through the control plane. No metrics, no traces. |
| An MCP server for agents | agensio's own: about fifty tools, roles by system account, a person's one-time code before any change that runs code or moves a secret. |
| Preview environments, managed databases, object storage | No. Not a web server's work. |

## 7. What works today: a Laravel Rust or Laravel Go application behind agensio

No new code is needed for this. `agensio -t` accepts the configuration below (0.1.0-alpha.152),
and it is the configuration the test bed runs in front of both applications. The sessions of
section 12 ran it without `max_idle`, which the measurements then added; one session measured
the two against each other.

```toml
# /etc/agensio/agensio.toml
include = ["sites.d/*.toml"]

[server]
acme = { email = "admin@example.com" }
protocols = ["h1", "h2", "h3"]
```

```toml
# /etc/agensio/sites.d/app.example.com.toml
[[site]]
server_name = ["app.example.com"]
tls = "auto"
hsts = "1y"
app = "proxy"
upstream = "http://127.0.0.1:8000"       # the binary's default: SERVER_HOST=127.0.0.1, SERVER_PORT=8000
max_body_size = "16MB"                   # the framework's own limit for a form with files; agensio's default is 1 MB
proxy = { buffering = false, max_idle = 256 }   # answers pass as they are written; 256 idle connections kept
response_compression = true              # zstd, brotli or gzip for browsers that take it; off unless a site asks

[[site.location]]                        # the built frontend from disk: the binary never sees these requests
path = "/build/"
alias = "/srv/app/public/build"
add_headers = { "Cache-Control" = "public, max-age=31536000, immutable" }

[[site.location]]                        # only when the application's own Reverb server is run
path = "/reverb/"                        # with REVERB_SERVER_PATH=/reverb and REVERB_SERVER_HOST=127.0.0.1
upstream = "http://127.0.0.1:8080"
```

On the application's side, three settings make the two agree:

- **Trust agensio and nothing else.** `middleware.trust_proxies(["127.0.0.1"])` (Rust) or
  `m.Proxies = []string{"127.0.0.1"}` (Go). agensio replaces whatever `X-Forwarded-For` and
  `X-Forwarded-Proto` a client sent with its own, which is the condition the framework's guide
  sets for trusting a proxy. Never `"*"` on a host other processes share.
- **`APP_URL=https://app.example.com`**, the site's `server_name`. agensio passes `Host` through
  unchanged, and the framework answers `400` to any host that is not `APP_URL`'s.
- **Leave `SERVER_HOST` at `127.0.0.1`.** The binary must not be reachable past agensio, or the
  limits and the forwarded headers mean nothing.

Four things to know, each a place where the defaults of the two do not meet:

- **Uploads.** agensio's body limit is 1 MB unless the site raises it; the framework's is 16 MB
  for a form with files. Without the `max_body_size` line agensio refuses what the application
  would take.
- **Event streams.** agensio buffers an application's answer by default, which suits PHP and
  would hold a server-sent event stream back until it ends. `buffering = false` on the site
  passes each piece as it arrives; an answer that arrives whole is still sent in one write.
- **Kept connections.** agensio keeps at most 64 idle connections to an origin per worker
  (`max_idle`) and opens at most 256. HTTP/3 delivers requests in larger bursts than that: the
  surplus connections were closed after each burst and opened again for the next, 54,000 times
  in a six-second row. With `max_idle = 256` it was 300, and the row gained 17 % (section 12).
- **Security headers.** The framework sends `X-Frame-Options` and `nosniff` itself. agensio adds
  HSTS here and can set others per path; a field the application sent is kept unless a rule says
  otherwise. Nothing to do, but the two should not be configured twice.

## 8. What a preset would add (proposal)

A preset would make the configuration of section 7 one line, `app = "laravel-rust"` or
`app = "laravel-go"`, and bring what a hand-written site file cannot. It would be built on the
proxy preset, the way `rails`, `django` and `node` are.

- **The site file.** The project directory as root, nothing of it served but `public/`:
  `public/build/` from disk with the year-long cache its hashed names allow, the project's own
  files a `404` from agensio and never forwarded (`.env`, `.git/`, `Cargo.toml`, `go.mod`,
  `src/`, `storage/`, `database/`, the binary itself). The body limit at the framework's, and
  answers streamed.
- **Units, rendered for root.** `site-unit` renders a Puma, Gunicorn or Node unit today. For
  these: the server (the binary, its directory, the site's environment file, `SIGTERM`, a stop
  timeout above `SERVER_SHUTDOWN_TIMEOUT`), the queue worker as the framework's own guide writes
  it, and the SSR process when the site uses it.
- **Deployment commands as named tasks.** `migrate --force`, `queue:restart`,
  `schedule:interrupt`, `cache:clear`, each run as the site's account in its directory with a
  fixed argument list. The same rows exist for Laravel PHP (`migrate_force`, `queue_restart`,
  `schedule_run`); here the program is the site's own binary where there it is `php artisan`.
- **The scheduler** as the systemd timer agensio already renders for Laravel PHP sites, in
  place of a cron entry.
- **The environment.** The site's environment file holding `APP_KEY`, `DATABASE_URL` and the
  rest, root's and unreadable to other sites; `APP_KEY` generated at install when the archive
  brings none, as `SECRET_KEY_BASE` is for Rails; `SERVER_HOST` and `SERVER_PORT` set from the
  site's upstream and refused in the file, as `HOST` and `PORT` are for Node.
- **Install from a release archive.** The binary with `public/`, `storage/` and, for Rust,
  `resources/views/`, built elsewhere (a Rust build needs the 1.99 toolchain and takes three
  minutes cold) and uploaded. agensio would check what it can before the site goes live: that
  the binary is for this machine, and that it starts.
- **Recognition and health.** `detect_app` reading `Cargo.toml` or `go.mod` for the framework;
  the health check asking `/up` and reporting an application that is down.
- **With every preset:** a cookbook recipe, the MCP texts, the security page's rows, and a test
  bed with a real application of each kind.

## 9. What agensio lacks for these applications

Each of these is a real difference from what Laravel Cloud promises, found by reading the two
side by side. None is built.

1. **A restart of one process without a gap.** The guide's own procedure, "replace the binary
   and restart the process", leaves a moment with nothing listening, and agensio answers `502`
   in it. Two instances restarted in turn lose nothing, and agensio does that today, but it
   doubles the processes. Holding requests for a second or two while the one upstream comes back
   would cover the common case.
2. **No active health check.** agensio learns that an instance is down from a request that
   failed. Both frameworks answer `/up` for exactly this.
3. **Services are root's to start and restart.** agensio renders the unit and reads its state
   and its journal; starting and restarting is a command it hands to root. A deploy through the
   control plane needs that step (the roadmap's F14).
4. **No way in for the second release.** `site-install` fills an empty directory, and the file
   tools write 180 KB a call, so the first binary can be installed through the control plane and
   the next one cannot. A binary also cannot be written over while it runs: it has to be
   replaced by a rename, and a failed release put back. The design for release directories is
   written and deferred (`docs/design-releases.md`).
5. **No cache for the application's answers.** The framework has a middleware that marks a
   route's answers cacheable "for browsers and CDNs". agensio caches files, not proxied answers.
6. **No wildcard certificates.** The framework answers every subdomain of `APP_URL`, which is
   how multi-tenant applications are built. agensio orders certificates by HTTP-01 only, one
   name at a time.
7. **No traces or metrics.** Both frameworks export OpenTelemetry traces. agensio passes the
   trace headers through and adds nothing of its own.
8. **No scale to zero.** Named for completeness; at 16 MB an idle process, probably not wanted.

Two things that look like gaps and are not: HTTP/2 to the application (the binary speaks
HTTP/1.1 only), and unix sockets to it (it binds TCP only).

## 10. If you write to Laravel

What a letter can rest on, each point checkable by its reader:

- **Their guide leaves a step open.** It says to put a load balancer that handles HTTPS in
  front and names none. A tested recipe, and then a preset, for the "own servers" path their
  announcement offers is something they do not have and their self-hosting users need.
- **The same idea of who operates the server.** New Laravel applications ship with agent
  instructions and Laravel Cloud has an MCP server. agensio is a web server built to be operated
  by an agent, with a person's approval in front of anything that runs code. That is the
  self-hosted counterpart of what they built for Cloud.
- **It does not compete with Laravel Cloud.** Cloud is managed hosting with databases, queues
  and autoscaling. agensio is the web server for those who already decided to run a server.
- **Say plainly that agensio is pre-alpha** (0.1.0-alpha.152), with its benchmarks and their
  method in its repository.

What a letter can now say with numbers: section 12, measured on their own starter applications
with a method anyone can run (`bench/laravel-compiled/`). What it should say with them: one
machine, one worker for each server, the application on two cores, no database in any row, and
the two rows where agensio is not ahead of nginx. What it still should not claim: anything about
their benchmark's own workload (a database read behind Laravel Cloud's edge), which was not
repeated here.

Questions worth asking them, since the answers shape a preset:

- Is running `reverb:start` in production on one server supported, or will there be a
  self-hosted Reverb for these frameworks as there is for PHP?
- Would the server accept a listening socket from its process manager (systemd socket
  activation), or listen on a unix socket? Either makes a restart without a gap simple.
- Does `/up` mean "started" only, or also "ready to serve" (database reachable)?
- Is the configuration of 0.1 (the `SERVER_*` variables, the directory layout) expected to hold
  until 1.0?

## 11. What the owner has to decide

1. **Now or after 1.0.** Both are betas whose "APIs and configuration" may change, and Laravel
   Rust expects to be stable in six to eight weeks. A recipe in the cookbook costs little now; a
   preset built now may need changes then.
2. **One preset or two.** The two frameworks run the same way down to the variable names; they
   differ in the build, in what goes on the server and in how they are recognised.
3. **Streaming by default.** Whether these presets set `buffering = false` for the whole site.
   It makes event streams work with no path to name, and it is the opposite of what agensio does
   for PHP.
4. **Install by archive only,** or also building on the server through tasks (a Rust toolchain
   among `[control] runtimes`).
5. **Reverb.** Whether a preset supports the framework's own WebSocket server in production,
   against Laravel's documentation, or leaves it to the administrator.
6. **Which gaps of section 9 come with the preset.** The first three decide whether a deploy
   through agensio is as smooth as the one their guide describes for Cloud.
7. **The test bed is built** (`bench/laravel-compiled/`, section 12). Rows it does not have yet:
   a restart under load, uploads, event streams, WebSockets, and a database behind the
   application.
8. **agensio's own default.** Whether `max_idle` for a proxied origin should follow
   `max_connections` (256) and not stay at 64: the bed shows what 64 costs under HTTP/3, and the
   same would show for any origin whose requests come in bursts.

## 12. Measured: both applications, alone and behind four servers

The test bed is `bench/laravel-compiled/`: one Laravel Rust 0.1.4 application and one Laravel Go
0.1.0 application, each as `laravel new` creates it, built as its deployment guide says. Each was
measured alone and behind agensio 0.1.0-alpha.152, nginx 1.26.3, Apache 2.4.71 and Caddy 2.11.7.
Every server was given the same work: forward to the application over kept connections, serve the
built frontend from disk, compress, end TLS, speak HTTP/2 and HTTP/3. One worker each; the
application on two CPUs, the server on two others, the load on eight more; three alternating
rounds, the median reported. The full tables, with every round's range, memory and the commands,
are in `bench/results/laravel-compiled-20261203-020315.md`.

Four requests were used: the health route, a JSON route, the starter's welcome page (a session
and a CSRF cookie, 1.2 KB of HTML), and the frontend's largest script (345 KB).

### The applications themselves

| | Laravel Rust | Laravel Go |
|---|---|---|
| Health route, alone, two CPUs | 399,000 req/s, 4.7 us of CPU | 187,000 req/s, 9.7 us |
| JSON route | 178,000 req/s, 11.0 us, p99 0.6 ms | 115,000 req/s, 16.3 us, p99 8.9 ms |
| Welcome page | 50,000 req/s, 39.6 us, p99 2.0 ms | 29,000 req/s, 65.4 us, p99 28.6 ms |
| The 345 KB script, served by itself | 17,000 req/s, 108 us, uncompressed | 27,000 req/s, 66 us, uncompressed |
| Memory after that load | 180 MB (201 at its peak) | 37 MB (42 at its peak) |
| Memory behind a server, same load | 47 MB | 45 MB |
| Each idle connection it holds itself | 22 KB | 17 KB |

On the three routes Laravel Rust spends half to two thirds of Laravel Go's CPU, with a far
shorter tail; serving a file itself it spends more (108 against 66). Alone it grows to 200 MB
under this load; behind a server, which holds the clients and serves the files, it stays under 50.

### What the server in front costs: CPU per request, in microseconds

Laravel Rust / Laravel Go behind each. Lower is better.

| Request | agensio | nginx | Apache | Caddy |
|---|---|---|---|---|
| JSON, plain HTTP/1.1 | 8.0 / 7.1 | 7.1 / 6.8 | 17.8 / 18.0 | 41.7 / 39.3 |
| JSON, over TLS | 8.0 / 7.8 | 8.6 / 7.8 | 20.0 / 20.2 | 42.8 / 42.4 |
| JSON, HTTP/2, ten streams | 6.9 / 6.9 | 9.9 / 10.9 | 61.1 / 60.0 | 92.4 / 90.5 |
| JSON, HTTP/3, ten streams | 9.5 / 9.3 | 22.9 / 13.6 | no HTTP/3 | 102.7 / 97.2 |
| Page, compressed, plain | 15.3 / 15.8 | 20.4 / 19.5 | 42.5 / 47.6 | 53.4 / 52.0 |
| Page, compressed, HTTP/2 | 15.1 / 15.4 | 20.8 / 23.4 | 337.8 / 327.2 | 115.8 / 112.8 |
| The script, as it is | 21.3 / 21.7 | 21.4 / 18.9 | 60.7 / 60.5 | 139.4 / 139.6 |
| The script, compressed | 11.7 / 17.5 | 2,114 / 2,163 | 5,679 / 5,791 | 1,672 / 1,719 |

### Where agensio gives these applications what the other three do not

1. **The compressed frontend, a hundred times cheaper or more.** agensio compresses a file once, at
   brotli's highest level, and keeps the copy: 12 to 18 microseconds an answer, 92 KB on the
   wire. nginx, Apache and Caddy compress the 345 KB again for every request: 1.7 to 5.8
   milliseconds each, 340 to 600 answers a second from one worker where agensio gives 57,000 to
   86,000, and more bytes (Apache 102 KB, Caddy 113, nginx 126). They can match it only when a
   build step has compressed the files beforehand (`gzip_static`, Caddy's `precompressed`), which
   the starter's build does not do. The application alone sends all 345 KB.
2. **HTTP/2 without a new connection to the application.** With ten streams on each of 64
   connections, agensio opened none to the application; nginx opened 28,000 to 40,000 in a
   six-second row and Caddy 39,000 to 41,000. That is where agensio's 6.9 microseconds against
   nginx's 10 to 11 come from, and it shows in the application too: the Go application spent
   16.7 microseconds a request behind agensio, 21.1 behind nginx, 21.6 behind Apache and 39.9
   behind Caddy. The 99th percentile was 8 to 15 ms behind agensio, 19 to 41 behind nginx.
3. **HTTP/3 at half the cost.** 104,000 to 106,000 requests a second from one worker against
   nginx's 43,000 to 71,000 and Caddy's 10,000, at 9.3 to 9.5 microseconds against 13.6 to 22.9
   and about 100; the 99th percentile 16 to 29 ms against nginx's 58 to 213. Apache has no
   HTTP/3. With agensio's idle connections raised to 256 (section 7) the Rust row reached
   122,000 at 8.2.
4. **Memory.** agensio rested at 22 MB and peaked at 45 to 47; nginx 49 to 53 and 54; Apache 131
   and 735 to 749; Caddy 220 to 226 and 849 to 857.

### Where it does not

- **Plain HTTP/1.1 and TLS with small answers: level with nginx.** On plain HTTP/1.1 nginx read
  4 to 11 % lower in the main run; in another session agensio was lower on one row and nginx on
  the other. Over TLS they read the same. The rounds overlap, and neither is ahead.
- **A large file as it is: level with nginx.**
- **Idle connections.** agensio grows by 12.8 KB for each (47.5 MB with 2,000); nginx reserves
  its table at the start and does not grow (49 to 53 MB with the same 2,000). Past about 2,300
  idle connections nginx holds less.

### What to keep in mind about these numbers

- One machine, one worker for each server, loopback, no database. They say what each server
  costs and nothing about a whole deployment.
- Caddy ran at its default of 32 kept connections to an origin, which 64 clients exceed: it
  opened a connection for one request in five. Given 256 it measured 35.9 where the table has
  41.7, and 72.5 where it has 92.4 (`laravel-compiled-20261203-025243.md`).
- Apache's compressed-page rows over TLS and HTTP/2 were far higher in the full sequence (232
  and 338) than its plain one (43); the TLS row run by itself measured 48 to 50.
- Single rows on this machine differ by ten per cent between runs of one binary, which is why
  every cell is the median of three alternating rounds, and why the result file carries each
  cell's range.
- The other sessions: `laravel-compiled-20261203-013220.md` (a first run, four servers, the same
  picture), `-023910.md` (agensio streaming against agensio buffering: no difference),
  `-024418.md` (agensio with 64 and with 256 idle connections, the HTTP/3 rows).

## Sources

All read on 2026-12-03.

- Taylor Otwell, "Introducing Laravel Rust", 2026-12-01: https://laravel.com/blog/introducing-laravel-for-rust
- Sam Rose, "Laravel Rust: 18× the throughput of Laravel PHP", 2026-12-01: https://laravel.com/blog/laravel-rust-benchmark
- Aaron Francis, "Laravel Rust is here, and Laravel Cloud now runs your framework", 2026-12-01: https://laravel.com/blog/laravel-rust-and-laravel-cloud-for-every-framework
- Taylor Otwell, "A letter to the Laravel community", 2026-12-01: https://laravel.com/blog/a-letter-to-the-laravel-community
- Paul Redmond, "Laravel Rust: A New Rust Web Framework From Laravel", Laravel News, 2026-12-01: https://laravel-news.com/laravel-rust
- Taylor Otwell, "Introducing Laravel Go", 2026-12-02: https://laravel.com/blog/introducing-laravel-for-go
- Laravel Rust documentation, 67 pages; read in full: https://laravel.com/rust/docs/deployment ; searched: the rest, among them `/installation`, `/middleware`, `/websockets`, `/queues`, `/requests`, `/responses`, `/lifecycle`, `/logging`
- Laravel Go documentation, 67 pages; read in full: https://laravel.com/go/docs/deployment ; searched: the rest
- Laravel Cloud's pages for the two: https://laravel.com/cloud/rust and https://laravel.com/cloud/go
- The benchmark's applications and method: https://github.com/laravel/laravel-framework-benchmarking-2026 (commit c506879, 2026-11-24)
- The published source of `laravel-rust` 0.1.4 and `laravel-rust-http` 0.1.4, from crates.io: `src/foundation/console.rs` (the server), `src/routing/table.rs` (static files), `src/http/middleware/proxies.rs` (forwarded headers), `Cargo.toml` (features)
- The measurements: `bench/laravel-compiled/` (the bed) and `bench/results/laravel-compiled-20261203-*.md` (five sessions)
