# Applications behind the proxy

Recipes for applications that speak HTTP themselves (Node, Rails, Django, Java, a chat or IoT
server) and run on a port of this host. agensio ends TLS, answers from disk what it can,
refuses the project files nobody should fetch, and forwards the rest to the application.
WebSockets, keep-alive to the origin and the forwarded client address need no configuration.
An upstream is an IP address and a port (or `unix:/path`), never a host name: `agensio -t`
refuses `http://localhost:3000`, and warns while nothing listens on an address it names. The
[cookbook's index](../examples.md) says how a recipe is laid out and how to apply one.

## A Node.js application

**When:** an Express, Fastify, Next.js or similar application runs under `node` on a loopback
port, and its project directory is on this host.

```toml
# /etc/agensio/agensio.toml: the main file, root's (once per host)
include = ["sites.d/*.toml"]

[server]
acme = { email = "admin@example.com" }
```

```toml
# /etc/agensio/sites.d/notes.example.com.toml
[[site]]
server_name = ["notes.example.com"]
tls = "auto"
app = "node"
root = "/var/www/notes.example.com/app"   # the project directory, where package.json is; nothing is served from it
entry = "server.js"                        # the file node runs, relative to root
user = "notes"
upstream = "http://127.0.0.1:3000"         # an address and a port; a name such as localhost is refused
proxy = { idle_timeout = 4 }               # Node closes an idle kept connection after 5 s: let go of it first

[[site.location]]                          # optional: files the application serves unchanged, from disk
path = "/assets/"
alias = "/var/www/notes.example.com/app/public/assets"

[[site.response_headers]]                  # and a day in browsers
path = "/assets/"
when = "success"
default = { "Cache-Control" = "public, max-age=86400" }
```

**What it does.** Every request goes to the application, WebSocket upgrades included, except
two kinds. `/assets/` comes from disk, which costs the application nothing; keep it only when
the application serves that directory as it is. And the project's own files are a `404` from
agensio, never forwarded: `/.env` and every path beginning with it (`/.env.local`,
`/.env.production`), `/.git/`, `/.npmrc`, `/node_modules/`, `/package.json` and
the lockfiles, and any path ending in `.db`, `.sqlite`, `.sqlite3` (with their journals),
`.log`, `.key`, `.sql` or `.env`. Node closes a kept connection after 5 s without a request, while agensio keeps one for
30 s by default; a request sent at the moment Node closes gets `502`, unless it is a GET or
HEAD, which is retried once. With `idle_timeout = 4` agensio closes first. Raising the
application's own `server.keepAliveTimeout` above 30 s does the same.

agensio sends the visitor's address in `X-Forwarded-For`, replacing whatever a client sent.
Express reads it into `req.ip` only with `app.set("trust proxy", "loopback")`.

**Check it.**

```sh
agensio -t -c /etc/agensio/agensio.toml && agensio reload    # warns until something listens on 127.0.0.1:3000
agensio ctl path-check notes.example.com /api/notes          # goes to the application
agensio ctl path-check notes.example.com /node_modules/      # 404 from agensio, never forwarded
agensio ctl site-unit notes.example.com                      # the systemd unit site-service installs, HOST, HOSTNAME and PORT from upstream
```

The rendered unit runs root's `node` (`[control] runtimes.node`) on `entry` as the site's
account, with `HOST=127.0.0.1`, `HOSTNAME=127.0.0.1` and `PORT=3000` from the upstream. The
application must listen where they say: one that binds every address is reachable without
agensio, its TLS and its refusals.

A Next.js application built with `output: "standalone"` runs as `entry =
".next/standalone/server.js"`. Its server reads `PORT` and `HOSTNAME`, not `HOST`, and listens on
every address without `HOSTNAME`, which the unit sets for that reason (before 0.1.0-alpha.164 the
site's environment had to).
The standalone build leaves its assets out (`.next/static/`, which Next.js expects a CDN or the
web server to serve): they come from disk, a year in browsers, since their names hold a hash.
Its pages stream as they render; `proxy = { buffering = false, idle_timeout = 4 }` hands them
on as they come (`--set proxy_buffering=off` on a managed site).

```toml
[[site.location]]                          # a managed site: [[location]] in its root additions file
path = "/_next/static/"
alias = "/var/www/notes.example.com/app/.next/static"
try_files = ["$uri", "=404"]

[[site.response_headers]]                  # a managed site: site_update's response_headers
path = "/_next/static/"
when = "success"
default = { "Cache-Control" = "public, max-age=31536000, immutable" }
```

**On a managed site.** `site-install`'s answer guesses `entry` from `package.json`:

```sh
agensio ctl site-create --domain notes.example.com --app node --root /var/www/notes.example.com/app --user notes --upstream http://127.0.0.1:3000 --yes --reason "notes application"
agensio ctl site-install notes.example.com --url https://example.com/releases/notes-1.4.0.tar.gz --sha256 <published sha256> --yes --reason "notes application"
agensio ctl site-task notes.example.com npm_ci --yes --reason "notes application"
agensio ctl site-update notes.example.com --entry server.js --yes --reason "notes application"
agensio ctl site-service notes.example.com install --yes --reason "notes application"   # the unit put in place and started; waits for a code
```

Without the provisioning helper (agensio not started as root) `site-service` answers with
root's lines instead: the unit written by `site-unit --out`, then `systemctl daemon-reload` and
`systemctl enable --now`.

The `/assets/` location goes into the site's root additions file (see
[one path of a PHP site](#one-path-of-a-php-site-sent-to-another-service)). For the keep-alive
race, raise the application's `server.keepAliveTimeout` instead: `idle_timeout` is an option
of the `/` location, and a `/` location of your own replaces the preset's, with its refused
endings.

**MCP:** `site_create` with `app` "node", `root`, `user` and `upstream`; `site_install`;
`site_task` with `task` "npm_ci"; `site_update` with `entry`; `site_service` with `action`
"install" (then `approvals_ask`), `site_service_status` for whether it runs.

**Reference:** [Node.js](../configuration.md#4f-nodejs-app--node),
[Reverse proxy](../configuration.md#12-reverse-proxy).

## A Laravel Rust or Laravel Go application

**When:** an application built with Laravel Rust or Laravel Go, compiled to one binary that
serves plain HTTP on a loopback port, with its `public/` and `storage/` beside it on this host.

```toml
# /etc/agensio/agensio.toml: the main file, root's (once per host)
include = ["sites.d/*.toml"]

[server]
acme = { email = "admin@example.com" }
```

```toml
# /etc/agensio/sites.d/shop.example.com.toml
[[site]]
server_name = ["shop.example.com"]
tls = "auto"
hsts = "1y"
app = "laravel-go"                         # or "laravel-rust"
root = "/var/www/shop.example.com/app"     # the binary, public/, storage/ (and resources/views/ for Rust)
entry = "app"                              # the binary, relative to root
user = "shop"
upstream = "http://127.0.0.1:8000"         # the application's SERVER_HOST and SERVER_PORT
```

**What it does.** Every request goes to the application but `/build/`, the built frontend, which
agensio serves from `public/build/` with a year's immutable lifetime, as Vite names each file by
its content; the application never sees those requests. Answers are streamed, so the framework's
event streams pass as they are written, and a form with files may be 16 MB, the framework's own
limit, where agensio's default is 1 MB. `/.env` and every path beginning with it (`/.env.production`,
`/.env.backup`), `/.git/` and paths ending in `.db`, `.sqlite`, `.sqlite3` (with their journals),
`.log`, `.key`, `.sql` or `.env` are a `404` from agensio, never forwarded.

The application must trust agensio and be told its name, as its deployment guide says for any
proxy: `middleware.trust_proxies(["127.0.0.1"])` in `src/app.rs` or `m.Proxies =
[]string{"127.0.0.1"}` in `bootstrap/app.go`, and `APP_URL=https://shop.example.com`. Without
the first, every visitor is 127.0.0.1 to it and its links start with `http://`; without the
second, it answers `400` to the site's name. Compression is off as on every site; add
`response_compression = true` for the frontend's compressed copies, made once and kept.

**Check it.**

```sh
agensio -t -c /etc/agensio/agensio.toml && agensio reload    # warns until something listens on 127.0.0.1:8000
agensio ctl path-check shop.example.com /build/assets/app.js # from disk, a year, immutable
agensio ctl path-check shop.example.com /dashboard           # goes to the application
agensio ctl path-check shop.example.com /.env.production     # 404 from agensio, never forwarded
```

**The units.** `site-service NAME install` puts them in place and starts them through the root
helper (`site-unit` shows them, for a host without it): the binary from its
directory as the site's account, `SERVER_HOST` and `SERVER_PORT` from the upstream,
`APP_ENV=production`, `APP_DEBUG=false` and `APP_URL` from the site's name, then the site's
environment file, where `APP_KEY` and `DATABASE_URL` go. With `queue_worker = true` it renders a
second unit for the binary's `queue:work`, and with `scheduler = true` the timer that runs the
`schedule_run` task every minute.

**On a managed site.**

```sh
agensio ctl site-create --domain shop.example.com --app laravel-go --root /var/www/shop.example.com/app --user shop --queue-worker --scheduler --yes --reason "shop application"   # its port from [control] app_ports
agensio ctl upload shop-release.tgz < shop-release.tgz      # the binary, public/, storage/ (and resources/views/ for Rust)
agensio ctl site-install shop.example.com --file shop-release.tgz --yes --reason "shop application"   # waits for a code; finds, checks and approves the binary, generates APP_KEY
agensio ctl site-update shop.example.com --entry app --yes --reason "shop application"
agensio ctl site-env-set shop.example.com --set DATABASE_URL=postgres://shop@127.0.0.1/shop --yes --reason "shop application"
agensio ctl site-task shop.example.com migrate_force --yes --reason "shop application"   # at once: the install approved this binary
agensio ctl site-service shop.example.com install --yes --reason "shop application"   # the server, its queue worker and scheduler, started; waits for a code
```

A new binary runs only once a person approved it by its SHA-256. The install's code approves the
binary it put in place; a binary replaced later makes its first task, or the units' restart, wait
for the code from the authenticator app (`agensio ctl approve`), and later tasks of the same binary
run at once.

**MCP:** `site_create` with `app` "laravel-go" or "laravel-rust", `root`, `user`,
`queue_worker` and `scheduler` (no `upstream`: agensio gives a port of `[control] app_ports`); `site_install` with the uploaded release (then `approvals_ask`; it approves the binary); `site_update` with `entry`; `site_env_set` for
`DATABASE_URL`; `site_task` with `task` "migrate_force", at once; `site_service`
with `action` "install" (then `approvals_ask`), `site_service_status` for whether they run.

**Reference:** [Laravel Rust and Laravel Go](../configuration.md#4g-laravel-rust-and-laravel-go-app--laravel-rust-app--laravel-go),
[Reverse proxy](../configuration.md#12-reverse-proxy).

## A Rails application behind Puma

**When:** a Ruby on Rails application (your own, Redmine, a ONCE application) runs under Puma
on a loopback port, and its precompiled assets should come from disk.

```toml
# /etc/agensio/sites.d/projects.example.com.toml
[[site]]
server_name = ["projects.example.com"]
tls = { cert = "/etc/ssl/projects.example.com/fullchain.pem", key = "/etc/ssl/projects.example.com/privkey.pem" }
app = "rails"
root = "/var/www/projects.example.com/app"   # the project directory: site tasks run here
user = "projects"
upstream = "http://127.0.0.1:3000"            # where Puma listens; keep it on loopback

[[site.location]]                             # precompiled assets straight from disk
path = "/assets/"
alias = "/var/www/projects.example.com/app/public/assets"

[[site.response_headers]]                     # the name changes with the content: a year
path = "/assets/"
when = "success"
default = { "Cache-Control" = "public, max-age=31536000, immutable" }
```

**What it does.** Puma answers everything except `/assets/`, which agensio reads from
`public/assets/` with the year-long cache that fingerprinted asset names allow. The rails
preset answers `404` itself for what scanners look for in a Rails tree, so Puma never sees
those requests: `/config/master.key`, `/config/database.yml`, `/config/secrets.yml`, `/config/credentials/`, `/.env` and
every path beginning with it (`/.env.local`, `/.env.production`), `/.git/`, `/Gemfile.lock`, everything below `/storage/` (the SQLite databases and Active
Storage's files), and any path ending in `.sqlite3`, `.log`, `.key` or `.sql`. Rails builds
its links and redirects from `Host` and `X-Forwarded-Proto`, which agensio sends; a redirect
that still names Puma's own address (`http://127.0.0.1:3000/...`) is rewritten to the site.

Easy to get wrong: the `puma.rb` that `rails new` writes binds every address, which publishes
the application beside agensio, without TLS or the refusals. Start Puma with
`-b tcp://127.0.0.1:3000`, as the rendered unit and [puma.service](puma.service) do. A request
body is limited to 1 MB unless the site sets `max_body_size`; an Active Storage upload above
it is a `413` the application never sees.

**Check it.**

```sh
agensio ctl path-check projects.example.com /assets/application.css    # the file below public/assets/, or 404
agensio ctl path-check projects.example.com /config/master.key         # 404, refused by the preset
agensio ctl site-unit projects.example.com                             # Puma's unit, as site-service installs it
agensio ctl site-service projects.example.com                          # whether that unit runs
```

**On a managed site.** The tasks run as the site's account in its directory, with the
environment Puma gets from the unit:

```sh
agensio ctl site-create --domain projects.example.com --app rails --root /var/www/projects.example.com/app --user projects --upstream http://127.0.0.1:3000 --yes --reason "projects application"
agensio ctl site-install projects.example.com --url https://example.com/releases/projects-2.1.0.tar.gz --sha256 <published sha256> --yes --reason "projects application"
for t in bundle_install db_prepare assets_precompile; do agensio ctl site-task projects.example.com $t --yes --reason "projects application"; done
agensio ctl site-service projects.example.com install --yes --reason "projects application"   # Puma's unit put in place and started; waits for a code
```

`site-install` generates `SECRET_KEY_BASE` into the site's environment when the archive has no
Rails credentials. The `/assets/` location goes into the site's root additions file (see
[one path of a PHP site](#one-path-of-a-php-site-sent-to-another-service)). After
`bundle_install`, `db_migrate` or `assets_precompile` the task's answer names the restart,
`site-service projects.example.com restart`.

**MCP:** `site_create` with `app` "rails"; `site_install`; `site_task` with `task`
"bundle_install", "db_prepare", "assets_precompile"; `site_service` with `action` "install"
(then `approvals_ask`), then `site_service_status` and `site_service_logs`.

**Reference:** [Proxied applications and Rails](../configuration.md#4b-proxied-applications-app--proxy),
[the unit by hand](puma.service).

## Django or Wagtail behind Gunicorn

**When:** a Django project or a Wagtail site runs under Gunicorn on a loopback port.

```toml
# /etc/agensio/sites.d/cms.example.com.toml
[[site]]
server_name = ["cms.example.com"]
tls = { cert = "/etc/ssl/cms.example.com/fullchain.pem", key = "/etc/ssl/cms.example.com/privkey.pem" }
app = "wagtail"                         # or "django": the same, without Wagtail's documents rule
root = "/var/www/cms.example.com/app"   # where manage.py is; only static/ and media/ below it are served
project = "mysite"                      # the Python package: mysite/settings, mysite/wsgi.py
user = "cms"
upstream = "http://127.0.0.1:8000"      # where Gunicorn listens
max_body_size = "50MB"                  # image and document uploads; the default is 1 MB
```

**What it does.** Gunicorn serves no files, so agensio answers `/static/` and `/media/` from
`static/` and `media/` below the project directory; a missing file there is a `404`, never a
request to Gunicorn. A static name that carries its content's hash (`base.85e6f9d19e42.css`,
what Wagtail's production settings write) is cached for a year; any other name for five
minutes, then revalidated, so an upgrade reaches browsers. Uploads under `/media/` get
`nosniff` and a `Content-Security-Policy` that keeps an uploaded HTML or SVG page from running
script on the site's origin. Under Wagtail, `/media/documents/` is a `404`: Wagtail serves
documents through its own view, which checks a collection's privacy. `/manage.py`, `.py` files,
`db.sqlite3`, `.env` and the other project files are a `404` at the edge.

Easy to get wrong: the project's settings must put `STATIC_ROOT` and `MEDIA_ROOT` at
`<root>/static` and `<root>/media`, or `collectstatic` writes where nothing is served. The
`agensio_settings.py` that the `django_settings` task writes does that, sets `ALLOWED_HOSTS`
and `CSRF_TRUSTED_ORIGINS` from the site's names, and trusts `X-Forwarded-Proto`
(`SECURE_PROXY_SSL_HEADER`), which is safe here because agensio replaces that field when a
client sends it. Without `max_body_size` every image above 1 MB is a `413` Wagtail never sees.

**Check it.**

```sh
agensio ctl path-check cms.example.com /static/css/site.css           # the file below static/, or 404
agensio ctl path-check cms.example.com /media/documents/report.pdf    # 404: documents go through Wagtail's view
agensio ctl path-check cms.example.com /admin/                        # goes to the application
agensio ctl site-unit cms.example.com                                 # Gunicorn's unit, as site-service installs it
```

**On a managed site.** An existing project, uploaded as an archive with `manage.py` at its top:

```sh
agensio ctl site-create --domain cms.example.com --app wagtail --project mysite --root /var/www/cms.example.com/app --user cms --upstream http://127.0.0.1:8000 --set max_body_size=50MB --yes --reason "wagtail site"
agensio ctl upload mysite.tar.gz < mysite.tar.gz                                    # the archive on standard input
agensio ctl site-install cms.example.com --file mysite.tar.gz --yes --reason "wagtail site"    # generates DJANGO_SECRET_KEY
for t in venv_create pip_install_requirements; do agensio ctl site-task cms.example.com $t --yes --reason "wagtail site"; done
agensio ctl site-task cms.example.com pip_install --param "packages=gunicorn" --yes --reason "wagtail site"   # shows what it installs, asks for your app's code
for t in django_settings migrate collectstatic; do agensio ctl site-task cms.example.com $t --yes --reason "wagtail site"; done
agensio ctl site-service cms.example.com install --yes --reason "wagtail site"   # Gunicorn's unit put in place and started; waits for a code
```

**MCP:** `site_create` with `app` "wagtail", `project` and `settings`
`{"max_body_size": "50MB"}`; `site_install`; `site_task` for each task; "pip_install" waits for
the person's approval with a code (`approvals_ask`, or `agensio ctl approve` on the server);
`site_service` with `action` "install", which waits for a code too.

**Reference:** [Django and Wagtail](../configuration.md#4e-django-and-wagtail-app--django-app--wagtail).

## A chat server with WebSockets (Rocket.Chat)

**When:** Rocket.Chat (or another application whose clients keep a WebSocket open) runs on a
loopback port, and its users upload files.

```toml
# /etc/agensio/sites.d/chat.example.com.toml
[[site]]
server_name = ["chat.example.com"]
tls = { cert = "/etc/ssl/chat.example.com/fullchain.pem", key = "/etc/ssl/chat.example.com/privkey.pem" }
app = "proxy"
upstream = "http://127.0.0.1:3000"
max_body_size = "100MB"                 # file uploads; the default is 1 MB
proxy = { tunnel_timeout = 3600 }       # optional: close a WebSocket on which nothing moved for an hour
```

**What it does.** A request with `Connection: Upgrade` and an `Upgrade` field (Rocket.Chat's
`/websocket` and `/sockjs/`) is forwarded as one; when the application answers `101`, the
connection becomes a tunnel that copies bytes both ways until a side closes. There are no
`Upgrade` or `Connection` lines to add. The site's rules (`refuse`, addresses, passwords) judge the
request that asks for the tunnel, not what is said inside it. A tunnel has no idle limit by default, and
`read_timeout` (60 s) applies to ordinary requests only, so a quiet chat is never cut (nginx's
read timeout dropping idle WebSockets is the usual surprise there). An application that pings
its clients ends the tunnels of the ones that stopped answering by itself; `tunnel_timeout`
is for one that does not, and closes a tunnel on which no byte moved in either direction for
that long. A client that stops reading while Rocket.Chat sends to it (a phone that lost its
signal) is let go when it has received nothing of what waits for it for `send_timeout` (30 s), and
Rocket.Chat sees its connection end; one on a slow network is kept; a quiet chat has nothing waiting
and is never cut that way. A reload leaves open tunnels alone: each finishes on the configuration it
started with.

An upload is read in full before Rocket.Chat is contacted (to a temporary file above 256 KB),
so a slow client never holds the application. Above `max_body_size` it is a `413` Rocket.Chat
never sees: keep Rocket.Chat's own upload limit at or below it. Rocket.Chat builds its links
from its `ROOT_URL` setting, which should be `https://chat.example.com`. It takes a visitor's
address from `X-Real-IP`, which agensio sets to the client it believes; a client's own copy is
never passed on (before 2026-10-13 it was, so a visitor could choose the address Rocket.Chat
logged).

**Check it.**

```sh
curl --http1.1 -si --max-time 3 -H 'Connection: Upgrade' -H 'Upgrade: websocket' -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' https://chat.example.com/websocket | head -1   # HTTP/1.1 101 Switching Protocols
agensio ctl logs --level warn --since 1d | grep 'refused with 413'    # uploads above the limit: site, size, limit
```

**On a managed site.** The upload limit is a setting; `tunnel_timeout`, an option of the `/`
location, is the root additions file's (a `/` location with `handler = "proxy"` and the
`proxy` table above; see [one path of a PHP site](#one-path-of-a-php-site-sent-to-another-service)):

```sh
agensio ctl site-create --domain chat.example.com --app proxy --upstream http://127.0.0.1:3000 --no-user --set max_body_size=100MB --yes --reason "Rocket.Chat"
```

**MCP:** `site_create` with `app` "proxy", `upstream`, `no_user` and `settings`
`{"max_body_size": "100MB"}`.

**Reference:** [Reverse proxy](../configuration.md#12-reverse-proxy) (WebSockets and other
upgrades).

## An IoT platform with device telemetry (ThingsBoard)

**When:** ThingsBoard (Java, port 8080) serves its web interface and REST API through agensio,
and devices post telemetry over HTTP at a high rate.

```toml
# /etc/agensio/sites.d/iot.example.com.toml
[[site]]
server_name = ["iot.example.com"]
tls = { cert = "/etc/ssl/iot.example.com/fullchain.pem", key = "/etc/ssl/iot.example.com/privkey.pem" }
app = "proxy"
upstream = "http://127.0.0.1:8080"
proxy = { read_timeout = 120, max_connections = 512 }   # a dashboard's long query; many devices at once
```

**What it does.** Dashboards keep a WebSocket open for live values (`/api/ws`), which needs
nothing. A device's request body is read in full before agensio takes one of ThingsBoard's
connections (`request_buffering`, on by default), so a device on a slow mobile link never holds
one. `max_connections` counts per worker the requests in flight to ThingsBoard; beyond it a
request waits in a queue of 1,024 for up to 5 s, then gets `503` with `Retry-After`, which a
device can back off on. ThingsBoard therefore sees at most workers × 512 connections.
`read_timeout = 120` gives a dashboard's telemetry query two minutes before the `504`.

MQTT and CoAP are not HTTP: devices reach ThingsBoard on those ports directly, and the
firewall decides who may. ThingsBoard's HTTP device API carries the device's access token in
the path (`/api/v1/TOKEN/telemetry`), so the access log records every token: keep that log's
readers few.

**Check it.**

```sh
curl -s -o /dev/null -w '%{http_code}\n' -X POST -H 'Content-Type: application/json' -d '{"temperature":21.5}' https://iot.example.com/api/v1/DEVICE_TOKEN/telemetry
agensio ctl logs --site iot.example.com --status 5xx --since 1h     # 503: the queue was full; 504: read_timeout
```

**Reference:** [Reverse proxy](../configuration.md#12-reverse-proxy) (options),
[Connection limits](../configuration.md#18-connection-limits).

## One path of a PHP site sent to another service

**When:** a PHP site (here WordPress) stays as it is, and one path belongs to a separate
service: a booking API in Node or Go, a search engine, an older application.

```toml
# /etc/agensio/sites.d/shop.example.com.toml
[[site]]
server_name = ["shop.example.com"]
tls = { cert = "/etc/ssl/shop.example.com/fullchain.pem", key = "/etc/ssl/shop.example.com/privkey.pem" }
root = "/var/www/shop.example.com/web"
app = "wordpress"
user = "shop"

[[site.location]]
path = "/api/"
upstream = "http://127.0.0.1:4000/"   # the trailing / replaces the prefix: /api/rooms reaches the service as /rooms
```

**What it does.** A request under `/api/` goes to the service with `/api/` replaced by the
upstream's own path, the query string kept: `/api/rooms?from=2026-10-01` arrives as
`/rooms?from=2026-10-01`. Without a path on the upstream (`http://127.0.0.1:4000`) the request
line goes unchanged, `/api/rooms`. A redirect the service sends to its own address
(`http://127.0.0.1:4000/rooms/7`) reaches the browser as `https://shop.example.com/api/rooms/7`;
without a path on the upstream the service's redirects already carry the prefix, and only the
address changes (`http://127.0.0.1:4000/api/rooms/7` becomes
`https://shop.example.com/api/rooms/7`; before 0.1.0-alpha.62 it became `/api/api/rooms/7`).

A proxied prefix takes everything below it, a `.php` path too: `/api/export.php` goes to the
service, never to the site's PHP (before 0.1.0-alpha.164 PHP ran it or answered 404). The address `/api` without
the slash is not below `/api/`, so WordPress answers it. If the service answers there too, write
`path = "/api"`: the folder with its own address, and still not `/apidocs` or `/api-keys` (before
0.1.0-alpha.168 it took those as well). The site's access rules, passwords and refused paths are
checked before any location, so they cover `/api/` too.

**Check it.**

```sh
agensio ctl path-check shop.example.com /api/rooms         # goes to the application (location /api/, proxy)
agensio ctl path-check shop.example.com /api/export.php    # the same: the proxied prefix takes its whole subtree
agensio ctl path-check shop.example.com /api               # WordPress
```

**On a managed site.** No field of `site-update` adds a location. Root writes it into the
site's root additions file, beside the managed file; the control plane never writes or reads
it. It must be root's and writable by nobody else:

```sh
cat > /etc/agensio/sites.d/shop.example.com.root.toml <<'EOF'
site = "shop.example.com"

[[location]]
path = "/api/"
upstream = "http://127.0.0.1:4000/"
EOF
agensio reload
agensio ctl site shop.example.com     # root_additions: the file and the location it added
```

A location there at a path the preset already has (`/`, say) replaces the preset's own.

**MCP:** `site_show` names the site's root additions file; the agent hands the block to root,
since no tool writes it, then checks with `path_check`.

**Reference:** [Reverse proxy](../configuration.md#12-reverse-proxy) (target),
[Locations](../configuration.md#6-locations-the-reference),
[root additions](../configuration.md#15-control-socket).

## An application on a unix socket

**When:** the host has applications of several accounts, and no other account may open yours: a port of
`127.0.0.1` is open to every program of the host, a socket's file has an owner and a mode.

```toml
# /etc/agensio/sites.d/notes.example.com.toml
[[site]]
server_name = ["notes.example.com"]
tls = { cert = "/etc/ssl/notes.example.com/fullchain.pem", key = "/etc/ssl/notes.example.com/privkey.pem" }
app = "proxy"
root = "/var/www/notes.example.com/app"     # the project, the account's
user = "notes"                              # the account the application runs as
upstream = "unix:/run/notes/app.sock"       # where the application listens
```

```
# /etc/tmpfiles.d/notes.conf: root makes the directory at every boot (systemd-tmpfiles --create makes it now).
# 2750 and the group agensio: agensio reaches the socket, no other account does.
d /run/notes 2750 notes agensio -
```

The application opens the socket with the umask `007` (`gunicorn --bind unix:/run/notes/app.sock --umask 007`;
`UMask=0007` in a systemd unit): the file is then `0660`, and the directory gives it the group `agensio`.

**What it does.** agensio is in the group of the directory and of the socket, so it reaches the application; the host's other
accounts are kept out by the system. Give the application a login of its own even when agensio asks for a password
in front of it: the configuration guide says [what a socket does not keep apart](../configuration.md#11-hosting-one-user-per-site).

**Check it.**

```sh
agensio -t -c /etc/agensio/agensio.toml      # warns when nothing listens there, or when agensio may not open it
sudo -u nobody curl --unix-socket /run/notes/app.sock http://localhost/      # another account: no connection
```

**On a managed site.** A new site on a socket waits for your approval, since agensio's account may reach sockets that
yours does not:

```sh
agensio ctl site-create --domain notes.example.com --app proxy --root /var/www/notes.example.com/app --user notes --upstream unix:/run/notes/app.sock --https auto --yes --reason "the notes application"
```

**MCP:** `site_create` with `app` "proxy", `root`, `user` and `upstream` "unix:/run/notes/app.sock"; it answers `pending: true`.

**Reference:** [Hosting: one user per site](../configuration.md#11-hosting-one-user-per-site),
[Approvals](../approvals.md).

## Two application servers with passive health

**When:** the application runs as two processes (to restart one at a time, or on two hosts),
and a process that is down should be skipped.

```toml
# /etc/agensio/sites.d/app.example.com.toml
[[site]]
server_name = ["app.example.com"]
tls = { cert = "/etc/ssl/app.example.com/fullchain.pem", key = "/etc/ssl/app.example.com/privkey.pem" }
app = "proxy"
upstream = ["http://127.0.0.1:3000", "http://127.0.0.1:3001"]   # round-robin
proxy = { max_fails = 3, fail_timeout = 10 }                     # the defaults, written out
```

**What it does.** Each worker sends requests to the members in turn. A member that refuses the
connection costs the client nothing: nothing was sent, so the request moves to the next member
at once, whatever its method. After `max_fails` failures in a row a worker skips that member
for `fail_timeout` seconds, then tries it again; when every member is down, the one marked
longest ago is tried anyway. A failure is a refused connection, a timeout, a failed TLS
handshake, a connection closed before the answer ended or an answer that is not HTTP; an answer
the application gives, a `500` included, is a success, and an answer agensio refuses for its
size (a head over `head_max`: a `502`) counts neither way. Once bytes went out, only a GET or HEAD
moves to the next member, so a POST is never delivered twice. Each worker keeps its own count,
and each member has its own pool with the location's limits. No weights and no active health
checks.

So processes can be restarted one at a time without clients noticing, as long as each finishes
the requests it holds before it exits: new requests meet the stopped one, are refused, and go
to the other. Members on other hosts are written the same way, by address
(`"http://198.51.100.11:3000"`); every member must have the same path part.

**Check it.**

```sh
agensio -t --explain -c /etc/agensio/agensio.toml | grep '^upstream'   # both members, on every proxy location
agensio ctl logs --level warn --since 1h | grep -E 'marked down|is back'
```

**On a managed site.** `site-create --upstream` takes one address. A group is a `/` location
with the `upstream` list in the site's root additions file (see
[one path of a PHP site](#one-path-of-a-php-site-sent-to-another-service)), which replaces the
preset's `/`. What a rails, redmine, node, django or wagtail preset refuses holds all the same
(`refuse_preset` in `agensio ctl site`), and `site-unit` renders a unit for the first member only.

**MCP:** `site_show` lists the upstreams in force.

**Reference:** [Reverse proxy](../configuration.md#12-reverse-proxy) (groups).

## Fewer connections to the application: a pool shared by the workers

**When:** the server has many workers and the application behind it pays for every open
connection (a thread or a process each), or agensio proxies to many origins, or the origin is
reached over HTTPS and every new connection costs a handshake.

```toml
# /etc/agensio/sites.d/app.example.com.toml
[[site]]
server_name = ["app.example.com"]
tls = { cert = "/etc/ssl/app.example.com/fullchain.pem", key = "/etc/ssl/app.example.com/privkey.pem" }
app = "proxy"
upstream = "http://127.0.0.1:3000"
proxy = { pool = "shared" }      # idle connections to the application belong to all workers
```

**What it does.** By default each worker keeps its own idle connections to the application, so
a server with twelve workers can hold twelve idle connections where one would do. With
`pool = "shared"` an idle connection to an application a worker asks seldom waits in one store
for the whole server, and the next worker that needs one takes it. An application under steady
load (a worker asking it about a thousand times a second or more) keeps its connections in the
worker, as without the key, so the busy case costs nothing. `max_idle` and `idle_timeout` bound
the store; `max_connections` and the queue stay per worker.

Easy to get wrong: it does not lower what the application sees under load, when every worker
has requests in flight at once; that is `max_connections`, per worker. And it is for proxied
applications: PHP's connections are not shared.

**Check it.**

```sh
agensio -t -c /etc/agensio/agensio.toml
agensio ctl status | python3 -c 'import json,sys; print(json.load(sys.stdin)["upstream_pool"])'
# {"shared": [{"origin": "127.0.0.1:3000", "idle": 1, "given": 412, "taken": 409, "expired": 2, "dead": 0}]}
ss -Htn state established '( dport = :3000 )' | wc -l      # the connections the application holds
```

**On a managed site.** It is one of the site's settings:

```sh
agensio ctl site-update app.example.com --set proxy_pool=shared --yes --reason "fewer idle connections to the application"
agensio ctl settings app.example.com      # proxy_pool: shared, source: site
```

**MCP:** `site_update` with `settings` `{ "proxy_pool": "shared" }`; `site_settings_list` shows
the value in force and `server_status` what the store does.

**Reference:** [Reverse proxy](../configuration.md#12-reverse-proxy) (shared connections).

## An origin over HTTPS

**When:** the application only speaks HTTPS (an appliance, a container image built that way),
or it runs on another host and the traffic between crosses a network you do not control.

```toml
# /etc/agensio/sites.d/reports.example.com.toml
[[site]]
server_name = ["reports.example.com"]
tls = { cert = "/etc/ssl/reports.example.com/fullchain.pem", key = "/etc/ssl/reports.example.com/privkey.pem" }
app = "proxy"
upstream = "https://127.0.0.1:8443"   # another host is written the same way, by address
proxy = { tls = { ca = "/etc/ssl/internal-ca.pem", server_name = "reports.internal.example.com" } }
```

**What it does.** agensio talks TLS to the origin and keeps the connections open, so a
handshake is paid once per pooled connection, not per request. The origin's certificate is
verified against `ca` (without it, the system's store), and `server_name` is both the name sent
in SNI and the name the certificate must carry (one host name, written without a final dot; for a
wildcard certificate, a name it covers, never the `*.` pattern: `agensio -t` refuses both). Set it: an upstream is always an IP address,
and without `server_name` the certificate must name that address (`IP:127.0.0.1`), which most
certificates do not, so the request is a `502` logged as `tls_error` with the line saying so.
Each TLS policy keeps its own connections: a location with `verify = false` never lends one to
a location that verifies.
`agensio -t` only checks that something listens; the certificate is checked by the first
request.

For an origin on this host with a certificate it made itself, `tls = { verify = false }`
accepts any certificate. Across a network that gives up what TLS was for; give the origin's
own certificate as `ca`, and the name it carries as `server_name`, instead.

**Check it.**

```sh
openssl s_client -connect 127.0.0.1:8443 -servername reports.internal.example.com -verify_hostname reports.internal.example.com -CAfile /etc/ssl/internal-ca.pem </dev/null | grep 'Verify return code'   # 0 (ok)
curl -sI https://reports.example.com/ | head -1
agensio ctl logs --level error --since 1h | grep tls_error
```

**On a managed site.** No field covers `proxy.tls`: root writes a `/` location with the
`upstream` and the `proxy` table above into the site's root additions file (see
[one path of a PHP site](#one-path-of-a-php-site-sent-to-another-service)).

**Reference:** [Reverse proxy](../configuration.md#12-reverse-proxy) (TLS to the origin).

## Choose the headers the origin and the client see

**When:** an origin expects its own host name or a field of its own, a second service reads RFC
7239 `Forwarded`, or answers carry fields that name the software behind.

```toml
# /etc/agensio/sites.d/portal.example.com.toml
[[site]]
server_name = ["portal.example.com"]
tls = { cert = "/etc/ssl/portal.example.com/fullchain.pem", key = "/etc/ssl/portal.example.com/privkey.pem" }
app = "proxy"
upstream = "http://127.0.0.1:8080"
proxy = { host = "portal.internal.example.com", request_headers = { "X-Portal" = "$scheme://$host" }, hide = ["X-Powered-By", "X-AspNet-Version"] }

[[site.location]]
path = "/partners/"
upstream = "http://127.0.0.1:8090"
proxy = { host = "pass", forwarded = "forwarded", request_headers = { "X-Gateway" = "portal" } }   # X-Portal and hide still apply
```

**What it does.** By default the origin gets the client's `Host`, `X-Forwarded-For`,
`X-Forwarded-Proto` and `X-Real-IP`; from a client that is not in `trusted_proxies`, those fields
are replaced, never appended to, and the fields in which a CDN names the client
(`CF-Connecting-IP`, `True-Client-IP`, `Client-IP` and the like) are dropped, so nobody chooses
the address the application sees. A field whose name holds anything but letters, digits and `-`
never reaches the origin, from anyone (Rack and Puma would read `Client_IP` as `Client-IP`, PHP
`Client.IP` too), and there is no switch to pass one: a client that needs a field of its own
names it with `-`. Here the main origin gets `Host: portal.internal.example.com` and, because
Host was rewritten, `X-Forwarded-Host: portal.example.com`. An application that builds links
from `Host` then shows its internal name in its pages; its redirects come back to the site,
since a redirect to the name given as `host`, like one to the origin's address
(`http://127.0.0.1:8080/...`), points at the origin and is rewritten (before 0.1.0-alpha.71 only
the address was). Keep `host = "pass"` unless the origin refuses other names.

`request_headers` sets fields on every request to the origin, with `$host`, `$remote_addr` (the
client, behind trusted proxies the forwarded one), `$remote_user` (who gave the site's password,
[an example](protection.md#a-password-in-front-of-a-proxied-tool-that-wants-the-users-name)), `$scheme`, `$server_name` and `$server_port`;
the client's own copy of such a field is dropped, so nobody can send one of their choice, and
`""` removes a client's field (`"X-Real-IP" = ""` stops agensio's own). A location's `proxy`
table changes only what it names: its request headers join the site's field by field, so
`/partners/` gets `X-Portal` and `X-Gateway` (nginx's `proxy_set_header` drops the outer ones).
`forwarded = "forwarded"` sends `Forwarded: for=...;proto=https;host=...` instead of the
`X-Forwarded-*` fields; `"both"` sends both, `"off"` neither. `hide` takes fields out of the
answers; `Server` and `Date` are always agensio's own.

`X-Forwarded-*`, `Forwarded` and `Host` are agensio's own: `host` and `forwarded` choose them.
One of them named in `headers` replaces agensio's line of that name, so the origin gets it once
with the configured value (before 0.1.0-alpha.71 it got both lines).

**Check it.**

```sh
agensio -t --explain -c /etc/agensio/agensio.toml | grep '^proxy = '   # host, forwarded, the merged headers, hide: every key in effect
curl -sI https://portal.example.com/ | grep -i -E 'x-powered-by|x-aspnet'   # nothing
```

**Reference:** [Reverse proxy](../configuration.md#12-reverse-proxy) (what the origin sees,
what the client sees), [Behind a reverse proxy or load balancer](../configuration.md#10-behind-a-reverse-proxy-or-load-balancer).

## Stream server-sent events and long downloads

**When:** an application pushes events (`text/event-stream`), produces large exports that take
a while, or reads uploads as they arrive.

```toml
# /etc/agensio/sites.d/dashboard.example.com.toml
[[site]]
server_name = ["dashboard.example.com"]
tls = { cert = "/etc/ssl/dashboard.example.com/fullchain.pem", key = "/etc/ssl/dashboard.example.com/privkey.pem" }
app = "proxy"
upstream = "http://127.0.0.1:3000"

[[site.location]]
path = "/events/"
handler = "proxy"                                    # the site's upstream; without it this location would serve files
proxy = { buffering = false, read_timeout = 300 }    # each event as it comes; the longest silence between two

[[site.location]]
path = "/exports/"
handler = "proxy"
proxy = { buffering = false }                        # bytes reach the client while the export is made

[[site.location]]
path = "/import/"
handler = "proxy"
proxy = { request_buffering = false }                # the application reads the upload as it arrives
```

**What it does.** By default agensio collects the whole answer (1 MB in memory, then a
temporary file) before sending it, so a slow client never holds the application. An event
stream does not end, so buffered, nothing reaches the browser until the temporary file holds
1 GB (`buffer_file_max`). With `buffering = false` each piece is passed on as it arrives, at
the client's pace: the application waits while the client is slow. `read_timeout` is the
longest wait between two pieces from the application; the stream is cut after it, so keep it
above the application's heartbeat interval. agensio does not read an `X-Accel-Buffering: no`
field from the application (nginx's per-answer switch): the location decides.
`request_buffering = false` hands the body over as it arrives instead of collecting it first;
`max_body_size` still applies.

A location with a `proxy` table needs `upstream` or `handler = "proxy"` (with no `upstream` it
uses the site's, and the application is asked for the same page as without the location, also
when the site's `upstream` has a path): without either it is refused, as a `fastcgi` table without `handler =
"fastcgi"` is (before 0.1.0-alpha.71 it loaded as a static location serving the site's files,
and `agensio -t` said nothing).

**Check it.**

```sh
curl -sN --max-time 20 https://dashboard.example.com/events/stream     # events appear one by one
agensio -t --explain -c /etc/agensio/agensio.toml | grep -A4 '^path = "/events/"'   # handler = "proxy"
```

**On a managed site.** The streamed paths are a field of the site and the timeout one of its
settings; the rest of the site stays buffered:

```sh
agensio ctl site-update dashboard.example.com --stream-path /events/ --stream-path /exports/ --set proxy_read_timeout=300 --yes --reason "events and exports go out as they are made"
agensio ctl site dashboard.example.com        # stream_paths, and the two locations from them with buffering false
agensio ctl settings dashboard.example.com    # proxy_read_timeout: 300, source: site
```

`proxy_read_timeout` is the whole site's here, where the file above gave it to `/events/` alone.
An application that streams everything takes `--set proxy_buffering=off` instead of a list of
paths. `request_buffering = false` (the `/import/` location) has no field: that location goes into
the site's root additions file (see
[one path of a PHP site](#one-path-of-a-php-site-sent-to-another-service)).

**MCP:** `site_update` with `stream_paths` `["/events/", "/exports/"]` and `settings`
`{ "proxy_read_timeout": 300 }`; `site_show` lists the paths and the locations they became,
`site_settings_list` the value in force.

**Reference:** [Reverse proxy](../configuration.md#12-reverse-proxy) (options, and the managed
site's settings), [Customising a preset](../configuration.md#5-customising-a-preset) (the same on
a PHP site).

## A legacy CGI script

**When:** an old tool ships as CGI scripts (a report, a statistics page) and has to keep
running next to the site.

```toml
# /etc/agensio/sites.d/tools.example.com.toml
[[site]]
server_name = ["tools.example.com"]
tls = { cert = "/etc/ssl/tools.example.com/fullchain.pem", key = "/etc/ssl/tools.example.com/privkey.pem" }
root = "/var/www/tools.example.com/web"
user = "tools"                                 # the scripts run as this account, never as the server's

[[site.location]]
path = "/cgi-bin/"
alias = "/var/www/tools.example.com/cgi-bin"   # scripts only: every file here is run, never served
index = ["index.cgi"]                          # what /cgi-bin/ runs (index.cgi is the default; name another here)
cgi = { env = { "APP_ENV" = "production" } }

[[site.location]]
path = "/stats/"
alias = "/var/www/tools.example.com/stats"
cgi = { interpreter = "/usr/bin/perl" }        # for scripts that are not executable themselves
```

**What it does.** A request under a CGI location starts a process: the script is the longest
leading part of the path that names a file, the rest is `PATH_INFO`
(`/cgi-bin/report.cgi/2026`), and a directory runs the location's first `index`. The process
runs in the script's directory with the CGI variables, the location's `env` and a plain
`PATH` (one of your own in `env` takes its place); the request body is its standard input and its output is the answer; its standard
error goes to the error log. At most 8 processes per worker and location run at once and 32
wait (a `503` beyond); a script silent for 30 s is ended with what it started (`504`).

The scripts run as the site's `user`, as its PHP does, so a script that somebody takes over has that
site and nothing else. On a server started as root a CGI site without `user` is refused, and so is a
folder of scripts that another account owns or may write in (`chown -R tools:agensio
/var/www/tools.example.com`, directories `2750`).

Easy to get wrong: `env` is for names of your own; one that tells a script about its request (`HTTPS`,
`REMOTE_USER`, any `HTTP_...`) is refused when the file is loaded, since agensio sets it. And every file
under the location is run, a stylesheet or an image included, so
keep only scripts there; and a script without its execute bit is a `502` (`Permission denied` in the
error log), unless the location names an `interpreter`.

**Check it.**

```sh
agensio -t -c /etc/agensio/agensio.toml                       # the account, the folders and their owners
agensio ctl path-check tools.example.com /cgi-bin/report.cgi   # runs /cgi-bin/report.cgi
curl -s https://tools.example.com/cgi-bin/report.cgi/2026 | head
agensio ctl logs --level warn --since 1h | grep 'cgi '        # what the scripts wrote to standard error
```

**On a managed site.** These locations go into the site's root additions file (see
[one path of a PHP site](#one-path-of-a-php-site-sent-to-another-service)). Their scripts run as the
site's own account; a site made without one gets it first:

```sh
agensio ctl site-update tools.example.com --user tools --yes
```

**Reference:** [CGI](../configuration.md#13-cgi).
