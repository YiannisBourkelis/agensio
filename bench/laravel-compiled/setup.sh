#!/usr/bin/env bash
# The test bed for Laravel's compiled frameworks (reports/Laravel Rust and Laravel Go.md): one Laravel
# Rust application and one Laravel Go application, each created by Laravel's own tool (`laravel new`),
# given the production settings their deployment guides ask for, and built the way those guides say.
# Nothing is vendored: the applications land in apps/rust and apps/go, the toolchains' caches in cache/,
# both ignored by git. bench/laravel-compiled/run.sh measures them.
#
# What is changed in an application after `laravel new`, and why (everything else is as created):
#   - the database: SQLite in place of PostgreSQL, the documented switch, so the bed needs no database
#     server. No row of run.sh touches the database;
#   - sessions in the cookie (SESSION_DRIVER=cookie) in place of the database: with the database driver
#     every page would read and write a session row, and the rows would measure SQLite;
#   - the proxy in front is trusted at 127.0.0.1 (trust_proxies in src/app.rs, Proxies in
#     bootstrap/app.go), as "Behind a load balancer" of each deployment guide says;
#   - APP_ENV=production, APP_DEBUG=false, LOG_LEVEL=warning, and APP_URL=http://127.0.0.1, the host
#     every server of the bed is asked for (in production a request for any other host is a 400);
#   - four routes of the bed's own on the stateless api group, which tests/laravel-compiled.sh asks to check
#     what the deployment guides promise behind a proxy (run.sh's rows never ask them): /api/bed/ip (the
#     client's address, whether the request was secure, the origin the application believes), /api/bed/slow
#     (three seconds, for a stop that lets requests finish), /api/bed/events (three server-sent events a
#     second apart) and POST /api/bed/upload (a form with one file, `file`, read through the framework's
#     own upload type; the size it received).
#
# usage: bench/laravel-compiled/setup.sh [rust] [go]     (default: both)
#   REBUILD=1  build the binaries and the frontend again even when they are there
# Needs docker. The first run downloads the toolchain images and every dependency: about ten minutes.
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"
BED=$(pwd)
IMAGE=agensio-laravel-compiled
KINDS=("$@"); [ ${#KINDS[@]} -gt 0 ] || KINDS=(rust go)
for k in "${KINDS[@]}"; do case $k in rust|go) ;; *) echo "setup: no application named $k (rust, go)"; exit 2 ;; esac; done
command -v docker > /dev/null || { echo "setup: needs docker"; exit 2; }
docker image inspect $IMAGE > /dev/null 2>&1 || docker build -q -t $IMAGE "$BED" > /dev/null
mkdir -p "$BED/apps" "$BED/cache/home"

# One command in the toolchain image, as the calling user, in an application's directory (or apps/).
tool() {  # directory under apps ("" for apps itself), command...
  local dir=$1; shift
  docker run --rm --init --memory "${MEM:-18g}" --memory-swap "${MEM:-18g}" -u "$(id -u):$(id -g)" \
    -e HOME=/cache/home -e CARGO_HOME=/cache/cargo -e GOPATH=/cache/go -e GOCACHE=/cache/go-build \
    -e npm_config_cache=/cache/npm -e CARGO_NET_RETRY=10 \
    -v "$BED/cache:/cache" -v "$BED/apps:/apps" -w "/apps/$dir" $IMAGE "$@"
}
# KEY=value in an application's .env: replaced where the key is set, added where it is not.
set_env() {  # file key value
  if grep -q "^$2=" "$1"; then sed -i "s|^$2=.*|$2=$3|" "$1"; else printf '%s=%s\n' "$2" "$3" >> "$1"; fi
}
# A source edit that must find its place exactly once: a new starter that moved it stops the setup here.
edit_once() {  # file, python regex, replacement
  python3 - "$1" "$2" "$3" <<'PY'
import re, sys
path, pattern, replacement = sys.argv[1:4]
text = open(path).read()
new, n = re.subn(pattern, replacement, text, count=2)
if n != 1:
    sys.exit(f"setup: {path}: expected one place for /{pattern}/, found {n}; the starter has changed")
open(path, "w").write(new)
PY
}
production_env() {  # application directory
  local env=$1/.env
  set_env "$env" APP_ENV production
  set_env "$env" APP_DEBUG false
  set_env "$env" APP_URL http://127.0.0.1
  set_env "$env" LOG_CHANNEL stderr
  set_env "$env" LOG_LEVEL warning
  set_env "$env" SESSION_DRIVER cookie
}

for kind in "${KINDS[@]}"; do
  app=$BED/apps/$kind
  routes_added=
  if [ ! -d "$app" ]; then
    echo "setup: laravel new $kind --$kind (downloads the starter, its dependencies, and compiles it once)"
    tool "" laravel new "$kind" "--$kind" > "$BED/cache/new-$kind.log" 2>&1 || { tail -20 "$BED/cache/new-$kind.log"; exit 1; }
  fi
  if [ ! -f "$app/.bed" ]; then
    echo "setup: $kind: the bed's settings"
    case $kind in
      rust)
        edit_once "$app/Cargo.toml" '"database-postgres"' '"database-sqlite"'
        edit_once "$app/src/app.rs" '(\.with_middleware\(\|middleware, _\| \{\n)' '\1            middleware.trust_proxies(["127.0.0.1"]);\n'
        set_env "$app/.env" DB_CONNECTION sqlite
        set_env "$app/.env" DATABASE_URL 'sqlite://storage/app/database.sqlite?mode=rwc'
        mkdir -p "$app/storage/app" ;;
      go)
        edit_once "$app/bootstrap/app.go" '"go\.laravel\.com/db/postgres"' '"go.laravel.com/db/sqlite"'
        edit_once "$app/bootstrap/app.go" 'postgres\.Driver' 'sqlite.Driver'
        edit_once "$app/bootstrap/app.go" '(Middleware: func\(m \*laravel\.Middleware, cfg \*config\.Config\) \{\n)' '\1\t\t\tm.Proxies = []string{"127.0.0.1"}\n'
        set_env "$app/.env" DATABASE_URL 'sqlite:storage/database.sqlite'
        tool "$kind" go mod tidy > "$BED/cache/tidy-$kind.log" 2>&1 || { tail -20 "$BED/cache/tidy-$kind.log"; exit 1; } ;;
    esac
    production_env "$app"
    date -u +%Y-%m-%dT%H:%M:%SZ > "$app/.bed"
  fi
  if [ ! -f "$app/.bed-routes" ]; then
    echo "setup: $kind: the bed's routes"
    case $kind in
      rust)
        edit_once "$app/src/routes/api.rs" '(use serde_json::json;\n)' '\1use laravel::http::UploadedFile;\nuse laravel::http::sse::EventStream;\nuse laravel::task;\nuse laravel::validation::{Valid, Validate};\n'
        edit_once "$app/src/routes/api.rs" '(route\.get\("/version"[^\n]*\n)' '\1    route.get("/bed/ip", async |request: Request| Json(json!({ "ip": request.ip().to_string(), "secure": request.is_secure(), "origin": request.origin().to_string() })));\n    route.get("/bed/slow", async || { task::sleep(3.seconds()).await; "slow done\\n" });\n    route.get("/bed/events", async || EventStream::channel(async move |sender| {\n        for i in 1..=3 {\n            sender.send(format!("tick {i}")).await?;\n            task::sleep(1.seconds()).await;\n        }\n        Ok(())\n    }));\n    route.post("/bed/upload", async |Valid(form): Valid<BedUpload>| Json(json!({ "bytes": form.file.size() })));\n'
        cat >> "$app/src/routes/api.rs" <<'RS'

// The bed's upload (bench/laravel-compiled/setup.sh): a form with one file, read the framework's way, its size answered.
#[derive(serde::Deserialize, Validate)]
#[validate(anyone)]
struct BedUpload {
    #[validate(required)]
    file: UploadedFile,
}
RS
        ;;
      go)
        edit_once "$app/routes/api.go" '(import \(\n)' '\1\t"fmt"\n\t"time"\n\n'
        edit_once "$app/routes/api.go" '(\troute\.Get\("/version", version\)\n)' '\1\troute.Get("/bed/ip", bedIP)\n\troute.Get("/bed/slow", bedSlow)\n\troute.Get("/bed/events", bedEvents)\n\troute.Post("/bed/upload", bedUpload)\n'
        cat >> "$app/routes/api.go" <<'GO'

// The bed's routes (bench/laravel-compiled/setup.sh): what the application believes of a request, a slow one, an event
// stream, and a form with one file, read the framework's way, its size answered.
func bedIP(r *web.Request) *web.Response {
	return web.JSON(map[string]any{"ip": r.IP(), "secure": r.IsSecure(), "origin": r.Root()})
}

func bedSlow(*web.Request) *web.Response {
	time.Sleep(3 * time.Second)
	return web.Text("slow done\n")
}

func bedEvents(*web.Request) *web.Response {
	return web.StreamEvents(func(send func(web.Event) error) error {
		for i := 1; i <= 3; i++ {
			if err := send(web.Event{Data: fmt.Sprintf("tick %d", i)}); err != nil {
				return err
			}
			time.Sleep(time.Second)
		}
		return nil
	})
}

type bedUploadForm struct {
	File *web.Upload `json:"file"`
}

func bedUpload(r *web.Request) *web.Response {
	form, err := r.Bind[bedUploadForm]()
	if err != nil {
		return web.Fail(err)
	}
	if form.File == nil {
		return web.JSON(map[string]any{"bytes": 0})
	}
	return web.JSON(map[string]any{"bytes": form.File.Size})
}
GO
        ;;
    esac
    date -u +%Y-%m-%dT%H:%M:%SZ > "$app/.bed-routes"
    routes_added=1
  fi
  bin=$app/target/release/rust; [ "$kind" = go ] && bin=$app/app
  if [ ! -x "$bin" ] || [ ! -d "$app/public/build" ] || [ -n "${REBUILD:-}" ] || [ -n "$routes_added" ]; then
    echo "setup: $kind: npm run build, then the release binary"
    case $kind in
      rust) tool "$kind" sh -c 'npm run build && cargo build --release' > "$BED/cache/build-$kind.log" 2>&1 ;;
      go) tool "$kind" sh -c 'npm run build && go build -o app .' > "$BED/cache/build-$kind.log" 2>&1 ;;
    esac || { tail -30 "$BED/cache/build-$kind.log"; exit 1; }
  fi
  # The versions a result names: read from what was built, never typed.
  {
    echo "laravel_cli=$(tool "" laravel --version 2>/dev/null | head -1)"
    case $kind in
      rust) echo "framework=laravel-rust $(awk '/^name = "laravel-rust"$/ {getline; gsub(/version = |"/, ""); print; exit}' "$app/Cargo.lock")"
            echo "toolchain=$(tool "" rustc --version)"
            echo "build=cargo build --release (the starter's profile)" ;;
      go)   echo "framework=go.laravel.com $(awk '$1 == "go.laravel.com" {print $2; exit}' "$app/go.mod")$(awk '$1 == "require" && $2 == "go.laravel.com" {print $3; exit}' "$app/go.mod")"
            echo "toolchain=$(tool "" go version)"
            echo "build=go build -o app ." ;;
    esac
    echo "node=$(tool "" node --version)"
    echo "binary=${bin#"$app"/} $(stat -c %s "$bin") bytes"
  } > "$app/.bed-versions"
  echo "setup: $kind ready: $(grep '^framework=' "$app/.bed-versions" | cut -d= -f2), $(grep '^binary=' "$app/.bed-versions" | cut -d= -f2)"
done
