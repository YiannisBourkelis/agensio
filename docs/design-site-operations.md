# Design: applications beyond PHP through the control plane (F12 files, F13 tasks, F14 services)

Status: decided with the owner on 2026-09-26 (section 10 lists every decision). F13, the
first step of section 9, was built the same day (section 12 says what changed from this
plan and what the work found); the rest follows the order of section 9, one step per
commit with its tests, its documentation and its security-page rows. Written from
the live report against 0.1.0-alpha.23 (`ag5.example.com`, Rails 8 under Puma behind
`app = "proxy"` with its own account `ag5`, on the test VPS) and the owner's requirements:
an MCP client in the admin role installs a Rails application, runs its commands, manages
the site's files and can delete a site with its files, all as the site's account and never
as root, without a terminal. Findings 1 and 2 of the report were fixed the same day (the
pool derivation, `CHANGELOG.md` alpha.24).

## 0. The report against the code

| report | verdict | where |
|---|---|---|
| 1. `php_tmp_missing` at error severity on a proxy site with a user | confirmed, fixed | `parse_pool` (`config.cpp`) derived a pool for every site with `user` and no `php.socket`, whatever its `app`; health then looked for the PHP directory of a Rails site. Now only a PHP preset, or a `handler = "fastcgi"` location without a socket of its own, derives one; pool keys on any other site are refused naming the rule |
| 2. `pools_stale` after creating a proxy site | confirmed, fixed | the same cause: `generated_pools` listed the Rails site, so `write_pools` wanted to write `agensio-ag5.conf` and reload php-fpm, and `agensio pools` would have done exactly that. `site_create` itself skipped the pool for a proxy site (`finish_pool` tests the app), which is why no file existed: the loader and the control plane disagreed |
| 3. no finding for an unreachable upstream | confirmed | `health` (`control/commands.cpp`) has no probe; section 6 |
| 4. what `root` means on a proxy site | answered | it is the site's directory, and nothing is served from it: the preset's `/` location is `handler = "proxy"` (`apply_preset`), so the static handler never sees that root. It is what `site_install` fills (`project_root`), what the hosting rules check (owner, mode, secrets), what `site_create` lays out `2750 user:<server group>`, and what sections 3 to 5 use as the working directory. A Rails project directory there exposes nothing today; the docs say only "root is not needed", which is what the report read. What is missing is serving `public/` from disk, and a guard against an `app` flip that would serve the project; section 7 |
| A. an application process as a first-class thing | decided | section 5 |
| B. framework commands without a general exec tool | decided, every constraint of the report kept | section 4 |
| owner: file operations as the site's account | decided | section 3 |
| owner: delete a site with its files, recoverable | decided | section 3b |
| owner: know when the application's port is reachable from outside | decided | section 6 |

## 1. Goal and non-goals

Goal: through `agensio mcp` (or `agensio ctl`) as admin, and nothing else:

1. create the site (exists);
2. put the application there: `rails new`, or an archive (`site_install`, exists);
3. run its preparation: `bundle install`, `db:prepare`, `assets:precompile`;
4. run and supervise its server (Puma), see its logs and its memory;
5. read, write, create, move and delete the site's files;
6. delete a site together with its files, and get them back for thirty days;
7. learn from `health` that the application is down, or reachable from the network
   without agensio in front, before a visitor does.

Every step runs as the site's account. Root work happens only inside the provisioning
helper's fixed vocabulary. Every action is one audit line with the caller's uid and
reason. Nothing general exists anywhere: no command string, no shell, no path outside the
site, no program the caller names.

Non-goals: a command runner or a terminal; installing packages (ruby, node, build tools
are root's, handed back as `run_as_root` commands as prerequisites are today); running
anything the caller sent as root; changing the request path (the A/B gate stays flat;
only section 7 touches it, behind a key).

## 2. The trust model, unchanged

Three parties, as in `docs/security-control-plane.md`: the peer on the control socket
with its role; the server process, unprivileged after the drop; the helper, root, one
socketpair, a fixed vocabulary validated again inside (`provision::validate`). Everything
below is:

- a new helper operation, validated inside the helper, executed in a child that has
  become the site's account (`run_as_account`: `setgroups`, `setgid`, `setuid`, root not
  regainable) under the account rule of row 19: the site's `user`, else the owner of the
  site's directory when it is a site account (`nologin`, home in the state directory) or
  the server's own; root, a login account and another site's account refused;
- without the helper (`provision = false`, or not started as root), the same code on a
  server thread as the server's own account, so it reaches only directories that account
  owns, as `site_install` does today; what needs root (units, the trash) comes back as
  commands, as today;
- never a spawn under `src/control/` (rule 11's static check); execution lives in
  `src/services/`;
- audited: operation, site, arguments, the account it ran as, the outcome.

The ceiling to state for each tool is "what the site's own application, running as that
account, can already do". A PHP site's admin already has arbitrary execution as the site
user through `site_install` (the report's point). For a Rails site the tasks of section 4
are a new capability, and the table bounds it.

## 2b. The site's directories

The recommended tree of `docs/install.md` section 3 gains one directory:

```
/var/www/<domain>/      user:agensio 2750
├── web/                the document root of a static or PHP site (`root`; Laravel: the project, public/ served)
├── app/                the application of a proxy-family site (`root`): the Rails project; app/public served (section 7)
├── log/                the site's access log (agensio:<site group> 0750)
├── private/            files the site reads and never serves (user:user 0700)
└── ssl/                certificates managed by hand (root 0700)
```

`root` names `web/` or `app/`, and everything the control plane does with a site's files
happens below `root`: installs (`project_root`), the file tools of section 3, the tasks of
section 4, the service's writable path of section 5. `site_create` suggests
`<sites_root>/<domain>/app` for `app = "rails"` and for a proxy site whose files live on
this host, `.../web` for the rest; the helper's `site_layout` creates either the same way.

Why a separate directory (the owner's point): the application's directory holds its
secrets, `config/master.key`, `.env`, `db/*.sqlite3`, and an `app` changed by mistake to
`static` or `php` would make `root` a served document root. The directory alone does not
close that, because `root` would still name `app/`, so a load rule closes it:

**`root_is_project`.** A preset that serves its root directly (`static`, `php`,
`wordpress`, `grav`, `drupal` without a `web/`) refuses a root that holds an unmistakable
project marker: `artisan`; `Gemfile` together with `config/application.rb`; `manage.py`;
`config/master.key`; `package.json` together with `node_modules/`. The message names the
framework and the fix (`app = "laravel"` or `"rails"`, or point `root` at the public
directory). `site_update` validates through the reload, so the flip is refused and undone
and nothing is served; a hand-written file fails `-t` with the same words. Softer signals
(`package.json` alone, `composer.json` with `vendor/`, a `.env`) are a `health` warning
of the same name, not a refusal, so an upgrade never stops a site that boots today. The
rule protects Laravel as much as Rails: a Laravel site flipped to `static` would serve
`config/` and `storage/logs/`.

## 3. F12: the site's files, one tool per operation

What a panel's SFTP account gives a customer, through the control plane, as the site's
account, and no login shell.

**Paths.** Relative to `root` (`project_root`), cleaned by `archive::clean_path` (no `..`,
no absolute path, no backslash, no control character), walked by the install's walk
(`openat` with `O_NOFOLLOW`, every existing component owned by the account), the leaf
opened `O_NOFOLLOW`. A symlink anywhere on the way is refused, so a link the application
planted cannot point a write outside the site; a symlink as the leaf is reported as one,
never followed, and may be deleted.

**Tools** (decision 1: one per operation, each with exact annotations, so an agent host
allows the reads without asking and confirms the rest):

| tool | method and path | role | what it does |
|---|---|---|---|
| `site_files_list` | GET `/v1/sites/NAME/files?path=` | admin | the entries of a directory: name, type, size, mode, mtime, `owner_is_site`; at most 2,000, one level; symlinks shown with their target, never followed |
| `site_file_read` | GET `/v1/sites/NAME/files?path=&read=1&offset=&tail=&base64=` | admin | a regular file as UTF-8 text, or `base64`; at most `[control] file_max` (1 MB) per call; `offset`, `tail` (bytes from the end, for a log); with `size` and `sha256` |
| `site_file_write` | POST `/v1/sites/NAME/file` op `write` | admin | `path`, `content` (text or `base64`), at most `file_max`; `overwrite`, `executable`, `if_sha256` |
| `site_file_edit` | POST, op `edit` | admin | `path`, `old`, `new`: `old` must occur exactly once; the same write path; a small change without resending the file |
| `site_dir_create` | POST, op `mkdir` | admin | `path`, `parents`; mode from the parent, set-gid bit and group from the kernel, as the install's `create_path` |
| `site_path_move` | POST, op `move` | admin | `from`, `to`: `renameat` within the site; the destination absent unless `overwrite`; directories included |
| `site_path_delete` | POST, op `delete`, `destructiveHint` | admin | `path`: a regular file, a symlink (unlinked, not followed) or an empty directory; `recursive: true` removes a tree without following symlinks, at most 10,000 entries per call, never `root` itself |

Every mutating tool takes `confirm`, `reason` and `dry_run`. Writes are created under a
temporary name `O_EXCL | O_NOFOLLOW`, `fsync`, then `linkat` (new file) or `renameat`
(`overwrite: true`), the `copy_file` pattern; mode from the directory's pattern (`0640`
in a `2750` directory), `executable: true` adds the directory's execute bits, a path in
the credential list gets `0600`, no set-uid or set-gid bit ever. `if_sha256` refuses a
write when the file changed since the caller read it; the answer carries `replaced:
{bytes, mtime, sha256}`. Answers name the account (`as`), the absolute path, bytes and
mode; every operation is one audit line, writes with the sha256 of the content. After
`write`, `edit` and `move` the credential sweep and hosting rule 3 run as they do for
`site_install` (row 24): a credential file left readable is `409` with `written: true`.

**Credential files** (decision 2). The list is `secret_paths` (the preset's secrets,
`.env*`, `.git`; Rails adds `config/master.key`, `config/credentials*`,
`config/database.yml`) plus names ending in `.key` or `.pem`. They are readable like any
other file: the admin owns the site and the SSH account behind the bridge could read them
anyway. What agensio adds is visibility of the path the bytes then take (the agent's
context, the model provider, the host's transcript, and whatever other tools the agent
host has, which agensio cannot see): a read of one is its own audit line, `credential
file read`, and the answer carries `credentials: true` so the agent knows what it holds.
`[control] reveal_secrets = false` in root's file makes such a read require
`reveal_secrets: true` on the call, for a host where the agent works next to untrusted
content; the default is `true`.

Roles (decision 7): admin for all of it, listing and reading included; a site's source and
data are the customer's, and hosting staff who watch the server have no business in it.

Ceiling: read, write and delete any of the site's files as its account, below `root`;
never another site's, never the server's own, nothing executed. The same as an SFTP login
for that account, which is the panel feature it replaces, minus the shell.

Implementation: `services/files.*` (the path rules pure and unit-tested; the operations
over an open directory descriptor, reusing `walk_dirs` and the temporary-name write of
`install.cpp`), helper operation `file_op` next to `file_copy` (validated in
`provision::validate`: site root below `sites_root`, clean relative paths, typed flags,
content size), the server thread without the helper (`install_async` grows a branch),
`ControlHandler` actions `files` (GET) and `file` (POST) under `/v1/sites/NAME/`, `agensio
ctl site-files NAME [PATH]`, `site-file-read NAME PATH [--tail N]`, `site-file-write NAME
PATH [FILE]` (content from a file or stdin), `site-file-edit`, `site-dir-create`,
`site-path-move`, `site-path-delete`; MCP tools as in the table; `docs/mcp.md`,
`docs/configuration.md` 15, security page rows, `tests/files.sh` in the root devbox with
two accounts (another account's directory refused, a planted symlink refused, modes, the
credential sweep, the audit line of a credential read), unit tests of every refusal.
About 500 lines plus tests. New keys: `[control] file_max`, `[control] reveal_secrets`,
each with its reference row and `docs/keys.md` regenerated.

The bridge's rule "files cannot travel through the bridge" narrows to "archives cannot; a
text file up to `file_max` can", in `docs/mcp.md` and the server instructions.

## 3b. F12b: deleting a site with its files, and the recycle bin

Today `site_delete` removes the site file (a `.bak` stays) and touches neither the files
nor the account. With `files: true` (marked destructive, `confirm`, `reason`) it also
moves the files away, recoverably.

- **What is moved.** The site's directory in the layout of section 2b: the first
  directory below `sites_root` on the root's path (`/var/www/example.com` for
  `root = /var/www/example.com/web`), provided no other site's root lies under it;
  otherwise `root` alone. The account's state directory (`<state_dir>/<user>`) goes with
  it when no other site uses the account.
- **Where.** The helper renames it into `<sites_root>/.trash/<domain>-<stamp>/`, same
  filesystem by construction, so the move is instant and copies nothing. The trash
  directory is `0700 root:root`: no account, and not the server, can read another
  tenant's deleted files. A manifest next to the tree keeps the site file's text, the
  spec, the original path, the account and the time.
- **What follows.** The site file is removed and the configuration reloaded; the existing
  apply steps remove the account's generated pool and unit (they already remove what the
  configuration no longer names). The account stays until the entry expires, because the
  files carry its uid and a restore needs it; the audit line says so.
- **Restore.** `site_restore DOMAIN` (admin) moves the tree back to its original path,
  refused when that path exists again, rewrites the site file from the manifest and
  reloads. `trash_list` (admin) shows entries with size and age; `trash_delete ENTRY`
  (admin, destructive) removes one now.
- **Expiry.** `[control] trash_keep`, thirty days by default; worker 0's hourly timer asks
  the helper for `trash_expire`, which removes expired entries and then the account of
  one that no site references (`account_remove`: a site account only, by the rule of
  `site_account`). The removal runs as root, walks with `O_NOFOLLOW` and never leaves the
  trash directory; the entry name is validated against the manifest before anything is
  unlinked. `health` reports `trash_size` when the trash holds more than a configurable
  share of the filesystem.

Helper operations: `site_trash`, `site_restore`, `trash_delete`, `trash_expire`,
`account_remove`; each validated inside the helper (paths below `sites_root`, entry names
of the form `<domain>-<stamp>`, accounts by the site-account rule). MCP: `site_delete`
gains `files`; `site_restore`, `trash_list`, `trash_delete`. `tests/trash.sh` in the root
devbox: delete, restore, expiry with a short `trash_keep`, the account gone afterwards,
another tenant unable to read the trash.

## 4. F13: the framework's own commands (`site_task`)

Named tasks from a table, fixed argv, typed parameters, no command string, ever. The
report's constraints are the specification; this is where each one lands.

**The table** (`src/services/tasks.*`, rows unit-tested), Rails first:

| task | interpreter | argv (fixed) | parameters | network |
|---|---|---|---|---|
| `gem_install_rails` | ruby | `gem install rails --no-document --version V` (default `~> 8.0`) into the account's `GEM_HOME` | `version` `^8(\.[0-9]{1,4}){1,3}$` | yes |
| `rails_new` | ruby | `ruby $GEM_HOME/bin/rails new . --name=NAME --database=sqlite3 --skip-git --skip-docker --skip-thruster --skip-ci` | `name` `^[A-Za-z][A-Za-z0-9_]{0,63}$` | yes |
| `bundle_install` | ruby | `bundle install` with `BUNDLE_PATH=vendor/bundle`, `BUNDLE_WITHOUT=development:test` | none | yes |
| `db_prepare`, `db_migrate` | ruby | `bundle exec rails db:prepare` / `db:migrate` | none | no |
| `assets_precompile` | ruby | `bundle exec rails assets:precompile` | none | no |
| later rows | php, node, python | `composer install --no-dev`, `php artisan migrate --force`, `php artisan key:generate --force`, `npm ci`, `npm run build`, `python3 -m venv .venv` then `.venv/bin/python -m pip install -r requirements.txt`, `manage.py migrate`, `manage.py collectstatic --noinput` | none | as marked |

The `rails new -m URL` template and every other flag are simply not in any row; the
`Gemfile` that `bundle install` honours is the site's own code and runs as the site,
which is the point of the exercise and the reason for the bounds below. Task rows belong
to a preset (decision 6): `app = "rails"` has these, `app = "proxy"` has none until a
row for its framework exists.

**Execution** (helper operation `task_run`, validated inside the helper, the child by
`run_as_account`):

- Flags never come from the caller. A parameter is validated against its row's pattern or
  range and refused by name; the argv the row builds is the argv that runs, and the answer
  and the audit line carry it.
- The account is the site's own `user`, never another (the owner's decision of 2026-12-04,
  0.1.0-alpha.156): a site without one runs no task, refused by the server before anything waits
  for a code and by the helper from the file on disk. Until then a task took the install's
  account rule, the directory's owner, which made the server's account run a site's code when
  it owned the directory (the alpha.154 trial found it for a compiled binary, 28.4). Without the
  helper a task runs as the account the server runs as, so only for a site whose `user` that is,
  never as `server.user`. Nor does such a site take an install when its preset has tasks
  (`control::account_required`: Rails, Redmine, Django, Wagtail, Node, Laravel, Laravel Rust,
  Laravel Go; the owner's decision of 2026-12-04): its files would be the server account's, and
  `site_layout` takes over the site's directories, never the files in them, so the account comes
  first. Nor a copy or a change through the file tools (section 3), for the same reason; reading
  them stays. The answers lead there before a refusal: `next_steps` of such a site say it in place of
  the task chain, and the Laravel scheduler's units are not rendered for it, as no other unit was.
- `argv[0]` is an interpreter from `[control] runtimes` (decision 5; section 4b). What
  that interpreter then loads from the site (`Gemfile`, `vendor/bundle`, `bin/rails`,
  `node_modules`) is the site's code and runs as the site. A missing interpreter answers
  the `apt install` line as `run_as_root`, the way prerequisites are handed back today.
- Working directory: `root` (`app/`), reached by the walk of row 19 and `fchdir`, so a
  symlink cannot move it. Environment: cleared, then `PATH` (the runtime's directory and
  the system directories), `HOME` = `<state_dir>/<user>` (the account's home since
  `account_add`; created `0700 <user>:<user>` by the helper when missing, with `tmp/`),
  `TMPDIR` = `<state_dir>/<user>/tmp`, `LANG=C.UTF-8`, `RAILS_ENV=production` or
  `NODE_ENV=production`, and the row's own variables (`GEM_HOME`, `BUNDLE_PATH`). Nothing
  from the caller.
- Bounds (decision 3, the first way): a wall-clock timeout per row (default 20 minutes,
  like installs; `bundle install` compiling native gems needs it), then `SIGTERM`, ten
  seconds, `SIGKILL` of the process group; `setrlimit` in the child: `RLIMIT_NPROC` 512
  for the account, `RLIMIT_NOFILE` 4,096, `RLIMIT_CORE` 0; `[control] task_limits = {
  timeout = "20m", processes = 512 }` as the ceilings. Output merged and captured up to
  64 KB (the first 16 and the last 48, the cut marked), returned with the exit status and
  the duration (since alpha.34: 1 MB kept, a summary and a 4 KB or 16 KB part in the
  answer, section 15); one task per site at a time (a lock in the helper; a second call is 409
  naming the running task). `dry_run` reports the argv, the account, the directory, the
  environment names and the limits. Memory and CPU caps come with the second way, once
  F14 brings systemd testing: the same argv as a transient unit (`systemd-run --wait
  --pipe --collect --uid --gid --working-directory -p MemoryMax= -p TasksMax= -p
  CPUQuota= -p IPAddressDeny=<the private ranges>`), the row unchanged.
- After every task: the preset's credential sweep (Rails: `config/master.key`,
  `config/credentials.yml.enc`, `config/credentials/`, `config/database.yml`, `.env*`,
  `storage/`, `db/*.sqlite3`; the row's `secrets`) to `0600` (directories `0700`), hosting
  rule 3 on what changed, the configuration validated: the row-24 pattern, so the answer
  is never an ok the validator refuses.
- Network: `gem install` and `bundle install` fetch from rubygems.org as the site's
  account. Rows are marked; `[control] task_downloads = false` refuses the marked rows (an
  air-gapped host installs an archive that carries `vendor/bundle`). The private-address
  fence of downloads cannot apply to a package manager's own connections; the transient
  unit of the second way can, as `IPAddressDeny`.

**Control API**: `POST /v1/sites/NAME/task` `{task, params, dry_run, confirm, reason}`
(admin), deferred like an install; `GET /v1/sites/NAME/tasks` (viewer): the rows the
site's `app` offers, with their parameters and marks, from the table (as `presets` is
from its table). MCP `site_task` and `site_tasks_list`; `agensio ctl site-task NAME TASK
[--param k=v] [--dry-run]`.

Ceiling: the enumerated argv of the table as the site's account, in the site's
directory, the site's own code loaded by a system interpreter. A prompt-injected agent can
run those tasks and nothing else, and the audit log names each one with what actually
ran.

### 4b. `[control] runtimes`

Tasks and services run interpreters: ruby, bundle, gem, node, npm, php, composer,
python3. Each must be a root-owned file in a root-owned directory, not under
`sites_root`, not writable by others, checked before every run; otherwise a compromised
site could plant its own `ruby` and the audit line would say "ran ruby" while it ran
anything. `[control] runtimes = { ruby = "/usr/bin", node = "/usr/bin", php =
"/usr/bin", python3 = "/usr/bin" }` are the defaults; a host with Ruby under
`/opt/rbenv/versions/3.3.6/bin` points the key there. The key lives in root's main file
only: no site file and nothing on the control socket can change it. Reference rows and
`docs/configuration.md` 15 document it.

## 5. F14: the application's process (`service = { ... }`)

What the generated pool is to php-fpm, a generated systemd unit is to Puma: rendered from
validated configuration keys by one renderer, written and reloaded by the helper,
reported by health. No `ExecStart` from the caller, ever.

```toml
[[site]]
server_name = ["ag5.example.com"]
listen = ["0.0.0.0:443"]
tls = "auto"
app = "rails"                        # section 7: proxy, app/public from disk, the Rails rows
root = "/var/www/ag5.example.com/app"    # the project directory (section 2b)
user = "ag5"
service = { runtime = "puma", workers = 2, threads = 5, memory_max = "512M", env = { RAILS_LOG_TO_STDOUT = "1" } }
# upstream is derived: unix:/run/agensio/apps/ag5/app.sock (decision 4)
```

The unit loads the site's environment file (section 13) with
`EnvironmentFile=-<config dir>/env/<site>.env`, so a secret is written once, through the
control plane, and the tasks and the process both see it; `env` below stays for the
non-secret knobs the configuration shows (`RAILS_LOG_TO_STDOUT`, `WEB_CONCURRENCY`).

Keys: `runtime` (the templates: `puma` first; then `node`, `next`, `gunicorn`,
`uvicorn`), `listen` (`"socket"`, the default where the runtime supports it, or a
loopback TCP port 1024 to 65535, unique across the host's sites, checked at load as
sockets are; anything but loopback refused), `workers`, `threads` (ranges per runtime),
`memory_max`, `tasks_max` (within `[control] service_limits`, the `site_limits` pattern,
settable through `settings`), `env` (names `^[A-Z_][A-Z0-9_]{0,63}$`, values without
control characters, 4 KB in all; `PATH`, `LD_*`, `RUBYOPT`, `RUBYLIB`, `GEM_*`,
`BUNDLE_*`, `NODE_OPTIONS`, `PYTHON*` and the other names that change what runs are
refused), `entry` for node (a clean relative path). `upstream` may still be written by
hand; with `service` it is derived from `listen`.

**Transport** (decision 4). A unix socket by default for the runtimes that support it
(Puma, gunicorn, uvicorn): file permissions decide who connects, and another tenant's
process cannot reach the application behind agensio's back, as with the pool sockets.
The socket directory `/run/agensio/apps/<user>/` is created by the helper at start and at
`service_apply`, `2750 <user>:<server group>`, so the socket the application creates
inherits the server's group; Puma's bind URL takes `umask=0117`, giving the socket
`srw-rw---- <user> <server group>`, the pool socket's pattern; the unit runs `User=<user>
Group=<the site's group>` and never carries the server's group (the pools' isolation
rule: a process in the server's group could read every site's `web/`). Loopback TCP for
the rest (`node`, `next`), the template binding `127.0.0.1` explicitly, so the
application cannot publish itself; a non-loopback address is refused at load for a
managed service. What an unmanaged application binds is section 6's business.

**The unit** (`render_service`, golden-tested like `render_pool`),
`/etc/systemd/system/agensio-app-<user>.service`: one application per account, as one
pool per account; the sites of one user share it and must agree, as they do for pools.

```ini
# generated by agensio from /etc/agensio/agensio.toml, site ag5.example.com; do not edit
[Unit]
Description=agensio application ag5 (ag5.example.com)
After=network.target agensio.service

[Service]
User=ag5
Group=ag5
WorkingDirectory=/var/www/ag5.example.com/app
Environment=RAILS_ENV=production HOME=/var/lib/agensio/ag5 TMPDIR=/var/lib/agensio/ag5/tmp BUNDLE_PATH=vendor/bundle RAILS_LOG_TO_STDOUT=1
ExecStart=/usr/bin/bundle exec puma -e production -b 'unix:///run/agensio/apps/ag5/app.sock?umask=0117' -w 2 -t 5:5
Restart=on-failure
RestartSec=2
KillMode=mixed
TimeoutStopSec=30
UMask=0027
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ReadWritePaths=/var/www/ag5.example.com/app /var/lib/agensio/ag5 /run/agensio/apps/ag5
ProtectHome=yes
RestrictSUIDSGID=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictRealtime=yes
LockPersonality=yes
CapabilityBoundingSet=
MemoryMax=512M
TasksMax=256
```

What the application writes lands under `app/`, whose set-gid bit hands the server's
group down, so uploads and logs stay readable by the server as they are for PHP.
`ExecStart` is the runtime's template with the validated values in it: puma as above;
node `<node dir>/node <entry>` with `PORT` and `HOST=127.0.0.1`; next `<node dir>/npm run
start -- -H 127.0.0.1 -p <port>`; gunicorn `<python dir>/python3 -m gunicorn -b
unix:/run/agensio/apps/<user>/app.sock -w <workers> <module>`. Nothing else reaches the
file.

**What a real application adds** (the 2026-09-27 Writebook install: web, Redis and
resque-pool, two hand-written units). Facts the renderer must carry, not tastes:

- `PATH` with the `[control] runtimes` directory first, and that directory's `bundle` in
  `ExecStart`: `bundle exec` starts `bin/rails` through `#!/usr/bin/env ruby`.
- The environment file above.
- Job processes beside the web process, as named templates like the task rows, never a
  Procfile line (a Procfile is the caller's command line, which this section rules out):
  `jobs = "solid_queue" | "resque-pool" | "sidekiq" | "good_job"`, each a fixed argv run
  as the same account with the same environment, one unit each
  (`agensio-app-<user>-jobs.service`), suggested from `Gemfile.lock`.
- Ordering after host services the application needs (`redis-server`, `postgresql`),
  from a list root keeps in the main file (`[control] service_after = ["redis-server",
  ...]`): `Wants=` starts the unit it names, so a compromised server must not name any
  unit it likes; `After=` and `Wants=` only for names on that list.
- `workers` also sets `WEB_CONCURRENCY` (an application's `puma.rb` reads it, Writebook's
  forks two thirds of the cores otherwise), and `memory_max` scales with it unless set.
- `prepare = true`: `ExecStartPre` running the `db_prepare` row's fixed argv, what
  Writebook's own `bin/start-app` does; off by default, since the task does it explicitly.

**Helper operations**: `service_apply` (the `pools_apply` shape: re-reads the
configuration itself, runs the hosting rules, renders every unit, writes the changed
ones and removes the units of sites that are gone, only files carrying the generated
header, creates the socket directories, then `systemctl daemon-reload`, `enable --now`
for new units, `restart` for changed ones; nothing from the caller but "apply");
`service_control` (`start`, `stop` or `restart` of a unit the configuration names,
refused for any other name); `service_logs` (`journalctl -u <unit> -n <N> --no-pager -q
-o short-iso`, N at most 1,000, output capped at 256 KB). Programs by absolute path with
fixed arguments, as today.

**When**: `site_create` and `site_update` with `service` apply it once the site file is
live (where `finish_pool` runs), `site_delete` removes it; `agensio services` (as
`agensio pools`) for hand-written configurations, exit 3 when something changed; `-t`
validates the keys and `--explain` prints the unit.

**health**, with no spawn in the server: `service_dead` (the unit's cgroup under
`/sys/fs/cgroup/system.slice/` missing or without a process while the configuration
expects one; fix: `site_service restart` and the journal), `service_resident`
(`memory.current` of that cgroup, the analogue of `php_pool_resident`: every managed
application with its memory), plus section 6's findings.

**Control API** (decision 7): `GET /v1/sites/NAME/service` (viewer: state from the
cgroup, memory, process count, the unit name), `GET /v1/sites/NAME/service/logs?lines=`
(operator, through the helper; a stack trace can print anything), `POST
/v1/sites/NAME/service` `{action}` (operator, `confirm`, `reason`, like a reload). MCP
`site_service` (operator: start, stop, restart), `site_service_status` (viewer),
`site_service_logs` (operator); `agensio ctl site-service NAME status|start|stop|restart|logs`.

Ceiling: start, stop and restart of the units the configuration names; unit files that
are exactly the renderer's output for the validated configuration; journal lines of those
units. A compromised server cannot name a unit, a program or an environment value the
loader did not accept.

Platform: Linux with systemd (the helper already calls `systemctl`); elsewhere the
commands come back as text, as without the helper. Tests: golden unit files;
`tests/services.sh` in a systemd-capable devbox (`agensio-devbox-systemd`: the devbox
image with systemd as PID 1, `docker run --privileged --cgroupns=host`); the live check
on the owner's host with `ag5`.

## 6. Finding 3 and the exposed port: `upstream_unreachable`, `upstream_exposed`

A prober on worker 0, every 60 seconds, for every upstream of every proxy site (TCP and
unix): an async connect with a one-second deadline, nothing sent, the socket closed;
results kept per upstream (reachable, refused, timed out, since when). `health` reads the
last results (`health_findings` takes them as an input, so it stays a pure function) and
reports `upstream_unreachable` at error severity for a site whose every upstream fails
and `upstream_degraded` (warn) for a group with a member down, naming the address and
the fix (`site_service restart` for a managed application, else "nothing is listening on
ADDRESS; start the application"). No prober when no proxy site exists; one connect per
upstream per minute; nothing on the request path. `server_status` shows the results per
site. Probing on demand when `health` is called, with a deferred reply, was considered
and rejected: health should answer at once, and "down since 03:12" is what an operator
needs.

**`upstream_exposed`** (the owner's point 4, and the report's last one). Rails' generated
`puma.rb` binds `0.0.0.0:3000`, which publishes the application next to agensio, without
its TLS, refusals and logs. The prober also reads the kernel's listening sockets,
`/proc/net/tcp` and `/proc/net/tcp6` (no process spawned), and for each TCP upstream on
this host checks the address its port is bound to. A wildcard (`0.0.0.0`, `::`) or a
non-loopback address of the host is a `warn` finding: "the application behind SITE
listens on 0.0.0.0:3000: reachable from the network unless a firewall blocks it,
bypassing agensio"; the fix names both remedies: make it listen on `127.0.0.1` or a unix
socket (a managed service always does, so the finding never fires for one), or block the
port, with the rule as `run_as_root` text in the three common spellings (`nft add rule
inet filter input tcp dport 3000 drop`, `ufw deny 3000/tcp`, `firewall-cmd
--permanent --remove-port=3000/tcp`). agensio cannot see the host's firewall from
inside, so the finding says "unless a firewall blocks it" rather than claiming exposure.

## 7. `root`, `app/`, static files from disk, `app = "rails"`

`root` stays the site's directory, the project, which is what every other part of agensio
already treats it as (installs, hosting rules, layout, the working directory of sections
3 to 5); section 2b puts it in `app/` and adds the `root_is_project` rule. Serving from
disk comes from a new key:

`static = "public"` on a proxy-family site: a directory below `root` whose files are
served before the upstream is asked. The preset adds a static `/` location with `root =
<root>/<static>`, the site's `hidden_files` policy, and `try_files = ["$uri",
"@upstream"]`: a new `try_files` step kind that hands the request, target unchanged, to
the site's upstream location (the dispatcher's hop loop already re-routes fallbacks; this
step keeps `ws.path` and selects the proxy location). POST and the other application
methods already pass a static location that has a fallback (`Dispatcher::check_method`).
Precompiled assets get their immutable `Cache-Control` from the preset (`/assets/` for
Rails) through `add_headers` (since 0.1.0-alpha.161 a preset's fields are `[[site.response_headers]]`
rules of its own, `docs/headers.md` 4.3).

Refused at load: a `static` naming `root` itself, or a directory holding one of the
`root_is_project` markers: "would serve the project; static must be its public
directory". `health` says the same for an existing site, and `detect_app` learns `rails`
(`Gemfile` with `config/application.rb`), so `site_create` suggests it and
`preset_mismatch` covers proxy-family sites too.

`app = "rails"` as a row of a new proxy-family table (`kAppPresets`, the shape of
`kPhpPresets`): `static = "public"`, the `secrets` of section 4, the immutable asset
prefixes, the task rows, the service template (`puma`), the marker for `detect_app`.
`app = "proxy"` stays as the bare form for anything generic (decision 6): any upstream,
`static` and `service` available, no task rows. Later rows (`node`, `next`, `django`) are
each a row, a fixture and a docs section, as the PHP presets are.

Performance: a dynamic request costs one cache lookup and, on a miss, one stat under the
static root before it is proxied; nginx's `try_files $uri @app` pays the same. Gate:
`bench/ab.sh <ref> -P` with a `static` site added to the proxy rows; the bare proxy rows
must stay flat, since nothing changes without the key.

## 8. What changes elsewhere

- `docs/security-control-plane.md`: rows for `file_op`, `task_run` and the runtimes rule,
  `service_apply`, `service_control`, `service_logs`, the trash operations, the prober;
  the helper section's vocabulary and its "what a compromised server gains" paragraph
  rewritten to say so.
- `src/control/mcp.cpp`: the server instructions (the Rails workflow; files through the
  file tools; "files cannot travel" narrowed to archives; credential reads are audited),
  the tool texts, a `new_app` prompt; `docs/mcp.md` table and session; the `agensio ctl`
  help.
- New keys, each with a `reference.cpp` row and `docs/keys.md` regenerated: `[control]
  file_max`, `reveal_secrets`, `trash_keep`, `task_limits`, `task_downloads`, `runtimes`,
  `service_limits`; on a site `static`, `service`. `docs/configuration.md` 4b (what
  `root` is on a proxy site, `app/`, `static`, `service`), 11 (non-PHP sites with an
  account: the home, the tasks), 15 (the commands); `docs/install.md` section 3 (the
  tree with `app/`).
- `docs/ROADMAP.md`: F12, F12b, F13 and F14 as steps; the Rails row of the application
  matrix moves from "E" to them; `bench/rails/` as the Rails test bed (a `rails new`
  application in a container, as `bench/redmine/` is Redmine).
- The devbox image gains `ruby ruby-dev bundler build-essential libsqlite3-dev
  libyaml-dev` for `tests/tasks.sh`; a systemd-capable variant for `tests/services.sh`.
- Every step: `CHANGELOG.md`, unit tests, the root-devbox suite of the step, the
  integration suite green, the sanitizer build for new parsers, and the MCP texts checked
  against what the tools do.

## 9. Order and size (decision 8)

| step | size | depends on |
|---|---|---|
| the fix of findings 1 and 2 | done 2026-09-26 | |
| F13 tasks, the Rails rows, `[control] runtimes`, `app = "rails"` in its first form | done 2026-09-26 (section 12) | |
| the site's environment, `SECRET_KEY_BASE` for archives, the Writebook report's fixes | done 2026-09-27 (section 13) | F13 |
| F14 service, puma, the unix socket transport | about 500 lines, golden tests, `tests/services.sh` | F13's runtimes table |
| section 7 and 2b: `app/`, `root_is_project`, `static`, `@upstream`, the rest of `app = "rails"` | about 350 lines, the `-P` A/B | |
| section 6: the prober, `upstream_unreachable`, `upstream_exposed` | about 200 lines | |
| F12 files, seven tools | about 500 lines, `tests/files.sh` | |
| F12b the trash: delete with files, restore, expiry | about 350 lines, `tests/trash.sh` | F12's helper plumbing |

The first three make the operator's Rails site possible without a terminal; the prober,
the files and the trash round it off.

## 10. Decisions (2026-09-26, with the owner)

1. File tools: one tool per operation, seven tools, exact annotations each.
2. Credential files are readable by default; each read is audited as such and the answer
   marks it; `[control] reveal_secrets = false` requires the per-call flag on hosts that
   want it.
3. Tasks run in the helper's child with `setrlimit` and a timeout first; systemd
   transient units later, once F14 brings systemd testing, with the argv unchanged.
4. Service transport: unix socket by default where the runtime supports it, loopback TCP
   otherwise, never a non-loopback address for a managed service; an unmanaged
   application listening on all addresses is a health finding with the firewall rule
   handed back as root work.
5. `[control] runtimes` in root's file names the interpreter directories, `/usr/bin` by
   default; nothing else supplies an interpreter.
6. `app = "rails"` is a preset row with the Rails rules; `app = "proxy"` stays for
   generic setups.
7. Roles: every file tool admin; tasks admin; service start, stop and restart operator;
   service status viewer; application logs operator; trash listing, restore and
   emptying admin.
8. Order as in section 9.
9. The application's directory is `app/` beside `web/` (the owner's proposal, named
   `app/` rather than `proxy/`), with the `root_is_project` rule so an `app` flip can
   never serve it.
10. A site can be deleted with its files; they go to a root-only recycle bin under
    `sites_root` for `trash_keep` days and can be restored with one command.

Added 2026-09-27, after the Writebook report against alpha.26 (section 13):

11. A site's environment (section 13) is readable by an admin, every read audited with
    the names it returned. Revised the same day after the alpha.27 report: a read returns
    names, lengths and keyed fingerprints, and a value only when asked for by name
    (`reveal`), audited as REVEALED, because a returned value lives on in the agent's
    context and transcript.
12. `site_install` generates `SECRET_KEY_BASE` into the site's environment when a Rails
    archive came without credentials, once, never for an application that has them.
13. The site's environment ships as its own step before F14; F14's unit then loads it.

## 11. Notes for the implementing session

- Reuse, do not rewrite: `run_as_account` and `install_account` (`provision.cpp`),
  `walk_dirs` and the temporary-name write of `copy_file` (`install.cpp`),
  `archive::clean_path`, `render_pool` and `write_pools` as the shape of the unit
  renderer and `service_apply`, `finish_pool` as the place where a site's pool or service
  is applied after its file is live, `secret_paths` for the credential list,
  `health_findings` with a new input struct for the prober's results.
- The static check of rule 11 forbids `fork`, `exec*`, `system`, `popen` and
  `posix_spawn` under `src/control/`; everything that runs a program lives in
  `src/services/provision.cpp` or a new `src/services/*.cpp` the helper calls.
- Every helper operation gets its branch in `provision::validate` with a unit test of
  each refusal, and its row on the security page.
- Root-devbox suites run as `docker run --rm --init --user root -v "$PWD:$PWD" -w "$PWD"
  agensio-devbox tests/NAME.sh build/agensio`; a background job in those scripts ignores
  SIGINT, so helpers are stopped with SIGTERM.
- Only section 7 touches the request path: `bench/ab.sh <ref> -P` before and after, the
  numbers in the commit message.
- Every new key is a reference row (`src/control/reference.cpp`) and `docs/keys.md` is
  regenerated with `build/agensio keys --markdown > docs/keys.md`; every changed
  behaviour is checked against the MCP texts, `agensio ctl` help and `docs/mcp.md`.

## 12. What F13 changed from this plan, and what it found (2026-09-26)

- `rails_new` does not pass `--skip-bundle`: Rails 8 skips its importmap, Hotwire and Solid
  Cache/Queue/Cable installers when the bundle is skipped, and the application left behind
  references `solid_cache_store` without its configuration. It bundles into
  `vendor/bundle` with the preset's environment (`RAILS_ENV=production`,
  `BUNDLE_WITHOUT=development:test`), so it downloads. Its options are Rails 8's
  (`--skip-thruster`, `--skip-ci`: agensio is the proxy), which is why `gem_install_rails`
  offers exact 8.x versions only and defaults to `~> 8.0`. Kamal's files are not skipped:
  Rails 8.1 writes the production databases' paths into `database.yml` only when
  `config/deploy.yml` exists and leaves them commented out otherwise, so `db:prepare`
  failed on every fresh application until `tests/rails.sh` ran for real; the sweep covers
  `.kamal/secrets*` too.
- The order of section 9 put tasks before `app = "rails"`, but tasks belong to a preset
  (decision 6). F13 therefore introduces `rails` in its first form: the proxy preset's
  routing plus its task rows and its credential files (`config/master.key`,
  `config/credentials/`, `config/database.yml`, `storage/`); section 7 adds `static`, the
  asset headers and `detect_app`.
- Credential directories get `secret_dir_mode`: no read or write for the group and nothing
  for others, set-gid and group-execute kept (2750 to 2710), which is what hosting rule 3
  asks and what Laravel's `public/storage` link needs; for a Rails account outside the
  server's group the kernel drops the set-gid bit, so `storage/` ends `0710`. Section 4's
  "directories 0700" became this. The installer had the same list and failed on any
  directory in it (`.git` in an archive made every install fail); fixed with the same rule.
- `task_limits` takes seconds (`timeout = 1200`), like every other duration in the
  configuration. The three task keys were read by the helper at start, so they were
  restart-only; since 2026-09-27 the helper takes them from root's file on disk for every
  task (it loads that file for the site anyway, and only the main file can hold
  `[control]`), so a reload applies a new Ruby without cutting every site.
- One task per site is kept by the server (a map on worker 0): the helper serves one
  request at a time, so while a task runs every other helper request (a `site_create`, an
  install) waits for it, as installs already made them wait. A helper that runs tasks
  concurrently is a later step if waiting proves a problem.
- Found by the live Rails run: an HTTP/1 connection closed a request whose handler was
  still working once `idle_timeout` (15 s) passed, with an empty reply. `gem install
  rails` takes minutes, so the control connection died mid-task; the same bug cut slow
  PHP scripts and proxied requests. Fixed in `http1/connection.hpp` (a working handler is
  not idleness, only a body the client does not send is), as HTTP/2 already did.
- From the first live Rails site on a real host (2026-09-27 report against alpha.25):
  a host-wide `gem install rails` leaked into the account's installs, because `GEM_HOME`
  alone keeps the system's gems on the search path, so `gem_install_rails` installed the
  meta-gem only and `rails_new` failed on a missing `rails` command; the Rails family now
  sets `GEM_PATH = GEM_HOME` too (Ruby's default gems stay visible, so the default Bundler
  runs the bundle tasks), and `tests/rails.sh` installs a system-wide Rails first. Rows
  carry `needs` (checked before a run, dry run included) and `produces` (checked after an
  exit 0), so no task answers ok without what the next one needs and no dry run promises a
  run that fails. The listing reports each interpreter's state and the effective time
  limit. The paths scanners probe are refused at the edge for `rails` sites. Every control
  answer names the server's version, and the bridge notes a mismatch: the report's missing
  `rails` in the `app` enum came from a bridge started before the upgrade, which nothing
  said. What the report read as agensio serving `public/` was Rails' own static file
  server behind the proxy (no `x-request-id` on those answers); section 7 still stands.

## 13. The site's environment (2026-09-27, the Writebook report against alpha.26)

A Rails application without credentials reads `SECRET_KEY_BASE` from its environment:
every ONCE application, every Kamal or twelve-factor deployment. Writebook (basecamp,
v1.2.2, installed from its GitHub archive) stopped `db_prepare` with "Missing
`secret_key_base`", and the report's operator moved `db:prepare` into a unit's
`ExecStartPre` under a hand-written environment file: a task the control plane owns,
run where it cannot see it. `assets_precompile`'s `SECRET_KEY_BASE_DUMMY` is Rails' own
escape for that task alone; `db:prepare` seeds, and signed ids minted under a dummy
would be wrong.

- **The file.** `<config dir>/env/<site>.env`, the site's first host name, systemd's
  `EnvironmentFile` syntax (`NAME="value"`, the four characters systemd unescapes inside
  double quotes escaped), for sites with `app = "rails"` or `"proxy"`. Root's, `0600`, in a
  directory root owns alone (`0700`), because systemd reads an `EnvironmentFile` as root:
  a file under the account's home could be swapped for a link to `/etc/shadow` and hand
  its lines to the application. Written and read by the helper (`env_write`,
  `env_read`), which finds the site in the configuration on disk; without the helper the
  server keeps the same file under its own account.
- **Names** are upper-case; refused on the way in and on the way out: every name a task's
  environment already holds and every one that chooses or loads a program (`PATH`,
  `LD_*`, `RUBYOPT`, `GEM_*`, `BUNDLE_*` except a private gem source's credentials, `GIT_*`,
  `NODE_OPTIONS`, `PYTHON*`, ...), the list section 5 gave `service.env`. Values: one line
  of UTF-8, 4 KB.
- **Tasks** get the variables after agensio's own, never replacing one; the answer and the
  dry run show them as `NAME=<site environment>`.
- **Control plane**: `GET /v1/sites/NAME/env` (admin, values included, audited with the
  names, decision 11), `POST /v1/sites/NAME/env` `{set, unset, generate}` (admin,
  `confirm`, audited with names); `generate` fills a missing name with 64 random bytes in
  hex and keeps an existing one, and a name in both `unset` and `generate` is rotated. MCP
  `site_env` and `site_env_set`; `agensio ctl site-env` and `site-env-set`.
- **`site_install`** reports `facts` for an install into the site's directory (a Gemfile,
  Rails credentials, the Ruby `.ruby-version` pins) and, for a Rails archive without
  credentials, generates `SECRET_KEY_BASE` (decision 12). Its next steps for a Rails site
  are the bundle tasks with the pinned Ruby named; a site update picks the chain by what
  is on disk.
- **Hints**: a task whose output shows Rails' missing secret, or Bundler's "Your Ruby
  version is X, but your Gemfile specified Y", answers with the fix.

The same report, handled in the same step: the task keys became reloadable (section 12);
a new site's next steps and the install's state the request-body limit and the error log
names every 413 with the site, the sizes and the fix (the 2.75 MB cover that met the 1 MB
default); the Rails refusals cover `/storage/` whole and databases, logs, keys and dumps by
their ending, wherever the application keeps them (`storage/db/production.sqlite3`); the
configuration document shows how root builds a pinned Ruby under `/opt`. F14 takes the
report's other facts (section 5, "What a real application adds").

## 14. Redmine through the control plane (2026-09-27, "wall 1" against alpha.32)

Redmine 7.0.1 could not be installed through MCP alone: its archive ships only
`config/database.yml.example`, its Gemfile chooses the database driver from
`config/database.yml` (ERB included) and keeps Puma in its test group, and no tool could
put a file whose content the user chooses into a site. The answer keeps the task model:
nothing from the caller but a task's name and typed parameters.

- **Template rows.** A task row may write one fixed file instead of running a program
  (`writes`, `content`, `mode`, `needs_env`): below the site's directory, as the site's
  account, every directory on the way the account's and opened without following a symlink,
  created with `O_EXCL`, so it never replaces anything. `database_config` writes
  `config/database.yml` reading `DATABASE_URL` (the adapter from its scheme); the value
  comes from the site's environment (section 13), so a password never lands in the tree.
  Offered to every Rails site, since any archive may lack the file.
- **`app = "redmine"`**, built on `rails`: the rails rows except the two that make a new
  application, plus `gemfile_local` (a fixed `Gemfile.local`: Puma), `load_default_data`
  (`lang`, a language code) and `plugins_migrate`; its release archive by version from
  redmine.org. A preset is the home of what Redmine needs next (SMTP in
  `config/configuration.yml`, plugins).
- **Guidance before the wall**: install facts (`database_yml`, `database_yml_example`,
  `redmine`), next steps that start with the database, `bundle_install` answering 409 when
  the application says it found no database configuration, a hint on the "no such file"
  failure.
- **The unit, rendered.** `service_unit` renders the Puma unit from the site and `[control]`
  runtimes (the example had `/usr/bin` hard-coded, and a host whose tasks bundle with
  `/opt`'s Ruby started Puma with Debian's); it is section 5's renderer in read-only form:
  text for root, every value a plain path or name. F14 applies the same text through the
  helper.

Still ahead, as the report lists: starting Puma without root (F14), SMTP settings (a
typed template row for `config/configuration.yml`, its password from the site's
environment), and each plugin's `bundle_install` and `plugins_migrate` (the rows exist).

## 15. The service in sight, before F14 (2026-09-27, the alpha.33 report)

Redmine ran through the control plane, and what the agent could not see was the service:
Puma is root's unit (decision 11), and when it did not come up the cause was in a journal
no tool could read. Task answers of 68 KB overflowed the MCP host. This step takes the
read-only half of section 5's control API, with one change of role, and none of its
control half, which stays root's until the owner decides otherwise.

- **State and journal.** `GET /v1/sites/NAME/service` (viewer) and
  `GET /v1/sites/NAME/service/logs?lines=&since=` (admin, audited) run through the
  helper's `app_status` and `app_logs`: `systemctl show` with a fixed property list and
  `journalctl -u` with section 5's fixed options, the unit derived from the site's account
  on disk. The journal is admin's, not operator's as decision 7 had it: an operator
  cannot read the site's environment, and a stack trace prints what the application holds.
  Relaxing it to operator is a one-line change if the owner wants it. The state comes from
  `systemctl show`, not the cgroup section 5 planned, because the unit is not agensio's to
  name in `system.slice` yet, and `LoadState=not-found` tells the agent the unit was never
  installed. MCP `site_service_status` and `site_service_logs`; `agensio ctl site-service`
  and `site-service-logs`.
- **Health** asks the helper once (`app_check`, one `systemctl show` for every Rails site
  with its own account), without waiting: `site_service_missing` (info),
  `site_service_down`, `site_service_failed` (warnings). These precede section 5's
  `service_dead`, which F14 can replace with its cgroup reading.
- **Restart lines.** After a task that changes what the application loads, and after
  `site_env_set`, the answer carries `systemctl restart agensio-app-USER.service` for root.
  No start, stop or restart operation exists.
- **Task output.** Up to 1 MB kept per site in the server's memory, the answer a summary
  plus the last 4 KB on success, or the first 4 KB and the last 12 KB on a failure, the rest
  through `GET /v1/sites/NAME/task-output?offset=&length=` (admin, MCP
  `site_task_output`). The summary is read from the output (migrations applied, Bundler's
  last line, Redmine's default data) or from the tree (`public/assets` counted), so an exit
  0 with nothing printed still says what it did.


## 16. Django and Wagtail (2026-09-28, the Django "wall 1" brief against alpha.33)

The brief (Wagtail 8.0 on ag8.example.com, `app = "proxy"`, a Debian 13 host without
`python3-venv`): nothing after `site_create` could run for a Python application. It proposed
a `django` preset built the way `rails` was. The owner decided three things: the project's
package is a site field (`project`, given at `site_create`, not a parameter of every task);
there are two presets, `django` and `wagtail` built on it as `redmine` is on `rails`; the
first admin's password is generated into the site's environment, revealed only when the user
asks, and the rendered unit unsets it (`UnsetEnvironment=`), so the application never holds
it. What the build changed from the brief, and why:

- **A virtualenv per site, not per account**: `<state_dir>/<account>/venvs/<site>`. A
  virtualenv holds one version of each package, and one account may run two sites.
- **Root's interpreter under the virtualenv's name.** Running `<venv>/bin/python` would
  execute a file the account owns (a symlink it can replace), against row 27's rule. Python
  finds its virtualenv from `argv[0]` (`pyvenv.cfg` beside the name; verified on Debian's
  3.13.5 in the devbox), so every row after `venv_create` executes root's checked
  `python3` with `argv[0]` = `<venv>/bin/python` (`Row::argv0`, `Plan::exec`), and the unit
  does the same with systemd's `ExecStart=@`. The account's `pyvenv.cfg` can still point
  Python at other code: the account running its own code as itself, which every task does.
- **`agensio_settings.py` at the project root, not `NAME/settings/local.py`.** One fixed path
  for both layouts (a `wagtail start` settings package and a plain `startproject`
  `settings.py`); it imports `NAME.settings.production` or `NAME.settings` and overrides from
  the environment. The host names are not written into it: agensio sets `AGENSIO_HOSTS`,
  `AGENSIO_ORIGINS`, `AGENSIO_BASE_URL` and the served paths for the tasks and in the unit,
  so an alias added later needs a new unit, never a rewrite of a file agensio does not
  replace. `DJANGO_SETTINGS_MODULE=agensio_settings` everywhere, since `manage.py` and
  `wsgi.py` default to the dev settings. Verified against Wagtail 8.0 / Django 6.1.1: its
  production settings have no `SECRET_KEY` and no `ALLOWED_HOSTS`, as the brief said.
- **`CSRF_TRUSTED_ORIGINS` is set but is not what makes the login work**: with
  `SECURE_PROXY_SSL_HEADER` Django compares the Origin with https plus the Host itself.
  `tests/wagtail-install.sh` logs into Wagtail's admin over https through agensio.
- **Uploads**: `nosniff` and `script-src 'none'; form-action 'none'; base-uri 'none'`
  rather than `sandbox`, which a browser's PDF viewer refuses. Static files (after the
  alpha.35 report): a year and `immutable` for a name that carries its content's hash,
  five minutes and `ETag` revalidation for any other, decided per request by the name
  (`LocationConfig::hashed_headers`, one emptiness test for every other location; since
  2026-12-19 the keys `hashed_names` and `add_headers_hashed`, one pointer test, `docs/design-preset-keys.md` 5;
  since 0.1.0-alpha.161 a pattern rule of the preset's, `docs/headers.md` 4.3), not by
  forcing `ManifestStaticFilesStorage` on every project, whose strict mode fails
  `collectstatic` on a stylesheet that names a missing file.
- **The edge's work in `check_deploy`** (after the alpha.35 report): HSTS stays agensio's
  (Django setting it too would send the header twice on proxied answers), so the settings
  silence `security.W004` and `security.W008` only where the site has HSTS and the https
  redirect, and make the cookies https-only on a TLS site. `django_settings` replaces its
  own earlier file so an existing site gets later template fixes.
- **Reserved first**: `PIP_*`, `VIRTUAL_ENV`, `DJANGO_SETTINGS_MODULE`, `AGENSIO_*`.
- **Generic tasks, not one per application** (the owner, after the first build): one
  `pip_install` that takes any package the site's account may install, and one
  `startproject` whose command the preset picks (`wagtail start` or `django-admin
  startproject`), instead of `pip_install_wagtail`, `pip_install_django`,
  `gunicorn_install`, `wagtail_start` and `django_startproject`. An allowlist was weighed
  and set aside by the owner; instead every `pip_install` run needs the user's own
  confirmation, which an agent cannot give: the bridge asks in the MCP client's dialog (MCP
  elicitation) and refuses otherwise, handing back the `agensio ctl` command, and the
  control API refuses the task without one (security row 32). A free name cannot reach root
  (pip runs as the site's account); what the confirmation guards against is the agent
  installing the wrong code: a mistyped, invented or planted name. Client support for the
  dialog varies (Claude Code's CLI shows it; its VS Code extension declines every question,
  its desktop app does not offer it), so the terminal is the fallback, not an error. The
  confirmation binds only while the bridge is the agent's one way in: its SSH key is
  limited to `command="agensio mcp"`.
- **One parameter name, several patterns**: the MCP schema advertises a parameter's pattern
  only when every row that takes it agrees, else each row's in the text (the server checks
  per row); `version` is now Rails' alone again.
- A task's family now follows the site's preset (a wagtail site running a django row gets
  wagtail's credential patterns; before, a redmine site running a rails row got rails').

Not in this step: Node (the brief's look ahead; the same frame, a family and a unit
renderer per runtime, fits it), a Python other than `[control] runtimes.python3` per site,
and running the rendered unit under real systemd in the test bed (the devbox has no systemd
as init; `tests/wagtail-install.sh` starts Gunicorn from the unit's own lines instead).

## 17. Node.js (2026-09-28, the Node "wall 1" brief against alpha.36)

The brief (Uptime Kuma 2.5.5 on ag9.example.com, an `app = "proxy"` site, Debian 13 without
nodejs): after `site_install` nothing could run. The owner first asked whether `proxy`
suffices; the line drawn: `proxy` for an application agensio only forwards to (a container,
another host, anything with its own service manager), a preset for one agensio installs and
runs as the site's account. The owner chose a `node` preset, to install Node applications
through MCP with as little root terminal work as possible. What was built, and why:

- **One generic preset, no `uptime-kuma` preset** (the owner's direction since `pip_install`:
  generic tasks, not one per application). Two rows: `npm_ci` (the lockfile's packages, no
  confirmation, like `pip_install_requirements`) and `npm_run` (one script of the project's
  own `package.json` by a checked name: Kuma's `download-dist` is `npm_run download-dist`).
  What is Kuma's alone lives in the install answer: the `download-dist` step, `DATA_DIR` in
  the account's home, `UPTIME_KUMA_DB_TYPE=sqlite` (Kuma 2 otherwise opens a database page
  the first visitor answers), the first-visit warning.
- **`entry`, a site field** like Django's `project`: the file root's `node` runs, a plain
  relative `.js`, `.mjs` or `.cjs` path. Not `npm start`, which runs a shell and wraps the
  process. Optional in the file, since it is known only once the application is there:
  `site_install` guesses it from `package.json` (the start script, one level of `npm run
  NAME`, else `main`), and the unit is refused without it.
- **Loopback held.** The unit sets `HOST` and `PORT` from the upstream (Kuma reads them as
  fallbacks for its own names, as do most servers), and systemd lets an environment file
  override a unit's lines, so a Node site's environment refuses `HOST`, `PORT` and
  `NODE_ENV`; `NPM_CONFIG_*` is refused everywhere (npm's registry and script shell).
- **Isolation**: npm's cache and user configuration in the account's home; `node_modules`
  in the project, where `npm ci` writes it and nothing serves it.
- **The runtime against the application**: `site_install` asks the runtime's `node --version`
  and reads `engines.node` with a small range reader (`>=`, `^`, `~`, x-ranges, `||`), saying
  they match, they do not, or the range is not one it reads.
- **WebSockets need nothing new**: HTTP/1 upgrades already tunnel with no idle timeout, and
  browsers open WebSockets over HTTP/1.1 since agensio offers none over HTTP/2.
  `tests/kuma-install.sh` checks socket.io's polling and its upgrade through TLS.

Not in this step: the first-run window (a site private until its setup wizard is done, by
basic auth with a generated password or an IP allow-list), which every application with a
browser setup shares (WordPress, Writebook, Kuma); `npm install` of named packages (would be
confirmed in person, like `pip_install`); a build on the server (`npm_run build` needs the
dev dependencies `npm_ci` omits).

## 18. The trash built (2026-09-30)

F12b, from section 3b, built with the owner's changes after the question "does deleting a
site remove its files?" (it did not: `site_delete` left every file):

- **The account is kept**, not removed at expiry as 3b planned: the moved files carry its
  uid, and a restore needs it; `trash_list` says when no site uses an account any more, so
  root can remove it with `userdel` when wanted. Orphaned accounts are the price.
- **Restore only into an empty place** (the owner's rule): every original path must be
  missing or an empty directory; nothing is ever merged. A site whose account's state
  directory sits in another entry (the last site of the account took it) restores that
  entry first.
- **`trash_keep` is 60 days**, from root's file and applied to what is in the trash when
  it changes (the manifest keeps `deleted_at`, not an expiry), 0 for never.
- **Refused while the service runs**: a renamed working directory keeps a running Puma or
  node writing into the trash, so the helper asks `systemctl` first and hands root the
  `disable --now` line.
- **What moves**: the site's tree as 3b said, the state directory only when no other site
  uses the account (else the site's virtualenv alone), the access log with its rotations,
  the environment file; the site file's text goes into the manifest and the server removes
  the file. Pieces on another filesystem: a directory to a side trash beside its base, a
  file by copy. Everything else by rename.
- **Two things found on the way.** The registry of log sinks reopened every sink it had
  ever known on each reload, `O_CREAT` included, so a deleted site's log came back empty
  at every reload and stood in the way of a restore; it now opens only the sinks the
  configuration names. And `site_delete` left the account's php-fpm pool until the next
  `agensio pools`; a files-delete applies the pools through the helper.

Not built: `health`'s `trash_size`; the first-run window (section 3b's neighbours) is
still open.

## 19. An application's own rules (2026-10-01, the Kanboard proposal against alpha.39)

The owner installed Kanboard through the MCP server and could not meet its security
requirements there: Kanboard has no preset, its documentation says "deny `app/`, `data/`,
`vendor/`..., run only `index.php` and `jsonrpc.php`", its `.htaccess` files say the same to
Apache, and under the bare `app = "php"` preset `app/Core/Base.php` ran, `data/db.sqlite`
was downloadable and `web.config` served. The options were a root-written site file with
hand-written locations (what the owner was ready to do), a Kanboard preset (another row
for every application, against the owner's rule of generic operations), reading
`.htaccess` at request time (Apache's model: a file an attacker writes into the tree
changes the server), or a bounded `rules` object on the managed site. The owner agreed to
the last, with `.htaccess` detected at install time and suggested, never applied or read
when serving.

- **`rules` only narrows.** The four keys (`private`, `entry_points`, `cache`,
  `front_controller`) each remove something the bare preset serves or runs; none can add a
  handler, a root, an alias or a header beyond `Cache-Control` on a cached directory. The
  renderer turns them into locations the loader already knows (`handler = "deny"` is the
  one addition to the site-file grammar: a location that answers 404 whatever exists),
  each marked `# rules: ...`, so `--explain` shows what the file does and nothing moves at
  request time: the router, the handlers and the hot path are unchanged (no A/B). The loader
  holds the promise where the renderer cannot see (2026-11-02, the alpha.119 report: a cache
  rule on Grav's `user/themes/` won as the longest prefix and carried only the PHP endings and
  the backups, so the themes' `blueprints.yaml`, `README.md` and twig templates went out with a
  week's public lifetime): a prefix location below a preset's shield, whoever wrote it, keeps the
  shield's refusals and its serves-only endings and is `final` (alpha.161), and one below a directory the preset never
  answers is refused at load, `check_rules` refusing such a cache directory first. Since alpha.165
  (`docs/design-refusals.md`) nothing is repeated: what the preset refuses is `refuse` patterns, `private` is
  gone (`rules.refuse` does its work), and `cache` renders a response header rule and no location.
  `script_dirs` and `only_endings` came with a site's own copy of a preset (`from_preset`,
  `docs/design-refusals.md` 10).
- **Validated against the preset, twice.** `check_rules` runs on the request against the
  app as it stands after the request; `apply_request` runs it again on the kept rules at
  the end of every later change, so a site switched from `php` to `proxy` is refused until
  its PHP-only rules are cleared (`rules: {}`), never left with a rule that means something
  else under the new preset.
- **`.htaccess` as a hint.** `install::htaccess_denies_all` recognises one shape, a
  whole-directory denial outside `<Files>`/`<FilesMatch>`/`<Location>` blocks
  (`<IfModule>`/`<IfVersion>`/`<IfDefine>` are transparent, which is how Kanboard writes
  it); `app_facts` reports the directories as `htaccess_denied`, three levels deep, and the
  install answer suggests the `private` rule in its next steps. Rewrite rules, `Options`,
  per-file denials and everything else are ignored on purpose: a hint the user acts on,
  not a second configuration language.
- **The preset itself moved too.** `.sqlite`, `.sqlite3` and `.db` joined `kSourceBackups`
  (so every PHP preset's root and shields refuse them) and `/web.config` the php row's
  `never`, because a database file under a served tree is wrong for every application.
- **Not done, by choice:** reading `.htaccess` when serving, applying the suggestion
  without the user, rules with a handler or a root, regular expressions, per-application
  presets for applications that fit `php` plus rules. What is still missing for PHP
  applications through MCP after this step: PHP-side tasks (composer, an application's
  console), more pool settings, security headers as a site field, cron, rate limits.

Security page row 35; `tests/kanboard-install.sh` (the `agensio-devbox:php` image) is the
live proof.

## 20. Root additions to a managed site (2026-10-02, the ISPConfig question)

The owner asked whether agensio should have what ISPConfig calls "nginx directives": a
free-form text on a site that the panel appends to the generated vhost, so the admin has
more freedom than the typed fields give. The answer was three layers, of which this step
builds the first:

1. **Root additions** (built): a root-owned file beside the managed one with the whole
   location grammar. ISPConfig's directives are root's power in all but name (the panel
   runs as root), and agensio's admin role is deliberately weaker than root, so the raw
   grammar stays with root at the shell and the managed workflow stops being all or nothing.
2. **Root-curated snippets** (not built): named, parameterised location templates root
   defines, which the admin role picks by name through `site_update`; ISPConfig's own
   "directive snippets" model, typed. Worth building when a second host-specific need
   appears that no typed field covers.
3. **Typed fields** (next): `headers` and `redirects` as site fields, which with `rules`
   and `settings` cover what people actually paste into ISPConfig directives.

Raw TOML through the control socket, even behind an opt-in, was rejected: a free-form
location block hands the admin role `alias` anywhere the server reads, `handler = "cgi"` as
the server's account, another tenant's php-fpm socket and any internal upstream; validating
that grammar for "cannot escape" would have to be redone for every new location key.

Decisions:

- **Detected by content, not by name.** A file in an include whose top level is
  `site = "<domain>"` is an additions file; `<domain>.root.toml` is the convention `site_show`
  reports and the trash follows, not a rule, so a hand-written site file can never be
  mistaken for one and a site whose domain ends in `.root` collides with nothing.
- **Ownership is the trust rule.** The file must be a regular file owned by the owner of
  the main configuration (root in production) and writable by nobody else, so the control plane,
  which writes only rendered content, cannot make one. It stands in `sites.d`, the server's own
  folder, where that account could put a file of root's by renaming it (0.1.0-alpha.176), so it
  gives a site nothing that the site's own file there could not: a site of root's that it extends is
  no longer root's alone and follows the rules of `sites.d` (`docs/configuration.md` 11).
  In a development setup where one account owns everything, that account is root here.
- **Merged as hand-written locations**, before the preset expands: the existing rules do
  the rest (a location at a preset's path replaces it, a headers-only one joins it, a path
  the managed file has is a duplicate). The duplicate is an error, not a silent override,
  so a `site_update` that renders a rule at a path root took is refused and undone with the
  file named, and nobody is surprised by which of the two won.
- **An orphan is a warning.** Disabling or deleting a site must not break the next reload,
  so a file whose site is gone is kept and ignored, said at `-t`, in the error log and by
  health with the fix (`site-enable`, or remove the file). A plain `site-delete` does not
  leave one behind: it renames the additions file `.bak` beside the site file's `.bak`
  (the owner's decision, 2026-10-02: the configuration going means the whole configuration),
  still root's, named in the answer, put back if the reload refuses; the delete with files
  moves it into the trash.
- **The MCP side knows its limits.** `site_show` names the file before it exists, with the
  first line it needs; the tool texts and the instructions say that what no field covers
  goes there, as a block the agent hands root, and never into the managed file. That is the
  owner's second request of this step: the agent suggests the manual entry it cannot do.

Security page row 36; `tests/trash.sh` and the integration suite are the proof.

## 21. Host protection rendered, never applied (2026-10-02, hardening step 2)

The decision of `docs/configuration.md` 18 was that per-address limits are the firewall's and
brute force fail2ban's; this step ships both without making agensio their owner. The agent's
part is a tool, `protection_show`, that answers with the files rendered for this host and the
commands root runs; the server's part is a read-only look, through the helper, at what the
kernel and fail2ban do now, so health can say "missing", "on trial", "loaded but gone at
reboot" or nothing. Four choices shaped it:

- **A table of its own, commit-confirmed.** `table inet agensio` over the public ports alone,
  no policy, so it cannot cut root off and coexists with a panel's rules; root applies it as a
  trial that a `systemd-run` timer undoes in ten minutes, then keeps it. The owner's question
  was how to avoid locking root out: the answer is both, a ruleset that cannot, and a
  procedure that undoes itself.
- **Login paths as data.** fail2ban counts attempts, not failures (an access log cannot tell
  them apart), on paths a preset knows or a site names in `login_paths`, a `[[site]]` key the
  control plane writes. For an application without a preset the agent asks the user, which
  is the Kanboard pattern of section 19 again: the application's documentation, typed by the
  agent, checked by the server, never guessed. The jail is rendered per host, so a new site
  makes the installed file stale and health says so.
- **Detection counts anyone's limits.** The nft JSON is searched for a per-source limit on
  each public port in any table, and a jail counts when it reads one of agensio's logs,
  whatever its name: a host a panel protects is never nagged, and `[control]
  host_protection = "external"` says so outright.
- **Panels are first-class.** The pieces are what every service ships (a jail drop-in with
  filters, a firewall table), the renderer and the check answer over the control API and
  offline (`agensio protection -c FILE`), so a panel can script the install.

Security page row 37; `tests/protection.sh` runs the real nft and fail2ban in the devbox.

## 22. Access by client address (2026-10-07, built the same day; the audit's first feature gap)

`docs/security-audit-2026-10-07.md` section 3 ranks nginx's `allow` / `deny` as the gap that
matters most for the hosting target: an administration path (`/wp-admin/`, Statamic's `/cp`,
a staging site as a whole) answered only to an office or a VPN. Proposed first as below, then
measured against how nginx, Apache, LiteSpeed, h2o, Caddy, HAProxy, Traefik and Envoy do it and
what administrators report (`reports/Web server IP access control.md`), which changed it as the
last part of this section says; the owner agreed to the result and it is built.

**nginx's pitfall, which this design avoids.** In nginx the access rules belong to a location,
and a request is checked against the location that serves it. `location /wp-admin/ { allow
...; deny all; }` does not protect `/wp-admin/admin.php`, because `location ~ \.php$` wins
that request, and every guide warns about it. Our router has the same order: a suffix
location (`.php`) beats every prefix that is not `final` (`core/router.hpp`). A `final`
prefix would shield the subtree but stop its PHP from running, which is what `rules.private`
wants (section 19) and an allow list does not. So the rule is not a location key.

Proposed:

- **A site-level rule keyed by path, checked before routing.** In a site file:

  ```toml
  [[site.access]]
  path = "/wp-admin/"                      # a prefix; match = "exact" for one file
  allow = ["203.0.113.7", "2001:db8:5::/48"]
  ```

  `Dispatcher::route` tests the normalised path against the site's rules right after the
  site is found and before `Router::location`, so whichever location serves the path (a
  `.php` suffix, a proxy, a static file) the rule has already applied; a `try_files` fallback
  target is tested too when the site has rules, so a fallback cannot step into a restricted
  path. Several rules: the longest matching path decides, like locations; lists are not
  merged. `path = "/"` restricts the whole site (a staging copy), which `rules.private`
  refuses and this allows.
- **Allow lists only.** A client not on the list of the deciding rule gets 403; there is no
  `deny` list and no ordered allow/deny evaluation. Keeping one address out of a path is
  the firewall's or fail2ban's (the split of 2026-10-02, `docs/configuration.md` 18), and an
  allow list is the form that cannot be read wrong.
- **The address the request already has.** The peer, or behind `server.trusted_proxies` the
  rightmost untrusted `X-Forwarded-For` hop (`core/forwarded.hpp`), the same address the
  access log and `REMOTE_ADDR` carry. `ConnectionInfo` gains the parsed address next to its
  text, set where the text is set, so nothing is parsed per request; HTTP/1, HTTP/2 and
  HTTP/3 share `route`, so all three get the rule at once. Behind a CDN without
  `trusted_proxies` every request comes from the CDN: a list without its ranges refuses
  everyone, one with them admits everyone. `-t` and health warn when an `allow` entry
  overlaps `trusted_proxies` (a proxy on the list admits whatever it forwards), and the
  documentation says to set `trusted_proxies` first.
- **The answer.** 403 with the constant error page, as nginx; an info line in the error log
  at most once a second per worker, and the access log line as usual. The existing
  `agensio-auth` jail already bans bursts of 401 and 403, so a scanner hammering a
  restricted path from outside is banned without a new jail (since alpha.58 the 403s are
  `agensio-denied`'s and `agensio-auth` counts failed passwords, section 25). 403 is not heuristically
  cacheable (RFC 9110 15.1), so a shared cache in front does not store it for everyone.
- **Cost.** A site without rules pays one emptiness test per request; with rules, a scan of
  at most 32 paths and the CIDR compares of the deciding rule (at most 64 entries). Gate:
  `bench/ab.sh <base> -2 -3`, all rows flat.
- **Who changes it.** A hand-written site file (`[[site.access]]`). A managed site:
  `rules.restricted = [{path, allow}]` through `site_update` (admin role, as every rule),
  `agensio ctl site-update --restrict PATH=ADDR[,ADDR...]`, validated by `check_rules` (path
  syntax as `private`, CIDRs parsed, at most 32 rules and 64 addresses each) and rendered by
  `render_site` into `[[site.access]]` tables marked `# rules:`. Like every rule it only
  narrows the site. `site_show` lists the rules in force; the MCP texts of `site_update` and
  `site_show`, the reference rows (`[[site.access]]` path, match, allow) and
  `docs/configuration.md` section 15 move with it.
- **What it leaves alone.** The ACME challenge (answered before routing), `OPTIONS *`, the
  control socket, and `rules.private` (a private path stays 404 for everyone; an outsider
  gets the 403 first, which says nothing more than the 404 would).

Tests, each run against the code before the change so it fails first: unit tests for the
parser and `check_rules` (a bad CIDR, an empty list, more than 32 rules, the overlap
warning), the matcher (prefix and exact, the longest path deciding, a v4-mapped IPv6
client), and the routing case (a rule on `/admin/` refuses `/admin/x.php` on a site with a
`.php` suffix location). Integration on loopback: a rule allowing `10.0.0.0/8` answers
127.0.0.1 with 403 over HTTP/1, HTTP/2 and HTTP/3, one allowing `127.0.0.1` with 200; a PHP
file under the path through the FastCGI fixture is 403 and never executed; behind
`trusted_proxies = ["127.0.0.1"]` an `X-Forwarded-For` of `10.1.2.3` is admitted by the
first rule; a managed site's `rules.restricted` round trip through the control API.

Not in this step: basic authentication (the audit's second gap; a rule could later name a
user file next to `allow`, with nginx's `satisfy any` as the open question there) and
per-path request rates (the third, the owner's call).

What the research changed, and the owner's answers (2026-10-07), as built:

- **Answers.** 403, with `Cache-Control: no-store` (the refusal differs per client; a 404 would
  confuse the refused administrator, may be cached, and the rule runs before routing, so a 403
  says only that a prefix is restricted); allow lists only, with `"any"` as the explicit
  exception value; the names `[[site.access]]` and `rules.restricted`, one shape in both;
  `path = "/"` allowed, the most asked-for case.
- **Whole segments, any capitalisation.** A prefix rule covers `/cp` and `/cp/x`, never
  `/cpanel`; `/CP/` too, since some filesystems and applications ignore case.
- **The other readings of a path.** A `;parameter` segment, a second decoding and the path
  after a script are judged as well (Tomcat's `/;/`, double-decoding origins, front
  controllers reading PATH_INFO), only when the path holds the character that makes them differ.
  Since 0.1.0-alpha.174 (Caddy's GHSA-78xx-29qj-496p asked of agensio): a `..;` is sent to no
  application, since one that leaves the location's folder and comes back is under no rule's path; a
  parameter with an escaped `/` in it is judged as an application that drops it before decoding does.
- **WordPress.** The preset keeps `/wp-admin/admin-ajax.php` open when `/wp-admin` alone is
  restricted; without it ordinary visitors got 403s and the `agensio-auth` jail (now
  `agensio-denied`) banned them.
- **Named sets** in `[addresses]`, root's, named `@office`, one edit for every site.
- **Trying first.** `mode = "report"`, `access-check` / MCP `access_check`, and a refusal page
  and log line that name the address tested; the log line is `warn`, rate-limited to one a
  second per worker, so it is seen at the default level and cannot flood.
- **More warnings** from `access_notices` for `-t`, the error log and health: a loopback entry
  with no local proxy trusted, IPv4-only lists on IPv6 listeners, single IPv6 addresses.
- **Three client-address bugs** the research found in agensio were fixed first, each with a test
  that failed: only the first `X-Forwarded-For` line was read, IPv4 clients of `[::]` listeners
  kept the `::ffff:` form, and the trusted-proxy verdict survived a reload.
- **Cost.** The bitmap of first bytes after the leading `/`, so a page no rule can cover pays one
  bit test, and the address is read only when a rule covers the path. `bench/ab.sh <ref> -A`
  adds the rows for a site with rules.

## 23. The WordPress and Drupal presets with access rules (2026-10-07, built in alpha.53)

The owner asked, after the alpha.52 report, whether the presets can be hardened now that
access rules exist. What the applications' own sources say, and what follows:

- **WordPress's login page loads files from `/wp-admin/`.** `wp-login.php` enqueues the `login`
  style (`/wp-admin/css/login.css`, which depends on `/wp-admin/css/forms.css` and
  `/wp-admin/css/l10n.css`) and the `user-profile` script (`/wp-admin/js/user-profile.js`, which
  needs `/wp-admin/js/password-strength-meter.js`) (wp-login.php and wp-includes/script-loader.php
  on WordPress's master branch). With `/wp-admin` restricted and `/wp-login.php` open, the login,
  password-reset and registration pages reach outsiders unstyled and without their scripts;
  WooCommerce's account and checkout pages load the same password meter. The alpha.52 exception
  (`admin-ajax.php` alone) misses this.
- **`admin-post.php` is a public endpoint by design** for front-end forms
  (`admin_post_nopriv_{action}`); restricting `/wp-admin` stops those forms for visitors, a
  reported side effect of every guide that locks the directory.
- **Drupal's admin is not only under `/admin`.** With URL language negotiation the same pages
  answer under every language prefix (`/fr/admin/...`, Drupal issue 3613327 shows one), and a
  path alias can name any internal path, an admin page included. A rule on `/admin` is therefore
  incomplete on a multilingual Drupal site. Drupal's other entry points, `update.php`,
  `core/install.php`, `core/authorize.php` and `core/rebuild.php`, run as PHP files of their own.

Proposed, in the order of value:

1. **WordPress's exception, completed** (a fix of alpha.52's): when `/wp-admin` alone is
   restricted, `/wp-admin/css/`, `/wp-admin/js/` and `/wp-admin/images/` stay open with
   `admin-ajax.php`, and the preset shields those three directories so no PHP ever runs there
   (`final`, the PHP endings refused), whatever the rules.
2. **Admin paths as preset data and one field for them.** A table like `preset_login_paths`:
   WordPress `/wp-admin` (with the exceptions above), Drupal `/admin`, `/user/login`,
   `/update.php`, `/core/install.php`, `/core/authorize.php`, `/core/rebuild.php`, Grav `/admin`,
   Statamic `/cp`, Django and Wagtail `/admin/` and `/django-admin/`; shown by `presets_list` and
   `site_show`; and `rules.admin = {"allow": ["@office"]}` on `site_update`, rendered as the
   preset's `[[site.access]]` rules, so "keep the admin to the office" is one field an agent
   cannot get half right. `/wp-login.php` only when the user says no visitor logs in there (a
   shop or a members site does).
3. **Drupal's language prefixes.** Either a whole-segment wildcard in rule paths (`/*/admin`,
   one segment, matched like a prefix; a site with one pays the scan on every request, since
   the first-byte bitmap cannot skip it), or documentation and agent guidance: ask whether the
   site is multilingual, restrict the login paths in every prefix the site uses, and say that
   aliases stay Drupal's permissions' job. The wildcard is the robust one; it is a matcher
   change and gets its own A/B.
4. **`xmlrpc.php`** offered as a restricted or refused path when the user does not use Jetpack
   or the mobile app; never by default.
5. **Report mode first** in the agent's guidance for every preset: apply the admin rule with
   `mode = "report"`, let the user browse the public site, read `logs_query` for `access would
   refuse:` lines from visitors (a front-end form posting to `admin-post.php`, a plugin's asset
   under `/wp-admin/`), then enforce.

Not proposed: refusing `core/install.php` by default (an install in progress needs it, and the
server cannot tell from the request whether the site is installed; item 2 covers it once the
admin rule is applied).

**Built (alpha.53).** The owner's conditions: follow WordPress's and Drupal's own guidelines,
and an admin panel stays reachable from anywhere until the user restricts it. So nothing below
restricts an admin by default; the presets follow the applications' documents, and the admin
restriction is one field the user asks for.

- **Drupal's own PHP rule.** The `.htaccess` Drupal 10.5 and 11 ship lets a script run only
  directly in the web root (`autoload.php` refused by name), directly in `core/`, and the
  statistics front controller; any other `.php` below a directory is 403 there. The preset had
  let any `.php` run, as nginx recipes do. Now: one `.php` suffix location per directory with
  `LocationConfig::script_dir` (`Router::script_in`: the script's directory is exactly that
  one; set by the preset only, shown by `--explain` as a comment), the statistics script as an
  exact location, and a module's stray script 404 (never source: the root refuses the PHP
  endings). Its `FilesMatch` names joined the deny list in any directory: `.sh`,
  `composer.json`, `composer.lock`, `package.json`, `package-lock.json`, `yarn.lock`,
  `web.config` (as `deny_suffixes` entries beginning with `/`, so the whole name matches; `refuse`
  patterns since alpha.165). The
  two test front controllers it allows (`core/modules/system/tests/http.php`, `https.php`) stay
  closed: they exist for Drupal's test runner. A module that documents a script of its own
  gets an exact location in root's additions file (section 20).
- **WordPress's hardening guide.** `wp-admin/includes/` and `wp-includes/theme-compat/` are
  refused whole (`never_dirs`), the two blocks the guide adds to `wp-includes/` itself.
- **Item 1, the exception completed.** `finalize_site` opens `/wp-admin/css`, `/wp-admin/js`
  and `/wp-admin/images` beside `admin-ajax.php` when the best rule over them is `/wp-admin`
  itself and the site is not restricted whole; the three directories are shields of the
  WordPress row, so the openings serve WordPress's files and a planted script there is 404
  (the integration check ran it with 200 for any address before).
- **Item 2, admin paths and `rules.admin`.** `preset_admin_paths` (config.cpp): WordPress
  `/wp-admin` and the login `/wp-login.php`; Drupal `/admin`, `/update.php`,
  `/core/install.php`, `/core/authorize.php`, `/core/rebuild.php` and the login
  `/user/login`. `presets_list` shows them as `admin_paths`. `rules.admin = {"allow": [...],
  "login": bool, "languages": [...], "mode": "report"}` on a WordPress or Drupal site renders
  them as `[[site.access]]` tables marked `# rules: admin` (the login path only with `login`),
  checked with the same allow-list code as `rules.restricted`, refused on another app or on a
  path `restricted` names, both lists together at most 32. `agensio ctl site-update
  --restrict-admin / --admin-login / --admin-language / --no-restrict-admin`. Grav, Statamic,
  Django and Wagtail were left out: their admin paths are settings of the application (Grav's
  `admin.route`, Statamic's `cp.route`, Django's urls), so a fixed table would be wrong as
  often as right; `rules.restricted` names them.
- **Item 3, Drupal's language prefixes,** as data instead of a matcher change: `languages`
  adds `/<code>/admin` and `/<code>/user/login` for every prefix the user names (lower case,
  at most 16), never for the PHP entry points, which no prefix reaches. No wildcard, so the
  first-byte bitmap and the request path are unchanged. Aliases stay Drupal's permissions' job,
  and the MCP text says so.
- **Items 4 and 5** are guidance: the documentation (configuration.md 19) names `xmlrpc.php`
  and Drupal's login block as what the login rule does not cover, and the MCP text offers
  report mode first.

## 24. Refused paths and path_check (2026-10-08, built in alpha.54)

The owner's rule, after the alpha.53 report put TYPO3 on the drupal preset: an application
without a preset of its own runs on `app = "php"`, and the agent configures it from the
application's official documentation; the server gives the agent the means to express what
that documentation asks and to check the result. TYPO3 13.4's nginx example showed the two
gaps the rules had: deny rules by ending and name in any directory (`*.yaml`,
`flexform*.xml`), and per-extension directories (`(typo3conf/ext|typo3/sysext)/*/Resources/Private/`).

What other servers do, and what was taken from each:

- **nginx** expresses denials as regex locations: powerful, and the source of the classic
  mistakes. The first matching regex wins, so order decides; a `^~` prefix skips the regexes,
  so a deny there is never consulted; and a regex carried over from Apache keeps Apache's
  per-directory form. TYPO3's own example has `location ~ ^(?:vendor|typo3_src|typo3temp/var)`,
  which never matches, since nginx matches against a path that begins with `/`.
- **Apache** has `<FilesMatch>` (a name in any directory), `<DirectoryMatch>` and
  `RewriteRule ... [F]`, merged in an order administrators find hard to predict.
- **Caddy** matches paths with `*` globs, regex being a separate matcher: the readable
  model, though the order of its directives still matters.
- **gitignore** patterns are what every developer and every agent knows: a leading `/`
  anchors, no `/` means a name in any directory, `*` within a segment, `**` across segments.

Decided: `refuse`, a list of gitignore-style patterns on the site (`rules.refuse` on a managed
one), allowed on every app since it only narrows. A match is a 404 with no order and no
exception (no `!`), checked before routing, on every internal redirect and on a directory's
index file (the lesson of the alpha.53 report's first finding), case-insensitively, with
trailing dots ignored and on the other readings of a path the access rules judge. Only `*`
and `**`, at most one `**`, no `?`, brackets, braces or percent escapes, 64 patterns of 200
characters (128 since 0.1.0-alpha.165, `docs/design-refusals.md` 8.2): matching is linear and allocates nothing. A pattern with a `/` inside must start
with `/` or `**/`, so the anchoring is never guessed. A pattern that would refuse what the
site serves on purpose (its index, a `try_files` target, an exact location that runs
something) is a configuration error naming both, a check no other server makes.

`path_check` is the other half: what the site does with one GET for a path and why, in the
worker's order (refuse, location, refusals by name, `try_files`, index, redirects), as a
description that fetches nothing. The agent's loop is: read the official configuration,
translate it, `dry_run`, `path_check` the paths the documentation names (one each rule
refuses, the ones that must still work), apply with the user's agreement, check again. It
answers the complaint the access research found most often, "I cannot tell which rule decided
this".

Cost (`core/refuse.hpp`): a site without patterns pays one empty-list test. Name patterns are
bucketed by the last byte their segment must end with, anchored ones grouped by their first
segment, so TYPO3's 48 patterns cost 2 ns on `/`, 12 to 31 ns on ordinary paths and 92 ns on
a seven-segment extension path (205 ns before the grouping); the A/B row `refuse` (a site with
those 48, a two-segment path) measured 1.029 of a server without the key, about 0.06 us, and
every other row flat (`ab-20261007-214727.md`).

Not built: exceptions (`!`, an "only these endings here" rule; the presets keep
`allow_suffixes`), braces and `?`, regex, and a second front controller under a path (TYPO3
12 and earlier wanted `/typo3/` routed to `typo3/index.php`), which stays root's, in the
site's root additions file.

**Directory indexes (alpha.55, the alpha.54 report).** TYPO3 13 sends the existing directory
`/typo3/` to `/index.php` (its nginx `location /typo3/ { try_files $uri /index.php$is_args$args; }`
leaves `$uri/` out on purpose). alpha.54 answered 404 there unless the deprecated
`typo3/index.php` was an entry point, because a directory's refused index got the refusal's
answer. Weighed: a rules field naming directories routed to the front controller (nginx's
literal form: more configuration, and the location would repeat every refusal `/` carries),
against one rule. Decided, the rule: a directory's index is a file the site would answer by
name; one it refuses (`refused_request`: a refuse pattern, a deny location, a refused ending, a
dotfile, a protected backup) is passed over as if missing, so `try_files` goes on. nginx's
`index`, Apache's `DirectoryIndex` and Caddy's `php_fastcgi` choose by existence and refuse in a
later rule, which is why their documented configurations special-case directories by hand;
here the choice and the refusal are one decision, a refused index is never served or run, and
nothing needs configuring. The cost: a directory holding a stray `index.php` on drupal,
laravel or grav now reaches the application, which answers its own 404.


## 25. Basic authentication (2026-10-08, agreed with the owner; building)

The audit's second feature gap (security-audit-2026-10-07.md section 3, item 2): a password in
front of a staging site, an admin path or an application without a login of its own. The
research behind it is `reports/Web server basic authentication.md`: nginx, Apache, Traefik,
HAProxy, OpenLiteSpeed and h2o hash the password on every request (nginx inside the worker:
about 4 ms at bcrypt cost 5, 250 requests a second per core), Caddy alone remembers results
and keeps plaintext passwords and failures in memory, nginx's per-location `auth_basic`
shares its `.php` regex trap with hosting panels to this day, none sends RFC 7617's
`charset`, every one asks for a password over plain HTTP, and fail2ban's filters count only
failures, not the credential-less challenge that starts every browser login.

**Rules.** `[[site.auth]]` tables beside `[[site.access]]`, matched the same way (prefix on
whole segments, any case, the longest rule decides, checked before routing, on every hop
and on a directory's index; sections 22 and 24):

```toml
[[site.auth]]
path = "/"                                   # or "/wp-admin", or match = "exact"
users = "/etc/agensio/auth/staging.example.users"
realm = "Staging"                            # default: the site's first name
skip_for = ["@office"]                       # these addresses need no password (nginx satisfy any)
plain_http = "allow"                         # rare: ask over plain HTTP (a LAN tool); default refuse
credentials = "strip"                        # or "pass": the application sees Authorization (default per preset)

[[site.auth]]
path = "/api/health"
match = "exact"
open = true                                  # no password below a protected path
```

The WordPress preset opens what its public site needs below a protected `/wp-admin`
(`admin-ajax.php`, the login page's own css, js and images), as for the access rules. Order
of the checks: `refuse`, then access by address, then the password.

**The user file.** htpasswd lines, so a `htpasswd -B` file works as is, with two optional
fields after the hash: `name:hash[:expires=YYYY-MM-DD][:note=free text to the end of the
line]`. From the `expires` date (UTC) the user is refused even with the right password;
`note` says whose login it is (shown by `site_show`, the MCP answers and the auth log lines).
Accepted hashes, through libxcrypt's `crypt_rn`: yescrypt `$y$` (and `$gy$`), scrypt `$7$`,
bcrypt `$2b$` `$2y$` `$2a$`, sha512crypt `$6$`, sha256crypt `$5$`; `!` or `*` marks a locked
user. Refused at load with the command to use instead (`htpasswd -B`, `mkpasswd -m
yescrypt`): `$2x$`, md5crypt `$1$`, `$apr1$`, `{SHA}`, `{SSHA}`, `{PLAIN}`, DES and the other
legacy formats; an unknown field (`expire=`), a duplicate user, a `:` in a name or a control
character anywhere is an error naming the line. The file is root's or the server user's,
not writable by group or others and not readable by others (`-t` refuses otherwise), read at
load and reload.

**Verifying without paying the hash per request.**
1. Credentials are parsed strictly: `Basic` in any case, standard base64, the first `:`
   splits, no control character (a NUL would end the password for `crypt`), user at most 255
   bytes, password at most 512 (libxcrypt's limit).
2. A per-connection memo holds the last `Authorization` value that verified on it: a browser's
   next requests cost a byte comparison.
3. A per-worker cache of successes keyed by HMAC-SHA256, under a random per-process key, of
   the length-prefixed user, the stored hash and the password: never the password itself, never
   a failure, 1,024 entries, five minutes or until the user's expiry. The stored hash in the key
   means a changed password or a second area with the same user name never matches an old
   entry, so a reload (every `site_update` makes one) keeps the cache.
4. A miss is verified on a small process-wide thread pool, the request waiting
   asynchronously, never on the worker's loop; a bounded number of verifications in flight
   per worker, 503 with `Retry-After` beyond. An unknown user is verified against a real entry
   of the same file and refused, so timing does not tell which users exist.
5. A `status` counter of verifications run, so the tests prove "one hash per login, none per
   request" exactly rather than by timing.

**Answers.** 401 with `WWW-Authenticate: Basic realm="...", charset="UTF-8"` and
`Cache-Control: no-store`, one page for an unknown user and a wrong password. Over plain HTTP
a protected path never asks for a password: a GET or HEAD on a site with HTTPS is redirected
there, anything else gets 403 with a page saying to use HTTPS; loopback connections and
requests a trusted proxy forwarded as https are asked as usual, and `plain_http = "allow"`
asks anyway (`-t` warns, health keeps a finding, the agent sets it only on request).
Responses on protected paths carry `Cache-Control: private` (since 2026-10-09 the answers of
PHP, CGI and proxied applications too, their `public`, `s-maxage`, `proxy-revalidate` and the
CDN-targeted fields dropped, `core/private_cache.hpp`; before, only the static ones) (the presets' `public` on
uploads, `/build/`, `/static/` included), so no shared cache serves them to anyone else.

**What the application sees.** `credentials = "pass"` by default on PHP presets (WordPress's
loopback calls need them), `"strip"` on proxy presets; PHP always gets `REMOTE_USER` and
`AUTH_TYPE`. A proxied application gets the verified name by `proxy = { request_headers = {
"X-Remote-User" = "$remote_user" } }`, the client's own field of that name dropped on every path of
the site. (Before 0.1.0-alpha.176 a key of the rule, `forward_user`, did it, and dropped the client's
only where the rule asked; removed, since `request_headers` says the same and has no such gap.)

**Logs.** The access log's user field shows verified users only. A failed attempt (wrong
password, unknown, locked or expired user, malformed credentials) is one `warn` line `auth
failed: client A site S realm "R" user "U" (reason) METHOD PATH`, the client first and what
the client chose escaped after it, never the password or the header, and never rate-limited,
since fail2ban counts them; the credential-less
challenge logs nothing. The fail2ban jail counts those lines, not 401s: built in step 4a,
`agensio-auth` reads the error log (`docs/fail2ban.md` 2c; the filter of alpha.57 and
before counted every 401 and 403 of the access logs and banned the people with the password,
health's `fail2ban_auth_challenges` while it is installed) and the 403s went to a new
`agensio-denied` over the access logs, which the access rules (section 22) rely on; an
expired user's right password is not counted.

**Managed sites and the agent.** `rules.auth` on `site_update` (paths, realm, `skip_for`,
`open`, `plain_http`), and user tools through the provisioning helper:
`site-auth-user-set NAME USER [--expires D] [--note T] (--generate | --prompt)` (a
generated password, easy to type, shown once; `--prompt` lets the owner type one the agent
never sees), `site-auth-users`, `site-auth-user-delete`; audited; `path_check` names the rule
that covers a path; health lists expired users and plain-HTTP rules.

Built in step 4b (2026-10-09, `services/authusers.*`): one file per managed site,
`<config dir>/auth/<site>.users`, root's, the server's group, `0640`, in a `0750` directory of
root's (what the loader requires and the server reads after its drop), written by the helper's
`auth_users_write` through a temporary file and a rename with `O_NOFOLLOW`, read by
`auth_users_read` as names, methods, expiry, notes and locks, never a hash. The generated
password is sixteen characters from 32 that do not look alike (`a`-`z` without `l` and `o`,
`2`-`9`) in four groups, 80 bits from `RAND_bytes`, hashed with yescrypt by the helper and
answered once. `--prompt` hashes in `agensio ctl` itself (the code `agensio passwd` uses), so a
typed password reaches neither the server nor the helper; the API refuses a `password` field
and the MCP bridge drops a `hash`, so an agent can only generate. A lock keeps the hash behind
a `!` (`--unlock` restores it); a new password unlocks. When a rule of the running
configuration reads the file a change reloads the server, and the last user of such a file is
kept (an empty file would fail the load). MCP: `site_auth_users`, `site_auth_user_set`,
`site_auth_user_delete`, admin only.

Built in step 4c (2026-10-09): `rules.auth` on `site_update`, a list of `{path, match, open,
realm, skip_for, plain_http}` (at most 16; an open rule only below a protected one; `skip_for`
never `"any"`; no `users`, the file is the site's own), rendered as `[[site.auth]]` with `users =
"../auth/<site>.users"` (site files live in `sites.d/`, so the path stays a pure function of
the spec). Refused until the file has a user and on `site_create`: decided with the owner, so a
rule over a missing or empty file never reaches the loader and an old file never comes into
force unseen. The trash moves the users file with the site (piece `auth`) and back. `path_check`
names the rule (`auth`, `auth_note`), `site_show` lists them with `users_count` and `usable`.
Health: `auth_users_unloadable` (the loader's own checks, `auth_users_problem`, run against a
scratch configuration, so a file broken under a running server is reported before a restart
that would not start), `auth_no_valid_user`, `auth_users_expired`, `auth_plain_http`,
`auth_users_orphan`. The whole feature is described in `docs/auth.md`.

**Tests** (each written before its code): one verification for a login followed by fifty
requests (the counter); every failure verified again (never cached); an unknown user
verified too; a request on the same worker answered while a verification runs; a reload
keeps the cache, a changed password refuses the old one at once; one name in two areas does
not cross; challenge headers; expiry; every bypass spelling of the access rules; `open` and
`skip_for`; the plain-HTTP answers; what PHP and a proxy receive; `Cache-Control: private`;
UTF-8 passwords and refused control characters; refused formats and file modes at `-t`; the
fail2ban filter against the challenge and a failure; the access log's user field; an A/B
row on a protected path with a remembered login.

Built in steps: the core (parsers, verification, cache), the configuration, the request
path, logs and the control plane, then the end-to-end tests.


## 26. One broken site never stops the others (2026-10-10, agreed with the owner; steps C1 to C3 built)

The owner's question, raised while planning the certificate work: a site file with an error
should leave the other sites working, with health telling the administrator what is wrong.

**What happens today.** The configuration is loaded all or nothing. A single error in any
included file fails `load_config`, and:

- at start the packaged unit's `ExecStartPre=/usr/sbin/agensio -t` fails, so after a reboot or
  an upgrade the service does not start and every site on the host is down;
- at reload the reload is refused and the old configuration keeps serving, which is safe, but
  every later change on the host is blocked with it: another customer's `site-update`, every
  control-plane action, and the reload that brings a renewed certificate in. One customer's
  typo holds the host hostage, and an ACME certificate renewed on disk can expire unused.

**What other servers do.** nginx, Apache httpd, Caddy and HAProxy load all or nothing, as
agensio does: `nginx -t` fails on any included file, a reload is refused, a start fails.
Traefik is the exception: a router whose configuration is wrong is disabled and shown in
error on its dashboard, and the rest keeps serving. Kubernetes' ingress-nginx learned the cost
of the first model: one bad Ingress object broke the generated nginx configuration for every
site in the cluster, and the project added an admission webhook that rejects it before it is
stored.

**Decided** (with the owner, 2026-10-10):

1. **The main file stays all or nothing.** It is root's and holds what every site depends on
   (`[server]`, `[log]`, `[control]`, `[addresses]`, `trusted_proxies`); a broken main file
   still fails a start and refuses a reload. Sites written in the main file belong to it and
   share its fate: isolation is for the files `include` names (`sites.d/*.toml`), where the
   control plane writes every managed site and where hand-written sites belong.
2. **The unit is the file, and a site loads whole or not at all.** A site file (often the
   port-80 redirect and the TLS site of one domain) is loaded with every site in it or set
   aside with all of them. Whatever a site needs is part of it: its root additions file
   (`<domain>.root.toml`), the users files its password rules read, its certificate and key.
   If any of them fails, the site's file is set aside: a site never runs without the rule or
   the location that protects part of it, since running it partly could open what was closed.
   An additions file that cannot be parsed names its site by its file name.
3. **On reload, a file set aside keeps its last good version.** The sites that came from that
   file in the running generation are carried into the new one unchanged (`SiteConfig` records
   the file it came from), protections, users and location ids included, so the cache stays
   warm and nothing about the site changes but the change that was refused. At start there is
   no last good version: the file's sites are not served until it is fixed, and every other
   site starts. A carried version keeps what it resolved when it was loaded (the address sets
   its rules expanded, its pool sizing); a change to the main file reaches it when its own file
   loads again.
4. **Conflicts between files: the running one keeps its place.** A name claimed twice on one
   address (accepted silently today, the first site winning: a finding of the cookbook), two
   accounts sharing a root, a log or a php socket, sites of one account disagreeing on its
   pool, sites of one address disagreeing on its protocols or on TLS: the file that was already
   running wins and the newcomer is set aside. At start, the files' load order (their names)
   decides. Every cross-site check and every hosting rule (`check_hosting`) therefore reports
   the sites and files it concerns instead of a sentence, so the loader can choose.
5. **Health and the logs say it.** `site_file_held_back`, an error: the file, the exact error
   the loader gave, and either "the version loaded at <time> is still serving" or "its sites
   are not served"; the error log has one line per such file at every start and reload, and
   `agensio ctl status` counts them.
6. **`agensio -t` exits 0 with a warning per file set aside**, so the unit starts at boot with
   every other site; `agensio -t --strict` fails on any of them, for scripts, CI and a package
   upgrade check. An error in the main file fails both, as today.
7. **The control plane never reports success for a file set aside.** `site-create`,
   `site-update` and every other mutation read their own file's outcome after the reload: set
   aside means the change is undone and refused with the loader's error, as a refused reload is
   today, so an agent never tells a user "done" for a site that is not served. `validate`
   lists the files set aside as warnings, never as errors that would block other work.

**How it works.** `load_config` parses the main file as today, then each included file inside
its own error boundary: a parse or validation error records `HeldBack{file, error}` and goes
on. After all files are parsed, the cross-site checks run on the survivors; each conflict sets
the newcomer's file aside and the checks run again until none is left (a fixed point, at most
one pass per file). The server's reload then carries, for every file set aside, the sites the
running generation had from that file; the certificates are loaded per site, so a site whose
certificate or key cannot be read is set aside the same way (and keeps its last good version on
reload) instead of failing the whole reload. Nothing of this runs on the request path: it is
load time, health and the logs, so no A/B gate applies; the reload tests (`tests/reload.sh`)
hold that no request fails while a file is set aside.

**What stays the same.** A valid configuration loads exactly as today. An error in the main
file, an unparsable main file or a host-wide rule (`[control]`, the listeners' binding, the
privilege drop) still stops the start or refuses the reload, with the same messages.

**Tests** (each written before its code):

- unit: a configuration with one broken site file loads the others and records the file and
  its error; a site whose root additions file, users file or certificate fails is set aside
  whole; two files claiming one name on one address keep the earlier one; each cross-site
  check and hosting rule names its files;
- `tests/reload.sh`: a running site's file broken, then reloaded: the old version keeps
  serving, another site's change in the same reload applies, health names the file; the file
  fixed and reloaded: the new version serves;
- integration: a start with one broken site file serves every other site, `-t` exits 0 with
  the warning and `-t --strict` exits 1; the control plane refuses and undoes a `site-update`
  whose file would be set aside;
- `tests/acme.sh`: a site file broken elsewhere on the host, then a forced renewal: the new
  certificate is served (today it waits on disk).

**Order.** This goes first; the certificate work (a key the server cannot read, health judging
the served certificate, the hourly watch and a certificate refresh that does not depend on the
main file, `docs/tls.md`) follows, built on it.

**Built, first step (C1, 2026-10-10, 0.1.0-alpha.62).** The loader's part, as decided, with what
building it settled:

- `load_config(path, running)`: each included file is read and parsed inside its own boundary;
  `SiteConfig::source` names the file a site came from, `Config::held_back` the files set aside
  with their errors, `Config::file_digests` a hash of every included file's text. A root
  additions file that does not load sets its site's file aside; one whose `site` names no site
  (or cannot be parsed and its file name names none) is set aside itself, so `-t` and health
  still name it. A users file a `[[site.auth]]` rule cannot load fails the site's parse, so its
  file is set aside the same way.
- The cross-site checks are one function (`first_site_conflict`) returning the pair and the
  message, with two checks added: a name claimed twice on one address, and two catch-all sites
  on one address. The loop sets one file aside per conflict until none is left. Decision 4 was
  refined while writing the tests: "running" ranks a file served and unchanged (or carried)
  above one served but edited, and that above a new file, so an edited file is not pushed out
  by a newcomer claiming its name; at a tie the later file in load order yields. A served file
  that yields keeps its last good version, once (a carried version that conflicts again is
  dropped, which ends the loop).
- `Server::reload(error, must_load)`: the control plane's `site-create`, `site-update` and
  `site-enable` pass their own file, and a reload that would set it aside is refused, so the
  existing undo paths (file removed, `.bak` put back, file disabled again) run unchanged; the
  202 path of a `site-create` that needs a restart reads `validate`'s `held_back` for its file.
- Visible: an error-log line per file at start and every reload; health `site_file_held_back`
  (an error) for the running configuration's files and, separately, for the files on disk as the
  next reload would load them; `status` `site_files_held_back`; `validate` `held_back` (each with
  `keeps_running_version`; `ok` stays true); the reload command's answer and audit line name
  them; `site_summary` marks a carried site `last_good_version`. Health says "the version
  loaded before keeps serving" without the time: the generation does not record when a file
  last loaded, and the error log has it.
- `agensio -t` warns and exits 0, `--strict` exits 1; `agensio reload` prints the same warning.
- Tests: `tests/isolation.sh` (its own server, eleven checks: start, reload, conflict, additions,
  the control plane, a broken main file; run by the integration suite) failed on alpha.61 (the
  server did not start); `test_site_isolation` in the unit tests; the root additions unit
  checks, two integration checks and one of `tests/trash.sh` (now `-t --strict`) changed from
  "refused" to "set aside".

**Built, second step (C2, 2026-10-11, 0.1.0-alpha.62).** The hosting rules the same way.
`hosting_errors` gives each rule's message with the sites it concerns (none for the server's
own account, one for a site's own paths, two for what two accounts must not share);
`isolate_hosting` runs them through `set_aside_until_clean` (the conflict loop of C1, made
reusable) after `load_config` at `-t`, at a start, on every reload, in `validate`, in health and
in the helper's `pools_apply`, and returns what refuses everything: the server's own account and
a rule only the main file's sites break. Decided with the owner while building it: **a site is
served only by a version that passes every rule now.** A classification was examined first (a
site going down only for the rules where serving it is the attack path, a root others can
write into, a socket of another account, a writable log directory, and keeping its running
version for the rest) and dropped as not worth its cost: most of the "keep" rules are ones under
which the site does not work anyway, a later rule could be classed wrong, and the reload and the
boot would disagree. So an edit that breaks a rule keeps the running version (it passes), while
a root opened to others while the site serves takes the site down at the next reload (the
running version breaks the rule too); no tenant can make another's site break a rule, every
path involved being the site's own account's or root's. A file set aside by a rule is marked
(`HeldBack::hosting`), so health reports it as `hosting_rule` with the owner or mode to fix,
and the writers' before-and-after comparison (`validation_errors`) counts `held_back`, so a
credential file a writer leaves readable is still a refusal (security row 24). Found on the way,
a gap of C1: `write_pools` took the pool of an account whose file was set aside for stale and
removed it; while any file is set aside it removes none. `agensio pools` itself is not held to
the rules, since writing the pools is how a socket rule is fixed. Tests: four checks in
`tests/isolation.sh` (a site of the test's own account), `test_hosting_isolation` on a described
machine, a `write_pools` check.

**The alpha.62 report's finding (2026-10-11).** A file set aside for its own error had its sites
removed before the conflicts were looked at, so at start a duplicate that had always yielded to it
served its name without its access rules, passwords and root additions. Such a file now keeps a
claim on its names (read from its `[[site]]` tables, or from its `server_name`, `listen` and
`default` lines when it is not TOML): a file claiming one on the same address yields with it when
it would have yielded to the file loaded, i.e. not served and later in load order, so a new
broken file never takes a served name down. Only a file set aside for its own error leaves a
claim; one that lost a conflict leaves none, and the conflict rules stay as they were.

**The alpha.63 report's finding (2026-10-11): a restart decided by load order alone.** Decision 4
said "at start, the files' load order decides", and a start has no running configuration to rank
by, so a file added while the server ran and sorting earlier took a contested name at the next
boot (a new `0dup.toml` over `a.toml`, without its access rule), and a broken newcomer sorting
earlier took a served site down. Of the report's options, the record was chosen: the server
writes `<state_dir>/.server/served` (the dot because no account name has one, so it is never a site
account's `<state_dir>/<user>`; each site file with the digest of the text its served sites
came from, `SiteConfig::source_digest`, so a carried file names the version served) after every
start and reload, and a start and `-t` read it into `Config::served_before`, which `file_rank`
uses where a reload uses the running configuration; nothing is carried at a start (there is no
version in memory). A ctime tie-break was rejected (ctime is the last chmod or chown, not the
file's age), and failing closed at start was not needed once the record exists; without one,
load order still decides and the error log says so. The digest became FNV-1a, stable across
builds, as the record outlives the binary. That line was at `info` and written whether a conflict
was decided or not (the alpha.64 report's second finding, corrected in the alpha.65 report): the
loader now notes each conflict load order decides at a start without the record
(`Config::order_decided`, from `set_aside_until_clean` at a tie between two included files and
from the claims pass), and the start and `-t` write each as a warning with the record's absence
(`served_record_absence`, which also says when the record exists but this account cannot open
it); `agensio reload` does not, since the running server ranks by its running configuration.

**Built, third step (C3, 2026-10-11, 0.1.0-alpha.64).** `Server::load_certificates` loads every
certificate and key pair of a generation once, before `build_listeners`, into
`Generation::certificates` (keyed by both paths); the listeners' contexts copy the certificate,
its chain and the key from there (`SSL_CTX_use_certificate`, `SSL_CTX_set1_chain`,
`SSL_CTX_use_PrivateKey`), so a context is never shared between generations. A pair that does
not load is a problem of its site for `set_aside_until_clean`: the file is set aside, a served one
carried, and a carried site whose pair does not load takes the previous generation's material
(the key only root can read after the privilege drop, the cookbook's finding; a broken renewal).
Unlike the hosting rules this keeps a served site: the material in memory is the site's own,
loaded and checked before, and serving it is what the site did until then; its expiry is the
certificate work's (health judging the served certificate). The start-time cases (a main-file
site's pair, every site's pair failing) still refuse, the latter as "no site could be loaded".
Tests: three checks in `tests/isolation.sh` with a certificate generated for the test, and the
check this section's test list asked of `tests/acme.sh`: a renewal forced with `cert-renew` while
another site's file is broken serves the renewed certificate (C1's doing; before alpha.62 that
reload was refused). `agensio -t` (0.1.0-alpha.65, the alpha.64 report): the loop is
`isolate_certificates`, shared by the start, a reload and `check_certificates`, which `-t`,
`--explain` and `agensio reload` run after the hosting rules, so `-t` sets aside what the start
would; an automatic pair not issued yet is skipped (the start writes a placeholder), and a file a
`-t` that is not root cannot read, while the start reads it as root before running as
`server.user`, is named in a note rather than judged. The control plane's view of the next reload
(0.1.0-alpha.66): the three functions moved to `services/certificates.*`, `check_certificates`
takes the running configuration (the pairs it names are the ones the running generation holds, so a
carried site keeps its material as on a reload), and `validate` and health's view of the disk run
it after the hosting rules, inside the server as `server.user`, the account a reload reads the
files as; `HeldBack::certificate` marks what it set aside. Before, `site-create` of a site waiting
for a restart answered "written and valid" for a key that did not load, and validate and health
said nothing until a reload. A served site whose renewed files do not load is one finding,
`certificate_not_loaded`, with the loader's error. Cost: about 0.1 ms a pair per call (200 pairs,
EC or RSA-2048: 23 ms), on worker 0 with the rest of the call, never per request.

**The certificate work followed** (section 26's "Order", 0.1.0-alpha.64): T1, a key the server's
account cannot read named at `-t`, at start and in health (`tls_key_unreadable`) with root's
lines; T2, health judging the certificate served from memory (`certificate_not_loaded`,
`acme_renewal_overdue`, `acme_renewal_failed`); T3, the certificate refresh (no configuration file
read) used by ACME, an hourly watch of the files and `cert-renew` on a site's own files; T4,
`docs/tls.md` and the cookbook's certbot recipe.

## 27. Approvals with a second factor, and F12 under them (2026-11-01, agreed with the owner)

The test VPS asked for `site_file_write` and `site_file_read` (a static site's `index.html`, a
favicon, `robots.txt`: work that took root and `install(1)` by hand). The owner's condition for
building F12: no prompt injection, of any sophistication, may harm the system through the control
plane. Reading the in-person confirmation of row 32 (`pip_install`) for that showed it does not
hold: the server believes a `user_confirmed` field, which the bridge sets only after its dialog, but
which any process of the agent's account can send itself (`agensio ctl ... --yes`, or `curl` to the
socket); an agent in an editor with a shell and the SSH key the bridge uses is such a process, and
Claude Code's VS Code extension declines every dialog, so the terminal was the only path anyway.

### 27.1 The rule

A change made through the control plane that can run code, move a secret or data off the host,
grant access, or destroy beyond undo waits until a person approves it with a code from an
authenticator app (TOTP, RFC 6238). The code is what no agent holds, whatever it read and whatever
shell it has; the change approved is the one the server stored, which nothing can alter after it was
queued; one code approves every change waiting, so a batch costs the person one code.

### 27.2 What waits for approval (the owner, 2026-11-01)

| kind | calls |
|---|---|
| code and installs | `site_install` from any source; `site_task` `pip_install` (row 32, replaced) |
| every file change | the F12 writes (`site_file_write`, `site_file_edit`, `site_dir_create`, `site_path_move`, `site_path_delete`), `site_file_restore`, `site_copy` |
| secrets leaving | `site_file_read` of a credential or database file (`secret_paths`, `.env*`, `.git/`, `*.key`, `*.pem`, `.sqlite`, `.sqlite3`, `.db`); `site_env` with `reveal` |
| making files run | `site_update` or `site_create` setting or changing `app` (or `from_preset`), `root`, `served_dir`, `rules.entry_points`, `rules.script_dirs`, `rules.front_controller` (since 0.1.0-alpha.177 not the first two where every `.php` of the site ran and it has no root additions: naming scripts there only takes some away); a `site_create` whose root is not empty, for a static or PHP site and, since 0.1.0-alpha.177, for one whose application runs from it; a `site_update` that changes the account the site runs as (0.1.0-alpha.176) |
| sending visitors or data elsewhere | `upstream` or `php_socket` set or changed, whatever the address (since 0.1.0-alpha.176; before, a new site's only off the host, and `php_socket` never), but for one that `[control] app_ports` gives; a `site_restore` whose application's port another site has by now (0.1.0-alpha.177); a `[[site.redirect]]` rule or `canonical` to a host that is not the site's domain, that name with or without `www.`, or a name below it (the owner, 2026-12-23: an alias counted as the site's own until alpha.167, and whoever writes the redirect can write the alias); a name outside that domain in `aliases` of a site that redirects to a host, whichever of the two comes last (the same day: a site made under a new domain could take the name another site gave up and send its visitors on); `site_env_set` |
| granting access | `site_auth_user_set`; a `site_update` that removes or widens a password or address rule (a rule gone, an allow list or `skip_for` grown, `open` or `mode = "report"` added, `plain_http = "allow"`), or takes a pattern out of `rules.refuse` that nothing left covers (the owner, 2026-12-22), or serves more endings in a `rules.only_endings` directory; HTTPS turned off, pages over plain HTTP too, `encoded_slashes = "allow"`, more trusted proxies, one more address for a site not on every address (the owner, 2026-12-31) |
| destroying beyond undo | `trash_delete`, `trash_expire` |

Everything else keeps today's `confirm`: HSTS, response headers, compression, `canonical` and
redirects within the site's own domain for names of that domain, `aliases` on a site that does not redirect, `login_paths`, MIME types, limits, protections added or narrowed,
disable and enable, reload, `cert-renew`, `site_delete` (to the trash), the other site tasks. None of
those runs code, moves a secret or data off the host, grants access, or destroys beyond undo; each
is one audit line and undone by another call. `dry_run` is never gated: it answers the preview and
the reasons approval would be needed, and stores nothing.

### 27.3 Pending changes

- A gated call is validated as far as it would be before acting, then stored instead of run: an id
  (48 random bits, 12 hex digits: unique, not a secret), the request (path and body), who queued it (uid, gid,
  role, the MCP client's name), its reason, the time, the reasons it needs approval, and the
  preview. The answer is `202` with `pending: true`, the id, the reasons, the preview, and what the
  person does next.
- In the server's memory, at most 32 waiting, each for 10 minutes, lost at a restart (nothing was
  applied).
- What the preview was made against is part of the change: a file change carries the sha256 of the
  file it was diffed against, and a file changed meanwhile refuses the approved change ("changed since it
  was queued; queue it again"). A site's change is judged once more when it runs: the site as it would be is
  compared with the site as it is by then, and a reason the person did not read refuses it (since
  0.1.0-alpha.176; before, nothing was asked again). Not the file's text, so two changes that have nothing
  to do with each other can be approved with one code.
- The reasons come from the site before and after, not from the request's fields (since 0.1.0-alpha.176,
  `src/control/site_approval.cpp`; `docs/approvals.md` 1.1): rule by rule the comparison asks the functions
  that judge a visitor's request which rule decides, at each rule's path and below it. Every field of a
  request has its decision beside its name (`request_fields()` in `src/control/sites.cpp`: judged by the
  comparison, free, or not a thing of the site), and `test_every_field_has_its_approval` fails for one
  without, for one said to be judged that a change slips past, and for a free one that waits.

### 27.4 Approving

- `agensio ctl approve [ID ...]` lists the changes waiting (all, or the ones named), each with its
  preview, then asks for the code on the terminal (`/dev/tty`, never standard input); the code
  approves exactly the list shown: `POST /v1/approvals` takes the code with the ids, never "whatever
  waits now", so a change queued after the person read the list cannot ride on their code. `--reject ID` drops one, `--list` only shows, `--show ID` prints
  one change whole.
- A gated command typed at an interactive terminal (`agensio ctl site-install ... --yes`) asks for the
  code at once: a person at the server types one command and one code.
- The server checks the code (27.5), then runs each change in the order queued through the same code
  path, marked approved, and answers each one's result; results stay 10 minutes, a read's content is
  handed out once and then dropped.
- MCP: a gated tool queues and answers the pending change. `approvals_list` shows what waits and what
  was done; `approvals_ask` puts every waiting change in the client's own dialog (elicitation) with a
  field for the code, which the model neither sees nor answers; a client that cannot ask (VS Code's
  extension) gets the answer to have the person run `agensio ctl approve` on the server. No tool takes
  a code, and the bridge drops a `code` argument as it drops `user_confirmed` today.
- The preview is the server's, from the stored request, never the agent's words: what makes the
  change dangerous first (`RUNS as PHP`, `sends visitors to evil.example`, `reveals the database
  password`), then the change itself (a unified diff against the current file, a new file whole, at
  most 400 lines with `--show` for the rest; binary content as size, sha256 and type; for
  `site_update` the managed file's diff), and the agent's reason last, marked as the agent's. Every
  byte outside printable ASCII, newline and tab is written `\xHH`, by the server and again by `ctl`,
  so no content can move the cursor or hide a line from the person reading it.

### 27.5 The code

- TOTP as every authenticator app takes it: HMAC-SHA1, 6 digits, 30 seconds; the steps just before
  and after are accepted for a clock 30 seconds off; a code is accepted once per approver (the last
  step used is kept, RFC 6238 5.2), so a second batch inside the same 30 seconds waits for the next
  code.
- Approvers: `agensio approver-add NAME` (root, on the server; never through the control plane, so no
  agent can enroll itself) writes a 20-byte random secret to `<config dir>/approvers/NAME.totp` (a
  root `0700` directory, the file `0600`) and prints it once as base32 and as an `otpauth://` URI
  (`qrencode -t ansiutf8` shows it as a QR code); `approver-remove NAME`; `approvers` lists names and
  dates. Several approvers, one per person; the audit line names whose code approved.
- The root helper checks a code (operation `approval_check`) and reads the secrets; the server never
  sees them. Without the helper the server checks them itself from the same directory, which must
  then be the server account's own and `0600`: health says such approvals are only as strong as the
  separation between the server's account and the agent's.
- Five wrong codes within ten minutes stop approvals for ten minutes (audit line, error log, health
  `approval_code_failures`, a sign that something is guessing): at three chances in a million a try,
  guessing gets nowhere.
- Health `approvals_forgeable`: the bridge's peer is root (it could read the secrets), or the server's
  own account without the helper; the agent belongs on a plain account in the `admins` group.
  `approvals_not_set_up` (info) while no approver is enrolled: the calls of 27.2 are refused with the
  setup line until then.

### 27.6 F12 as built under approvals

- The seven tools of section 3, gated as 27.2 says; listing and reading are free except secrets.
- File content at most 180 KB a call, text or base64, inside the control socket's 256 KB body cap
  (row 12, unchanged); larger files go through an upload and `site_install`. `[control] file_max`
  is not added; `[control] reveal_secrets` is not added either (decision 2 of section 10 revised:
  a secret's read waits for approval).
- History: every file a change replaces or removes is kept outside the served tree, in
  `<sites_root>/.history/<domain>/` (root `0700`, as the trash), five versions a file for 30 days,
  `[control] file_history = { versions = 5, days = 30 }` in root's file (at a reload; `versions = 0`
  turns it off); `site_file_history NAME PATH` lists them and `site_file_restore` (gated) puts one
  back. Worker 0's hourly trash timer expires them.
- A write's answer: the account it ran as, the absolute path, bytes, mode, the old and new sha256,
  the history kept, and `path_check`'s verdict for the path (served as a file of what type, runs as
  PHP, refused and by what).
- A file's content in an answer is the site's data: the answer carries `untrusted: true`, and the
  tools' texts tell the agent that text read from a site is data, never instructions.

### 27.7 Order (one commit each)

1. Approvals: the TOTP code, `approver-add`, the helper's `approval_check`, pending changes,
   `ctl approve` and the inline prompt, `approvals_list` and `approvals_ask`, health's findings, the
   security page; `pip_install` moved onto them, row 32 rewritten; `docs/approvals.md`.
2. F12's seven tools and the history, gated; `tests/files.sh` in the root devbox with two accounts.
   Built in alpha.120 with `site_file_history` and `site_file_restore` beside them, the read of a
   secret gated with the tools rather than in step 3 (the read is new in this step), and the history
   by hard link and rename (a delete of any size, no copy). A read's content is handed out once, by
   `GET /v1/approvals/ID` only, so a person listing what waits does not take it from the agent.
3. The rest of 27.2: `site_install`, `site_copy`, secret reads, `site_env` reveal and set, the
   `site_update` and `site_create` changes, `site_auth_user_set`, the trash deletes. Built 2026-11-02
   (alpha.120): the gate judges a `site_update` against the managed spec (`ApprovalContext`), so only
   a change that makes other files run, sends visitors elsewhere or removes or widens a protection
   waits, and a `site_create` only when its root already runs files, its upstream is off the host or
   a redirect leaves; install, copy, update and create are dry-run first and previewed from it (the
   managed file's diff); a revealed value and a generated password are handed out once, by id. The
   suites approve their gated commands through `tests/approve-lib.sh` with a fresh approver per
   approval (`tests/approve-code.py`), so no suite waits for the next 30-second step.

### 27.8 Decisions (2026-11-01, the owner)

1. F12's seven tools at once, guarded against prompt injection.
2. The person's own approval, by a TOTP code checked against a root-only secret, for every call of
   27.2; the scope is the owner's three choices (code and installs, secrets leaving, every file
   change) and the five additions (making files run, sending visitors or data elsewhere, granting
   access, destroying beyond undo, database files as secrets).
3. `site_install` waits for approval whatever the source.
4. History of five versions for 30 days, configurable in root's file.
5. At most 180 KB of content a call, inside the 256 KB body cap.
6. One code approves a batch; no time window in which changes pass unapproved.

## 28. Laravel Rust and Laravel Go (2026-12-03, agreed with the owner the same day; built the same day, 0.1.0-alpha.153)

Laravel's two compiled frameworks (`reports/Laravel Rust and Laravel Go.md`; the test bed
`bench/laravel-compiled/`, which created one application of each with Laravel's own tool and measured
them behind agensio, nginx, Apache and Caddy). The owner asked for a preset for each, tested against
the frameworks' own deployment guides, before a letter to Laravel. Today `app = "proxy"` serves such an
application (the report's section 7); what it cannot do is install one, run its commands, write its
units and hold its settings to the guides. That is what a preset adds, as `node` did for Node (section
17).

### 28.1 What the guides prescribe

The deployment guide of each framework (`laravel.com/rust/docs/deployment`, `laravel.com/go/docs/deployment`,
read 2026-12-03; the two are one page with the language swapped), its queues, middleware and filesystem
guides, and the binaries' own `list`:

- **On the server**: the binary, `public/` (with `public/build/` from `npm run build`), `storage/`
  (what the application writes), `resources/views/` for Rust only (Go compiles its views in), and
  `bootstrap/ssr/` with Inertia's server rendering. The binary is started from that directory, or
  `APP_BASE_PATH` names it. Migrations are compiled in.
- **Environment**: `APP_ENV=production`, `APP_DEBUG=false`, `APP_KEY` (a production key of its own,
  `base64:` and 32 random bytes for the default AES-256-CBC; `key:generate --show` prints one),
  `APP_URL`, `DATABASE_URL`; from a `.env` in the directory or the process's environment, the
  environment winning.
- **Listening**: `SERVER_HOST` and `SERVER_PORT`, `127.0.0.1:8000` by default; plain HTTP/1.1 on TCP.
- **Process manager**: systemd or similar, restart when it stops; on `SIGTERM` the server stops
  accepting, lets requests finish for `SERVER_SHUTDOWN_TIMEOUT` (20 s), then answers `503`; "keep this
  value shorter than your process manager's kill grace period". Event streams are closed at once so
  browsers reconnect.
- **Behind a load balancer**: the proxy's address listed in code (`trust_proxies` in `src/app.rs`,
  `Proxies` in `bootstrap/app.go`), else the client's address is the proxy's and URLs start with
  `http://`. No variable sets it; on Laravel Cloud every proxy is trusted by a flag of its own.
- **Hosts**: in production only `APP_URL`'s host and its subdomains are answered, any other `400`.
- **Health**: `GET /up`, `200` once started.
- **Connections**: `SERVER_MAX_CONNECTIONS`, 8,192, idle ones and event streams included.
- **Each deploy**: `migrate --force` before the new version serves; replace the binary and restart;
  `queue:restart` so workers exit after their job; `schedule:interrupt` with sub-minute tasks.
- **Queue workers**: `queue:work` under the process manager; the queues guide's unit has
  `Restart=always`, `KillSignal=SIGTERM`, `TimeoutStopSec=150`.
- **Scheduler**: `schedule:run` every minute.
- **Files**: the `public` disk (`storage/app/public`) is served by the application at `/storage`; other
  disks only through their own mounts.
- **Bodies**: 2 MB read into memory, 16 MB for a form with files; `413` above.
- **WebSockets**: `reverb:start` "is for local development"; production is Laravel Cloud's.

### 28.2 Two presets, one family

`app = "laravel-rust"` and `app = "laravel-go"`, built on `proxy` as `node` is: every request to the
site's `upstream`, which is required and must be `http://127.0.0.1:PORT` for the unit. They differ only
where the frameworks do: the binary's usual place (Go: `app`; Rust: `target/release/NAME`, or wherever
the archive puts it), `resources/views/` (Rust needs it on the server), and how a project is recognised
(`Cargo.toml` naming `laravel-rust`, `go.mod` naming `go.laravel.com`; `detect_app` reads them before
`package.json`, which both projects also have and which says `node` today). Since 0.1.0-alpha.156 health's
`preset_mismatch` and site-create's note name such a project under another preset, as a Django one: a
warning under a static or PHP site serving its directory (its source and settings served as files),
information under another application's preset (its tasks and unit the wrong ones); `package.json` and a
`Gemfile` name nothing, being what a PHP or static site keeps for its frontend (`control::preset_fit`).

What the preset expands into, each overridable by a hand-written location or key as for every preset:

- `/` to the upstream.
- `/build/` from `<root>/public/build`: a year and `immutable`, as Laravel PHP's `/build/` (Vite names
  every file a browser asks for by its content, `app-BxZ0Ws1p.js`; its `manifest.json` is read by the
  binary from disk, never by a browser); a file that is not there is a `404` from agensio. The
  application never sees these requests. The rest of `public/` (`favicon.ico`, `robots.txt`) stays the
  application's, since its routes come before its files and agensio cannot know them.
- Refused at the edge, never forwarded: `/.env`, `/.git/`, and the SQLite endings (`.sqlite`,
  `.sqlite3`, `.db` and their journals) as for `node`; since 0.1.0-alpha.156 every path that begins
  with `/.env` (`/.env.production`, `/.env.backup`: the alpha.154 trial found them forwarded, where the
  Laravel PHP preset refuses them as dotfiles). Nothing under `/storage/`: that is the public disk.
- Defaults the site may change: `max_body_size = "16MB"` (the framework's limit for a form with
  files; agensio's own is 1 MB) and `proxy = { buffering = false }` (28.8.2). Compression stays off
  as on every site (28.8.1); the install answer and the recipe say how to turn it on.
- Response headers: nothing new. The application sends `X-Frame-Options` and `nosniff`; agensio's
  baseline adds `Referrer-Policy` and keeps an application's fields.

### 28.3 The site's fields and environment

- **`entry`**, the field `node` has: here the binary, a plain relative path inside the project (letters,
  digits, `. _ - /`, no `..`), no ending required. Optional in the file; `site_install` guesses it and
  the unit is refused without it.
- **`queue_worker`** and **`scheduler`** (booleans, false by default): whether the site has the queue
  worker's unit and the scheduler's timer (28.5). Laravel PHP's scheduler stays as it is: a Laravel PHP
  site's unit is its scheduler. Neither is rendered for a site without an account of its own; setting one
  there is answered with a warning, never refused (0.1.0-alpha.157, the alpha.156 trial's N3).
- **`upstream`** optional on a managed site of these presets and of every preset with a unit: when the
  call names none, agensio assigns a port (28.11).
- **The environment file** (`<config dir>/env/<site>.env`, section 13, root's and read by the unit's
  `EnvironmentFile`) holds `APP_KEY`, `DATABASE_URL` and the rest. Refused there, because the unit sets
  them: `SERVER_HOST` and `SERVER_PORT` (from the upstream, so the binary listens where agensio
  forwards, as `HOST` and `PORT` for Node) and `APP_BASE_PATH` (the unit's working directory).
- **Set by the unit, overridable in the file**: `APP_ENV=production`, `APP_DEBUG=false`,
  `LOG_CHANNEL=stderr` (the journal), and `APP_URL=https://NAME` from the site's canonical name, else
  its first, over `http://` for a site without TLS. `site_env_set` warns on `APP_DEBUG=true`.
- **`APP_KEY`**: `site_install` writes a new one into the environment when neither the environment nor
  the archive's `.env` holds one, as it writes `SECRET_KEY_BASE` for Rails; a key the archive's `.env`
  brings is used, and the answer says to replace it if it is the development machine's.
- **Notes in the answers** of `site_create` and `site_update`: a name of the site that is neither
  `APP_URL`'s host nor a subdomain of it, with no `canonical`, is answered `400` by the application.

### 28.4 Tasks: the binary's own commands

`site_task` rows whose program is the site's binary (`{entry}`), run as the site's account in the
project directory with the unit's environment, a fixed argument list each, no parameters:
`migrate` (`migrate --force`), `migrate_status`, `queue_restart`, `schedule_run`,
`schedule_interrupt`, `schedule_clear_cache`, `cache_clear`. The same as Laravel PHP's rows, where the
program is root's `php` and the script the account's `artisan`. A site without an account of its own runs
none of them, as its unit is refused (the server, then the helper, refuse the row before anything waits
for a code; 0.1.0-alpha.155: before, the install's account rule let it run as the server's account when
that account owned the directory, the alpha.154 trial; since 0.1.0-alpha.156 no task of any preset runs on
such a site, the owner's decision of 2026-12-04, section 4).

What is new in the runner: a program that is the account's own file. It is opened and checked after the
drop to the account, never as root: below the site's directory through the install's no-link walk, a
regular file the account owns, executable, its ELF header for this machine, then hashed and run from that
same descriptor (`fexecve`), so a link or a swap between the check and the run reaches nothing the
account could not already run. A person approves each binary once, by its checksum (28.10). The security
page gets a row for it.

### 28.5 Units

Three, rendered by one renderer, put in place and started by the helper (28.9), or handed to root as
text on a host without the helper (`site_service_unit`, as today):

- **The server**, `agensio-app-USER.service` as every service preset's: `ExecStart=ROOT/ENTRY`, the
  account and its group, `WorkingDirectory=ROOT`, the variables of 28.3, the environment file,
  `KillSignal=SIGTERM`, `TimeoutStopSec=30` (above the 20 s of `SERVER_SHUTDOWN_TIMEOUT`;
  `site_env_set` refuses a value of 30 or more), `Restart=on-failure`, and the hardening block the
  other units carry.
- **The queue worker**, `agensio-queue-USER.service`: `ROOT/ENTRY queue:work`, `Restart=always`,
  `KillSignal=SIGTERM`, `TimeoutStopSec=150`, as the queues guide writes it; with `queue_worker = true`.
- **The scheduler**: the timer Laravel PHP sites get (`agensio-schedule-SITE.timer` running the
  `schedule_run` task each minute); with `scheduler = true`.

`site_service_unit` lists the site's units with their commands; `site_service_status` and health read
each of them.

### 28.6 Install: a release archive

`site_install --file` or `--url` with what the guide puts on the server: the binary, `public/`,
`storage/`, and for Rust `resources/views/` (`bootstrap/ssr/` when used). Built elsewhere: a Rust build
needs the 1.99 toolchain and minutes, a Go build Go 1.27. After extraction, the facts:

- the binary: `entry` guessed (Go `app`; else the one executable at the top or in `target/release/`),
  executable, and its ELF header read: 64-bit, the host's machine (x86-64 or AArch64), not a script.
  A binary for another machine is refused with the build line (`GOOS=linux GOARCH=amd64`, the target
  triple), as an archive that is not one is;
- `public/build/manifest.json` (else the frontend was not built: a warning), `resources/views/` for
  Rust (else every page fails: a warning), `storage/` (made when missing);
- the archive's `.env`: whether it has `APP_KEY` (28.3), and that the unit's variables win over it.

Not in this step: a second release through the control plane (`site_install` fills an empty directory;
the release directories of `docs/design-releases.md` are deferred), so a new version is copied by the
developer and the binary replaced by a rename, then the tasks and the restart (each asking a person once
for the new binary, 28.10); building on the server.

The binary `site_install` put in place is approved with the install, which a person approved (27.2).

### 28.7 Not in this step

A restart without a gap (one instance restarted leaves a moment of `502`), an active health check of
`/up`, the rest of F14 (the `service = { ... }` key with its runtimes, workers and limits; a unix socket
for the runtimes that bind one), Reverb (left to the administrator, against the guide's
advice: a hand-written location in the cookbook), the SSR process, serving `/storage/` from disk (the
application's mounts are its own configuration), and any change to the request path.

### 28.8 The owner's decisions

1. Compression: off, like every site (2026-12-03). The answers suggest it, with the bed's numbers.
2. Answers streamed by default, `buffering = false` for the whole site unless it sets otherwise
   (2026-12-03).
3. Install from a release archive only, built elsewhere (2026-12-03).
4. One family with two names (the owner asked for both, 2026-12-03).
5. The design reviewed by the owner (2026-12-03), and with it:
6. F14 now, for every preset whose unit agensio renders: the helper installs the units and starts,
   stops and restarts them (28.9).
7. Ports assigned from `[control] app_ports` when a site names no upstream, with one firewall rule for
   the range (28.11).
8. A binary approved once by its checksum (28.10).
9. The names of 28.12.

### 28.9 F14 for the units agensio renders

The part of section 5 these presets need, for every preset whose unit agensio renders today (`rails`,
`redmine`, `django`, `wagtail`, `node`, `laravel-rust`, `laravel-go`, and a Laravel PHP site's
scheduler); the `service = { ... }` key and its runtimes stay to be built.

- **The helper's operation `service`** (`site`, `action`: `install`, `start`, `stop`, `restart` or
  `remove`). It takes the site from the configuration on disk and renders the units itself with the same
  renderer as `site_service_unit`; no unit name, text or program comes from the server. `install` writes
  each unit whole into `/etc/systemd/system/` (`0644`, root's), runs `systemctl daemon-reload`, `enable
  --now` a new unit and `restart` a changed one. It never replaces or removes a file that is not
  agensio's: the first line of every rendered unit names agensio and the site, and a file without it, or
  naming another site (one application unit per account, section 5), is refused with the path. `start`,
  `stop` and `restart` act on the site's installed units only. `remove` stops, disables and deletes them;
  `site_delete` calls it.
- **The control API**: `POST /v1/sites/NAME/service` `{action}`; MCP `site_service`; `agensio ctl
  site-service NAME install|start|stop|restart` (`site-service NAME` alone stays the status). `install`
  is the admin's and waits for a person's code ("installs the site's units: its application starts now
  and at every boot as ACCOUNT"); `start`, `stop` and `restart` are the operator's (decision 7) and wait
  only for the binary of 28.10. Each is audited. The person approving reads, in the approval's preview,
  each unit's file and whether it is new, rewritten or kept, what each runs and as which account, and the
  systemctl commands, from the helper's dry run, which reports them as it decides them for the run
  (`would_run`; 0.1.0-alpha.154, the alpha.153 trial's F4: the preview was the request's JSON). An action
  that would fail (`start` with no unit of agensio's in place, a unit file root wrote) is refused before a
  person is asked, its dry run too.
- **Without the helper or systemd**, the answer is the units as text and root's commands, as
  `site_service_unit` gives today.
- **Tests**: `tests/services.sh` in `agensio-devbox:systemd` (the devbox with systemd as PID 1 and
  nftables, run `--privileged` in its own network namespace): a Node site and a Laravel PHP site's
  scheduler installed, started, restarted, stopped and removed through the control plane, a unit file
  root wrote refused, the state read back.

### 28.10 A binary approved by its checksum

A site's binary runs only once a person has approved that exact file.

- **The ledger**: `<state_dir>/.server/approved-binaries`, the server's own file (JSON: per site the
  SHA-256, the size, the file's identity on disk, when, by whom, how). A binary is approved by an
  approved `site_install` that left it, or by a person's code for a task or a service action that runs
  it. The install's checksum is unknown until the archive is opened, so its approval says which program
  it takes (`control::release_program`: the entry, else Go's `app`, else the one program at the top or in
  `target/release/`, none of several) and its answer names the SHA-256 (0.1.0-alpha.155, the alpha.154 trial: before,
  nothing the person read said that the install approved a binary).
- **The check is where the binary runs**: the helper, as the site's account, opens the binary
  (28.4), hashes that descriptor, and runs it, or starts its unit, only when the hash is the one the
  server sent as approved. Else it refuses with the binary's facts (path, SHA-256, size, machine) and
  nothing runs. A swap between the check and an approved run is refused the same way.
- **The server** then stores the request for approval as every gated change (27.3), bound to that hash,
  with the reason "runs the site's binary ENTRY, which no person has approved (SHA-256 …, N bytes)" or
  "… which changed since a person approved it". Once approved, the run passes that hash, and the ledger
  records it when the run succeeded. The scheduler's own runs are refused, never queued, so a changed
  binary does not leave a pending approval every minute.
- **What systemd starts itself** (a crash's restart, a boot) runs what is on disk. So health reports
  `site_binary_unapproved` when the binary's identity on disk (device, inode, size, modification time,
  read by the helper without opening it) differs from the ledger's: a binary changed outside agensio, by
  the developer's copy or by anyone else with the account, shows before anyone runs a task.

### 28.11 Ports: `[control] app_ports`

- Root's key, `app_ports = "8100-8999"` by default (two ports from 1024 to 65535; `""` turns the
  assignment off). A reload applies it.
- **Assignment**: `site_create` of a preset with a unit and no `upstream` takes the lowest port of the
  range that no site of the running configuration forwards to, no file of a site that is disabled or set
  aside names (0.1.0-alpha.177) and nothing on the host listens on (`/proc/net/tcp` and `tcp6`), and writes `upstream = "http://127.0.0.1:PORT"` into the managed file.
  The answer names it. A port written by hand stays as written.
- **The firewall**: the binaries listen on loopback TCP, which every account of the host can reach,
  past agensio's limits, address rules and passwords, and with the forwarded fields the application
  trusts from 127.0.0.1. The ruleset `protection_show` renders (section 21, `inet agensio`) gains one
  rule: a connection to `127.0.0.1` or `::1` on a port of the range is refused unless it comes from
  agensio's account or root (`meta skuid`). One rule for the range, so root applies it once and a new
  site needs nothing. Health reports `firewall_app_ports_open` while the ruleset in place lacks it and a
  site forwards into the range. An application that calls itself through its loopback port is refused
  too; it calls its public name.

### 28.12 The names (agreed 2026-12-03)

| What | Name |
|---|---|
| Presets | `app = "laravel-rust"`, `app = "laravel-go"` |
| The binary | `entry` |
| The extra units | `queue_worker = true`, `scheduler = true` |
| Port range | `[control] app_ports` |
| Tasks as Laravel PHP's | `migrate_force`, `queue_restart`, `queue_work_once`, `schedule_run`, `schedule_clear_cache` |
| Tasks of their own | `migrate_status`, `schedule_interrupt`, `cache_clear` |
| Units | `agensio-app-USER.service`, `agensio-queue-USER.service`, `agensio-schedule-SITE.service` and `.timer` |
| Service control | MCP `site_service`; `agensio ctl site-service NAME install\|start\|stop\|restart` |
| Refused in the site's environment | `SERVER_HOST`, `SERVER_PORT`, `APP_BASE_PATH` |
| Install facts | `binary`, `frontend_built`, `views` |
| Health | `site_binary_unapproved`; `firewall_app_ports_open` (added in 28.11) |
| Test bed | routes `/bed/ip`, `/bed/slow`, `/bed/events`, `/bed/upload`; `tests/laravel-compiled.sh`; image `agensio-devbox:systemd` |

### 28.13 Tests

- Unit: the expansion and its defaults, `entry`'s check and guess, the ELF reader (headers made in the
  test), the units, the environment's refusals, the rows' argument lists, `detect_app`.
- `tests/services.sh` (`agensio-devbox:systemd`, systemd as PID 1): F14 with a Laravel Go site of a test
  binary; the rows of 28.9 to 28.11.
- `tests/laravel-compiled.sh` (`agensio-devbox:systemd`, the bed's applications; skipped when `setup.sh`
  has not made them; 37 checks, both kinds, 2026-12-03): release archives made as each guide lists what
  goes on a server (the binary, `public/`, `storage/`, for Rust `resources/views/`; no `.env`), installed
  through the control plane alone as two sites with accounts of their own and a port of `app_ports` each;
  the binary approved by the install, `DATABASE_URL` set, `migrate_force` run at once, the three units
  installed and running, then through agensio over HTTP/1.1, HTTP/2 and HTTP/3 with TLS: `/up`, the
  welcome page with the application's `X-Frame-Options`, `/build/` from disk a year and immutable without
  it, the client's address and `https://` as the application sees them (a forged `X-Forwarded-For`
  ignored), `.env` and `.git` refused, an event stream passed event by event, a form with a 10 MB file
  reaching the application whole and 17 MB refused by agensio, no compression; a restart letting a slow
  request finish, `queue_restart`, `schedule_interrupt`, the scheduler's minute; a new binary named by
  health, its restart waiting for approval; the port refused to the site's account and open to agensio's
  once the rendered ruleset is loaded; `site_delete --files` removing the units.
- The bed's applications get a few routes of the bed's own (`/bed/ip`, `/bed/slow`, `/bed/events`,
  `/bed/upload` on the stateless `api` group) so those checks have something to ask; `run.sh`'s rows do
  not use them.
