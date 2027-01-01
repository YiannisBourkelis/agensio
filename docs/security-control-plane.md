# Control plane security review (F7)

The control API, `agensio ctl` and the MCP bridge (`docs/configuration.md` section 15,
`docs/mcp.md`) are the one part of agensio that changes the server. This page lists the
threat model from the roadmap, the rule that answers each threat, where the rule lives,
and the test that proves it. Reviewed 2026-09-19 for the pre-alpha; every later change
under `src/control/` updates the row it touches. Who may decide what in the configuration files, in one
page for administrators and developers: [configuration-security.md](configuration-security.md). The design notes it names (`docs/design-*.md`)
and the sources are in the source repository, not in the package.

## Threat model

1. A local unprivileged user, or a compromised PHP/Node application running as its own
   account.
2. A browser on the administrator's machine (CSRF, DNS rebinding).
3. Anything on the network.
4. An AI agent or a script misusing the interface, by mistake or through prompt injection.
5. An attacker holding a token or a copy of the configuration.

## Rules and their evidence

| # | rule | where | test |
|---|---|---|---|
| 1 | The control API is a separate listener with its own code path; no site listener can route to it, no shared port | `Generation::control` is its own `Listener` with a synthetic site of kind `control`; the data-plane routers never contain that site (`server.cpp`, `build_listeners`) | `tests/integration.sh` "no TCP listener in the control plane"; every data-plane request to `/v1/...` on a site is a normal 404 |
| 2 | Unix socket only; nothing on the network reaches it | `open_control` binds `asio::local::stream_protocol`; there is no TCP transport in the alpha (deferred with token and mTLS) | same static check; threat 3 has nothing to connect to |
| 3 | The socket's directory is created by the server, owned by it, never world-writable, so a site user cannot replace the socket path | `open_control`: `create_directories`, `chmod 0755`, `chown` to `server.user` | `tests/control.sh` "directory owned by the server user" |
| 4 | Peer credentials are checked on every connection regardless of file mode; root and `server.user` are admin, the three groups map to roles, anyone else is closed before a byte is read | `start_accept_control` + `control/peer.hpp` (`SO_PEERCRED` / `getpeereid`) + `control/roles.hpp` | `tests/control.sh`: root, server user, admin group, operator group, viewer supplementary group, outsider refused; unit test of `role_of` |
| 5 | File mode is the second line: `0660` for a single admin group, else `0666` | `open_control` | `tests/control.sh` "socket 0660 / 0666" |
| 6 | Roles: viewer reads, operator reloads and reopens logs and renews, admin changes sites; a lower role gets 403 naming the role needed | `ControlHandler::require`, `mutate` | `tests/control.sh` role matrix through the MCP tool lists; `tests/integration.sh` 405/404/428 answers |
| 7 | Every mutation needs `confirm: true`, carries a `reason`, and is written to the audit log with uid, gid, role and outcome; refused connections are audited too | `ControlHandler::mutate`, `audit` | `tests/integration.sh` "428 without confirm", "audit has every mutation"; `tests/control.sh` "refusal is in the audit log" |
| 8 | Mutations are safe by construction: the result is validated before it is applied, a refused change is undone, anything overwritten keeps a `.bak` | `site_create` / `site_update` / `site_toggle` call `reload_now` and roll back on refusal; `write_site_file` | `tests/integration.sh` create, update, disable, enable, delete, "reload with a broken file is refused, old configuration serves" |
| 9 | `site_create` accepts only syntactically valid host names, and the file name is derived from that name, so no path can escape `sites.d` | `control::valid_domain` (lower-case labels, no `/`, no `..`), `site_file` | unit tests of `valid_domain` (`../etc.com`, `a.com/x`, spaces refused); `tests/control.sh` "a site name with a slash never reaches a file" |
| 10 | Generated TOML comes from a renderer with quoted strings, never from concatenating user text into structure | `control::render_site`, `toml_string` | unit test: rendered file loads back through `load_config` |
| 11 | The API never executes a shell command; root work is returned as text; the one thing that runs programs for it, a site task (row 26), lives in `src/services/tasks.cpp` with a fixed argv and no shell | no `system`, `popen`, `exec*`, `fork`, `posix_spawn` under `src/control/` | `tests/integration.sh` static grep |
| 12 | Request bodies on the control socket are capped (256 KB) and must be a JSON object | `ControlHandler::start`, `mutate` | `tests/control.sh` "1 MB body refused with 413"; `tests/integration.sh` 400 on a non-object |
| 13 | The JSON parser is bounded (depth 64) and fuzzed | `services/json.hpp`, `tests/fuzz/fuzz_json.cpp` | libFuzzer run recorded below |
| 14 | Log queries read at most 2 MB per file from the end, return at most 5000 lines, and never follow user-supplied paths (files come from the configuration) | `control::LogQuery`, `scan_log`, `logs` | unit test of the byte cap and the limit; the line parser (`control/loglines.*`) fuzzed by `fuzz_log_line`, recorded below |
| 15 | Kill switch: no `[control]` table, no socket, nothing to reach | `open_control` returns at once | `tests/control.sh` "without [control] no socket exists" |
| 16 | The MCP bridge is not a listener; it inherits the caller's role and holds no secret; a viewer's session does not list mutating tools; mutating tools carry `readOnlyHint: false` and `destructiveHint` where it applies and require `confirm` and `reason` | `control/mcp.cpp` | `tests/control.sh` tool counts per role; `tests/integration.sh` annotations and the 428 through the bridge |
| 17 | Server logs opened as root are handed to the service user so rotation works after the drop; the audit log is among them | `own_site_logs` | `tests/control.sh` "audit log owned by the server user" |
| 18 | The same fuzzed HTTP/1.1 parser as the data plane reads the control socket | `Http1Connection<local socket>` | the parser's own fuzz target and its 17 smuggling tests |
| 19 | An application install writes only as the site's account into an empty directory that account owns: the site's `user`, or the owner of the site's directory when it is a site account or the server's; a site whose preset has tasks of its own (Rails, Redmine, Django, Wagtail, Node, Laravel, Laravel Rust, Laravel Go) takes none without its `user`, refused by the server before anything waits for a code, since its tasks (row 26) and an account given later could not work on the server account's files (0.1.0-alpha.156); root and login accounts are refused; the helper's child drops privileges before it reads a byte. The target is reached from the site's directory by a walk that never follows a symlink and requires every existing component to be the account's; `create_path` makes missing levels as that account with the parent's pattern, and a refusal removes what the call created | `provision.cpp` `install_account`, `app_install`; `install::execute` (the walk, `create_path`, cleanup) checks the owner against its own euid again; `ControlHandler::site_install` and `control::account_required` for a site without its `user` | `tests/install.sh`: files and created directories owned by the site user, root-owned, login-owned and other-account components refused; unit tests of the walk (symlink, `..`, outside, two-level creation and its cleanup, dry run); `tests/tasks.sh` and `tests/integration.sh`: an install into a Rails site without an account refused, dry run or not, nothing written, nothing waiting |
| 20 | Downloads are https only, certificate and host verified, every address of every hop checked against the private-address fence (loopback, link-local, RFC 1918, ULA, 100.64/10, multicast, IPv4-mapped), 5 redirects, 1 GB, 15 minutes; `install = false` turns downloads off and leaves uploads; `install_private` opens the fence knowingly | `services/fetch.*` | unit test of `is_private_address` and `split_url`; `tests/integration.sh` "a private https address is fenced", "install = false"; `tests/install.sh` download as the site user with `install_private` |
| 21 | Archives are unpacked by agensio's own bounded extractor: symlinks, hard links, devices, fifos, absolute paths, `..`, backslashes, control characters, encrypted and zip64 entries, checksum and CRC mismatches, entry, size, depth and path caps all end the install with the reason and an emptied directory; files are created `O_EXCL | O_NOFOLLOW` with modes from the target's own; an optional sha256 gates the whole thing | `services/archive.*`, `services/install.*`, `tests/fuzz/fuzz_archive.cpp` | unit tests of every refusal on in-memory tar and zip; `tests/install.sh` "symlink refused, directory empty"; fuzz run recorded below |
| 23 | `site-copy` moves bytes the site already has to another path of the same site and nothing else: both paths reached by the walk of row 19 from the site's directory, so no path can name another site or anything outside (through `..`, an absolute path or a symlink placed inside); the source must be a regular file; the destination's directory must exist; an existing destination needs `overwrite` and is reported; the file is written under a temporary name and linked (no overwrite: EEXIST is the race) or renamed into place; no caller content, no directory, no chmod, no chown, no move, no delete, and no configuration option relaxes any of it; a site whose preset has tasks takes no copy without its `user`, as no install (row 19) | `install::copy_file`, helper op `file_copy` (`provision::validate`), `ControlHandler::site_copy` | unit tests of every refusal and of the outside-the-site cases; `tests/integration.sh` copy checks, a Rails site without an account refused; `tests/install.sh`: the file owned by the site user with the layout's pattern, another account's directory refused; `tests/tasks.sh`: the copy refused on a Rails site without an account, dry run or not |
| 24 | A writer never answers ok to a state the validator refuses: `site-install`, `site-copy` and `site-task` create the preset's credential files (`preset_secrets`, the list the hosting rule reads) `0600`, take the group's read and write and everything for others from credential directories (`secret_dir_mode`; before 2026-09-26 a directory there failed the install), check hosting rule 3 on what they wrote as the writing account, and compare the configuration's validation errors before and after the call in the server; a new error answers `409` with `written: true` and the validator's words | `install::execute` / `copy_file` (`secured`), `secret_paths` and `secret_exposed` shared with `check_hosting`, `ControlHandler` `validation_errors` / `new_errors` | unit tests: secrets `0600` after an unwrap and below a plugin path, a copy onto a secret, the rule on Drupal's files, every preset's secrets among its never-served list; `tests/integration.sh` and `tests/install.sh`: `wp-config.php` `0600` after install and copy, `validate` ok |
| 25 | Per-site settings are an allowlist of typed resource limits (`control/settings.cpp`, one table for what is accepted, what is advertised and the MCP schema), each moving only within the ceiling `[control] site_limits` sets, which only the root-owned file changes; no ini map, no `open_basedir`, no path, no key that changes what a site may reach or run: `extra`, `sendmail_path`, `auto_prepend_file`, `extension`, `disable_functions` and every other name are refused as unknown | `control::apply_settings`, `settings_catalog`, `settings_schema` in the bridge | unit tests: every dangerous name refused, ceilings and minimums, enum, sizes; `tests/integration.sh`: the same through the socket, and a check that the schema, the catalogue and what `site_update` accepts are one set |
| 26 | A site task (F13) is a row of a table, never a command line: the caller names a task of the site's preset and gives typed parameters, each checked against its row's pattern (no flag or option can be given, so `rails new -m URL` is not expressible); the argv the row builds is what runs, by `execve`, no shell. It runs as the site's own account (`user`) alone: a site without one runs no task, refused by the server before anything waits for a code and again by the helper from the file on disk (0.1.0-alpha.156, the owner's decision after the alpha.154 trial found it for the binary's tasks, row 66: before, the account rule of row 19, the directory's owner, which ran them as the server's account when it owned the directory, an account that reads every site's configuration); without the helper a task runs as the account the server runs as, so only for a site whose `user` that is, and never as `server.user`; nor is `server.user` ever a site's `user` (0.1.0-alpha.156, the alpha.155 trial: nothing refused it, and such a site's PHP, tasks and units would have run as the account that reads every site's configuration and administers the control socket; now `site_create` and `site_update` refuse it, the hosting rules set such a site aside at load, by its name or another name of its uid, the unit renderer refuses it, and the helper's site-account check refuses it by name and uid, where before only the account's home kept the packaged account out); and no scheduler's timer is rendered for such a site (the helper derives the site's app, directory, user and, for a PHP site, the interpreter (its own version's command-line binary, under the same interpreter rule) from the configuration on disk; the server sends names and parameters), in the site's directory reached without following a symlink (Laravel's rows, 2026-11-04: the directory that holds `artisan`, from `served_dir` up to the project, chosen without following a symlink and opened again without following one, inside the site's directory by construction and checked so by the helper), with an environment built for it (nothing inherited; the account's gems isolated from the system's with `GEM_PATH = GEM_HOME`; the site's own variables of row 28 after agensio's, never replacing one, and shown in the answer by name only), stdin `/dev/null`, umask `027`, `RLIMIT_NPROC` (`task_limits.processes`), 4096 open files, no core files; `task_limits.timeout` then SIGTERM to the process group and SIGKILL ten seconds later; whatever the program leaves in its group is killed when it exits; output kept up to 1 MB (its first 256 KB and last 768 KB beyond that), the answer carrying a part of it and the whole readable by an admin in slices (`site_task_output`) until the site's next task or a restart, in the server's memory only; one task per site; the preset's credential files swept private and the configuration validated after every run (row 24); the audit log names the exact argv that ran, the account and the outcome | `services/tasks.*` (`check_params`, `build`, `run`, `sweep`, `execute`), helper op `task_run` (`provision::validate`, `task_run`, `ensure_home`), `ControlHandler::site_task` | unit tests: the table, every parameter refusal, the exact argv and environment of each row, the runner on real processes (environment, directory, umask, both streams, a timeout that kills a TERM-ignoring shell, a left-behind child, the output cap, an unexecutable program), the sweep (patterns, directories, a symlink not followed), `execute`'s refusals, the helper's validation; `tests/tasks.sh` (root devbox, fake interpreters): argv, account, directory, environment without the server's, umask, limits, the sweep, one task per site, the time limit, nothing left running, refusals, audit lines; `tests/integration.sh` task checks; `tests/rails.sh` (real Ruby, rubygems.org): the whole Rails workflow behind agensio |
| 27 | An interpreter is root's decision alone: `[control] runtimes` names its directory and lives in root's main file only (an included file carries sites alone; the helper reads the key from that file for every task, so a reload applies it); before every run the configured program, the file it resolves to and every directory above both must belong to root and be writable by nobody else, the file regular and executable and outside `sites_root`; anything else is refused naming the component, so no site account, and not the server, can choose what runs. The resolved path is what is executed, so no name can be swapped between the check and `execve`. A Django row (2026-09-28) runs that same checked file under another name, `argv[0]` = the site's virtualenv's `bin/python`, which is how Python finds the virtualenv (`pyvenv.cfg` beside the name): the executed program stays root's, the packages it loads are the site's own, as a Gemfile's gems are; the virtualenv and its `pyvenv.cfg` are the account's, so the account can point Python at other code, which is the account running its own code as itself, what every task does by design (a Gemfile, `requirements.txt`, `manage.py`). The answer and the audit line name both the program and the name (`/usr/bin/python3.13 as <venv>/bin/python -m pip ...`). `venv_create` is refused before it runs when the interpreter has no `ensurepip` (Debian without `python3-venv`), with the package command. A Node row (2026-09-28) runs `npm` from `runtimes.node`: Debian's is a root-owned script whose `#!/usr/bin/env node` finds the runtime's `node` first on the task's `PATH`, which agensio builds |  `tasks::trusted_program`, `tasks::venv_support`, `Row::argv0`, `Plan::exec`, the `[control] runtimes` parser (absolute, not below `sites_root`) | unit tests (a file under a world-writable directory, a symlink in a directory someone else owns, below `sites_root`, a relative path, a missing file; the plan of a Django row: the executed file and the name; the ensurepip check on a laid-out prefix); `tests/tasks.sh` (a group-writable runtime directory, a runtime file owned by `nobody`; a fake Python 3.13: venv_create refused without ensurepip, the program and the name in the answer and the audit line); `tests/integration.sh` (a runtime directory the test's account owns is refused, dry run or not) |
| 28 | A Laravel site's `.env` (2026-11-04, its `env_file`) is written and read the same way by the helper, which takes the site's name alone and finds the project, the file and the account on disk: below the project through directories opened without following a symlink, each the account's or root's and writable by no other, the file regular with one link, at most 64 KB, replaced by a temporary file renamed over it, root's with the group the site's pool runs as, `0640` (the application reads it, neither the account nor a compromised application changes it in place), names, lengths and fingerprints answered and a value only on a reveal, the change approved as below; the file is read as phpdotenv reads it (`services/dotenv`, fuzzed by `fuzz_dotenv`), every line a change does not touch kept, a file with a quote never closed refused whole (the lines after it belong to that value), and the change read back before it is written (before 0.1.0-alpha.125 an `unset` and `generate` of one name, the rotation the tools advise, removed it). A site's environment (the variables its tasks and its application service get: `SECRET_KEY_BASE`, `DATABASE_URL`) is one file per site, `<config dir>/env/<site>.env`, root's `0600` in a directory root owns alone (`0700`), written and read by the helper only (`env_write`, `env_read`), for a site of the configuration on disk with `app = "rails"` or `"proxy"`, the file named by its first host name; systemd reads it as root for the application's unit, so no file the site's account could replace or link is ever read. Every open is `O_NOFOLLOW`, owner and mode are checked on the directory and the file before a byte is read (the file: regular, one link, writable by root alone; a root-owned directory open to others, or a file others could only read, is tightened and said under `tightened`; anything else refused with the `chown`/`chmod` line), a write goes to a temporary name, is synced and renamed; health reports `site_env_unsafe` for the directory (its own `lstat`) and each file, through the helper's read-only `env_check` (owner, mode, links, parse; no value leaves the helper; asked without waiting, so a running task only makes health say `site_env_unchecked`), and a deleted site's file as `site_env_orphan`; a file others can read is a warning with the advice to rotate when the directory is open to others too (it may have leaked), info when the directory is root's alone; whatever closes an open directory makes every file in it that others could read 0600 in the same pass and records its variables in `env/.exposed` (site, name, fingerprint, time; root's 0600, never a value), and health warns for that site until each value has changed. Names: upper-case, never one agensio sets for a task or one that chooses or loads a program (`PATH`, `HOME`, `RAILS_ENV`, `GEM_*`, `BUNDLE_*` but a gem source's credentials, `LD_*`, `DYLD_*`, `RUBYOPT`, `NODE_OPTIONS`, `PYTHON*`, `PIP_*` (pip's index is where code comes from), `NPM_CONFIG_*` (npm's registry, cache and script shell), `VIRTUAL_ENV`, `DJANGO_SETTINGS_MODULE`, `AGENSIO_*` (what agensio tells a Django site about itself), `GIT_*`, `BASH_ENV`, ...), refused when written and when read; on a Node site also `HOST`, `PORT` and `NODE_ENV`, which its unit sets and an environment file would override (systemd lets `EnvironmentFile=` win over `Environment=`), so the application stays bound to its upstream's loopback address; values one line of UTF-8, 4 KB; 128 variables. `generate` draws 64 bytes from `getentropy` and never replaces a value. Admin only both ways. A read answers names, lengths and fingerprints (HMAC-SHA256 under `env/.fingerprint.key`, root's, made on first use, so a fingerprint neither shows a value nor lets a weak one be found with a dictionary) and a value only for the names in `reveal` (the owner's decision of 2026-09-27: a value returned is in the agent's context and transcript), audited as REVEALED; a write is audited with the names it changed; no value is ever in the audit log | `services/appenv.*` (`check_name`, `check_value`, `parse`, `render`, `read`, `apply`, `parse_change`), helper ops `env_read` / `env_write` (`provision::validate`, `env_op`), `ControlHandler::site_env_show` / `site_env_set`, the task's environment (`tasks::build`, `task_run`) | unit tests: names, values, render and parse round trip, systemd's hand-written forms, the change request, the files as the test's account (modes, a group-readable file, a symlink, a reserved name in the file, a group-readable directory, a site name with `..`), the helper's validation; `tests/tasks.sh` (root devbox): the file root's `0600` in root's `0700`, no value in the answer or the audit log, the task gets it, the admin's read audited, rotation, a refused name, a file others can read stops the task, an archive install without credentials generates `SECRET_KEY_BASE`; `tests/control.sh`: a viewer and an operator get 403; `tests/integration.sh` without the helper |
| 29 | Template tasks and the rendered unit add no way to run a program or write a file of the caller's choosing. A template row (`database_config`, `gemfile_local`) has no program and no argv: it writes one fixed text, compiled into agensio, to one fixed path below the site's directory, as the site's account through the task machinery of row 26 (the helper derives site, app and account from the configuration on disk), every directory on the way opened without following a symlink and required to be the account's, the file created with `O_EXCL` (never replaced; since 0.1.0-alpha.36 `django_settings` alone replaces a file that is still agensio's own earlier version, a regular file of the account with one link that starts with `# Written by agensio (site task django_settings)`: the new text goes to a new name with `O_EXCL | O_NOFOLLOW` and is renamed over the old one, which is kept as `.bak`, so a link planted meanwhile is replaced, never followed), `database.yml` `0600` and swept; its only input is whether the site's environment holds `DATABASE_URL`, whose value the template reads at run time, as the application would. The unit `site-unit` renders is text for root, never written by agensio: every value in it (the site's name, root, account, group, the runtime directory, the home, the environment file) must be a plain path or name, so no value can add a line; it runs Puma as the site's account, with `NoNewPrivileges` and the rest of the hardening, and refuses a site without its own account or with a non-loopback upstream. `load_default_data` takes one parameter, a language code checked against `^[a-z]{2}(-[A-Za-z]{2,4})?$`, passed as `REDMINE_LANG`. Django (2026-09-28): `django_settings` writes the fixed `agensio_settings.py`, which holds no secret and names no host: it reads the project's name, the site's names and the served paths from `AGENSIO_*` variables agensio sets (reserved, row 28) and the secret and a database from the site's environment. `createsuperuser` takes a username and an email checked against Django's own rules (never starting with `-`, passed as `--username=VALUE`) and reads the password from `DJANGO_SUPERUSER_PASSWORD` in the site's environment, never from the caller. The Gunicorn unit runs root's `python3` under the virtualenv's name (systemd's `ExecStart=@`), the project's package checked as a package name and the site's names as host names before they reach a line, and carries `UnsetEnvironment=` for the three `DJANGO_SUPERUSER_*` names, so the application never holds the admin's password | `tasks::write_template`, the rows, `control::service_unit`, `ControlHandler` (`/unit`), `check_project_name`, `app_context` | unit tests (the rows' shape, the renderer's text and each refusal, a root with a newline), `tests/tasks.sh` (the template written as the account, `0600`, never replacing, refused without `DATABASE_URL`, the audit line; the unit; a parameter that is not a language), `tests/redmine-install.sh` (Redmine 7.0.1 through the control plane, Puma started from the rendered unit) |
| 30 | The application service is visible, not steerable: `site_service_status` and `site_service_logs` read the unit of a Rails, Django or Node site with its own account through the helper (`app_status`, `app_logs`; health's `app_check`). A Laravel site's scheduler (2026-11-04) is rendered for root alone to install: its service runs `agensio ctl site-task NAME schedule_run --scheduled` as the server's own account, which holds no right of the site and only asks agensio, which runs the fixed row as the site's account (row 26); a scheduled run holds no task slot and is skipped while one runs; its status reads the two units and the cron files (the account's crontab, `/etc/crontab`, `/etc/cron.d`, regular files read without following a symlink, at most 64 KB each and 64 files) and names a cron line by file and line only, never its text, which may carry a secret. The call names a site; the helper finds it in the configuration on disk, requires a Rails preset and a valid account, and derives the unit's name from that account, so no call can name another unit. `systemctl show` gets a fixed property list, `journalctl` fixed options with a line count (1 to 1000) and a `since` (digits and one of `smhd`) that both the server and the helper check; both by absolute path, no shell, a fixed environment, their output capped (the journal's newest 256 KB) and cleaned of control characters. The state is a viewer's (what `health` shows anyway); the journal is admin only and every read is audited with the line count, since an application may log what it should not. No operation starts, stops or restarts a unit: that stays root's (the owner's decision of 2026-09-27), and the answers carry the root line instead. Health asks without waiting, so a running task only makes it silent about services | helper ops `app_status`, `app_logs`, `app_check` (`provision::validate`, `app_op`, `app_check`, `unit_states`), `ControlHandler::site_service`, `control::service_findings` | unit tests (the helper's validation of every argument, the findings of each state, a busy helper), `tests/tasks.sh` (root devbox, fake `systemctl` and `journalctl`: the exact argv, the unit from the account, running / failed / missing with their next steps and health findings, one `systemctl show` for all sites, the journal read audited, out-of-range arguments refused), `tests/control.sh` (a viewer and an operator get 403 for the journal and a task's output), `tests/integration.sh` (a site without its own account has no service) |
| 31 | A Django site (`app = "django"`, `"wagtail"`, 2026-09-28) is the first preset that serves files from the project directory and proxies the rest: only `/static/` and `/media/` are answered from disk, each refusing dot segments, symlinks that leave the project, and the endings `.py`, `.pyc`, `.pyo`, the SQLite files, `.log`, `.key`, `.sql`, `.env`; a missing file there is a 404, never the application's. Uploads are the visitors' and editors' files on the site's origin: `/media/` answers with `X-Content-Type-Options: nosniff` and `Content-Security-Policy: script-src 'none'; form-action 'none'; base-uri 'none'`, so an uploaded HTML or SVG page runs no script and posts no form (not `sandbox`, which a browser's PDF viewer refuses). Wagtail's `/media/documents/` is refused whole: its documents go through Wagtail's view, which enforces a collection's privacy. `/manage.py`, `/agensio_settings.py`, `/requirements.txt`, `/db.sqlite3`, `/.env` and every path that begins with it (since 0.1.0-alpha.157), `/.git/` are 404 at the edge. The settings agensio writes trust `X-Forwarded-Proto` for `https`, which is safe because agensio replaces the field a client sends, and make the session and CSRF cookies https-only on a TLS site. A response field is a `[[site.response_headers]]` rule, never a location (0.1.0-alpha.161: `add_headers` refused at load; the preset's `/static/` and `/media/` fields are rules of its own), so no field a site adds replaces the preset's location: before 0.1.0-alpha.36 the `/` location a managed site file carried for `hsts` replaced a proxy preset's `/`, so a `rails`, `redmine`, `django` or `wagtail` site with `hsts` served its project directory from disk, source files included, and never reached the application | `apply_preset` (the python branch), `kDjangoRefused`, `kDjangoRefusedEndings` | unit tests (the locations, their headers and endings, the refusals), `tests/tasks.sh` (the files served from disk as the server's account, the headers, the 404s, the rest to the upstream), `tests/wagtail-install.sh` (Wagtail 8.0 with real pip and Gunicorn: the stylesheet from disk, the admin's login past Django's CSRF check over https, the documents refused) |
| 32 | A task whose caller names what gets installed runs only on a person's approval with a code from their authenticator app (`pip_install`; the owner's decisions of 2026-09-28, any package the site's account may install but never on an agent's word, and of 2026-11-01, the code; row 50). Its value can only be requirement specifiers (a name, extras, version clauses; no URL, path, marker, option or whitespace inside one), passed to pip after `--`, one argument each, as the site's account with row 26's bounds. Before 0.1.0-alpha.120 the control API believed a `user_confirmed` field of the request, which the bridge set after its dialog and `ctl` after `--yes`, but which any process of the agent's account could send; that field means nothing now. A dry run is never held; `pip_install_requirements` is not held, the project's own file naming the packages | `tasks::Row::user_confirm`, `tasks::requirements`, `tasks::confirmation_warning`, `ControlHandler::site_task`, the gate of row 50 | unit tests (every accepted and refused shape of a specifier, the argv after `--`, the warning); `tests/integration.sh` (pip_install through MCP waits, a forged `user_confirmed` waits all the same, the right code runs it); `tests/tasks.sh` (in the root devbox: an option or URL refused by shape before anything is stored, the run after an approval with root's approver, the audit line naming the approver) |
| 33 | A Node site (`app = "node"`, 2026-09-28) forwards every request to its application and answers a few paths and endings itself with a 404, never forwarded: `/.env` and every path that begins with it (`/.env.local`, `/.env.production`: since 0.1.0-alpha.157), `/.git/`, `/.npmrc`, `/node_modules/`, `/package.json`, `/package-lock.json`, `/npm-shrinkwrap.json`, `/yarn.lock`, `/pnpm-lock.yaml`, and databases, logs, keys and dumps by their ending wherever they are (Uptime Kuma keeps `kuma.db` in `data/`). Its tasks are rows like row 26's: `npm_ci` installs exactly what the application's `package-lock.json` pins, integrity hashes included, and `npm_run` runs one script of the project's own `package.json` by a name checked as a name (never an option); both run the project's code as the site's account, as a Gemfile or `manage.py` does, with npm's cache and user configuration in the account's own home and `NPM_CONFIG_*` refused in the site's environment. The rendered unit runs root's `node` on `entry`, a path inside the project checked as a plain relative `.js`, `.mjs` or `.cjs` file (no `..`, no segment starting with a dot), bound to the upstream's loopback address through `HOST`, `HOSTNAME` and `PORT`, which the site's environment cannot override (row 28); one already in the file, from before the name was refused or by root's hand, is health's `site_env_overrides_unit` (since 0.1.0-alpha.165) | `kNodeRefused`, `kNodeRefusedEndings`, the node rows and family (`tasks.cpp`), `check_entry`, `control::service_unit`, `appenv::check_change_for_app` | unit tests (the locations and endings, the rows' argv and environment, a script name that looks like an option, `entry`'s refusals, the unit's text, the reserved names), `tests/tasks.sh` (a fake node and npm: the account, the cache in its home, the refusals, the unit, the edge), `tests/integration.sh` (without the helper), `tests/kuma-install.sh` (Uptime Kuma 2.5.5 with Debian's node and npm: npm ci from the lockfile, its frontend, node on loopback from the rendered unit, its pages, socket.io polling and WebSocket through agensio over TLS, the project's files refused) |
| 34 | A site deleted with its files (F12b, 2026-09-30) goes into `<sites_root>/.trash/<domain>-<stamp>/`, opened and created by the helper as a directory that is root's alone (`0700`, never through a symlink (row 85), tightened when found wider), so no account and not the server can read another tenant's deleted files. The server sends a site's name; the helper finds the site in the configuration on disk and derives every path from it (the tree below `sites_root`, refused when the root is not below it; the account's state directory only when no other site uses the account; the log only below the logs directory and only when no other site and not the server writes to it; the environment file only under the environment directory; the password users file only as `<config dir>/auth/<site>.users`, so a site created again under the name inherits no users, and back on a restore into the server's group's `0750` directory; a parent of a log or users file the restore must create is made root's with the server's group, `0750`, or the restore fails and puts back what it moved, 2026-10-12), and refuses while the site's unit is active (`systemctl show`), since a renamed working directory keeps a running process writing into the trash. Every piece moves by `rename` (a small file on another filesystem is copied without following symlinks, a directory goes to a trash beside its own base, `<state_dir>/.trash/<entry>`); a failure puts back what moved. The manifest names the pieces and their origins; a restore or a removal trusts only paths under the entry's own directory or that entry's side trash, never anything else the manifest could name. Removal walks with `openat` and `O_NOFOLLOW`, entering each directory through its own descriptor, never leaving the entry, unlinking symlinks as entries. Restore moves pieces back only where nothing stands (a missing path or an empty directory), refuses when the site exists again or its file is there, and only when the account exists with the uid the files carry (the files' ownership is never changed); the site file is written from the manifest with `O_EXCL`, owned as its directory is. Entry names are validated everywhere (`valid_trash_entry`: a host name and a stamp; no `/`, no `..`); the account is never removed. Admin only, every operation audited with the paths moved; the trash keeps `[control] trash_keep` days (from root's file, applied to what is in the trash) and expires hourly on worker 0 through `try_request`, so a running task only delays it. The registry of log sinks opens and reopens only the files the configuration names (`LogRegistry::unmark_all`), so a deleted site's log is not recreated empty at each reload | `provision::site_trash`, `site_restore`, `trash_list`, `trash_delete`, `trash_expire`, `tree::remove`, `open_private_dir`, `valid_trash_entry`, `site_tree`; `ControlHandler::site_trash` / `trash_restore` / `trash_delete` / `trash_list`; `Server::arm_trash_expiry` | unit tests (the entry-name rule, the helper's validation of every argument, the tree rule with a shared domain directory and a root outside `sites_root`, `trash_keep`'s bounds); `tests/trash.sh` (root devbox: two sites on one account, the refusal while the unit runs, every piece moved and the account's state kept while shared then taken whole, the trash unreadable to another tenant and to the server, the listing, restore refused into a non-empty place then done, a bad entry name, trash-delete, expiry by an aged manifest, the account kept, the plain delete unchanged); `tests/control.sh` (a viewer and an operator get 403); `tests/integration.sh` (without the helper: 409, the site stays) |
| 35 | An application's own server guidelines as a managed site's `rules` (2026-10-01, the Kanboard proposal): the `.php` files that run (`entry_points`, and the directories whose own scripts run, `script_dirs`), directories that serve some endings alone (`only_endings`), cached directories, a front controller, and the paths never answered (`refuse`, row 39; a list of its own named `private` before 0.1.0-alpha.165, which caught fewer spellings of a path). The control plane validates the object against the preset as it stands after the request (entry points, script directories and a front controller on PHP presets only, a cache and endings on PHP and static sites only, the front controller a script the site runs, no entry point or script directory that a refused path covers, no PHP ending in `only_endings` and no such directory below which PHP runs, bounded counts, `/`-rooted plain paths without `..` or `//`, never `/` itself) and renders it into the site file: an exact location for each entry point, a `.php` suffix location with `scripts_only_directly_in` for each script directory, one with `handler = "deny"` for every other script, a static location with `allow_suffixes` for a directory with endings, and for a cached directory a `[[site.response_headers]]` rule with a location of files whose missing ones are 404 (`try_files = ["$uri", "$uri/", "=404"]`), which lifts no refusal: those are asked before a location is chosen (before 0.1.0-alpha.165 the location had to repeat the preset's refusals and missed some twice: Grav's themes in 0.1.0-alpha.119, Drupal's `.theme` and `.yml` files until 2026-12-19). A rule can only narrow what the bare preset serves and `--explain` shows exactly what the file does; the kept rules are checked again on every later change, so an `app` change they no longer fit is refused until they are cleared. The php preset itself refuses `.sqlite`, `.sqlite3`, `.db` and `/web.config` now, since Kanboard's `data/db.sqlite` was downloadable under it. The `.htaccess` files of an installed archive are read once, at install time, for one shape only (a whole-directory `Require all denied` or `Deny from all` outside `<Files>` blocks, in files up to 64 KB, three levels deep); the directories are reported as `facts.htaccess_denied` and the matching `refuse` patterns suggested in the next steps, never applied by the server and never read when serving (an attacker who can write an `.htaccess` into the tree gains nothing). What a preset refuses holds below any location, whoever wrote it: since 0.1.0-alpha.165 its refusals are `refuse` patterns, decided before a location is chosen (row 39). Before, they lay on the preset's locations, and each location below one had to repeat them. No location refuses a path or a list of endings any more: `handler = "deny"` is a suffix location's alone, and an exact or prefix one, or a prefix whose only `try_files` step is `"=404"`, is refused at load with the pattern to write. A directory a pattern covers whole (a cached one, one of `only_endings`, a hand-written location), and an ending that is listed and refused, are taken since 0.1.0-alpha.167 and serve nothing: `refuse` is asked first whatever the location, so taking them opens no path, and the command's answer, `-t`, the error log and health name the two lines (`location_refused`, `ending_refused`). **A site's own copy of a preset** (`from_preset`, 0.1.0-alpha.165, `docs/design-refusals.md` 10) writes the preset into these same rules on `app = "php"`, checked by the same `check_rules`; it answers what the preset answers, so it is free on a site that has that preset, and each rule taken out of it afterwards is a change of its own that waits (row 56). A request with `from_preset` and no `confirm: true` is a check since 0.1.0-alpha.167: `mutate` makes it a dry run before anything else looks at it, so it writes nothing and stores nothing for approval, whatever else the body holds (a `confirm` that is not the boolean, a `dry_run` of null), and `dry_run: false` without `confirm` is the 428 it was; its `summary` holds the site's and root's own lines, which `ctl` prints escaped. What agensio knows of the application's files stays with the copy, by the preset's name in the file's own first line (`copied_from`, believed only when it names a preset that has a copy and `app` is `php`): the credential files that are made private and read only by approval, the login paths the jails count, WordPress's public pages kept open below a protected `/wp-admin`. What a later agensio adds to the preset reaches the owner as health's `preset_copy_behind` | `control::check_rules`, `render_site` (`rules_locations`, `cache_header_rules`), `control/preset_copy.*`, `preset_patterns`, `apply_preset`, `check_covered_locations`, `ending_notices`, `apply_request`, `install::htaccess_denies_all`, `app_facts`, `kSourceBackups`, the php row of `kPhpPresets`, `parse_location` (`deny`) | unit tests (every accepted and refused rule shape, rendering and loading back, the router's answer for refused, entry, other-PHP, cached and front-controller paths, a cached directory on Drupal, Grav and WordPress refusing what the preset refuses there, a directory and an ending `refuse` covers taken, told and still 404, the removed keys and forms refused at load, the preset's new refusals, the `.htaccess` parser on Kanboard's two forms and on `<Files>` blocks and comments; `test_preset_copy`: every preset's copy answering a table of paths as the preset does, what each refusal of the copy costs, health and the credential files on it; `test_copy_summary`: what the check says of each kind of copy), `tests/integration.sh` (`from_preset:` rows, the check's among them with the file's checksum before and after; a php site with rules on the wire, the refusals, `site_show`, an app change the rules no longer fit), `tests/kanboard-install.sh` (root devbox with php-fpm: Kanboard 1.2.54 from GitHub, `htaccess_denied` and the suggestion, `app/Core/Base.php` running under the bare preset and 404 after `site-update` with the rules, the login page, jsonrpc, healthcheck, the cached assets, a nice URL, the database refused) |
| 36 | Root additions (2026-10-02, design section 20): a file beside a managed site's file, `sites.d/<domain>.root.toml`, with a top-level `site = "<domain>"` and `[[location]]` tables, gives root the whole location grammar on a site the control plane manages, which never writes or reads it. The loader accepts it only as a regular file (no symlink) owned by the owner of the main configuration file and writable by nobody else, so the admin role, which writes only rendered content through the handler, cannot make one (the server's account could move a file of root's there, row 84, and gains nothing its own site files would not give it: a site of root's that such a file extends is no longer root's alone, `SiteConfig::server_file`, 0.1.0-alpha.176); a lax file sets its site's file aside with the line to run (since alpha.62, design section 26: the site is never served without its additions, a running one keeps its last good version, the other sites load). Its locations are hand-written locations: they win over the preset's at their path, and a path the managed file already has is a duplicate that sets the site's file aside, and a `site_update` reloads with its own file required to load, so one that would collide is refused and undone with the file named. A file whose site is gone is kept and ignored with a warning (health `root_additions_orphan`), never an error, so disabling or deleting a site cannot break a reload. The trash moves the file with the site (piece `root`, beside the site file only) and restore puts it back root-owned by rename; a plain delete renames it `.bak` beside the site file's `.bak` (a rename, so still root's; put back when the reload refuses) and names it in the answer and the audit line. `site_show` names the file and what it added; the MCP texts send an agent asked for what no field covers to that file, never to the managed one | `RootAdditions`, `check_additions_file`, `parse_root_additions`, `parse_site` (the merge), `Config::orphan_additions`, `ControlHandler` site_show, health `root_additions_orphan`, `provision::site_trash` | unit tests (merge and origin, a headers-only addition joining the preset's location, one replacing it, the duplicate, every refused file shape: a foreign key, no site, a symlink, a group-writable file; an orphan kept), `tests/integration.sh` (a managed site extended on the wire, `site_show` before and after, `--explain`, `site_update` still working, a rule at an added path refused naming the file, a writable file setting the site aside, the orphan after `site-disable`), `tests/isolation.sh` (an additions file refused: its site not served, health says why), `tests/trash.sh` (a file owned by the tenant refused with the rule; root's moved with the site and restored) |
| 37 | Host protection (2026-10-02, `docs/configuration.md` 18): agensio renders the firewall ruleset and the fail2ban jails for its host and reads back what is in place, but applies nothing. The ruleset is a table of its own (`inet agensio`) over the host's public ports, so it can neither cut root off (SSH and every other port are not its business, no policy is set) nor disturb a panel's or the distribution's rules, and root applies it commit-confirmed (a trial from its own file in `/run`, with a timer that goes back to the kept ruleset or, on a host that kept none, removes the table, so a missed keep never takes away limits the host had; then the keep step). Every value rendered into a file is a port number from the configuration, a log path from the configuration, or a login path `check_login_path` accepted (plain characters, `/`-rooted, no `..`, an optional query of letters, digits and `._~/=&+:-` with no `%`, quotes or spaces, rendered into the jail as a regex of every spelling with `%` written `\x25` and every metacharacter escaped), so no caller can put a line into the ruleset or the jail or reach configparser's interpolation. The check is the helper's `host_protection`: read-only, no argument, four programs by absolute path with fixed arguments (`nft -j list ruleset`, `systemctl show` of six named units, `fail2ban-client status` and `status <jail>` for the jail names fail2ban itself listed, plain names of up to 64 characters, at most 64, and `journalctl` for one line of each failure jail that reads the journal, its match words of three field names and plain values built from the configuration on disk), the answers raw and read by the server. A failure jail that reads the journal matches each site account's `_UID`, a field journald sets from the sender's credentials, with the php-fpm unit or Drupal's identity, never `SYSLOG_IDENTIFIER` alone, which any local process can claim (alpha.49 report: forged lines from any account would have banned any address); a site without an account of its own is listed as not read. `login_paths` on a site (control plane or file) is data for the jail: nothing is served, refused or executed by it. `[control] host_protection` is root's. The files root loads (the jail, the ruleset, the firewall unit, a site's application unit, a generated pool) are written by agensio itself (`--out`, 0.1.0-alpha.95): whole, through a temporary file created `0644` with `O_EXCL | O_NOFOLLOW` and renamed into place, never with root's umask, and left as they were when a render fails, so a stopped server or a refused call can no longer empty the jail the next reload loads; a fix given to root as one line chains its steps with `&&`, and the lists of steps (`fail2ban.install`, `firewall.trial`, `run_as_root`) are to be run in order, each after the one before it succeeded; health's `root_file_writable` names one of these files its group or anyone may write | `control/protection.*` (`protection_input`, `render_nft`, `render_jail`, `read_probe`, `protection_findings`), `config.cpp` (`check_login_path`, `login_paths`, `host_protection`), `provision.cpp` (`host_protection`), `handler.cpp` `/v1/protection` (viewer); `file.cpp` (`write_file_atomic`), `main.cpp` (`ctl --out`, `agensio protection --out`), `control/commands.cpp` (`root_file_findings`) | `tests/tests.cpp` (`test_protection`: the input from a configuration, the shipped files held to the renderers, nft's JSON with a foreign table's named set, the unit states, fail2ban's status, every finding state), `tests/integration.sh` (rendered on a loopback host, nothing exposed; the packaged copies; `login_paths` through the API and the command line, a bad path refused), `tests/protection.sh` (root, the real nft and fail2ban: both missing, the ruleset loaded twice and seen, four jails over the site's log, a loopback address banned after eleven POSTs and the site refusing it, a site added later making the table and the jail stale, two sites on accounts of their own and one without, the journal asked under the accounts' uids, empty and then answering one line through a stand-in journalctl, `external` and `off`); `tests/tests.cpp` (`test_root_files`: `0644` under umask `0002`, a `0664` file replaced, a failure leaving the file and nothing beside it, the finding) and `tests/integration.sh` (`--out` live: an unreachable server and an unknown part leave the ruleset byte for byte, health names it while group-writable, no command root is given writes with `>`) |
| 38 | Access by client address (2026-10-07, `docs/configuration.md` 19, design section 22): a managed site's `rules.restricted` becomes `[[site.access]]` tables through the admin-only `site_update`, like every rule, and only narrows the site: a rule is an allow list, never a deny list, and an empty list, an unknown key, an unknown `@set`, a zone id or an unnormalised path is refused by `check_rules` and again by the loader at reload. The address sets are root's, in the main file (`[addresses]`), so the control plane can name them but never change them. `access_check` (viewer) is a pure function over the running configuration that parses one path and one address and opens nothing. The check runs before routing on the normalised path and on the other ways an origin may read it (a `;` segment parameter, a second decoding, the path after a script; since 0.1.0-alpha.174 a `..;`, a folder up to Tomcat, goes to no application, `tests/path-spellings.py`), so neither a `.php` suffix location nor a proxied application's own path rules step around it, nor a directory answering with an index file a rule covers (alpha.55: the index is routed as a request for it by name); an exact rule covers the script a request runs too (2026-10-09, the alpha.58 report: `/wp-login.php/x` ran `/wp-login.php` through PHP past an exact rule, and `/cgi-bin/report/2026` ran `report`), through `access::script_of`, which takes the split from `core/script_split.hpp`, the one the FastCGI and CGI handlers use, so the rules and the handlers cannot disagree on the script (Caddy's CVE-2026-27590 and CVE-2026-45135 came from a second split), and widens a rule only where agensio runs that script (no false positive on `/info.phpx`, a static path or a proxied location, where `-t` and health note the exact rule instead, `exact_rule_proxied_script`); the address is the peer or, behind `trusted_proxies`, the rightmost untrusted `X-Forwarded-For` hop across every line (the three client-address bugs fixed the same day). The refusal names only the address the server saw; the error log line is rate-limited to one a second per worker, report mode to each rule and client once a minute and 16 new lines a second, the rest counted (alpha.53). `rules.admin` (alpha.53, design section 23) is the same allow list over the preset's administration paths, rendered by the same code; it is never set by default (an admin stays reachable until its owner restricts it), and the openings the WordPress preset keeps under a `/wp-admin` rule (`admin-ajax.php`, the login page's `css/`, `js/`, `images/`, and since alpha.61 its `load-styles.php` and `load-scripts.php`, exactly) are shields where no script runs, except those three core scripts WordPress keeps public (no plugin, no database, no login; the concatenating two print only core files named in the query), so a rule never reopens PHP. | `core/access.hpp`, `handlers/dispatch.cpp` (`admit`, `access_log_tick`), `config.cpp` (`parse_access`, `[addresses]`, `preset_admin_paths`), `control/sites.cpp` (`check_rules`, `admin_rules`), `control/commands.cpp` (`access_check`) | unit `test_access_rules`, `test_exact_script_rules`; integration `access:` and `mcp: access_check` checks, `exact rule on a PHP script: ...`; `fuzz_fields` (the client address behind `trusted_proxies`, CIDRs), recorded below |
| 39 | Refused paths and path_check (2026-10-08, `docs/configuration.md` 6b, design section 24): a managed site's `rules.refuse` becomes the site's `refuse` through the admin-only `site_update`, like every rule; it only narrows the site (a match is a 404, no pattern reopens anything), so an agent translating an application's documentation can make the site serve less and never more: a pattern taken out again waits for a person's approval (row 56). Each pattern is compiled when it arrives and again at reload: only `*` and `**` (one), no regex, braces, `?` or percent escapes, at most 128 of 200 characters (64 before 0.1.0-alpha.165) and 255 with the preset's, so matching is linear and a pattern cannot cost a worker more than a few hundred nanoseconds; patterns that would refuse every index name of the site (any one of them before 0.1.0-alpha.167), a `try_files` target or an exact location that runs something are refused, so a translation error cannot take a site down. The check runs before routing, on every internal redirect and on a directory's index file, case-insensitively and on the other readings of a path, so no location, suffix or index steps around it; since 0.1.0-alpha.165 what the site's preset refuses is patterns in the same list, so a location the site or root writes cannot serve a dump, a log or a source backup the preset keeps back (before, `/docs/dump.sql` below a location of the site's was served), a location for one path that a pattern covers is refused at load, a directory's serves nothing and is told (0.1.0-alpha.167), and `path_check` and `site_show` say whose each is. One thing a pattern does not judge: an ending (`*.sql`) is not asked of what follows a script that runs, since no file is looked up there and the text is the script's own (`PATH_INFO`, RFC 3875 4.1.5); the script itself, and every other pattern on the whole path, are judged. Since alpha.55 a directory's index that the site refuses by name (`refused_request`) is passed over as if missing, so it is never the answer, served or run, and the directory goes on to `try_files`' next step. `path_check` (viewer) is a pure description over the running configuration plus `stat` of the paths it names, as the server account: it fetches nothing from an application and opens nothing for writing. | `core/refuse.hpp`, `core/refuse.cpp`, `handlers/dispatch.cpp` (`route`, `judge`), `handlers/static.cpp` (`index_lookup`), `config.cpp` (`parse_refuse`, `preset_patterns`, `check_refuse_conflicts`, `check_covered_locations`), `control/sites.cpp` (`check_rules`, `render_site`), `control/commands.cpp` (`path_check`) | unit `test_refuse_patterns`, `test_refuse_config`, `test_path_check`; integration `refuse:` checks; `fuzz_refuse` (the indexed set agrees with every pattern alone), recorded below |
| 40 | Passwords (`[[site.auth]]`, 2026-10-08, `docs/configuration.md` 19b, design section 25): the rules are checked before routing and on every hop and index, so no location steps around them, and an exact rule covers the script a request runs with path info as the access rules do (row 38, 2026-10-09); the user file is root's, not readable by others, opened without following a symlink, and strong hashes only (yescrypt, bcrypt, sha-crypt, scrypt; MD5, SHA-1, plaintext and DES refused at load). The slow hash never runs on a worker's loop (a pool of at most four threads, eight verifications in flight per worker, 503 beyond; at most four for one request); a verification counts for the user file it was run against and for no other, so a request that meets a second rule with other users (a fallback's target, a directory's index) is verified against those too (2026-12-17: until alpha.159 the first rule's result counted for the second where the login is passed on, and a user of the first file was served the second's page); what is remembered is an HMAC under a per-process key of the user, the stored hash and the password (never the password, never a failure), so a changed password or another area never matches; an unknown user costs the same verification as a known one. The parser refuses control characters (a NUL would cut the password for `crypt`). No password is asked over plain HTTP from another host unless the rule allows it (behind a trusted proxy, by the proxy's `X-Forwarded-Proto` and the client it names, never its own loopback address: alpha.61, the alpha.58 report); the application never receives `Authorization` unless the site runs PHP or the rule says `pass`, and never from a client `skip_for` let in, whose field nobody verified (alpha.61, the alpha.58 report); a field that tells a proxied application the verified user (`proxy.request_headers` with `$remote_user`) replaces the client's own on every path it is set for, the open ones too (before alpha.176 the rule's key `forward_user` dropped the client's only where the rule asked for the password, so on every other path of the site a visitor named the user; Caddy's CVE-2026-30851 asked of agensio). No protected answer is one a shared cache may keep: `Cache-Control: private` on every answer of a protected path, static or from PHP, CGI or a proxied application, with the application's `public`, `s-maxage` and `proxy-revalidate` removed and the fields only CDNs act on (`*-Cache-Control` targeted fields, RFC 9213 2.2; `Surrogate-Control`, `Edge-Control`) dropped, for a client let in by `skip_for` too (2026-10-09, `core/private_cache.hpp`; before, only static answers). Failure lines put the client first and escape the user name, so a name cannot pass for another address in fail2ban: the `agensio-auth` filter is anchored at the date and `[warn] auth failed: client <ADDR>`, takes addresses only, and counts a wrong password, an unknown or locked user and malformed credentials, never the challenge (a 401 without credentials, which every browser meets first: the filter of alpha.57 counted every 401 of the access logs and so banned a protected site's own users; health warns `fail2ban_auth_challenges` while that filter is installed) and never an expired user's right password. A managed site's users (step 4b, 2026-10-09) are kept by the control plane in `<config dir>/auth/<site>.users`, root's, the server's group, `0640`, in a `0750` directory of root's, written by the helper (`auth_users_write`) through a temporary file and a rename without following a symlink, so the site's account can neither read nor replace it; a password never travels to the server: the helper generates one and answers it once (kept nowhere), or `agensio ctl --prompt` hashes on the user's terminal and sends the hash, which must be one the loader accepts; the API refuses a `password` field and the MCP bridge drops a `hash` from the agent; the listing never shows a hash; every call is admin only and audited with the user's name and what changed. A managed site's `rules.auth` (step 4c) renders `[[site.auth]]` tables reading that file and is refused until the file has a user (a rule over a missing or empty file would make the next load refuse the configuration) and on `site_create`, so an old file left under the name never comes into force unseen (`site_create` warns when one exists, health reports it as `auth_users_orphan`). Health reads every users file a rule names the way the next load will (`auth_users_unloadable`, an error, since a restart would not start the server) and reports a rule nobody can log in to (`auth_no_valid_user`), expired users and `plain_http` on a listener the network reaches. | `core/auth.*`, `handlers/dispatch.cpp` (`check_auth`, `start_auth`, `auth_failed_line`), `config.cpp` (`parse_auth`, `load_auth_users`), `handlers/static.cpp` (`guard_cache`, `index_lookup`), `control/protection.cpp` (`kFilterAuth`, `kFilterDenied`, the `agensio-auth` jail), `services/authusers.*`, `provision.cpp` (`auth_users_op`), `control/handler.cpp` (`site_auth_users`, `site_auth_user_change`, `auth_users_needed`), `control/sites.cpp` (`check_rules`, `render_site`: `rules.auth`), `control/commands.cpp` (`auth_findings`, `auth_rule_json`), `config.cpp` (`auth_users_problem`) | unit `test_auth_core`, `test_auth_config`, `test_protection`; `tests/verified-user.py` (the field a visitor writes, on asked, open and uncovered paths, over each protocol); `tests/auth.sh` (16 checks; an exact rule on a CGI script run with path info, 2026-10-09); `tests/protection.sh` (challenges and an expired user's right password not counted, wrong passwords banned, the old filter warned about); unit `test_auth_users`; `tests/auth.sh` (the users tools and MCP without the helper), `tests/provision.sh` (through the helper: owner, group, mode, a symlink refused), `tests/control.sh` (admin only); unit `test_auth_managed`; `tests/auth.sh` (`rules.auth` refused without a user and on a new site, the managed site asking, path_check, the health findings, `--no-auth`); `tests/trash.sh` (the users file into the trash and back); `fuzz_auth_users` (the user file, its dates, the Basic field), recorded below |
| 41 | Site isolation (2026-10-10, 0.1.0-alpha.62, design section 26, `docs/configuration.md` 12c): each included site file loads on its own, so one tenant's mistake no longer stops every site at boot or blocks every reload (renewals included). It fails closed: a site is set aside whole when its root additions file or a users file of its password rules does not load, never served without the location or rule that protected part of it, and a running one keeps its last good version, the one that loaded with them. A file claiming a name another file serves on the same address is set aside, the served one keeping its place, so a new file cannot take over a running site's name; and a file set aside for its own error keeps a claim on its names, so at start a duplicate that yielded to it does not take its name over without its rules (the alpha.62 report); and a start ranks conflicts by the record of the files served at the last start or reload (`<state_dir>/.server/served`), so a restart never gives a name to another file than the one the running server served (the alpha.63 report). The main file (root's: `[server]`, `[control]`, `[addresses]`, `trusted_proxies`) stays all or nothing. The control plane requires its own file to load (`reload_now` with the file): a `site-create`, `site-update`, `site-enable`, restore or users change that would be set aside is refused or reported as not applied, never answered as done. The hosting rules (step C2) set aside a site that breaks one, and a site is served only by a version that passes every rule now, so a root opened to others or a socket of another account takes that site down at the next reload instead of being kept; the writers of row 24 count a site set aside as a refused state, and `write_pools` removes no pool while a file is set aside. A certificate and key pair that does not load (step C3) sets its site aside the same way; a served site keeps the certificate material loaded before, copied into the new contexts from memory, so an unreadable renewal never serves a site without TLS nor takes it down | `config.cpp` (`load_config` with the running configuration, `first_site_conflict`, `Config::held_back`, `SiteConfig::source`/`carried`), `Server::reload` (`must_load`), `ControlHandler` (every writer passes its file), health `site_file_held_back` | unit `test_site_isolation` and the root additions checks; `tests/isolation.sh` (start, reload with the last good version, a newcomer claiming a served name, an additions file refused, a `site-create` set aside refused and removed, a broken main file still refused) |
| 42 | Path redirects (`[[site.redirect]]`, 2026-10-13, 0.1.0-alpha.82 and .83, `docs/configuration.md` 14b, `docs/redirects.md` 5): a managed site's `redirects` reach the file only through the admin-only, audited `site_update`, sent whole and judged by the loader's own parse and checks before anything is written, then again by the reload, which undoes a refused change. A rule can only send a request elsewhere, never serve a file or run anything: it stands after `refuse` (a refused path is never redirected) and before the access and password rules (a redirect reveals no content; its target meets its own rules, and a rule under a protection is noted). Every `Location` is written by agensio byte by byte (`core/redirect.hpp`): a target of the site stays relative, so it never depends on the Host a client sent; the rest of the path and the query are percent-encoded again, so no control character, space or backslash reaches it raw; a relative one never starts with `//` or `/\`; an absolute one names exactly the host of `to`, which must be http(s) with no user name or password; a prefix never takes a path that spelled a separator as `%2F`. Loops and circles, the same `from` twice, rules `refuse` makes unreachable and more than 1,000 rules are refused at load. `fuzz_redirect` holds the `Location` to those promises. `path_check`'s preview (viewer) compiles proposed rules on a copy of the site and changes nothing. | `core/redirect.hpp`, `parse_redirects` and `check_redirects` in `config.cpp`, `Dispatcher::route` / `redirect_https` / `redirect_host`, `apply_request`'s `redirects` and `load_redirect_rules`, the `path_check` handler | `fuzz_redirect`, unit `test_redirect_rules`, the integration checks of the design's examples, the one hop and the managed field |
| 43 | The PHP versions in sight (2026-10-20, 0.1.0-alpha.107, `docs/configuration.md` 7b, `docs/design-php-versions.md`): `php_versions` reads what is installed and installable, and changes nothing. Each version's programs are its own FPM binary, found at the fixed path of a known layout (`/usr/sbin/php-fpmX.Y`, Remi's, Alpine's, Homebrew's) or named by root in the main file's `[php.runtimes]` (absolute paths without `..`; the unit a systemd name of letters, digits and `@._-`; refused in an included file, which a site's files may be), never by a caller: the request has no argument. They run with fixed arguments (`-v`, `-m`, `-i`, `-tt -y <conf>`, `systemctl show` with two properties, `apt-cache policy` for package names built from the compiled release table), an empty environment and no shell, their output capped. As root (the helper's `php_runtimes`) only for the configuration test, which opens php-fpm's own log; the rest runs as the server's account when there is no helper. The answer is a viewer's: versions, extensions, service states and file paths root chose; installing stays root's, the answer carrying the lines | `services/php_runtimes.*` (`discover`, `gather`, `system_exec`, `installable`), `control/php.*`, `config.cpp` (`parse_php_runtimes`), `provision.cpp` (`php_runtimes`), `Server::php_versions_async`, `handler.cpp` `/v1/php` (viewer) | `tests/tests.cpp` (`test_php_runtimes`: discovery on described machines, root's table and its refusals, the programs' output, the support table, `apt-cache`), `tests/integration.sh` (`ctl php` as the server's account: no configuration test, said), `tests/provision.sh` (through the helper as root: the test and `process_control_timeout`) |
| 44 | A pool per site (2026-10-20, 0.1.0-alpha.107, `docs/configuration.md` 7b and 11, `docs/design-php-versions.md` 5): each site with a user has its own php-fpm pool, in the pool directory of its PHP version. The account stays the boundary between accounts (pools of two users never share a socket, a state directory or a root, as before); within an account a site's PHP now has its own `open_basedir`, `tmp/` and `sessions/` (`<state_dir>/<user>/php/<domain>`, the account's directory and its `php/` `0700`), so one site's scripts no longer read another's sessions through PHP's file functions (PHP's `open_basedir` is not a security boundary; the uid is). Pool files stay root's, written whole and `0644`; every directory a run changes is tested by its own php-fpm before its reload and restored when refused, so a pool never stops a master. A pool's name is the account and 8 hex digits of the domain (FNV-1a), with the version in the socket's name; two sites of one account whose digits collide are refused at load. The trash moves a site's PHP state with it when its account serves other sites | `config.cpp` (`parse_pool`, `pool_name`, `first_site_conflict`), `services/pools.*` (`write_pools`, `test_runtime`, `reload_command`), `provision.cpp` (`pools_apply`, `site_trash` piece `php`), `control/commands.cpp` (`pools_stale`, `php_version_missing`, `php_default_unpinned`, `php_fpm_hard_reload` per version) | `tests/tests.cpp` (`test_pools`: names, sockets, versions, placement across two versions, a move, a refused test put back, a missing version), `tests/pools.sh` and `tests/provision.sh` (real php-fpm as root, each through `[php.runtimes]`) |
| 45 | The switch of a site's PHP version without downtime, and the pools at a start (2026-10-20, 0.1.0-alpha.107, `docs/configuration.md` 7b, `docs/design-php-versions.md` 6.1, 6.2): every reload that gives a site a new pool socket runs, off the workers, a preflight (the version installed; for a moving site its php-fpm running and `process_control_timeout` in both versions' `php-fpm.conf`, the last overridable by an admin's `cut_requests`), the helper's `up` phase, the switch, then its `full` phase; one reload at a time. The server's part reads world-readable files only (`php-fpm.conf`, `/proc/<pid>/cmdline`) and asks systemd for one property; it never signals a process. A site whose PHP does not come up is set aside alone (0.1.0-alpha.176, `docs/configuration.md` 12c; before, any site's refused every reload): only the site the reload is for, and one of the main file, refuse it. The helper says which files' pools it could not place, and is told with each phase which site files the server set aside (`without`) and which pools and accounts for CGI scripts the served sites use (`running`): for the first it writes nothing, of the second it removes nothing. A start and `agensio pools` by hand have no such list and remove no pool while a file is set aside. The helper signals only a php-fpm master: by its unit through `systemctl reload`, or with SIGUSR2 to the pid in the pid file the version's own root-owned `php-fpm.conf` names, after `/proc/<pid>/exe` matched that version's binary, so a pid file pointing elsewhere is refused; it starts no service (root's line instead). The wait is a connect to the written pools' own sockets, bounded at 30 s, so a pool that never comes up cannot hold the helper. At a start the same reconciliation runs once before the listeners accept | `server.cpp` (`reload_async`, `prepare_reload`, `commit_reload`, `pools_after`, the start in `run`), `services/pools.*` (`pool_switches`, `switch_preflight`, `restore_pools`, the up phase of `write_pools`), `services/php_runtimes.*` (`pid_file`, `master_running`, `unit_state`), `provision.cpp` (`pools_apply`, `reload_runtime`, `socket_accepts`), `control/handler.cpp` (`reload_then`, `refused_reload`, `pool_report`) | `tests/tests.cpp` (`test_pools`: the switches, the preflight, the up phase and its put-back; the pid file parser), `tests/provision.sh` (as root on two real masters: a switch and its way back under load with no failed request, the timeout refusal, a configuration php-fpm refuses, the start writing a missing pool before the first request, a start that changes nothing) |
| 46 | What an application needs of its PHP (2026-10-21, 0.1.0-alpha.107, `docs/configuration.md` 7b, `docs/design-php-versions.md` 7): a compiled table per preset from the applications' own pages, and what an installed release declares: `composer.json`'s `require` (`php`, `ext-*`), WordPress's `$required_php_version`. These are text from a site's files or an uploaded archive, so they are read bounded (512 KB, the JSON parser fuzzed with the rest, the Composer constraint reader fuzzed by `fuzz_php_constraint`) and judged, never run: a constraint the reader does not understand refuses nothing. The installer reads them as the site's account through the extracted tree's descriptor with `O_NOFOLLOW`; the server reads a site's on disk as its own account with `O_NOFOLLOW`, for the preflight and health. The version's facts (`php-fpm -v`, `-m`, fixed arguments) come from the helper's own discovery as root before `app_install` drops to the account, which takes `php_version` and `php_app` as names only, never paths. A release the site's PHP cannot run is taken out again by the installer's own cleanup; `ignore_requirements` is an admin's choice like `cut_requests` | `services/php_requirements.*` (`app_requirement_table`, `parse_composer`, `parse_wp_required`, `constraint_allows`, `check_requirements`), `services/php_runtimes.*` (`loaded`, `declared_on_disk`), `services/pools.cpp` (`switch_preflight`), `services/install.cpp` (`read_small`, the check after extraction), `provision.cpp` (`app_install`), `control/commands.cpp` (`php_extensions_missing`, `php_version_unsupported_by_app`, `php_version_eol`) | `tests/tests.cpp` (`test_php_requirements`: constraints, the declarations, the judgement, the table; `test_pools`: the preflight's requirements and health's findings with a fake php-fpm), `tests/fuzz/fuzz_php_constraint.cpp`, `tests/provision.sh` (a move refused for an extension `composer.json` requires, `--ignore-requirements`, an install refused and taken out, then installed with the override) |
| 47 | The served directory of a plain PHP project (`served_dir`, 2026-10-22, 0.1.0-alpha.109, `docs/configuration.md` 2): a managed site's `served_dir` reaches the file only through the admin-only, audited `site_create` and `site_update`, checked by the loader's own `check_served_dir` (a plain relative path of letters, digits, `.`, `_`, `-`, `/`; no `..`, no segment starting with `.`, no `/` at either end; `app = "php"` only). It only narrows what the site serves: the served root is a directory inside `root`, which stays PHP's `open_basedir` and the install's target; a served directory that exists is resolved at load and refused when it leaves the project (a symlink to `/etc` is refused, not served); one that does not exist is the lexical path inside the project and serves nothing. The project's `.env` and `.git` join the credential files the hosting rules check and the installer makes private. Health's `php_any_script_runs` says that every `.php` of a php site runs, uploads included, until the site names its scripts | `config.cpp` (`check_served_dir`, `parse_site`), `services/pools.cpp` (`secret_paths`), `control/sites.cpp` (`apply_request`, `render_site`), `control/commands.cpp` (`served_dir_missing`, `php_any_script_runs`, `site_summary`) | `tests/tests.cpp` (`test_served_dir`: the served root, `open_basedir`, the secrets, the refusals, a symlink leaving the project, a missing directory, health's two findings, the managed field rendered and loaded back), `tests/integration.sh` (a project's `public/` served, its `src/` required by PHP and never served) |
| 48 | An exact `.php` location and its script's path-info form (2026-10-22, 0.1.0-alpha.109, `docs/configuration.md` 6): PHP runs `/install.php/x` as `/install.php`, so the location deciding `/install.php` decides `/install.php/x` too. Before, an exact location was its literal path only, and on a site whose `.php` suffix location runs any script (`app = "php"`, `wordpress`) the path-info form of a script an exact `deny` refused reached that location and ran: a managed site's `rules.private` `.php` file, WordPress's never-served drop-ins and `wp-config.php` (all three `refuse` patterns since 0.1.0-alpha.165, which cover a path and everything below it, so the path-info form with it). The router and the FastCGI split now agree, as the access and password rules already did (`access::script_of`, alpha.59): the flag is set once at load for an exact path ending in `.php` with no `.php/` before its end, and an exact location naming the whole path still wins (exact locations are sorted longest first) | `config.cpp` (`finalize_site`: `LocationConfig::script_exact`), `core/router.hpp` (`Router::location`), `core/script_split.hpp` (`php_end`, the split it agrees with) | `tests/tests.cpp` (`test_presets`: fastcgi and longer exact locations, `/a.php/b.php/c`, a non-.php exact path, WordPress's and Laravel's), `tests/integration.sh` (a managed `rules.refuse` `/install.php` with path info 404 and never run, WordPress's `wp-config.php/x` and `wp-content/db.php/x` 404 and never run, Laravel's `/index.php/extra` with `PATH_INFO`), `bench/ab.sh -A` row `exact` |
| 49 | A credential file readable by others no longer takes its site down (2026-10-22, 0.1.0-alpha.110, `docs/configuration.md` 11): an update made in place (`cp .env.example .env` gives `0644`, `chmod -R 775 storage`, `rsync -a`) left the file readable by the server's group or others, and the next reload, whatever caused it, set the site aside, though a site stopped makes the file no more private. The rule now sets nothing aside for it (`isolate_hosting` lists it in `Config::exposed_credentials`); at a start and on every reload the helper's `credentials_tighten` makes the site's account's own files private with the installer's modes, deciding from the configuration and files on disk what to change (never the server's word, never a link, never another account's file, only what the rule flags), and audits each change; what is left is health's `credential_exposed` error. The rules for what another account could write (a root or `open_basedir` directory not the site's, or writable by others) stay fail-closed, as Apache's suEXEC refuses a script writable by others | `services/pools.cpp` (`hosting_errors`: `HostingError::credential`; `isolate_hosting`), `services/provision.cpp` (`credentials_tighten`), `services/tasks.cpp` (`sweep`), `server.cpp` (`tighten_credentials`, `log_tightened`: at the start, in `reload`, in `reload_async`'s thread), `control/commands.cpp` (`credential_exposed`, `validate`'s `credentials_exposed`), `main.cpp` (`-t`'s warning) | `tests/tests.cpp` (`test_hosting_isolation`: no site set aside at a start or on reload, the main file's site too, the site's own group allowed), `tests/provision.sh` (a 0644 `.env` of the site's account: still 200 after a reload, `0600` as the account, both logs; a root-owned one: still 200, health's error with the `chown` and `chmod`), `tests/pools.sh` (`-t` warns and passes) |
| 50 | Approvals (2026-11-01, `docs/design-site-operations.md` 27, the owner's decisions): a change that can run code, move a secret or data off the host, grant access or destroy beyond undo is stored by the gate in `mutate` instead of run, and runs only once a person approved it with a code from an authenticator app; what runs is the stored request (path, body, the requester's identity), through the same code path, marked by `approving_` only around that call, so nothing the request says about itself (`user_confirmed`, `client`, a `code` field) lets it through. A task is dry-run first and stored only when the dry run passes, so a person is never asked about a change that fails anyway; a dry run is never held and says it would wait (`needs_approval`), so `mutate` lets `dry_run: true` through only to a command whose handler answers one without changing anything (`has_dry_run`: site create and update, install, copy, task, the file tools, an environment change) and refuses it (400) for any other before `confirm` is read (so a dry run needs no `confirm`: only one that changes nothing gets past): before 0.1.0-alpha.126 the environment, a reveal by POST, the trash, a site's disable, enable and delete and a reload read no `dry_run` and ran, the gated ones without approval (`agensio ctl ... --dry-run`, which sends `confirm`, or the socket; the MCP bridge refused the argument for those tools). At most 32 wait, each ten minutes, in the server's memory only (a restart applies nothing of them) | `control/approvals.*`, `ControlHandler::mutate` (the gate), `queue_for_approval`, `approvals_post`, `run_approved` | unit test `test_pending_changes`; `tests/integration.sh` "approvals: pip_install through MCP waits ..." (a forged `user_confirmed` waits all the same, the right code runs the change named and only it) and "dry runs: a command without one refuses it ..."; `tests/trash.sh` (`trash-delete --dry-run` removes nothing) |
| 51 | The code (TOTP, RFC 6238: HMAC-SHA1, 6 digits, 30 s, one step each way) is checked by the root helper's reader (`approval_check`, row 57; it takes six digits and nothing else and answers the approver's name, never a secret) against `<config dir>/approvers/NAME.totp`, root's, `0600`, in a root `0700` directory, each file opened `O_NOFOLLOW` and refused when another owns it or group or others may read it; a code is accepted once (the last step kept in `NAME.step`, RFC 6238 5.2); five wrong codes in ten minutes stop approvals for ten minutes, counted in the reader's memory, which the server cannot reset, and in no other process: the main helper refuses `approval_check` while a reader serves it. Approvers are written only by `agensio approver-add`, a local command, root's on a server with the helper: the control plane has no route that writes the directory, so no agent can enroll itself. A server without the helper checks codes itself against files of its own account, which an agent running as that account could read (`docs/approvals.md` 4) | `services/totp.*`, `services/approvers.*`, helper op `approval_check` (`provision::validate`), `agensio approver-add` | unit tests `test_totp` (RFC 4226 and RFC 6238 vectors, the window, a code once), `test_approvers` (modes, owner, symlink, the stop after five); `tests/integration.sh` approver-add, a reused code refused |
| 52 | The person reads the change as the server describes it, never as the agent does: the preview is built from the stored request, the reasons first (`!!`), the requester's words last and marked as not checked, and every byte a terminal could act on written `\xHH` by the server and again by `agensio ctl`, a reason's newline too (alpha.133: a file name from the site's tree in a reason printed a line of its own under it) and its backslash, so no two names print alike (alpha.134); the code is asked on `/dev/tty`, never standard input, so nothing piped in answers it; in an MCP client the code goes into the client's own dialog (elicitation), which the model neither sees nor answers, and the bridge sends it to the server with the ids shown; no tool takes a code, and the bridge refuses a `code`, `user_confirmed` or `client` argument | `control::escape_for_terminal`, `escape_line`, `pending_text`, `ctl_approve` and `ask_code` in `main.cpp`, `Mcp::ask_approvals` | unit test `test_pending_changes` (an escape sequence in a preview and in the requester's words shown as text; a newline and an escape in a file name a reason carries); `tests/integration.sh` (code-refused, uc-refused, no-terminal, elicit, wrong-refused) |
| 53 | The site's files (F12, 2026-11-01, `docs/design-site-operations.md` 3 and 27.6): an operation runs as the site's account (the helper's child after the drop, the account from the site's directory as for a copy, root refused), on one site's tree below `sites_root`, never outside it: every path cleaned (`archive::clean_path`: no `..`, no absolute path, no backslash, no control character), walked component by component `O_NOFOLLOW | O_DIRECTORY` with every component the account's (`install::walk_dirs`), the leaf never followed (a symlink on the way or as the leaf is refused; a listing shows a symlink's target and a delete removes the link, never its target); a write goes to a temporary name `O_CREAT | O_EXCL | O_NOFOLLOW` and is linked (a new file) or renamed (over one) into place, an existing file keeps its mode, a new one its directory's, a credential file `0600` checked as written, no set-uid or set-gid bit, nothing executed; content at most 180 KB a call inside row 12's body cap; admin role for every operation, listing and reading included; a site whose preset has tasks takes no change without its `user`, as no install (row 19; listing and reading stay) | `services/files.*` (`parse`, `execute`), helper op `file_op` (`provision::validate`), `ControlHandler::site_files` | unit test `test_site_files` (every refused shape, a planted directory symlink and file symlink refused for read and write and the target untouched, the delete of a link leaving its target); `tests/files.sh` in the root devbox (another account's directory refused, modes, the walk as the site's account); `tests/tasks.sh`: every change refused on a Rails site without an account, dry run or not, its listing and reading answered |
| 54 | Every change to a site's files waits for approval (row 50), and what waits is bound to what the person saw: the server dry-runs the change, shows the diff against the file there and what the site does with the path (`path_check`: served as a file, RUNS as a script, refused, not served), and adds the file's sha256 (or `absent`) to the stored request, so a file changed meanwhile refuses the approved write (`if_sha256`); a read of a credential or database file (`files::secret_path`: the preset's credential files, `.env*`, `.git/`, `*.key`, `*.pem`, SQLite files, anything below `.ssh/` and the private keys' own names, `id_rsa`, `id_ecdsa`, `id_ed25519` and their kin; and, by `files::private_key_head`, any file whose first line is a private key's: an unapproved read of one answers nothing of it and remembers the path, so the next read waits, and a write of one is made `0600` with a masked preview) waits too, its dry run carrying no content, and its content is handed out once, only to `GET /v1/approvals/ID` (`approvals_list` with the id), never in the list or the approval's own answer. A change to such a file shows no value anywhere: its diff, context lines included, keeps the names of an env-like file with each value's length (`DB_PASSWORD=<16 bytes>`) and only the lengths of any other (a key, `wp-config.php`), in the dry run, the preview and `approvals_list` alike; env-like is decided by the `.env` reader itself, so a file with a value over several lines, whose lines may look like assignments, is masked by lengths only, and a comment shows a name only in a variable's capitals (before 0.1.0-alpha.125 both could show part of a value as a name; held by `fuzz_dotenv`, which checks every masked line against the line it came from), and no write or edit answers a file's text, its previous one included, so no result kept for `approvals_list` carries it (before 0.1.0-alpha.124 the context lines of a `.env` edit showed the values around it, and an approved write answered the previous file whole: the Laravel report); nor a sha256 of such a file, the old or the new, in the preview, a dry run, a result, an error or the audit log: with the names and lengths of the diff it would confirm a guessed value offline, so it stays inside the server, which binds the stored change to it through the approval's own dry run (`ControlHandler::binding_run`, `without_digest`; before 0.1.0-alpha.125 the preview and every answer carried both, the alpha.124 report) | `control::approval_reasons` (`file`), `queue_for_approval`, `file_preview`, `take_read_once`, `control::mask_credential_diff` | unit test `test_site_files` (a stale sha256 refused; a credential diff masked, context included); `tests/files.sh` (a credential file's preview, dry run, result and list carry no value and no sha256 of it, nor the audit log; changed after it was queued, the approved edit is refused naming no digest); `tests/integration.sh` (a write waits with its diff and verdict, approved it is served; a changed file refuses the approved write; a secret's read waits and is handed out once) |
| 55 | What a change replaced or removed is kept in `<sites_root>/.history/<domain>/<version>/` (the holder's alone: root `0700` with the helper, else the server account's, never served, out of the site account's reach), reached on the site's side by the same `O_NOFOLLOW` walk with every component the site account's (`install::walk_dirs_owned`): a file a write replaces hard-linked before the account's rename, a deleted path or a replaced destination renamed there whole, so no copy is made and nothing is read by root; a restore renames the version back, keeping what stands there first; the versions beyond `[control] file_history` go only once the change succeeded (a refused change undoes its keep and leaves every version as it was), and worker 0's hourly check expires them after its days | `services/history.*`, helper ops `file_op` and `history_expire`, `Server::arm_trash_expiry` | unit test `test_site_files` (versions kept and capped, a refused change leaving them, a restore over a file, a tree deleted and restored whole, expiry, a history directory opened too wide tightened); `tests/files.sh` (the history root's, a site account cannot reach it) |
| 56 | The rest of design 27.2 waits for approval (2026-11-02, step 3): `site_install` from any source and `site_copy`; `site_env_set` and a `site_env` reveal (the GET is stored as a change and replayed, the values handed out once by id, to whoever asked and only to that account (`approvals_get` compares the peer's uid with the request's: another admin account gets a note and an audit line; before 0.1.0-alpha.128 any admin account that read the id in the list took it): `agensio ctl approve` prints the note in their place, and only a command typed at a terminal shows the secret it asked for there; before 0.1.0-alpha.127 `ctl approve` fetched and printed every secret it approved, so the requester got none); `site_auth_user_set` (a generated password handed out once by id); `trash_delete` and `trash_expire`; a site made or changed so that it does more than before (row 86). The previews never carry a value or a hash (names only for the environment; the user and flags for a password user); install, copy, update, create and an environment change are dry-run first and stored only when the dry run passes (the environment since 0.1.0-alpha.126: an open quote in a `.env` or a lower-case name was stored and failed once approved), update and create previewed as the managed file's diff | `control::approval_reasons`, `ControlHandler::mutate`, `queue_for_approval`, `checked_preview`, `approval_preview`, `approvals_get` | unit test `test_pending_changes`; `tests/integration.sh` "approvals, step 3" (what waits and what does not through the raw API, a secret handed out once by id, an install the dry run refuses never stored); `tests/files.sh` (a credential file's content asked by id from another admin account: a note and an audit line, then the requester's); `tests/tasks.sh` (an environment change its dry run refuses waits for no one, `--dry-run` writes nothing); every suite's gated commands approved through `tests/approve-lib.sh`; `tests/control-spellings.py` (a protection taken out of a site, served and set aside, under four spellings of its name) |
| 57 | The reads and the approval codes have a root process of their own, the helper's reader (2026-11-04, the alpha.126 report, problem 3: a scheduled run held the one helper for up to 50 s of every minute, so health, `protection_show`, `site_service_status` and `site_service_logs` answered busy and a code waited behind the task, past its life): forked in `Provisioner::start` before the privilege drop and before the main helper, on a socketpair of its own, running the same loop, which refuses before anything else every request not in `provision::reader_op` (`approval_check`, `approvers_list`, `env_check`, `app_check`, `app_status`, `app_logs`, `host_protection`, `php_runtimes`, `trash_list`) but `ping`; the main helper refuses those nine while the reader runs, so every request has exactly one process, and the wrong codes and the codes' last steps are kept in one. The reader adds no request: its nine are the helper's, validated by the same `provision::validate`, run by the same code, read-only but for the codes' step files, which only it writes. Kept on the main helper, behind tasks: the expiries (they remove files), `env_read` and `auth_users_read` (they may tighten a mode), every write. A read the reader serves meanwhile sees the files as a running task or trash operation leaves them at that instant, as any reader of the disk would: what it answers is a report, never a decision another request acts on. The server waits for the reader at most `Provisioner::kReadWait` (30 s) on its threads and never on a worker (busy past it), so a read that hangs holds neither tasks nor the server. A reader that does not start leaves the helper serving everything, as before. Both helpers close every descriptor they inherit but their own socket (until alpha.127, those below 1024 only) | `provision.cpp` `helper_loop`, `close_all_but`, `spawn`, `Provisioner::start`, `channel_for`, `request`, `read`; `provision::reader_op` | unit test: `reader_op`'s list; each helper's loop over a socketpair (`provision::serve`): the reader refusing writes, tasks, the expiries and unknown requests, the main helper beside a reader refusing `approval_check` and `host_protection`, alone serving them; a descriptor at 1500 closed; `tests/tasks.sh`: while a task holds the helper for three seconds, `site-service` answers at once, not busy, and a code is checked at once |
| 58 | Fewer records of a site (2026-11-05, 0.1.0-alpha.128, `docs/configuration.md` 8b): `access_log_exclude_paths` and `access_log_keep_days` reach a managed file only through the admin-only, audited `site_update` or `site_create`, and a change that adds or widens a path or sets or lowers the days waits for a person's approval (`control::approval_reasons`), since a prompt-injected agent's first wish after an attack is fewer records of it. What the jails count cannot be excluded, whoever writes the file: the loader refuses a path covering or under a login path (the preset's and the site's), one a password rule protects or an address rule restricts (report mode included), and `/` (`check_log_exclusions`); an excluded path is matched on the cleaned path routing judges, never the raw target, so `/api/notices/../../wp-login.php` is logged. Since 0.1.0-alpha.129 (the alpha.128 report, P1 and P2): a path through the site's front controller is judged as the path the application runs it as (`/index.php/login` is `/login`, and `/index.php` itself is refused), and an exact rule on a script covers the paths that run it with path info (`/adm.php/x`), as the rules do at the request; the managed request runs the same checks before anything is written or stored for approval (P3). Since 0.1.0-alpha.130 (the alpha.129 report, P1): a login is judged in every form the login jail counts, `/index.php` before any login path on a PHP site and alone for a query login on `/` (`/index.php?_task=login`), and path info below a `.php` script's form whatever the query. Since 0.1.0-alpha.131 (the alpha.130 report, F1): the jail counts what the loader refuses to exclude, `/index.php` with path info before a query login on `/` (`/index.php/x?_task=login`); before, those posts met `agensio-post` alone. The path-info part is written so a 16 KB line costs linear time (the one after a `.php` login cost 0.2 s on an 8 KB line of slashes before). A login whose routing parameter is in the body (Roundcube's `_task`, phpBB's `mode`) has no access-log line to count; `docs/fail2ban.md` 2 names the application's own log for it. The deletes are the main helper's `log_expire` (behind tasks, never the reader), which takes nothing from the request: it loads the configuration from disk and deletes, for each site with the key, only logrotate's numbered rotations (`NAME.N`, `NAME.N.gz`) of a log below `<log directory>/sites/` named `*.log` (`log_retention::keeps_of` checks it again, normalised), the log's directory reached from the log directory (resolved as the main file names it) one component at a time with `O_NOFOLLOW`, since the log directory is the server account's and a `sites` it replaced by a link to `/var/log` must not send root's deletes there, each entry a regular file reached with `AT_SYMLINK_NOFOLLOW`, never the current file, `[log] access`, the error log or a file two sites write (refused at load). It adds no power to a compromised server: the rotated files are the server account's own (logrotate keeps their owner), which it can already empty or rewrite; the helper only does the unlink a root-owned directory refuses that account (the start makes a site log's directory as root when the log is named before the first start). Tested in `tests/tests.cpp` (`test_access_log_privacy`: the matcher, every refusal, a rotation that is a link and a `sites` that is a link never followed, names that are not rotations untouched, the gate) and `tests/integration.sh`. |
| 59 | Where root opens the logs (2026-11-05, 0.1.0-alpha.129, `docs/configuration.md` 8c): the start opened every site's `access_log` as root with `O_CREAT`, following links, kept the descriptor across the privilege drop and `chown`ed a user site's log by path, from site files the server's account writes (`sites.d` is its, and so was `/var/log/agensio`), so a compromised server could name `/etc/passwd`, or plant a link in the log directory, and have the helper's restart hand it root's open descriptor or the file itself. Now a site file is trusted by its ownership and, since 0.1.0-alpha.176, its folder's (row 84), never by the managed marker (text that account writes): under `server.user`, one that root alone can change names any path, as nginx's and Apache's root-owned configuration does; any other names only `<log directory>/sites/<name>.log` (a plain name), `[log] access` or `off`, judged by the loader (`site_log_problem`), which sets the file aside otherwise; `access_log` is no longer a request field, the managed renderer writes that one path and a `site_update` writes it back over an older request's. Below the log directory every log is opened through one walk (`open_below_log_dir`): the directory resolved as named, each component below it `O_NOFOLLOW`, the file a regular one with one name (a hard link refused, for a host with `fs.protected_hardlinks` off) owned by root or the server's account, `O_NONBLOCK` against a FIFO that would hold the start, only `sites/` made (0750, the server's); the hand-over is `fchown` on the open descriptor (`LogFile::own`), never by path, for the server's files and every site's, a user site's group only when every site writing the file is that account's; the helper's `log_own` and the retention's deletes use the same walk, and `log_own` takes only `sites/<name>.log`. A site whose log cannot be opened is set aside with its file (design 26), never the whole reload; the server's own files refuse it with the one command. The package makes `/var/log/agensio` root's with the server's group and `sites/` the server's (Debian's nginx layout since CVE-2016-1247), so the account can replace nothing root or logrotate opens in the log directory, and logrotate's shipped entries stay inside it. Since 0.1.0-alpha.130 (the alpha.129 report): `-t`, which the packaged unit runs before the start, walks every log below the log directory read-only as the start does (`probe_below_log_dir`, `isolate_log_paths`), so a log the start cannot open sets its site aside in `-t` too, not at the start alone, and a site of the main file is set aside alone (the main file's other sites served), so nothing the server's account plants in `sites/` keeps the host from starting; only the server's own files, in the root-owned log directory, refuse the start; the reload's lines and health say it before the next start (`log_path_link`, `log_path_refused`); a reopen that cannot open a file again is said (error log, `logs_reopen`'s `failed`, health `log_reopen_failed`), never answered ok while the lines go on into the rotated file. What is left is root's choice, as with nginx and Apache: a log a root-written file names elsewhere is opened as named, and its directory is root's to own (the guide says so) | `services/log.*` (`open_below_log_dir`, `LogFile::open`, `own`, `LogRegistry::open_wanted`), `config.cpp` (`read_included`, `site_log_problem`, `site_log_name`), `server.cpp` (`isolate_logs`, `own_logs`), `provision.cpp` (`log_own`), `log_retention.cpp` (`expire`), `control/sites.cpp` (`site_request_fields`, `apply_request`), `packaging/deb/postinst`, `packaging/rpm/post`, `packaging/rpm/agensio.spec`, `packaging/agensio.logrotate` | unit `test_log_placement` (the walk: a link as the file, as a directory on the way, a directory it does not make, a `..`, a FIFO, a hard link refused by name and the victim untouched, the log directory itself a link followed, `sites/` made 0750, the file 0640, a reopen through the walk, the hand-over read back; the loader: a file in a folder others can write set aside for a log elsewhere, `sites/<name>.log`, `[log] access` and `off` for anyone, the plain name for everybody, no boundary without `server.user`, the main file all or nothing); `tests/isolation.sh` (a site file in a folder others can write naming a log elsewhere set aside, the main file's served; a link planted as a site's log in `sites/` refused, the victim untouched, the other sites served); `tests/provision.sh` as root (the packaged layout: the log directory root's, `sites/` made by the start as the server's, a no-user site's log handed over and the reloads after it; the server's three files handed over; a site file written as the server's account naming a log elsewhere set aside and nothing created, one naming `sites/` served and the server's own; a link to `/etc/passwd` planted in `sites/` refused on a reload and at a restart with `/etc/passwd` untouched; `site_create`'s `log_own`) |
| 60 | A command is chosen by its own request's path (2026-11-30, 0.1.0-alpha.151, the memory-safety review's N2). A POST whose body came after its head was run, once the body had been read, as a command for the path of whichever request worker 0 had routed meanwhile (`WorkerState::path` is the worker's scratch, a public request's or another control connection's by then), with the caller's role and its body, `confirm` included: a caller with less than the admin role, or anyone whose public request landed on worker 0, could move an administrator's command to another path | `ControlHandler::start` keeps the path in `BodyRead` before the first read; `handle_deferred` takes it as an argument and reads nothing of the worker's scratch | `tests/integration.sh` ("control: a POST whose body comes after its head runs as its own path": an unknown command answers with the path it was taken for) |
| 61 | The pool writer, root when the helper runs it, is led nowhere by what a site's account puts in its own state directories (2026-12-02, 0.1.0-alpha.152, the memory-safety review's N3). `<state_dir>/<user>` is an entry of root's directory, but the account owns it and everything below, `php/`, the site's directory, `tmp/` and `sessions/`, and the writer tested, created and repaired those by path: a link the account put in place of `tmp/` was followed, and the repair of "tmp" (chown to the account with the server's group, mode 2750) was done to the directory behind the link, any directory of root's or of another account; a link in place of `php/` had the site's directories created behind it. Each of those directories is now opened below the one before without following a link and changed through its descriptor; a link or a file where a directory belongs refuses that site's pool alone, by name | `services/pools.cpp` `write_pools` (`enter`: `fstatat`, `mkdirat`, `openat(O_NOFOLLOW)`, `fchown`, `fchmod`) | unit `test_pool_state_links` (no privilege: a link for `tmp/` refused in a run and a dry run, nothing made behind a link for `php/`, a file refused, the directories made again); `tests/pools.sh` as root: a directory of root's behind each link keeps its owner, mode and emptiness |
| 62 | A reply from the helper is believed only as the reply to the request just sent (2026-12-02, 0.1.0-alpha.152, the memory-safety review's N4). The channel is a line each way, paired by order alone, and the server's side took a `read` interrupted by a signal (its handlers do not restart calls: `SIGUSR1` from logrotate, `SIGHUP`) for the helper's end, with the request already written: that reply stayed in the socket and answered the next request, and every reply after it the request before its own, so an `approval_check` could read another request's `ok`. An interrupted write or read is now made again; every request carries an id of its channel, which the helper echoes; and a reply with another id, or more than one line, closes that channel for good, so the server asks that helper nothing more (without the main helper it hands commands back as with `provision = false`; without the reader, reads and approval codes are refused) | `provision.cpp` `provision::exchange`, `Provisioner::exchange`, `helper_loop` (the id echoed, the reply written whole, its own read made again after a signal) | unit test: the helper echoes the id; a helper of the test's that takes 300 ms and a signal 100 ms into the wait: both requests get their own replies (before: "helper gone", then the first reply read by the second request); a reply with another id is refused and the channel given up |
| 63 | The helper reads the program it runs from memory it holds (2026-12-02, 0.1.0-alpha.152). `app_install` asks the site's php-fpm for its version and extensions before the child drops to the account (row 46, the requirements); it looked the runtime up with `php::find(php::discover(...), version)`, a pointer into a list that ended with that expression, and then read the runtime's program path through it: freed memory, as root, for the path of a program run as root. The server's own install path (no helper) had the same line. The freed bytes were intact on the released builds, so the right program ran; the sanitizer build aborted the helper there, which nothing showed because the helper's error output is `/dev/null`. The list is now a named value that outlives the question, and `php::find` on a temporary list is deleted, so the mistake does not compile | `provision.cpp` `app_install`, `server.cpp` (the install thread), `services/php_runtimes.hpp` (`find(std::vector<Runtime>&&, ...) = delete`) | `tests/provision.sh` against the sanitizer build with `ASAN_OPTIONS=log_path=...`: on ed76d872 the two `requirements: site-install` rows fail and the helper's report is a heap-use-after-free at `provision.cpp:562`; with the change the suite passes there and no report is written |
| 64 | What health and `site-create` read of a site's files is never waited for and never read whole (2026-12-03, 0.1.0-alpha.152, the memory-safety review's N5). Both run on worker 0, where the control socket lives, as the server's account, and both look at files the site's account owns: `detect_app` reads the `requirements.txt` beside a `manage.py` to tell Wagtail from Django, and the walk behind `archives_in_root` reads a `.sql` file to see whether it holds rows. The first went through an `ifstream` and `getline`: a FIFO of that name stopped worker 0 at the open, and a file without a line end was read into memory whole. Both now go through `read_regular_file`: the open never waits (`O_NONBLOCK`), anything but a regular file is refused by `fstat` on the descriptor (a FIFO, a device, a directory; a link to a regular file is that file, as before), and at most 1 MB of a requirements file and 64 KB of a `.sql` file are read | `file.cpp` `read_regular_file`, `File::open`; `control/sites.cpp` `detect_app`; `control/commands.cpp` `sql_without_rows` | unit test `test_files_never_wait`: a FIFO for `requirements.txt` is answered at once as a project without the file (before: only when a writer was opened on it, after 1.5 s in the test); a name behind 8 MB without a line end is not found (before: found, the 8 MB read); a link to a requirements file is still read; `read_regular_file` on a FIFO, a directory, a link to `/dev/zero`, a missing path and a file longer than its bound |
| 65 | A tar's pax header cannot make the extractor run for ever (2026-12-03, 0.1.0-alpha.152, the memory-safety review's N7). An extended header (`x`) is a list of records, `length key=value`, and the length went through `strtoul`, which takes a sign and leading white space: a negative length is a number near 2^64, its sum with the position wrapped to a place before the record, and with a short record in front the reader went from one to the other without end. The install then ran until the helper's twenty-minute limit killed its child (row 19's account, so nothing of root's ran, but the helper answers one request at a time and served nothing else meanwhile), or, without the helper, on a server thread until a restart. A length is now decimal digits only, at most nine, at least its own digits, the space and the line end, and no longer than what is left of the header; anything else ends that header's records, as a length of zero always did, and the archive goes on | `services/archive.cpp` (the `x` branch of the tar reader) | unit test in `test_install`, each header in a child: a signed length behind a five-byte record never returned before (the child killed after five seconds), and returns now with the next entry extracted; a length with a plus sign, with white space, shorter than its own digits, longer than the header; a record as pax writes it still names the next entry. `tests/fuzz/regressions/archive/347c1eeb...` is that archive |
| 66 | A site's own binary runs only as the site's account and only once a person approved that exact file (2026-12-03, 0.1.0-alpha.153, `docs/design-site-operations.md` 28.4 and 28.10). A Laravel Rust or Laravel Go site's tasks run its binary, the first program agensio runs that is the account's own file rather than root's interpreter. A site without an account of its own runs none (0.1.0-alpha.155, the alpha.154 trial: the install's account rule, the directory's owner when it is the server's account, ran it as the server's account, which reads every site's configuration; now the server refuses the row before anything waits for a code, and the helper refuses it again from the file on disk, as `site-unit` refused the unit already; since 0.1.0-alpha.156 every task of such a site, and no site's account is `server.user`, row 26). The helper drops to the account first; the account opens the binary below the site's directory without following a link on the way or at the file, requires a regular file it owns with its execute bit and an ELF header for this machine, hashes that descriptor, compares the SHA-256 with the one the server's ledger holds (`<state_dir>/.server/approved-binaries`, the server's, 0600), and runs that same descriptor with `fexecve`: nothing is looked up by path again, so a file put in its place after the check cannot run instead. A binary not in the ledger, or another one in its place, runs nothing: the request waits for a person's code bound to the checksum found (27.3), the approved run refuses a binary that changed meanwhile, the ledger records the checksum after an approved run or install, and the scheduler's runs are refused rather than queued. A binary changed on disk shows in health (`site_binary_unapproved`, its identity read by the helper with `fstatat`, never opened as root) before anyone runs a task. The task's `PATH` never holds an empty entry (the working directory) | `services/sitebinary.*` (`open_binary`, `elf_problem`, `digest`), `services/tasks.cpp` (`execute`, `run`: `fexecve`), `control/binaries.*`, `control/handler.cpp` (`site_task`, `remember_binary`), `services/provision.cpp` (`task_run`, `app_check`) | unit `test_site_binary` (headers made by hand; a link, a linked directory, no execute bit, a script refused; never approved and another checksum refused, the approved one run, another program put in place after approval refused; the environment's defaults under the site's own; the ledger's mode and a garbage file read as empty); `tests/tasks.sh` as root: a Laravel Go site whose binary waits for approval, runs once approved, runs again without asking, waits again once replaced, the scheduler's run refused with nothing queued, health's finding; a site without an account whose directory is the server's account's: its task and its scheduler's run refused, nothing waiting |
| 67 | A Laravel Rust or Laravel Go release is installed only with a program this machine runs, and its binary is approved with the install (2026-12-03, 0.1.0-alpha.153, `docs/design-site-operations.md` 28.6). After extraction, as the site's account (row 19), the installer finds the binary (the site's `entry`, else `app` for Laravel Go, else the one ELF program at the top or in `target/release/`, none of several, which `binary_candidates` names; scanned through a descriptor of its own, never a duplicate whose position an earlier walk moved) and checks it exactly as a task runs it (row 66: no link, the account's own regular file, its execute bit, an ELF program for this machine); a release with no program, or one built for another machine or as a script, is taken out again and nothing stays. The SHA-256 of that descriptor becomes the site's approved binary in the server's ledger only because the install itself waited for a person's code (27.2), and only with that person's name. `APP_KEY` is generated into the root-owned environment file (row 28) when the release's `.env` brings none | `services/install.cpp` (`binary_release`, `release_programs`, `elf_program`), `control/handler.cpp` (`site_install`, `remember_binary`) | unit `test_site_binary` (a Go release, a Rust build in `target/release/`, two programs, none, a script, an entry not there, a build for the other machine, a `.env` key; the scan after a walk has read the directory out, which failed before the fix); `tests/install.sh` as root: a Laravel Go release installed as its account, its binary recorded as approved, `APP_KEY` generated in Laravel's form, its first task run at once, a release built for AArch64 refused with the build line and the directory left empty |
| 68 | The helper puts a site's units in place and runs them, and writes nothing else (2026-12-03, 0.1.0-alpha.153, F14, `docs/design-site-operations.md` 28.9). The server names a site and an action (`install`, `start`, `stop`, `restart`, `remove`) and nothing more: the helper loads the configuration from disk, renders the units with the renderer `site_service_unit` uses, and writes only that text, whole (`write_file_atomic`, `0644`), into `/etc/systemd/system/` under the names the render gives, running `systemctl` by absolute path with fixed arguments (`daemon-reload`, `enable --now`, `restart`, `start`, `stop`, `disable --now`). A file already at a unit's path is replaced or removed only when its first line is the one agensio writes for that very site (`# agensio: the ... of SITE`, `control::rendered_unit_site`); a unit root wrote, a link, or another site's unit refuses the whole action with its path, a dry run included. Installing waits for a person's code (the units run at every boot, 27.2); start, stop and restart are the operator's (decision 7); a Laravel Rust or Go site's binary is checked as its account before any of them starts it (row 66), and one no person approved makes the request wait, bound to its checksum. The account's home, which the units write to, is made by the helper as for a task. `site_delete` removes the site's units first | `services/provision.cpp` (`service_op`, `validate`), `control/sites.cpp` (`rendered_units`, `rendered_unit_site`), `control/handler.cpp` (`site_service_action`, `remove_units`, the delete's order), `control/approvals.cpp` | `tests/services.sh` in `agensio-devbox:systemd` (systemd as PID 1): a Laravel Go site's three units installed with one approval covering its binary, the binary run as its account with the unit's variables through agensio, restart at once, another binary waiting before its restart, stop and start, the scheduler's service running its task through agensio, a unit root wrote refused at once and left as it was, the units stopped and removed by `site-delete --files`, the audit lines with the approver |
| 69 | An application on loopback is kept from the host's other accounts (2026-12-03, 0.1.0-alpha.153, `docs/design-site-operations.md` 28.11). A site's application listens on `127.0.0.1` (the Laravel binaries bind TCP only, and so do node and the rest without a unix socket), which any account of the host can connect to: past agensio's limits, address rules and passwords, and, since the application trusts its proxy at 127.0.0.1, with any `X-Forwarded-For` and `X-Forwarded-Proto` it likes. `site_create` gives a preset with a unit a port of `[control] app_ports` (root's key) when the call names none, the lowest no upstream names and no socket holds, and the ruleset `protection_show` renders gains an output chain in `inet agensio` that rejects a connection to a port of that range from any account but agensio's and root (`meta skuid`), one rule for the whole range so root loads it once. The rule is rendered, never applied (row 37): health reports `firewall_app_ports_open` while a site listens in the range without it | `control/sites.cpp` (`assign_app_port`, `listening_tcp_ports`, `apply_request`), `control/protection.cpp` (`render_nft`, `protection_input`, `protection_findings`), `packaging/firewall/agensio.nft` | unit `test_app_ports` (the key's forms, the lowest free port past the sites' upstreams and what listens, a socket of the test found in /proc) and the protection test (the rule, root alone, none without the range, the finding with and without the rule); `tests/services.sh` with systemd and nftables: a site's port assigned, the finding shown, the rendered ruleset loaded, then the site's own account and `nobody` refused at the port while agensio's account, root and the site through agensio are served |
| 70 | A viewer's read cannot end the server through an exception (2026-12-06, 0.1.0-alpha.158, the memory-safety review's M19). Worker 0 serves the control socket, and an exception that reaches a worker's loop ends the server by design (`run_worker` logs it and aborts: the request path throws nothing, and that is the net for a bug); a command that runs on a thread of its own ends it with no line in the error log. Three reads a viewer asks threw on what a configuration or the host may hold: `site_show` read a hand-written pool's `memory_limit = "-1"` (PHP's "no limit") as a size; `logs` and health read a log whose file was replaced by a FIFO after the start, which refuses one (the open waited for a writer, on worker 0 for health, and the size read as -1 then asked for a buffer of 2^64 bytes); health and `protection_show` read a ban count past 2^64 with `stoull`. And `uploads_list` threw on a read error of its directory. Each now answers: the value as written, the log as a file that is not there, no count, the uploads read so far | `control/settings.cpp` `effective_settings`; `control/commands.cpp` `read_tail` (`File::open` with `O_NONBLOCK`, `fstat` on the descriptor, as row 64); `control/protection.cpp` `number_after` (`from_chars`); `control/handler.cpp` `uploads_list` (`increment(ec)`) | unit `test_odd_input_never_throws` (before: each threw, and `scan_log` of a FIFO took 1.5 s, until the test opened a writer) and `test_protection` (a count of 23 digits) |
| 71 | A command's thread cannot end the server, and viewers cannot make it start threads without bound (2026-12-06, 0.1.0-alpha.158, the memory-safety review's M19). What a command does off the workers runs on a thread of its own (the reads `logs`, health's probes, `php` and the helper's reads; installs, file operations, tasks, the environment, password users, the helper's requests, a reload's PHP switch and the pools' full phase; the hourly trash and log expiries). An exception there ended the server through `std::terminate` with no line in the error log, and a thread the host would not make (`RLIMIT_NPROC`) threw on worker 0, which aborts; health made a thread per probed site, and one that could not be made destroyed the others joinable. Each read also made a thread however many came. Now every such thread runs behind a net that logs an exception, the command answering `500` with `internal: true` (a reload keeping the running configuration, an expiry its hour); a thread that cannot be made is logged and answered `503` with `Retry-After: 1`; the reads run eight at once, a ninth answered the same 503; a probe without a thread runs on the health thread. The status is the refused command's alone: a request pipelined behind it on the connection answers as itself. The ACME orders' thread the same: an order that throws is that site's failure, retried in an hour, and orders without a thread wait their hour. A stop waits for none of these threads: the process ends without freeing what they use, and the helper's socket is not closed under them (0.1.0-alpha.174) | `server.cpp` `Server::spawn`, `Server::end_process`, `off_workers` (`kControlReads`, `control_reads_`), `logging_exceptions`, `end_reload`, `expire_trash`, `expire_logs`; `control/handler.hpp` `ControlHandler::AnswerAs` (one reply); `control/probe.cpp` `fetch_heads`; `services/acme.cpp` `AcmeManager::check` | `tests/control.sh`, the server as uid 4242 under `prlimit --nproc` (its threads at rest, counted, plus two or none): 24 reads of a 10 MB log at once (before: 24 threads, no 503), the same with room for two (before: the server ended), a read with none and a status read pipelined behind (503 then 200; before: the server ended; with the status kept for every reply under it, 503 twice), health with room for two (before: the server ended, "terminate called after throwing an instance of 'std::system_error'"); the ACME net by reading; the stop: `tests/stop-under-work.py` on the sanitizer build |
| 72 | A control connection's role is decided from its own peer's account (2026-12-06, 0.1.0-alpha.158, the memory-safety review's M17). Worker 0 reads the peer's account and groups at accept (`groups_of` in `control/peer.hpp`, then `role_of`); `getpwuid` answered in one static record, every thread's, while the control plane's threads looked up accounts of their own (the server's, for a task or an install without the helper), so the groups read could be another account's: two threads doing so read the other's about once in 40,000 lookups. The same record made the pool writer give the PHP state directories the server's group (its lookup of the site's group and the server's were one record; at 0700, nothing readable). Every lookup of the server process now answers in a copy of its own; the root helper, one thread, keeps the plain calls | `services/accounts.*` (`getpwnam_r`, `getpwuid_r`, `getgrnam_r`, `getgrgid_r`, an `ERANGE` grown buffer); `control/peer.hpp` `groups_of`; `services/pools.cpp` `system_facts`, `write_pools`; `control/protection.cpp` `system_uid`; `services/install.cpp`, `services/tasks.cpp` `account_name`; `server.cpp` `task_async`; `docs/CODE_STYLE.md` (concurrency) | `tests/pools.sh` (the state directories `web1 web1 700`; before: `web1 agensio 700`); unit `test_accounts` (the role lookup for two accounts on two threads, 8,000 lookups, none the other's; the old lookup read the other's once in 40,000, 10 in 400,000 measured, so a run of that size failed about one time in five, and the pools row is the one that fails before) |
| 73 | Removing a tree cannot end the root helper, whatever its depth (2026-12-06, 0.1.0-alpha.158, the memory-safety review's M18). A site's account can make a tree 50,000 levels deep in its own root in a second; after `site-delete --files` the helper removes it at `trash-delete` or the hourly expiry. Its walk took a stack frame and an open directory a level, so such a tree overflowed its stack: the helper ended, every root operation after it was refused until a restart, and the next expiry ended it again. The walk is now one loop holding at most 64 directories open, each entered through its own descriptor below the one before (`O_NOFOLLOW`); a directory below the 64th is moved into the top of the tree being removed with `renameat` between the two descriptors, under a name nothing there has, so nothing leaves the tree and no link is followed. The site's file delete and the history's pruning, which run as the account, share it and remove trees deeper than 256 levels, which they refused | `services/tree.*` (`tree::remove`, `kHeld`); `services/provision.cpp` `remove_entry`; `services/files.cpp` `do_delete`; `services/history.cpp` | `tests/trash.sh` (a tree 50,000 levels deep: `trash-delete` removes it and the helper serves on; before: "helper gone"; needs `--security-opt apparmor=unconfined`, Docker's default profile refusing paths past 4,096 bytes, and says skip under it); `tests/files.sh` (300 levels: the delete without a history, the history's oldest version removed whole; before: `failed`, a version left on disk); unit `test_tree_remove` (1,000 levels with a link out of the tree and names of the walk's own already present, no descriptor left open, a directory it cannot empty at depth 3 and 70) |
| 74 | A download or an ACME order cannot hold the helper or the ACME thread for ever (2026-12-07, 0.1.0-alpha.158, the memory-safety review's N8). Both clients set `SO_RCVTIMEO` and `SO_SNDTIMEO` and used Asio's synchronous calls, which wait in `poll()` with no limit once the socket would block, so the timeout ended one system call and nothing more: a server or CA that accepted the connection and then sent nothing held a download until the helper's twenty minutes for an install ran out (the helper answering no other root operation meanwhile; the server's own install thread, without the helper, for good) and the ACME thread for good, no certificate ordered or renewed until a restart. Each step (connection, handshake, request, every read) is the asynchronous operation run on the client's own `io_context` for at most its time, then the socket closed | `services/timed_io.hpp` (`timed_io::run`); `services/fetch.cpp` `hop`, `connect_checked` (60 s a step within the 900 s deadline); `services/acme.cpp` `https_request` (`AcmeConfig::timeout_s`, 30 s) | unit `test_network_steps_bounded` (each client against a server silent before and after the handshake, one second a step, in a child the test ends after eight: before, still waiting) |
| 75 | A site's PHP pool values cannot add directives to the pool file php-fpm's master loads as root (2026-12-07, 0.1.0-alpha.158, the memory-safety review's N8). `php.memory_limit` and `php.open_basedir` went into the pool file as written, so a line break or a carriage return began directives of the value's making, a section too. Both are keys of a site file written by hand or by a panel (the control plane's `memory_limit` setting takes sizes only; `extra` refused a line break already). The loader refuses a control character in either, and in a site's root or state directory when it gets a generated pool | `config.cpp` `parse_pool`, `pool_text_ok` | unit `test_pools` (each key with a line break, a carriage return: before, loaded) |
| 76 | A caller's text cannot add lines to the audit log (2026-12-07, 0.1.0-alpha.158, the memory-safety review's N8). The audit line carried a mutation's `reason`, a name or a task's parameters as given, so a line break added lines that read as the server's record of other changes by other accounts. The caller's text is written as `escape_line` writes it (`\xHH` for a control character, the backslash and every byte past ASCII) | `control/handler.cpp` `ControlHandler::audit`; `control/approvals.cpp` `escape_line` | `tests/control.sh` (a `logs-reopen` whose reason holds a line break and a forged line: before, the forged line stood in the log) |
| 77 | A tool's path argument reaches the tool's own command and adds nothing to the request (2026-12-07, 0.1.0-alpha.158, the memory-safety review's N8). The MCP bridge put a site's or an upload's name into the request's path as given, refusing `/` alone: a line break put fields of the caller's ahead of the bridge's own, and the server reads the first `X-Agensio-Client` (the client the approvals list names; what health reads to warn that the bridge connects as root, `approvals_forgeable`); a `?` cut the path, so the call reached the site's own command with the tool's body; the server decoded a `%` escape into other text; `.` and `..` were folded away. Role checks and approvals applied throughout. A name is percent-encoded as the query's values are and refused empty, `.`, `..`, or with `/` or a control character; the control client sends no request line whose path holds a space or a control character, whoever built it | `control/mcp.cpp` `path_segment`; `control/client.cpp` `control_request` | unit `test_mcp_path_arguments` (each request recorded at a test socket: before, the line break a field, `?`, `#` and `%` raw, `..` and `.` sent) |
| 78 | Rewrite rules on a managed site (2026-12-18, 0.1.0-alpha.159, `docs/configuration.md` 14d, `docs/design-rewrite.md` 8 and decision 5): a managed site's `rewrites` reach the file only through the admin-only, audited `site_update` or `site_create`, sent whole and judged by the loader's own parse before anything is written (every value a text; a pattern compiled with its bounds, refused with a reason when it cannot be matched in linear time; the same key and value checks as a site file's), then by the reload with the whole site, which refuses and undoes a change a `refuse` pattern or a redirect covers. Every change to the list waits for a person's code (`approval_reasons`): a rule decides which file or script answers an address, which no visitor can see, so it is a way to make other files run; the same list again, or none on a site without rules, does not wait. A rule answers only with a path of the same site, and its result is judged again by `refuse`, the address rules and the password rules before its own location, so a rule cannot step around a protection; it is never matched again. The file is written by `render_site`, each key's name from its own list of the six and every value through `toml_string`, which escapes quotes, backslashes and control characters (`\u0001`), so no text of a rule can end its string or add a key or a table. `path_check`'s preview (viewer) compiles proposed rules on a copy of the site and changes nothing | `load_rewrite_rules` in `config.cpp`, `apply_request`'s `rewrites` and `render_site`, `toml_string` in `control/sites.cpp`, `approval_reasons` in `control/approvals.cpp`, the `path_check` handler | unit `test_control_sites` (refusals leave the rules as they were, the tables in order, a control character loads back), `test_pending_changes` (what waits and what does not); `tests/integration.sh` (a raw change answered 202 with the reason, approved, served; the ctl flags, the preview through ctl and MCP, the notes, `--no-rewrites`) |
| 79 | A copy of a site's certificate and key in the state directory (2026-12-25, 0.1.0-alpha.170, `docs/tls.md` 3.1). While a site's new certificate on disk waits for its first day, the one served is in no file of the administrator's, so for a restart the server writes it, key included, to `<state_dir>/.server/certificate-<hash of the two paths>.pem`. The directory is the server account's, `0700`, and the file `0600` from its creation (`write_file_atomic`, `O_EXCL`, `O_NOFOLLOW`): who can read it can read the same key in the server's memory. It is there only while a certificate waits, removed at the check, reload or restart after which none does, a writer's unfinished one too; no command answers what it holds. The start reads it, often as root, from a directory a compromised server account could have filled: opened without following a link and without waiting, and taken only when it is a regular file with one name, owned by the server's account, closed to others and at most 1 MB, with a key that is the certificate's; so root never reads a key of its own for that account (a link or a file of root's in its place: `tests/control.sh`). A copy only ever stands in for files that are not valid yet, and never for an automatic certificate | `keep_certificate`, `kept_certificate` in `services/certificates.cpp`, `Server::settle_waiting_certificates`; `test_certificate_waiting`, `tests/control.sh`, `tests/isolation.sh` |
| 80 | What root prepares at a start for the server's own account (2026-12-28, 0.1.0-alpha.174, `docs/configuration.md` 11). agensio starts as root and makes `uploads/`, `.server/`, the ACME storage and the control socket's folder for `server.user`, in `<state_dir>` and `/run/agensio`, which are that account's: `chown`, `chmod` and the first certificates went by path, so whoever held the account could put a link there and at the next start own what it named, or have root write through it (the kind of nginx's CVE-2016-1247 on Debian and Apache's CVE-2026-130902). No visitor and no site's account could. Now such a path is walked folder by folder with `O_NOFOLLOW`, a link followed only in a folder that root alone can change (there it is the administrator's); a file must be a regular one with one name; owner and mode are set on the descriptor; new files are written below the open folder (`O_EXCL`, `renameat`); the socket gets its owner and mode by calls that follow no link. A link in place of a certificate's folder or file, or of the socket's folder, refuses the start, naming the path; one in place of `uploads/`, `.server/` or the pid file is an error-log line and the server serves. The same walk for the helper, whose folders the account can change at any moment: the archive root opens in `uploads/` for an install, and the account's own folder `<state_dir>/<user>` a pool is prepared in. The control socket's folder is the account's only when agensio makes it: one that is there keeps its owner and mode (before, `socket = "/run/agensio.sock"` gave the account all of `/run`), and one that an account other than root and the server's can change is a warning in the error log | `services/root_paths.*`; `acme::prepare_storage`; `Server::prepare_uploads`, `prepare_served_record`, `open_control`, `write_pid_file`; `app_install` in `services/provision.cpp`; `write_pools` | `tests/start-links.sh` (nineteen rows as root; fifteen failed before), a row each in `tests/install.sh` (a root-only archive behind the link was unpacked into a site) and `tests/pools.sh`; unit `test_root_files` |
| 81 | No site leads to the control socket (2026-12-30, 0.1.0-alpha.176, `docs/configuration.md` 15). agensio's account is an admin there, and where a site's application is behind a unix socket agensio connects to what the path leads to: a wrong `upstream`, or a link that an application put in place of its own socket, made every visitor of that site an admin (a confused deputy, CWE-441), all but for what waits for a person's code. The process decides now, not the account alone: agensio's own is closed at accept, before a byte is read, with an audit line, since it connects there only for a visitor. `agensio ctl` and the MCP bridge are processes of their own, of the server's account too. The kernel names the process of the connection itself (`SO_PEERCRED`, `LOCAL_PEERPID` on macOS), so nothing at the path can change the answer between the question and the use, and our own process id cannot be another's while we run. Where a system names no process, a connection of our account is refused. A `site_create` whose `upstream` is a unix socket waits for a person's code, however it is written. A CGI script has the server's account no more (row 82) | `control/peer.hpp` (`socket_peer`, `is_own_process`); `Server::start_accept_control`; `control::approval_reasons` | `tests/control.sh` (a wrong `upstream`, a link put there while the server runs, root and the server's account still admins); unit `test_control_peer`, `test_pending_changes` |
| 82 | A CGI script runs as its site's account (2026-12-31, 0.1.0-alpha.176, `docs/configuration.md` 13, `docs/design-cgi.md`; RFC 3875 9.5: a script must not be able to interfere with the server, its configuration, documents or log files). Before, each ran as `server.user`, an admin of the control socket. A process of its own starts them, `agensio cgi-starter`: agensio's program started afresh by the root helper (without it by the server, before it gives up root), so it holds none of the server's memory, and only while a site has a CGI location. **It stays root and reads nothing that comes over its sockets**: it accepts, copies itself, waits for scripts and ends those whose asker has gone. The copy takes the account's groups, gid and uid for good, checks that root does not come back, and only then receives the script's descriptors, name and variables (at most 4 MB). Its accounts are on its command line, given once; another list is another process. One socket for each account, `root:<server group>` `0660` in a root folder `0750` below `<state_dir>/.server/`, which the server's account alone can enter, so another site's account cannot ask. The script has its input, output and error output and no other descriptor, a session of its own, and is ended with what it started when the worker closes the connection or goes. Refused at load where the server starts as root: a CGI site without `user`, an account or group that is root's, a scripts' folder of another account. A site file that the server's account can write names only an account made for sites (nologin, home `<state_dir>/NAME`) and that account's groups; whose file it is and what it says are read from one open file. So a taken-over server process can have a program run as a site's account, as it can through a PHP pool, and not as root, as a person's account or with a group like `disk` or `docker`. A site's account that the administrator put into the server's group reads the other sites' pages and connects to their php-fpm sockets, with PHP as with CGI, though not to these sockets: warned of and not refused, by `agensio -t`, the error log and health (`site_account_in_server_group`, `docs/configuration.md` 11) | `services/cgi_starter.*`; `upstream/cgi_client.*`; `pools_apply` in `services/provision.cpp`; `Server::start_scripts`; `hosting_errors`, `starts_as_root` in `services/pools.*` | `tests/cgi-user.sh` (fifty-six rows as root: what a script reaches, who reads a request, eleven wrong ones, the ends, reloads, a start that fails, which account a file may name, no helper, another account's folder, who is refused); unit `test_cgi_scripts`; `tests/cgi-start-fails.py` |
| 83 | A site file that the server's account can change names only an account made for sites (2026-12-31, 0.1.0-alpha.176, `docs/configuration.md` 11; CWE-269). Root writes a site's PHP pool and installs its application's unit from the `user` and `group` of its site file, and `sites.d` is the server's own account's, so a taken-over server process could have a program run as a person's account or with a group like `disk` or `docker`, and be as good as root. Row 82 had the rule for CGI scripts; now a PHP pool and a unit have it too, one function for the three: such a file names an account with a nologin shell and `<state_dir>/NAME` as its home, and a group that account is in. A site that is root's alone names any account (row 84). Such a site is set aside, the others go on; the helper writes no pool for it and `agensio pools` by hand stops at it; the helper refuses to install its unit, for an account or a group that does not exist yet too (an installed one can still be stopped and started). Tasks, installs and file changes had the check already, each asking the helper's `site_account`. A static site runs nothing as its account and is left alone. The commands say it before anything is written, a dry run too (`account_not_for_sites`) | `account_refusal`, `not_a_site_account`, `hosting_errors` in `services/pools.*`; `service_op` in `services/provision.cpp`; `control::preflight` | `tests/provision.sh` (as root: a person's account, another home, a foreign group, a right one, a static site, the commands); `tests/services.sh` (a unit, a group that does not exist yet); unit `test_cgi_scripts` |
| 84 | Whose word a site file is (2026-12-31, 0.1.0-alpha.176, `docs/configuration.md` 11; CWE-269). Rows 59 and 83 let a site file of root's name a log anywhere and any account. A file was root's when it was a regular one of the main file's owner that nobody else could write, wherever it stood; `sites.d` is the server's account's, and whoever can write a folder can rename a file of root's into it, one whose lines it chose too: the helper writes a site's `.env` as root. Now every folder on the way must be root's (or the main file's owner's) with no write permission for anybody else, what `sshd`'s StrictModes asks for `authorized_keys`, a sticky folder like `/tmp` included in the refusal. Links on the way are followed one at a time, each folder they lead through judged alike; the file is then opened below the path so found, without following a link, and its owner, its mode and its text come from that one descriptor, so nobody can change the answer between the check and the read. Such a path is made of folders that only root can change, so it stays true. In a site of root's, additions from another folder end the exemption: they add locations, so programs that would run as its account. A text that the control plane is about to write (a dry run) is judged as the server's. A version that a reload carries over keeps the judgement it was loaded with. A folder of root's for hand-written sites is an `include` away; no key was added. All of it goes by the main file's owner, so that file and every folder on its way are root's alone where the server starts as root; where they are not, `-t`, the error log and health (`root_file_writable`) name each part and the line that puts it right, and the server runs, since only root can have made it so | `rootpath::safe_path`; `read_included`, `parse_root_additions`, `parse_site`, `SiteConfig::server_file` in `config.*`; `account_refusal`, `main_file_notices` in `services/pools.cpp` | unit `test_whose_file` (links relative, absolute, through a folder of others, a loop, `..`, a sticky folder, another owner, a mode changed on the way; the loader with each, a dry run's text, additions from either folder); `tests/provision.sh` as root (a file of root's that the server's account moves into `sites.d`: no log of its choice at the reload nor at a restart, no pool for a person's account; the same file in root's folder; additions from `sites.d`); `tests/cgi-user.sh`; `tests/start-links.sh` (the packages' layout given to the server's account, a folder everybody can write to, the fix run as printed) |
| 85 | Whose folders root works in when it handles a site's files (2026-12-31, 0.1.0-alpha.176, `docs/configuration.md` 15; CWE-59, CWE-552). Two rules that each request had for itself, or had not. **The folder of a site**: one function says what a folder is that root works in for a site: one below `sites_root`, never `sites_root`, and never in a folder directly below it whose name begins with a dot. Those are agensio's own, `.trash` and `.history`, root's alone; a site created with its folder in there was given it, and served what a deleted site had left. Asked for every request that lays out a site, installs, copies, changes or reads its files, tightens its credential files, runs a task or deletes it, and by `site_create` and `site_update` before anything is written. A folder with a dot further down is a site's own (`.output/public`). **The way to what the trash moves**: the state directory, the logs and `sites.d` are the server's account's, which can put a link where root expects a folder. Each folder is now opened once by row 80's walk, no link followed where another account can change the folder, and everything is looked at, moved, made and removed by name below that descriptor; a folder of the trash must be root's `0700` before a name in it is believed, an entry's manifest too. A link on the way refuses the delete or the restore, naming it, with nothing moved. The manifest keeps the text of the file the site is served from, a regular file with one name of at most 16 MB, and the text goes into no answer any more (before, the first of two names that opened, through a link too). What cannot be put back after a failure is named and stays; an entry is removed only when nothing of it is left, beside the state directory and the logs either (before, the answer said removed while pieces stayed there), so it stays in the list and is tried again. The log that a site shares with the server or with another site is no piece of it (before, deleting a site without an account moved the server's own access log, which fail2ban reads, into the trash). A folder that a restore makes below the account's is the account's. A reload that refuses the delete brings the files back (before, they stayed in the trash and the answer said otherwise) | `provision::site_dir_problem`, `kept_folder`, `site_tree`; `Spot`, `site_trash`, `site_restore`, `remove_entry` in `services/provision.cpp`; `rootpath::open_dir`, `open_file`, `read_text`; `control::apply_request`; `read_site_file` | `tests/trash.sh` as root (nine rows, each failing before: a site in `.trash` and `.history`, the account's folder a link at a delete and at a restore, a link beside the site's file, an entry that is not root's, a refused reload, a shared log, an account's folder made again); unit: `provision::validate` for each request, a site file above 16 MB |
| 86 | A site made or changed waits for a person's code by what it becomes (2026-12-31, 0.1.0-alpha.176, `docs/approvals.md` 1.1; CWE-863, CWE-367). Until then the gate looked at the request, field by field, so what nobody had thought of ran at once: a rule narrowed to its own page, a new rule that opens part of what another covers, `php_socket`, the account, a new site before a program of this host. Now `site_update` and `site_create` make the site as it would be first, and one function compares it with the site as it is. **Address and password rules** are asked, not read: at the path of every rule of both sites, and at an address below it, which rule decides, by the functions that judge a visitor's request; every other address is decided by the rule that decides one of these, so nothing opened goes unseen. An entry admitted before by a wider network is no change. **The other fields** each have their decision beside their name: judged here, free, or no thing of the site; a unit test goes over them all and fails for a field without one, for a judged one whose change slips past, for a free one that waits. A value of a wrong kind is refused before anything is compared, since what is read as empty would be compared as empty. **What was approved is what runs**: a stored change is compared again with the site of that moment, and a reason the person did not read refuses it (409, audited), nothing done. **An application keeps its site's rules** (0.1.0-alpha.177): a port that `[control] app_ports` gives out is no site's, a disabled or set-aside one's included, so the new site it goes to reaches nothing that is there already; a new site whose application runs from its root waits when that root is not empty; a site brought back from the trash waits when another site has its port by now. What it does not hold: approvals bind the server's callers, not the server; a server process taken over writes its site files itself, which rows 83 to 85 are about | `src/control/site_approval.*` (`site_approval_reasons`), `ControlHandler::gate`, `site_create`, `site_update`; `control::request_fields`, `wrong_kind`, `protections_view` and `ports_of_sites` in `sites.cpp`; `site_restore` in `services/provision.cpp` | unit tests `test_every_field_has_its_approval`, `test_pending_changes` (every reason, narrowing and adding free, a rule against every other form of it); `tests/control.sh` (thirteen changes through the socket that wait and leave the file alone, ten of which ran at once on the build before; four that run; an approved one refused after the site changed); `tests/control-spellings.py` (the same site under four spellings of its name); `tests/trash.sh` (five rows of an application's site made again, disabled and restored, four failing on alpha.176); `test_app_ports` |
| 87 | What a certificate of a site file is read as (2027-01-01, 0.1.0-alpha.176, `docs/tls.md` 3.2, `docs/configuration.md` 11; CWE-552). A start loads the certificates before the privilege drop, as root, and a site file in `sites.d` is the server's account's to write: whoever had that account could name another service's key, wait for a restart, and serve with it. Now what such a file names is loaded as that account at a start and by `agensio -t` too: the process takes its groups, group and user for the load (effective ids, glibc's for every thread; at a start and in `-t` there is one) and takes root's back after it, or ends when it cannot. The kernel decides, so a link of the account's into a folder of root's opens nothing, and there is nothing to swap between a check and the read. A pair that a site of the main file has already loaded counts for a site file only once the account has read it itself. A site whose key the account cannot read is set aside alone, with the lines that open it. The main file's sites are root's word and load as before | `services/certificates.*` (`isolate_certificates`), `named_by_server` in `services/pools.*`, `accounts::Acting` | `tests/start-links.sh`: a key of root's named by the main file and by a site file, a readable one beside it, a link into a closed folder; three of the four rows fail on the build before |
| 88 | What agensio gives root to run or to load (2027-01-01, 0.1.0-alpha.176, `docs/configuration.md` 18; CWE-78, CWE-345). **The lines a person pastes**: `agensio -t`, the error log, `health` and the answers of the control plane print commands for root, with paths in them, and a site's account chooses the names of its own folders. `health`'s line for files the server cannot read held such a name as it was, so a folder called `a; COMMAND` was a command. Now one file writes these lines: every path and every name is one word of the shell. Where an account other than root can replace a name on the way, a `chown` or `chmod` would also follow a link put there after the line was printed, so the line is a `find` that starts at the first folder the account cannot replace, looks only into the folders on its way and changes nothing where a link is. What is left is the instant between `find`'s look and the `chmod` it starts: `chown -h` changes a link itself, a `chmod` would follow one put there just then. No line, and no request to the helper, gives a site's account a folder that holds more than the site: a folder of the system, `sites_root`, agensio's own, one with another account's site in it. **The files root loads**: `agensio ctl site-unit --out` and `protection --out` wrote, as root, the text that came back over the control socket, from a process that runs as the server's account; systemd runs a unit as root. Now the text is made by the command itself from the configuration on disk (`agensio protection --out` always did so), a site's unit under row 83's rule for its account; the socket is not opened. What a site file may say is bounded as before, so whoever has the server's account can still change a site there, and no more than that. **Also**: the helper reads and writes a Laravel site's `.env` as the site's account only when the site's file may name that account | `services/root_commands.*`, `rootpath::first_loose`, `holds_more` and `unit_refusal` in `control/sites.cpp`, `write_root_file` in `main.cpp`, `env_op` in `services/provision.cpp` | `test_root_commands` (each printed line is run by a shell, with odd names and with links in the way); `tests/provision.sh` (`health`'s line for a folder named like a command, run as printed and run again over a link; `--out` beside a program that answers its own text; an account the file may not name; another account's folder), `tests/pools.sh`, `tests/site-user.sh` (their printed lines are run) |
| 22 | Uploads land in `<state_dir>/uploads`, the server's own directory (0700), by name only (no path), capped by `upload_max` (413 before a byte is stored), a partial transfer leaves nothing (one a stop cut: from the next start on), and are readable by no site account; the helper opens them as root for the install child | `ControlHandler::upload_receive`, `Server::prepare_uploads`, `body_limit()` on the local socket | `tests/integration.sh` upload checks; `tests/install.sh` "unreadable by the site account" |

Threat 2 (browsers) is answered by rule 2: there is no TCP transport, so no browser can
reach the socket. When the loopback transport arrives after the alpha, the `Origin`
refusal, the `Host` check and the custom header requirement from the roadmap come with
it, plus their tests. Threat 5 (a stolen token or configuration) is answered by rules 2
and 4: there is no token, and a configuration copy grants nothing without an account in
a role.

## The provisioning helper (F8, 2026-09-20)

`[control] provision = true` (default) forks a root helper before the privilege drop. It
changes the trust model, so here is exactly what it is:

- **Reachability.** The helper holds one end of a socketpair; there is no path and no
  port. Only the server process can talk to it, one request at a time, each with an id the
  helper echoes so that a reply is never taken for another request's (row 62). A site user, a PHP application or a
  network peer has nothing to connect to. Its reader (row 57) holds one end of another,
  and serves nine of the requests below, the reads and the approval codes, which the main
  helper then refuses, so that no task holds them.
- **Vocabulary.** Twenty-two requests, each validated again inside the helper against the
  configuration it started with (`provision::validate`, unit tested): `account_add`
  (name by the account rule, no system accounts, no words for "none"; `useradd --system
  --no-create-home`, home in `state_dir`, `nologin`), `site_layout` (a normalised
  absolute path strictly below `sites_root` and not in a folder agensio keeps there, `.trash` or
  `.history` (row 85, the rule for every request that names a site's folder); owner must be a site account, i.e. `nologin`
  with its home in `state_dir`, never `server.user` by name or uid (0.1.0-alpha.156); the walk uses `openat(O_NOFOLLOW)` so a planted symlink is
  refused; a directory owned by anyone but root, the server or that owner is refused, so
  no site is ever handed over to another), `log_own` (a `.log` below the log directory,
  `agensio:<group> 0640`, `O_NOFOLLOW`), `pools_apply` (re-reads the configuration
  itself, runs the hosting rules, starts the process that starts CGI scripts for the accounts of that
  configuration (row 82), writes each site's pool file into the pool directory of its PHP
  version, a version root's main file names or a fixed layout's, never a caller's; tests each
  directory that changed with that version's own `php-fpm -t -y <conf>` and puts it back when
  php-fpm refuses it; reloads only the versions whose pools changed, by their unit, or, without
  one, by SIGUSR2 to the master named by the pid file of that version's own `php-fpm.conf` after
  `/proc/<pid>/exe` proved it that version's binary; its one argument, `phase`, is `full`, `up`
  (nothing removed, then each written pool's socket awaited, at most 30 s, and a version's files
  put back when one does not come up) or `start` (`full` plus the wait, asked once at a start
  before the listeners accept); see row 45),
  `task_run` (F13: a site's name, a task's name
  and short string parameters, nothing else; the helper loads the configuration from disk,
  finds the site, its app, directory and user, takes the command from the task table, the
  interpreter from `[control] runtimes` and the bounds from `task_limits` of that same
  root-owned file, the site's environment from its root file (row 28), creates the account's home `<state_dir>/<account>` `0700` when missing
  (never handing over a directory it did not create), and runs `tasks::execute` in a child
  that has become the account, row 26), `credentials_tighten` (row 49: a site's name only;
  the helper loads the configuration from disk, finds the site, runs the hosting rules there and
  keeps the credential paths they flag for that site under its directory, then a child that has
  become the account runs the task sweep over exactly those: `O_NOFOLLOW` walks, a link never
  followed, another account's file never changed, a file `0600`, a directory `secret_dir_mode`),
  and `app_install` (F9: a target strictly
  below `sites_root`, one source that is an https URL or a plain upload name, the
  account rule of row 19; a forked child becomes that account with `setgroups`,
  `setgid`, `setuid` and a check that root cannot be regained, then downloads or reads
  the upload, verifies the digest and unpacks with the fences of rows 20 and 21; the
  helper waits with a 20-minute deadline), and `file_copy` (F9b: the same account rule
  and child, one regular file of the site to another path of the same site, row 23;
  narrower than `app_install` in every way), `env_read` and `env_write` (a site's name
  and, for a write, names and one-line values the rules of row 28 accept; the helper finds
  the site on disk and reads or writes its root file), `auth_users_read` and
  `auth_users_write` (row 40: a site's name and, for a write, one user's change, a name of
  letters, digits and `._@+-`, `generate`, an accepted hash without `:` or blanks, a date, a
  one-line note, `locked`; never a password; the helper finds the site on disk, refuses one the
  control plane does not manage, names the file `<config dir>/auth/<site>.users` from the main
  configuration's directory, writes it root's with the server's group `0640` through a
  temporary file and a rename with `O_NOFOLLOW`, and keeps the last user of a file a rule of the
  configuration on disk reads), and `env_check` (no argument: the
  read-only pass health asks for, over the sites the configuration on disk names; findings
  and file names only), `app_status` and `app_logs` (a site's name, for the journal a
  line count of 1 to 1000 and a `since` of up to four digits and one of `smhd`; the helper
  derives the unit `agensio-app-<account>.service` from the site's account on disk and
  runs `systemctl show` or `journalctl -u` read-only, row 30), `app_check` (no
  argument: one `systemctl show` over every such unit, for health), and the trash's five
  (row 34): `site_trash` (a site's name; the helper finds the site on disk and derives every
  path from it), `site_restore` and `trash_delete` (an entry's name of the form
  `<domain>-<date>-<time>`, nothing else), `trash_list` and `trash_expire` (no argument), and
  `host_protection` (row 37, no argument: `nft -j list ruleset`, `systemctl show` of six named
  units, `fail2ban-client status` and `status <jail>` for the names fail2ban listed, and
  `journalctl -q -n 1 -o cat --since=-30d` with the match words of each failure jail that
  reads the journal (`_UID=` and digits, `_SYSTEMD_UNIT=` or `SYSLOG_IDENTIFIER=` with a
  value of letters, digits, `.`, `-`, `(`, `)` and `@`, and `+`), built from the
  configuration on disk and never from the request; read-only, the answers raw for the
  server to read), and `php_runtimes` (row 43, no argument: for each PHP version found on disk
  or named in root's `[php.runtimes]` of the configuration on disk, its own FPM binary with `-v`,
  `-m`, `-i` and `-tt -y <its php-fpm.conf>`, `systemctl show <its unit>` with two fixed
  properties, and `apt-cache policy phpX.Y-fpm` for the versions of the compiled release table;
  read-only, the output capped at 512 KB a program).
- **Execution.** `useradd`, `groupadd`, `systemctl`, `journalctl`, `nft`, `fail2ban-client`, `apt-cache` and the PHP versions' own `php-fpm` by absolute path, fixed argument
  list, empty environment. No shell, ever. Nothing the server sends can name a program.
- **Audit.** Every request and every refusal is written to the audit log with the
  control-socket peer's uid and the reason of the command that caused it.

What a fully compromised server process gains (through either helper; the reader adds no request to the list above): it can create `nologin` system accounts
without a home, lay out directories under `sites_root` for such accounts, regenerate pool
files the hosting rules accept (the rate-limited restart of the service went with the site_create
path that used it, 2026-11-03: a restart is root's), have an archive
of its choosing unpacked, as a site account, into an empty directory that account owns
under `sites_root` (regular files and directories only, no symlinks, no set-uid, no
program run), have one of a site's files copied to another path of the same site as
that account, and have one of the task table's fixed commands run as a site account in
that site's directory (for a Rails site that runs the site's own code, the Gemfile and
`bin/rails`, as the site's account: the capability the site's application has anyway,
and for a PHP site an archive install already gave), and read or change the environment
file of a Rails or proxy site (its secrets: what an admin may read by the owner's decision,
and what the application's own account has in its process anyway; never a name that
chooses a program), and add, change, lock or remove a managed site's password users (what an
admin does through the control socket; a hash in that file is one the server reads anyway to
verify logins, and the file stays root's `0640` at the one path the helper derives). What it cannot do: obtain a shell or
run any program as root, run a command that is not a row of the task table, choose the
interpreter, read or write outside `sites_root`, `state_dir`, the pool directory and the
log directory, take over a directory of another site, write as root or as any login
account, or touch an account that has a login shell (rows 82 and 83: before 0.1.0-alpha.176 a site
file it wrote could give a PHP pool or a unit such an account). That exposure is smaller than php-fpm's root master on the same
host. `provision = false` removes the helper, and with it the one-call site creation:
the commands come back as text, as before, and installs run as the server's own account
into directories it owns. Tested in `tests/provision.sh` and `tests/install.sh` (root
devbox): the one-call paths and each refusal.

## Deferred, and why it is acceptable for the alpha

- `agensio -t` isolation warning (a pool or origin running as the server's own user or
  in the admin group): the rule is documented in section 15 and `health_check` reports
  application sites sharing the server's account; the load-time warning follows.
- Loopback TCP, token, mutual TLS: not needed for the SSH workflow the alpha targets.
- `cache/purge`: waits for the cache invalidation API.

## Sanitizer and fuzz record

2027-01-01, the release check of 0.1.0-alpha.176, before the tag: the thirty commits since alpha.175 (9acb34ccc). Most are of
three kinds: HTTP/3 clients that change their address, scripts and sites that run as an account of their own, and the
audit of the configuration files (`configuration-security.md`). No finding in agensio. One row of
`tests/flaws-2026-04.py` failed under ThreadSanitizer because the test went on with an HTTP/2 connection after agensio's
GOAWAY; the test is corrected (RFC 9113 6.8) and the check run again. The release build: unit (under umask 0022 and 0002,
one after the other), integration (999 checks), reload (34), pools (32), provision (103), tasks (155), control (76),
install (32), trash (37), files (30), site-user (30), cgi-user (58), protection (33), start-links (32), auth (59, in
`agensio-devbox:php`), isolation (68) and Pebble (21) pass, and so do the installations of Kanboard (10), DokuWiki (23), a
WordPress network (27), Uptime Kuma (15), Wagtail (22) and Redmine (15; its first run ended when rubygems.org gave nothing
within 300 seconds), the services under systemd (26) and the two compiled Laravel applications (37). The builds without
OpenSSL, without libxcrypt, without libbrotli and without libzstd link and pass their unit tests. The sanitizer build
(`build-asan`, GCC 14): unit, integration (999), reload (34) and Pebble (21) clean, with `log_path` set and no report
written. `scripts/asan-root-check.sh`: the eleven root suites pass, no report (51 s). `scripts/tsan-check.sh`: unit,
integration and reload (34) pass, no report of agensio's; three of memory that OpenSSL and the C library keep to
themselves (the top of that script). Not run: PrestaShop, Magento, and the live beds. The release workflow's jobs
(`scripts/release-check.sh`, 255 s): packages (Ubuntu 22.04, GCC 12, OpenSSL 3.0.2) 8, Debian 13 (OpenSSL 3.5.10) 9, Fedora
5, Arch (OpenSSL 4.1.1, GCC 16.2.1) 10, all passing, 116 compiler warnings on Arch. `scripts/fuzz-all.sh -t 300`, every
target (twenty-eight, twenty-four at once, one process each): 0.62 G runs, no finding. The A/B against alpha.175 in the
devbox: `bench/ab.sh v0.1.0-alpha.175 -2 -P -A -C -r 3` (`ab-20270101-045637.md`) 0.966 to 1.028 over 53 rows but for a file
of a WordPress site, 1.039. `-3 -r 3` (`ab-20270101-052310.md`): the HTTP/3 rows 0.977, 0.992, 0.971 and 1.010, the static
rows 0.981 to 1.025 but for the plain 10 MB file, 1.070, which the first run had read as 0.967. Those two again with two
rows beside them, eight rounds (`-A -r 8`, the four rows alone, `ab-20270101-053937.md`): 0.987 and 0.982. The code-layout
check (`bench/layout.sh`, eleven copies of each binary, the server pinned alone on a core, `layout-20270101-052835.md`):
0.989 and 1.002 of alpha.175's cycles on the HTTP/3 rows at ten and sixty-four streams and 1.026 on h2c at ten, all three
with the same instructions. So no request is slower. What the audit's commits cost at a load is in
`accounts-20270101-010138.md`, 2,000 PHP sites beside the commit before them (604ffcc7d): `agensio -t` 711 ms for 734, a start
1,627 for 1,651, a reload 2,222 for 2,184.

The release itself then stopped at the unit tests on the developer's machine. A line that agensio prints for root begins
with `find` where an account could put a link (row 88), and `find` looked into every folder beside its way as well: in a
`/tmp` with folders of other programs it ended with an error although its work was done, and the `&& agensio pools` that
`health` writes behind one such line would not have run. In the clean `/tmp` of the containers nothing of it showed.
Corrected before the tag, with the test given such folders; the unit tests (on that machine, and in the devbox under both
umasks and as root), the suites that run these lines and the release workflow's jobs ran again.

| target | runs | edges | result |
|---|---|---|---|
| fuzz_archive | 17.31 M | 692 | clean |
| fuzz_auth_users | 19.85 M | 498 | clean |
| fuzz_chunked | 67.12 M | 96 | clean |
| fuzz_compressed_body | 0.60 M | 607 | clean |
| fuzz_cron_lines | 7.77 M | 120 | clean |
| fuzz_dotenv | 1.22 M | 2361 | clean |
| fuzz_fcgi | 57.47 M | 96 | clean |
| fuzz_fields | 3.41 M | 589 | clean |
| fuzz_h2_bodies | 0.03 M | 9830 | clean |
| fuzz_h2_conn | 0.69 M | 12824 | clean |
| fuzz_hpack | 2.23 M | 529 | clean |
| fuzz_hpack_roundtrip | 0.35 M | 466 | clean |
| fuzz_http_head | 54.41 M | 163 | clean |
| fuzz_json | 6.05 M | 553 | clean |
| fuzz_linre | 0.05 M | 2608 | clean |
| fuzz_log_line | 6.08 M | 772 | clean |
| fuzz_parser | 45.37 M | 311 | clean |
| fuzz_path | 5.13 M | 321 | clean |
| fuzz_php_constraint | 13.24 M | 925 | clean |
| fuzz_qpack | 7.25 M | 647 | clean |
| fuzz_quic_conn | 0.40 M | 1979 | clean |
| fuzz_quic_packet | 20.33 M | 217 | clean |
| fuzz_redirect | 4.62 M | 1244 | clean |
| fuzz_refuse | 2.25 M | 1205 | clean |
| fuzz_response_headers | 0.21 M | 5217 | clean |
| fuzz_rewrite | 0.16 M | 3614 | clean |
| fuzz_sql_scan | 6.60 M | 158 | clean |
| fuzz_transport_params | 269.33 M | 211 | clean |

2026-12-30, the release check of 0.1.0-alpha.175, before the tag: the fifteen commits since alpha.174 (abb3bd48e) and three
more that this check led to. The fifteen are ten fixes (a file that is there answered 404 with no descriptor free, a CGI
script's place, a long queue, the request behind a refused upload, the fields of one connection, an empty HTTP/3 frame of
an unknown type, a script's interim status, what waits on disk, the 64 MB of a worker's waiting answers, less than 1 KB is
no progress) and five rounds of other servers' vulnerabilities. One finding, F6 of `security-findings.md`, by
`scripts/tsan-check.sh`: a connection could end on the thread that checks a password; fixed before the tag. Pebble's suite
found an error-log line at the wrong level; the thread check itself was taught two reports that are the libraries' own.
All of it was run again on the final code, and what follows is that run. The release build: unit (under umask 0022 and
0002, one after the other), integration (993 checks), reload (34), pools (30), provision (69), tasks (155), control (35),
install (32), trash (28), files (30), site-user (30), protection (33), start-links (19), auth (59, in
`agensio-devbox:php`), isolation (58) and Pebble (21) pass, and so do the installations of Kanboard (10), DokuWiki (23), a
WordPress network (27), Uptime Kuma (15), Wagtail (22) and Redmine (15), the services under systemd (23) and the two
compiled Laravel applications (37). The builds without OpenSSL, without libxcrypt, without libbrotli and without libzstd
link and pass their unit tests. The sanitizer build (`build-asan`, GCC 14): unit, integration (993), reload (34) and
Pebble (21) clean, with `log_path` set and no report written. `scripts/asan-root-check.sh`: the ten root suites pass, no
report (52 s). `scripts/tsan-check.sh`: unit, integration and reload (34) pass (181 s on a built tree), no report of
agensio's; two of memory that OpenSSL and the C library keep to themselves (the top of that script). Not run: PrestaShop,
Magento, and the live beds. The release workflow's jobs (`scripts/release-check.sh`, 246 s): packages (Ubuntu 22.04, GCC
12, OpenSSL 3.0.2) 8, Debian 13 (OpenSSL 3.5.10) 9, Fedora 5, Arch (OpenSSL 4.1.1, GCC 16.2.1) 10, all passing, 105
compiler warnings on Arch. `scripts/fuzz-all.sh -t 300`, every target (twenty-eight, twenty-four at once, one process
each): 0.62 G runs, no finding. The A/B against alpha.174 in the devbox: `bench/ab.sh v0.1.0-alpha.174 -2 -P -A -C -r 3`
(`ab-20261230-004202.md`) 0.933 to 1.022 on 51 rows, 1.043 on h2c at ten streams. `-3 -r 3`
(`ab-20261230-010836.md`): the static rows 0.978 to 1.024, the HTTP/3 rows 1.017, 1.000, 1.061 and 1.023. The rows of
HTTP/2 and HTTP/3 again with six rounds (`ab-20261230-012821.md`): h2c at ten streams 1.000; HTTP/3 1.010, 0.982, 1.063
and 1.013. So HTTP/3 at sixty-four streams takes 6 % more processor time than alpha.174, 0.82 us a request for 0.77. The
code-layout check (`bench/layout.sh`, eleven copies of each binary, the server pinned alone on a core,
`layout-20261230-012021.md`): 1.030 and 1.035 of alpha.174's cycles on the HTTP/3 rows at ten and sixty-four streams,
1.034 on h2c at ten. The two above 1.03 have the same instructions (7,950 and 7,939 a request, 4,480 and 4,476) and about
half again as many misses of the instruction cache, so it is the code's layout, not work added to a request.

| target | runs | edges | result |
|---|---|---|---|
| fuzz_archive | 18.31 M | 699 | clean |
| fuzz_auth_users | 12.72 M | 499 | clean |
| fuzz_chunked | 53.16 M | 96 | clean |
| fuzz_compressed_body | 0.30 M | 607 | clean |
| fuzz_cron_lines | 10.08 M | 120 | clean |
| fuzz_dotenv | 0.78 M | 2375 | clean |
| fuzz_fcgi | 57.11 M | 96 | clean |
| fuzz_fields | 4.52 M | 589 | clean |
| fuzz_h2_bodies | 0.03 M | 9953 | clean |
| fuzz_h2_conn | 0.48 M | 12849 | clean |
| fuzz_hpack | 2.16 M | 529 | clean |
| fuzz_hpack_roundtrip | 0.30 M | 466 | clean |
| fuzz_http_head | 60.40 M | 163 | clean |
| fuzz_json | 10.97 M | 557 | clean |
| fuzz_linre | 0.05 M | 2640 | clean |
| fuzz_log_line | 4.46 M | 777 | clean |
| fuzz_parser | 50.47 M | 316 | clean |
| fuzz_path | 4.65 M | 321 | clean |
| fuzz_php_constraint | 9.54 M | 764 | clean |
| fuzz_qpack | 7.07 M | 646 | clean |
| fuzz_quic_conn | 0.39 M | 1929 | clean |
| fuzz_quic_packet | 27.26 M | 217 | clean |
| fuzz_redirect | 4.88 M | 1244 | clean |
| fuzz_refuse | 2.13 M | 1203 | clean |
| fuzz_response_headers | 0.15 M | 5346 | clean |
| fuzz_rewrite | 0.10 M | 3670 | clean |
| fuzz_sql_scan | 6.75 M | 159 | clean |
| fuzz_transport_params | 269.69 M | 211 | clean |

2026-12-27, the release check of 0.1.0-alpha.173, before the tag, on 51bcb9a7: the eight commits since alpha.172. They
are the `Host` that is not a name and a port, the field with a dot in its name, `body_timeout` over HTTP/3, the origin
connection that stays until the write on it is done, whose log and whose address a refused request's line has, and the list
of other servers' vulnerabilities. No finding. The release build: unit (under umask 0022 and 0002, one after the other),
integration (1,007 checks), reload (33), pools (29), provision (69), tasks (155), control (35), install (31), trash (28),
files (30), site-user (30), protection (33), auth (59, in `agensio-devbox:php`), isolation (58) and Pebble (21) pass, and so
do the installations of Kanboard (10), DokuWiki (23), a WordPress network (27), Uptime Kuma (15), Wagtail (22) and Redmine
(15), the services under systemd (23) and the two compiled Laravel applications (37). The builds without OpenSSL, without
libxcrypt, without libbrotli and without libzstd link and pass their unit tests. The sanitizer build (`build-asan`, GCC
14): unit, integration (1,007), reload (33) and Pebble (21) clean, with `log_path` set and no report written.
`scripts/tsan-check.sh`, run because the fourth commit changed when an origin connection is freed: unit, integration and
reload (33) pass and ThreadSanitizer reported nothing (872 s). Not run: `scripts/asan-root-check.sh` (the owner's
decision: nothing that runs as root changed; the nine root suites passed on the release build), PrestaShop, Magento, and
the live beds. The release workflow's jobs (`scripts/release-check.sh`, 257 s): packages (Ubuntu 22.04, GCC 12, OpenSSL
3.0.2) 8, Debian 13 (OpenSSL 3.5.10) 9, Fedora 5, Arch (OpenSSL 4.1.1, GCC 16.2.1) 10, all passing, 103 compiler warnings
on Arch. `scripts/fuzz-all.sh -t 300`, every target (twenty-eight, twenty-four at once, one process each): 0.64 G runs, no
finding. The first run of the unit tests failed four rows of `test_compress_buffered`: the check's own script had started
two runs on one tree, and that test's files have fixed names in `bench/tmp/`, so each run overwrote the other's; one after
the other both pass. The A/B against alpha.172 in the devbox: `bench/ab.sh v0.1.0-alpha.172 -2 -P -A -C -r 3`
(`ab-20261227-113956.md`) 0.962 to 1.021 over 52 rows. `-3 -r 3` (`ab-20261227-120630.md`): the HTTP/3 rows 0.996, 0.996,
0.977 and 1.000, the static rows 0.996 to 1.044; the one above 1.03, the plain 100 KB file, read 0.982 in the first run
and 1.003 measured alone, six rounds (`ab-20261227-121730.md`). The code-layout check (`bench/layout.sh`, eleven copies of
each binary, the server pinned alone on a core, `layout-20261227-121155.md`): 1.033 and 1.023 of alpha.172's cycles on the
HTTP/3 rows at ten and sixty-four streams, 1.002 on h2c. The first is above 1.03 with the same instructions (9,156 and
9,126 a request), so it is the code's layout.

| target | runs | edges | result |
|---|---|---|---|
| fuzz_archive | 13.60 M | 683 | clean |
| fuzz_auth_users | 20.99 M | 499 | clean |
| fuzz_chunked | 87.08 M | 63 | clean |
| fuzz_compressed_body | 0.52 M | 606 | clean |
| fuzz_cron_lines | 9.08 M | 120 | clean |
| fuzz_dotenv | 1.22 M | 2363 | clean |
| fuzz_fcgi | 61.51 M | 96 | clean |
| fuzz_fields | 5.19 M | 588 | clean |
| fuzz_h2_bodies | 0.03 M | 9831 | clean |
| fuzz_h2_conn | 0.67 M | 12741 | clean |
| fuzz_hpack | 2.24 M | 529 | clean |
| fuzz_hpack_roundtrip | 0.35 M | 466 | clean |
| fuzz_http_head | 56.59 M | 152 | clean |
| fuzz_json | 6.37 M | 556 | clean |
| fuzz_linre | 0.06 M | 2638 | clean |
| fuzz_log_line | 6.09 M | 754 | clean |
| fuzz_parser | 42.59 M | 303 | clean |
| fuzz_path | 6.37 M | 291 | clean |
| fuzz_php_constraint | 12.75 M | 760 | clean |
| fuzz_qpack | 7.09 M | 646 | clean |
| fuzz_quic_conn | 0.39 M | 1908 | clean |
| fuzz_quic_packet | 19.35 M | 217 | clean |
| fuzz_redirect | 4.62 M | 1242 | clean |
| fuzz_refuse | 2.12 M | 1179 | clean |
| fuzz_response_headers | 0.22 M | 5208 | clean |
| fuzz_rewrite | 0.15 M | 3623 | clean |
| fuzz_sql_scan | 5.55 M | 158 | clean |
| fuzz_transport_params | 267.74 M | 211 | clean |

2026-12-26, the release check of 0.1.0-alpha.170, before the tag, on 4fdcefe1: the seventeen commits since
alpha.169 and one that changes tests alone (the suites, the root and the thread check ran before it, on the same server
code; integration and the HTTP/3 rows again after it). The seventeen are the HTTP/3 idle timeout (RFC 9000 10.1), its credit
(19.9, 19.10) and the confirmed bytes of a slow link; certificates not valid yet, expired, or put in place early;
an order the CA takes minutes to answer; `exclude_paths`; and what an application behind the proxy is asked for: an
upstream's path, an address with a `..`, a `#`, a backslash. No finding in the server, one in the tests: the rows of
`tests/h3-attacks.py` that read the server's memory failed by chance on the sanitizer build, whose own copy of the
stack frames (`detect_stack_use_after_return`) grew by 4 MB during them. The sanitizer build of alpha.169 fails the same
rows too, and the release build grows by 0 to 88 KB in the two that failed most. That check is off for these five
rows now (4fdcefe1). The release build: unit (under umask 0022 and 0002), integration (980 checks), reload (33), pools
(29), provision (69), tasks (155), control (35), install (31), trash (28), files (30), site-user (30), protection (33),
auth (59, in `agensio-devbox:php`), isolation (58) and Pebble (21) pass, and so do the installations of Kanboard (10),
DokuWiki (23), a WordPress network (27), Uptime Kuma (15), Wagtail (22) and Redmine (15), the services under systemd
(23) and the two compiled Laravel applications (37). Not run: PrestaShop, Magento, and the live beds. The builds
without OpenSSL, without libxcrypt, without libbrotli and without libzstd link and pass their unit tests. The sanitizer
build (`build-asan`, GCC 14): unit, integration (980), reload (33) and Pebble (21) clean, with `log_path` set and no
report written. `scripts/asan-root-check.sh`, the nine root suites, clean (49 s). `scripts/tsan-check.sh`: unit,
integration and reload (33) pass and ThreadSanitizer reported nothing (810 s). The release workflow's jobs
(`scripts/release-check.sh`, 279 s): packages (Ubuntu 22.04, GCC 12, OpenSSL 3.0.2) 8, Debian 13 (OpenSSL 3.5.10) 9,
Fedora 5, Arch (OpenSSL 4.1.1, GCC 16.2.1) 10, all passing, 103 compiler warnings on Arch. `scripts/fuzz-all.sh -t
300`, every target (twenty-eight, twenty-four at once, one process each): 0.66 G runs, no finding. The A/B against
alpha.169 in the devbox: `bench/ab.sh v0.1.0-alpha.169 -2 -P -A -C -r 3` (`ab-20261225-223602.md`) 0.970 to 1.035,
above 1.03 one row of fifty-two, a page compressed with gzip on every answer; measured alone, six runs a side, it is 1.003
(`gzip-row-20261226.md`). `-3 -r 3` (`ab-20261225-230235.md`): the HTTP/3 rows 1.005, 0.982, 1.019 and 1.012, the static
rows 0.993 to 1.008. The code-layout check (`bench/layout.sh`, eleven copies of each binary, the server pinned alone on a
core, `layout-20261225-230801.md`): 0.985 and 0.993 of alpha.169's cycles on the HTTP/3 rows at ten and sixty-four
streams, 1.003 on h2c.

| target | runs | edges | result |
|---|---|---|---|
| fuzz_archive | 14.94 M | 687 | clean |
| fuzz_auth_users | 14.62 M | 497 | clean |
| fuzz_chunked | 123.60 M | 63 | clean |
| fuzz_compressed_body | 0.61 M | 606 | clean |
| fuzz_cron_lines | 9.23 M | 120 | clean |
| fuzz_dotenv | 1.25 M | 2362 | clean |
| fuzz_fcgi | 56.25 M | 96 | clean |
| fuzz_fields | 4.58 M | 588 | clean |
| fuzz_h2_bodies | 0.03 M | 9809 | clean |
| fuzz_h2_conn | 0.67 M | 12633 | clean |
| fuzz_hpack | 2.34 M | 529 | clean |
| fuzz_hpack_roundtrip | 0.39 M | 466 | clean |
| fuzz_http_head | 59.44 M | 152 | clean |
| fuzz_json | 6.38 M | 553 | clean |
| fuzz_linre | 0.05 M | 2609 | clean |
| fuzz_log_line | 5.10 M | 752 | clean |
| fuzz_parser | 40.96 M | 285 | clean |
| fuzz_path | 6.70 M | 291 | clean |
| fuzz_php_constraint | 13.20 M | 923 | clean |
| fuzz_qpack | 7.34 M | 646 | clean |
| fuzz_quic_conn | 0.40 M | 1912 | clean |
| fuzz_quic_packet | 19.85 M | 217 | clean |
| fuzz_redirect | 4.87 M | 1242 | clean |
| fuzz_refuse | 2.18 M | 1177 | clean |
| fuzz_response_headers | 0.28 M | 5265 | clean |
| fuzz_rewrite | 0.13 M | 3614 | clean |
| fuzz_sql_scan | 5.69 M | 158 | clean |
| fuzz_transport_params | 263.48 M | 211 | clean |

2026-12-23, the second release check of 0.1.0-alpha.167, before the tag, on b804c4b6: the thirteen commits of the
series since alpha.166, six of them after the first check below (approval for a redirect to an alias and for a
redirecting site that takes another name, whichever comes last; a site's certificate loaded in a dry run; a
refused index name passed over at load as each request does; a refused ACME nonce tried five times; a failing
certificate ordered less and less often, RFC 8555 6.6 and Let's Encrypt's integration guide). No finding. The
release build: unit (under umask 0022 and 0002; each of the six commits builds and passes them alone),
integration (959 checks, with the suite of refused orders, `tests/acme-retry.sh`, in it), reload (33), pools
(29), provision (69), tasks (155), control (33), install (31), trash (27), files (30), site-user (30),
protection (33), auth (59, in `agensio-devbox:php`), the installations of Kanboard (10), DokuWiki (23) and a
WordPress network (27), isolation (53) and Pebble (21, three runs of three) pass; the builds without OpenSSL,
without libxcrypt, without libbrotli and without libzstd link and pass their unit tests. The sanitizer build
(`build-asan`, GCC 14): unit, integration (959), reload (33) and Pebble (21; 19 in two runs of three before the
five tries) clean, with `log_path` set and no report written. `scripts/asan-root-check.sh`, the nine root
suites, clean (50 s). `scripts/tsan-check.sh`: unit, integration (951) and reload (33) pass and ThreadSanitizer
reported nothing (732 s). The release workflow's jobs (`scripts/release-check.sh`, 255 s): packages (Ubuntu
22.04, GCC 12, OpenSSL 3.0.2) 8, Debian 13 (OpenSSL 3.5.10) 9, Fedora 5, Arch (OpenSSL 4.1.1, GCC 16.2.1) 10,
all passing, 101 compiler warnings on Arch. `scripts/fuzz-all.sh -t 120`, every target (twenty-eight,
twenty-four at once, one process each): 0.27 G runs, no finding. The A/B against alpha.166 in the devbox:
`bench/ab.sh v0.1.0-alpha.166 -2 -P -A -C -r 3` (`ab-20261223-143330.md`) 0.942 to 1.042, above 1.03 the
proxied 20 ms answer (1.042) and the two WordPress rows (1.032, 1.035); `-3 -r 3` (`ab-20261223-150004.md`) the
HTTP/3 rows 1.002, 0.960, 0.950 and 1.000, the static rows 0.940 to 1.010. The code-layout check
(`bench/layout.sh`, eleven copies of each binary, the server pinned alone on a core,
`layout-20261223-150530.md`): 1.019 and 1.061 of alpha.166's cycles on the HTTP/3 rows at ten and sixty-four
streams, 1.047 on h2c, the same instructions and more instruction-cache misses (8.9 to 15.9 a request at
sixty-four streams). The owner's editor held one other core during these three runs. The rows above 1.03 are the
code's layout: compared function by function, every function that a request runs through has alpha.166's
instructions, a field's offset apart; what differs is the loader, `main`, the control plane, the certificates and, in `server.cpp`,
the start, the reload's reports and health.

| target | runs | edges | result |
|---|---|---|---|
| fuzz_archive | 7.77 M | 691 | clean |
| fuzz_auth_users | 8.79 M | 497 | clean |
| fuzz_chunked | 46.34 M | 63 | clean |
| fuzz_compressed_body | 0.26 M | 606 | clean |
| fuzz_cron_lines | 3.74 M | 120 | clean |
| fuzz_dotenv | 0.55 M | 2357 | clean |
| fuzz_fcgi | 19.30 M | 96 | clean |
| fuzz_fields | 1.93 M | 580 | clean |
| fuzz_h2_bodies | 0.02 M | 9801 | clean |
| fuzz_h2_conn | 0.31 M | 12503 | clean |
| fuzz_hpack | 0.94 M | 528 | clean |
| fuzz_hpack_roundtrip | 0.19 M | 466 | clean |
| fuzz_http_head | 22.91 M | 152 | clean |
| fuzz_json | 4.67 M | 553 | clean |
| fuzz_linre | 0.02 M | 2591 | clean |
| fuzz_log_line | 2.79 M | 772 | clean |
| fuzz_parser | 13.99 M | 281 | clean |
| fuzz_path | 3.26 M | 235 | clean |
| fuzz_php_constraint | 6.16 M | 760 | clean |
| fuzz_qpack | 2.92 M | 646 | clean |
| fuzz_quic_conn | 0.15 M | 1862 | clean |
| fuzz_quic_packet | 9.61 M | 217 | clean |
| fuzz_redirect | 2.49 M | 1232 | clean |
| fuzz_refuse | 1.08 M | 1173 | clean |
| fuzz_response_headers | 0.13 M | 5167 | clean |
| fuzz_rewrite | 0.06 M | 3576 | clean |
| fuzz_sql_scan | 2.26 M | 157 | clean |
| fuzz_transport_params | 105.61 M | 211 | clean |

2026-12-23, the release check of 0.1.0-alpha.167, before the tag, on the working tree of the seven commits since
alpha.166 (from the test VPS's report on it: a directory or an ending of a site's own that `refuse` covers is a
warning, no longer a load error; what a copy of a preset would do is told before it is made; no note for a
`.php` deny only a preset wrote; the fix text of `script_not_run`; an update that renames a site refused).
Findings: two older defects, both mended in the series: a refused file named `x.php` stood for every script of
its directory, and `site_update` with another `domain` renamed the site in its file. None in memory, threads or
parsers. The release build: unit (under umask 0022 and 0002; each of the seven commits passes them alone),
integration (956 checks, the cookbook, the rewrite suite, isolation, `shared-pool.sh`, `proxy-streaming.sh`,
`h3-attacks.py` and the rest inside it), reload (33), pools (29), provision (69), tasks (155), control (33),
install (31), trash (27), files (30), site-user (30), protection (33), auth (59, in `agensio-devbox:php`), the
installations of Kanboard (10), DokuWiki (23) and a WordPress network (27), isolation (53) and Pebble (21) pass;
the builds without OpenSSL, without libxcrypt, without libbrotli and without libzstd link and pass their unit
tests. The sanitizer build (`build-asan`, GCC 14): unit, integration (956) and reload (33) clean, with
`log_path` set and no report written; Pebble passes 21 in one run of three and 19 in two: Pebble refuses a nonce
now and then on purpose, `acme.cpp` asks again once, and after two refusals in a row the renewal waits for the
hour (no report there either; the code is alpha.166's). `scripts/asan-root-check.sh`, the nine root suites,
clean. `scripts/tsan-check.sh`: unit, integration (948) and reload (33) pass and ThreadSanitizer reported
nothing, in two runs; the first had one row of the integration suite fail by its own fault (`grep -q` ending a
pipe that was still written), mended with the series. The release workflow's jobs (`scripts/release-check.sh`,
242 s): packages (Ubuntu 22.04, GCC 12, OpenSSL 3.0.2) 8, Debian 13 9, Fedora 5, Arch (OpenSSL 4.1.1, GCC
16.2.1) 10, all passing, 101 compiler warnings on Arch. `scripts/fuzz-all.sh -t 120`, every target
(twenty-eight, twenty-four at once, one process each): 0.28 G runs, no finding. Three checks of this series'
own, made for it and not kept in the tree: alpha.166 beside this build on 400 sites written at random (some
120,000 requests a side) answers alike wherever both load the site, no site alpha.166 loads is lost, every path
`refuse` covers is 404 by a matcher written apart, and no PHP source is sent on a site with PHP; the two new
warnings agree with a model written apart; and some 2,000 random updates over the control socket of the
sanitizer build leave no site broken. The A/B against alpha.166 in the devbox: `bench/ab.sh v0.1.0-alpha.166 -2
-P -A -C -r 3` (`ab-20261223-054233.md`) 0.969 to 1.021, the plain 10 MB file 0.915; `-3 -r 3`
(`ab-20261223-060906.md`) the HTTP/3 rows 1.017, 1.046, 0.991 and 1.016, the static rows 0.984 to 1.018. The
code-layout check (`bench/layout.sh`, eleven copies of each binary, the server pinned alone on a core,
`layout-20261223-061433.md`): 1.034 and 1.038 of alpha.166's cycles on the HTTP/3 rows at ten and sixty-four
streams, 1.017 on h2c, the same instructions. Those rows above 1.03 are the code's layout: the compiled code
differs from alpha.166's in the loader, `main` and the control plane alone, and every file a request runs
through has the same instructions.

| target | runs | edges | result |
|---|---|---|---|
| fuzz_archive | 5.37 M | 695 | clean |
| fuzz_auth_users | 9.46 M | 497 | clean |
| fuzz_chunked | 48.64 M | 63 | clean |
| fuzz_compressed_body | 0.24 M | 606 | clean |
| fuzz_cron_lines | 3.76 M | 120 | clean |
| fuzz_dotenv | 0.61 M | 2358 | clean |
| fuzz_fcgi | 23.82 M | 96 | clean |
| fuzz_fields | 2.09 M | 588 | clean |
| fuzz_h2_bodies | 0.01 M | 9659 | clean |
| fuzz_h2_conn | 0.33 M | 12362 | clean |
| fuzz_hpack | 1.00 M | 526 | clean |
| fuzz_hpack_roundtrip | 0.19 M | 466 | clean |
| fuzz_http_head | 23.50 M | 152 | clean |
| fuzz_json | 4.03 M | 553 | clean |
| fuzz_linre | 0.03 M | 2563 | clean |
| fuzz_log_line | 2.78 M | 770 | clean |
| fuzz_parser | 15.66 M | 280 | clean |
| fuzz_path | 3.05 M | 236 | clean |
| fuzz_php_constraint | 6.45 M | 749 | clean |
| fuzz_qpack | 2.96 M | 646 | clean |
| fuzz_quic_conn | 0.16 M | 1836 | clean |
| fuzz_quic_packet | 9.59 M | 217 | clean |
| fuzz_redirect | 2.65 M | 1240 | clean |
| fuzz_refuse | 1.21 M | 1172 | clean |
| fuzz_response_headers | 0.13 M | 5187 | clean |
| fuzz_rewrite | 0.05 M | 3549 | clean |
| fuzz_sql_scan | 2.68 M | 158 | clean |
| fuzz_transport_params | 105.21 M | 211 | clean |

2026-12-23, the release check of 0.1.0-alpha.165, on 77d4282c: the eleven suites and the release workflow's jobs
before the tag, the rest after it, the owner having tagged first so that the test VPS could start (the series
since alpha.164, steps 3 to 5 of `docs/design-refusals.md`: what a site never answers is `refuse`'s alone, a
managed site's own copy of a preset, approval for a pattern taken out; a `.php` that no location runs is 404 on
a site with PHP; notes and health findings from the test VPS's report on alpha.164). No finding. The release
build: unit, integration (952 checks, the cookbook, the rewrite suite, isolation, `shared-pool.sh`,
`proxy-streaming.sh`, `h3-attacks.py` and the rest inside it), reload (33), pools (29), provision (69), tasks
(155), control (33), install (31), trash (27), files (30), site-user (30), protection (33), auth (59, in
`agensio-devbox:php`), Kanboard's installation (10), isolation (53) and Pebble (21) pass; the builds without
OpenSSL, without libxcrypt, without libbrotli and without libzstd link and pass their unit tests. The sanitizer
build (`build-asan`, GCC 14): unit, integration, reload (33) and Pebble (21) clean, with `log_path` set and no
report written; `scripts/asan-root-check.sh`, the nine root suites (pools 29, provision 69, tasks 155, control
33, install 31, trash 28, files 30, site-user 30, protection 33), clean. `scripts/tsan-check.sh` was not run:
nothing in the series touches what two threads share. The release workflow's jobs (`scripts/release-check.sh`):
packages (Ubuntu 22.04, GCC 12, OpenSSL 3.0.2) 8, Debian 13 9, Fedora 5, Arch (OpenSSL 4.1.1, GCC 16.2.1) 10,
all passing, 101 compiler warnings on Arch. `scripts/fuzz-all.sh -t 300`, every target (twenty-eight,
twenty-four at once, one process each): 0.65 G runs, no finding. The A/B against alpha.164 in the devbox:
`bench/ab.sh v0.1.0-alpha.164 -2 -P -A -C -r 3` (`ab-20261222-234728.md`) 0.935 to 1.067; `-3 -r 3`
(`ab-20261223-001401.md`) the HTTP/3 rows 0.994, 1.004, 1.039 and 1.001, the static rows 0.983 to 1.006 but for
the plain 10 MB file. Three rows read above 1.03. The plain 10 MB file, 1.067 and 1.057: counted over eight
rounds with the base a second time beside it (`big-file-20261223-002515.md`) 0.997 of the CPU and 0.999 of the
kernel's instructions, the base against itself 0.992, so the row's own swing. HTTP/3 at sixty-four streams,
1.039: 0.974 in the layout check. A Grav theme's file, 1.042: one round of three (3.17 us beside 2.85 and 2.88),
not counted apart. The code-layout check (`bench/layout.sh`, eleven copies of each binary, the server pinned
alone on a core, `layout-20261223-001927.md`): 0.956 and 0.974 of alpha.164's cycles on the HTTP/3 rows at ten
and sixty-four streams, 1.009 on h2c, the same instructions.

| target | runs | edges | result |
|---|---|---|---|
| fuzz_archive | 13.67 M | 694 | clean |
| fuzz_auth_users | 13.52 M | 497 | clean |
| fuzz_chunked | 110.11 M | 63 | clean |
| fuzz_compressed_body | 0.56 M | 606 | clean |
| fuzz_cron_lines | 9.57 M | 120 | clean |
| fuzz_dotenv | 1.17 M | 2359 | clean |
| fuzz_fcgi | 59.48 M | 96 | clean |
| fuzz_fields | 3.15 M | 588 | clean |
| fuzz_h2_bodies | 0.03 M | 9772 | clean |
| fuzz_h2_conn | 0.64 M | 12614 | clean |
| fuzz_hpack | 2.28 M | 529 | clean |
| fuzz_hpack_roundtrip | 0.34 M | 466 | clean |
| fuzz_http_head | 58.33 M | 152 | clean |
| fuzz_json | 5.74 M | 553 | clean |
| fuzz_linre | 0.08 M | 2625 | clean |
| fuzz_log_line | 4.56 M | 767 | clean |
| fuzz_parser | 39.46 M | 281 | clean |
| fuzz_path | 8.23 M | 236 | clean |
| fuzz_php_constraint | 11.63 M | 757 | clean |
| fuzz_qpack | 7.20 M | 646 | clean |
| fuzz_quic_conn | 0.38 M | 1885 | clean |
| fuzz_quic_packet | 19.48 M | 217 | clean |
| fuzz_redirect | 4.80 M | 1240 | clean |
| fuzz_refuse | 1.97 M | 1174 | clean |
| fuzz_response_headers | 0.24 M | 5225 | clean |
| fuzz_rewrite | 0.11 M | 3620 | clean |
| fuzz_sql_scan | 8.63 M | 158 | clean |
| fuzz_transport_params | 264.36 M | 211 | clean |

2026-12-22, the release check of 0.1.0-alpha.164, before the tag, on 42addda2 and the bench scripts' commit
after it (the series since alpha.163, from the test VPS's report on it and the first two steps of
`docs/design-refusals.md`: a suffix location takes its ending in any case and with trailing dots; a prefix
location that runs something takes its whole subtree; the Node unit's `HOSTNAME`; texts of the control plane;
an HTTP/3 answer cut short named by the byte the access log counts). No finding. The release build: unit,
integration (936 checks, the cookbook, the rewrite suite, isolation, `shared-pool.sh`, `proxy-streaming.sh`,
`h3-attacks.py` and the rest inside it), reload (33), pools (29), provision (69), tasks (155), control (33),
install (31), trash (27), files (30), site-user (30), protection (33), auth (59, in `agensio-devbox:php`),
isolation (53) and Pebble (21) pass; the builds without OpenSSL, without libxcrypt, without libbrotli and
without libzstd link and pass their unit tests. The sanitizer build (`build-asan`, GCC 14): unit, integration,
reload (33) and Pebble (21) clean, with `log_path` set and no report written; `scripts/asan-root-check.sh`, the
nine root suites (pools 29, provision 69, tasks 155, control 33, install 31, trash 28, files 30, site-user 30,
protection 33), clean. `scripts/tsan-check.sh` was not run: nothing in the series touches what two threads
share. The release workflow's jobs (`scripts/release-check.sh -j 8`): packages (Ubuntu 22.04, GCC 12, OpenSSL
3.0.2) 8, Debian 13 9, Fedora 5, Arch (OpenSSL 4.1.1, GCC 16.2.1) 10, all passing, 98 compiler warnings on
Arch; 972 s, eleven minutes of them the day's packages for the Arch image. `scripts/fuzz-all.sh -t 300`, every
target (twenty-eight, twenty-four at once, one process each): 0.63 G runs, no finding. The A/B against
alpha.163 in the devbox: `bench/ab.sh v0.1.0-alpha.163 -2 -P -A -C -r 3` (`ab-20261222-110653.md`) 0.955 to
1.029; `-3 -r 3` (`ab-20261222-113124.md`) the HTTP/3 rows 1.006, 1.022, 1.033 and 1.013, the static rows
0.981 to 1.007; the machine 11 % busy on average beside them, the server and its load included. The
code-layout check (`bench/layout.sh`, eleven copies of each binary, the server pinned alone on a core):
`layout-20261222-113650.md` reads 1.034 and 1.048 of alpha.163's cycles on the HTTP/3 rows at ten and sixty-four
streams with the same instructions (43.7 to 52.7 and 21.4 to 31.0 instruction-cache misses), 0.986 on the h2c
row; the same source built in another directory (`layout-20261222-114309.md`) 1.006, 1.021 and 0.981, the new
side at the same cycles both times (2674 and 2673, 3143 and 3168) and the base's median 3 % higher, so the
code's layout and not one build's: named to the owner, nothing done about it. The build of the step after the
tag (`layout-20261222-114816.md`) reads 1.002 and 0.991 on the HTTP/3 rows and 1.036 on h2c.

| target | runs | edges | result |
|---|---|---|---|
| fuzz_archive | 14.62 M | 681 | clean |
| fuzz_auth_users | 19.28 M | 497 | clean |
| fuzz_chunked | 83.98 M | 63 | clean |
| fuzz_compressed_body | 0.76 M | 606 | clean |
| fuzz_cron_lines | 9.24 M | 120 | clean |
| fuzz_dotenv | 1.28 M | 2362 | clean |
| fuzz_fcgi | 56.88 M | 96 | clean |
| fuzz_fields | 4.69 M | 588 | clean |
| fuzz_h2_bodies | 0.03 M | 9816 | clean |
| fuzz_h2_conn | 0.68 M | 12545 | clean |
| fuzz_hpack | 2.29 M | 529 | clean |
| fuzz_hpack_roundtrip | 0.38 M | 466 | clean |
| fuzz_http_head | 48.08 M | 152 | clean |
| fuzz_json | 8.07 M | 556 | clean |
| fuzz_linre | 0.06 M | 2608 | clean |
| fuzz_log_line | 5.28 M | 775 | clean |
| fuzz_parser | 43.66 M | 281 | clean |
| fuzz_path | 9.47 M | 236 | clean |
| fuzz_php_constraint | 14.16 M | 814 | clean |
| fuzz_qpack | 7.49 M | 646 | clean |
| fuzz_quic_conn | 0.41 M | 1879 | clean |
| fuzz_quic_packet | 23.28 M | 217 | clean |
| fuzz_redirect | 4.82 M | 1232 | clean |
| fuzz_refuse | 3.35 M | 875 | clean |
| fuzz_response_headers | 0.24 M | 5232 | clean |
| fuzz_rewrite | 0.10 M | 3627 | clean |
| fuzz_sql_scan | 6.41 M | 158 | clean |
| fuzz_transport_params | 264.55 M | 211 | clean |

2026-12-21, the release check of 0.1.0-alpha.161, before the tag, on 6d897222 with the working tree's change
of `site_dir_create`, committed before the tag, and the fix it led to (the series since alpha.160, from the
test VPS's reports on it: a response header rule's path as a pattern, `match = "regex"`, with the presets'
fields as rules and the location key `add_headers` gone; a location below a shield final whoever wrote it,
and a `deny` prefix final; health's `secret_copies_served`; a `site_update` dry run that loads the file as
the reload does; a warn line for an HTTP/3 answer whose file cannot be read; `site_dir_create` keeping the
set-gid bit of the site's directory). One finding, fixed before the tag, in a test and not in the server:
the unit test of the dry run wrote its root additions file with the umask's mode, and the packages job
(Ubuntu 22.04) runs the unit tests under umask 0002, so the loader refused the file as one its group may
write, set every site aside and threw out of the test, and the unit tests aborted there (the test now gives
the file 0644, as the root additions test does). The release build: unit, integration (922 checks, the
cookbook, the rewrite suite, isolation, `shared-pool.sh`, `proxy-streaming.sh`, `h3-attacks.py` and the
rest inside it), reload (33), pools (29), control (33), auth (59, in `agensio-devbox:php`) and Pebble (21)
pass; the builds without OpenSSL, without libxcrypt, without libbrotli and without libzstd link and pass
their unit tests. The sanitizer build (`build-asan`, GCC 14): unit, integration (922), reload (33) and
Pebble (21) clean, with `log_path` set and no report written; `scripts/asan-root-check.sh`, the nine root
suites (pools 29, provision 69, tasks 155, control 33, install 31, trash 28, files 30, site-user 30,
protection 33), clean; `scripts/tsan-check.sh` (unit, integration, reload under ThreadSanitizer), nothing
reported. The release workflow's jobs (`scripts/release-check.sh -j 8`): the first run failed the packages
job's unit tests (the finding); after the fix (222 s), packages (Ubuntu 22.04, GCC 12, OpenSSL 3.0.2)
8, Debian 13 9, Fedora 5, Arch (OpenSSL 4.1.1, GCC 16.2.1) 10, all passing, 97 compiler warnings on Arch.
`scripts/fuzz-all.sh -t 300`, every target (twenty-eight, twenty-four at once, one process each): 0.67 G
runs, no finding. The A/B against alpha.160 in the devbox: `bench/ab.sh v0.1.0-alpha.160 -2 -P -A -C -r 3`
(`ab-20261221-015709.md`) 0.961 to 1.036 but `proxy-comp-h2c /pages`, 1.062 by one round of 1,604 us
against the others' 1,480 to 1,507, a row that read 1.041, 1.072 and 1.005 in the three A/Bs before it;
`-3 -r 3` (`ab-20261221-022140.md`) the HTTP/3 rows 0.990, 1.000, 0.934 and 1.015, the static rows 0.987 to
1.046 (`http /style.css` by one round of 8.33 us against 7.30 and 7.33; 0.973 in the run before). The
code-layout check (`bench/layout.sh`, `layout-20261221-022706.md`, the server pinned alone on a core): the
cycles a request 0.991, 0.969 and 0.923 of alpha.160's on the HTTP/3 rows at ten and sixty-four streams and
the h2c row, with 0.5 to 1 % fewer instructions and fewer instruction-cache misses (50.0 to 44.3, 25.0 to
19.6, 20.8 to 15.1).

| target | runs | edges | result |
|---|---|---|---|
| fuzz_archive | 14.40 M | 682 | clean |
| fuzz_auth_users | 24.11 M | 497 | clean |
| fuzz_chunked | 117.19 M | 63 | clean |
| fuzz_compressed_body | 0.49 M | 606 | clean |
| fuzz_cron_lines | 10.47 M | 120 | clean |
| fuzz_dotenv | 1.21 M | 2361 | clean |
| fuzz_fcgi | 53.55 M | 96 | clean |
| fuzz_fields | 3.94 M | 588 | clean |
| fuzz_h2_bodies | 0.04 M | 9738 | clean |
| fuzz_h2_conn | 0.67 M | 12512 | clean |
| fuzz_hpack | 2.31 M | 529 | clean |
| fuzz_hpack_roundtrip | 0.36 M | 466 | clean |
| fuzz_http_head | 53.03 M | 152 | clean |
| fuzz_json | 7.16 M | 553 | clean |
| fuzz_linre | 0.04 M | 2606 | clean |
| fuzz_log_line | 5.90 M | 749 | clean |
| fuzz_parser | 38.33 M | 281 | clean |
| fuzz_path | 7.11 M | 236 | clean |
| fuzz_php_constraint | 14.93 M | 755 | clean |
| fuzz_qpack | 7.57 M | 646 | clean |
| fuzz_quic_conn | 0.38 M | 1887 | clean |
| fuzz_quic_packet | 18.98 M | 217 | clean |
| fuzz_redirect | 5.11 M | 1240 | clean |
| fuzz_refuse | 2.86 M | 874 | clean |
| fuzz_response_headers | 0.25 M | 5240 | clean |
| fuzz_rewrite | 0.13 M | 3644 | clean |
| fuzz_sql_scan | 6.57 M | 158 | clean |
| fuzz_transport_params | 269.20 M | 211 | clean |

2026-12-18, the release check of 0.1.0-alpha.159, before the tag, on ebd52ecb and the two commits it led
to (the series since alpha.158: `lib/linre` compiled into the server and `[[site.rewrite]]`, steps 0 to 5 of
`docs/design-rewrite.md`, a managed site's `rewrites` among them; a CGI script's reset after its output taken
as its end). Two findings, both fixed before the tag, neither in the server: the unit test of a Laravel Rust
or Go binary's task had failed four checks in the build without OpenSSL since alpha.153, expecting a TLS
build's answers where that build refuses to run any binary (the test now expects the refusal); and step 5's
documents said a WordPress network made before 3.5 is not served, which an exact location for
`wp-includes/ms-files.php` disproves (the recipe, the design notes and the changelog corrected, a unit test).
The release build: unit, integration (910: the cookbook's 664, the rewrite suite, isolation,
`shared-pool.sh`, `proxy-streaming.sh`, `h3-attacks.py` and the rest inside it), reload (33), pools (29),
control (33), auth (58, in `agensio-devbox:php`) and Pebble (21) pass; the builds without OpenSSL, without
libxcrypt, without libbrotli and without libzstd link and pass their unit tests (the first once the test was
fixed). The sanitizer build (`build-asan`, GCC 14): unit, integration (910), reload (33) and Pebble (21)
clean, with `log_path` set and no report written; `scripts/asan-root-check.sh`, the nine root suites (pools
29, provision 69, tasks 155, control 33, install 31, trash 28, files 29, site-user 30, protection 33), clean;
`scripts/tsan-check.sh` (unit, integration, reload under ThreadSanitizer, the compiled rule lists shared by
the workers and kept across reloads), nothing reported. The release workflow's jobs
(`scripts/release-check.sh -j 8`, 241 s): packages (Ubuntu 22.04, GCC 12, OpenSSL 3.0.2) 8, Debian 13 9,
Fedora 5, Arch (OpenSSL 4.1.1, GCC 16.2.1) 10, all passing, 95 compiler warnings on Arch.
`scripts/fuzz-all.sh -t 300`, every target (twenty-eight, `fuzz_linre` and `fuzz_rewrite` among them,
twenty-four at once, one process each): 0.68 G runs, no finding. The A/B against alpha.158 in the devbox:
`bench/ab.sh v0.1.0-alpha.158 -2 -P -A -C -r 3` (`ab-20261218-104952.md`) 0.953 to 1.041 but `rw-hit`, 1.075,
the rule's own work (a base without rules is asked the image's own address), and the static rows `https /`,
`https /style.css` and `http /style.css` at 1.034 to 1.040, which read 0.997 to 1.008 in the next two runs;
`-3 -r 3` (`ab-20261218-111311.md`) the HTTP/3 rows 1.009, 1.054, 1.085 and 0.986, and with six rounds
(`ab-20261218-111854.md`) 1.005, 1.021, 1.064 and 1.003. Counted (`h3-instructions-20261218-133005.md`):
the same user and kernel instructions a request on both sides, and on the 64-stream row 2.4 times the
instruction-cache misses (24 to 58 a request) and 4 to 6 % more cycles, in `Dispatcher::route` (grown with
the rewrite step), the QPACK decoder and a `shared_ptr` copy: the code's layout, open at the tag.

| target | runs | edges | result |
|---|---|---|---|
| fuzz_archive | 13.91 M | 680 | clean |
| fuzz_auth_users | 18.53 M | 497 | clean |
| fuzz_chunked | 128.44 M | 63 | clean |
| fuzz_compressed_body | 0.62 M | 606 | clean |
| fuzz_cron_lines | 9.29 M | 120 | clean |
| fuzz_dotenv | 1.27 M | 2361 | clean |
| fuzz_fcgi | 61.43 M | 96 | clean |
| fuzz_fields | 4.77 M | 591 | clean |
| fuzz_h2_bodies | 0.04 M | 9818 | clean |
| fuzz_h2_conn | 0.68 M | 12416 | clean |
| fuzz_hpack | 2.48 M | 529 | clean |
| fuzz_hpack_roundtrip | 0.37 M | 466 | clean |
| fuzz_http_head | 61.80 M | 152 | clean |
| fuzz_json | 6.06 M | 556 | clean |
| fuzz_linre | 0.08 M | 2537 | clean |
| fuzz_log_line | 4.74 M | 774 | clean |
| fuzz_parser | 41.24 M | 281 | clean |
| fuzz_path | 8.78 M | 236 | clean |
| fuzz_php_constraint | 11.95 M | 759 | clean |
| fuzz_qpack | 5.59 M | 646 | clean |
| fuzz_quic_conn | 0.40 M | 1872 | clean |
| fuzz_quic_packet | 24.94 M | 217 | clean |
| fuzz_redirect | 4.87 M | 1240 | clean |
| fuzz_refuse | 3.17 M | 874 | clean |
| fuzz_response_headers | 1.01 M | 3380 | clean |
| fuzz_rewrite | 0.16 M | 3614 | clean |
| fuzz_sql_scan | 5.41 M | 159 | clean |
| fuzz_transport_params | 267.42 M | 211 | clean |

2026-12-01, the release check of 0.1.0-alpha.151, before the tag, on 5e6f5d36 and the fix it led to (the
series since alpha.150: the memory-safety review's M1 to M5, M10, M16, M20, M21, N1 and N2, with the three
defects found beside M21 and the TLS step found beside M20; every streamed answer of a connection read,
`docs/design-streamed-reads.md`; the alpha.150 report's corrections). One finding, fixed before the tag:
`fuzz_response_headers`, 388,185 runs into its five minutes, had a rule's `Expires` whose value is not a
date (`no-cache`) go out over an application's `no-cache`, against the property of `docs/headers.md` 2.4
(the rule's value was read as cache directives; an `Expires` decision now restricts nothing, a unit test
and the input as a regression seed; caches take such a value as already expired, so nothing was kept
longer than allowed). On the fixed code: the release build's unit, integration (888, the cookbook,
isolation, `shared-pool.sh`, `proxy-streaming.sh`, `h3-attacks.py`, `h2-streamed-bodies.py`,
`tls-small-records.py` and `pseudo-header-bytes.py` inside it), reload (29), shared-pool (13),
proxy-streaming (20) pass; control (28), pools (26), auth (51, in `agensio-devbox:php`) and Pebble (21),
run on 5e6f5d36, pass; the builds without OpenSSL, without libxcrypt, without libbrotli and without
libzstd link and pass their unit tests; the sanitizer build (`build-asan`, GCC 14): unit, integration
(888), reload, shared-pool, proxy-streaming and Pebble (21, on 5e6f5d36) clean, no sanitizer report in
the 667 files the runs wrote. The ThreadSanitizer build, on ab22066a: unit, integration 879 and one check
failing, the run's single report being the cache copies' race the review lists as M13 (open). The
release workflow's jobs (`scripts/release-check.sh -j 8`, 199 s): packages (Ubuntu 22.04, GCC 12) 8,
Debian 13 9, Fedora 5, Arch (OpenSSL 4.1.0, GCC 16.2.1) 10, all passing, 87 compiler warnings on Arch as
for alpha.147. `scripts/fuzz-all.sh -t 300`, every target (twenty-six, twelve at once, one process
each): 0.99 G runs, the finding above; `fuzz_response_headers` again on the fix, four processes, five
minutes: 6.55 M runs, clean (its row below). The A/B against alpha.150 in the devbox:
`bench/ab.sh v0.1.0-alpha.150 -3 -r 4` (`ab-20261201-003300.md`) 0.959 to 1.021; `-2 -P -C -r 3`
(`ab-20261201-004014.md`) 0.914 to 1.027 but the 20 ms application at 256 connections, 1.067, which with
six rounds and twelve samples a side (`ab-20261201-005414.md`) reads 1.010, the small JSON row 1.006 and
the 100 KB row 0.992. The series' own measurements are in its commits (`quiet-streams-20261201.md` and
the A/Bs of each step).

| target | runs | edges | result |
|---|---|---|---|
| fuzz_archive | 21.30 M | 641 | clean |
| fuzz_auth_users | 42.28 M | 499 | clean |
| fuzz_chunked | 206.53 M | 63 | clean |
| fuzz_compressed_body | 0.89 M | 606 | clean |
| fuzz_cron_lines | 19.25 M | 120 | clean |
| fuzz_dotenv | 1.79 M | 2363 | clean |
| fuzz_fcgi | 103.72 M | 96 | clean |
| fuzz_fields | 6.58 M | 591 | clean |
| fuzz_h2_bodies | 0.05 M | 9722 | clean |
| fuzz_h2_conn | 0.99 M | 12280 | clean |
| fuzz_hpack | 3.50 M | 529 | clean |
| fuzz_hpack_roundtrip | 0.48 M | 466 | clean |
| fuzz_http_head | 106.85 M | 152 | clean |
| fuzz_json | 10.61 M | 557 | clean |
| fuzz_log_line | 6.13 M | 776 | clean |
| fuzz_parser | 75.28 M | 281 | clean |
| fuzz_path | 18.09 M | 236 | clean |
| fuzz_php_constraint | 21.31 M | 767 | clean |
| fuzz_qpack | 12.75 M | 646 | clean |
| fuzz_quic_conn | 0.58 M | 1835 | clean |
| fuzz_quic_packet | 45.87 M | 217 | clean |
| fuzz_redirect | 7.05 M | 1248 | clean |
| fuzz_refuse | 4.73 M | 875 | clean |
| fuzz_response_headers | 6.55 M | 3433 | clean on the fix (0.39 M before it: the finding above) |
| fuzz_sql_scan | 5.24 M | 158 | clean |
| fuzz_transport_params | 270.43 M | 211 | clean |

2026-11-17, the release check of 0.1.0-alpha.147, before the tag, on 0c824ed1 (the series since
alpha.146: an origin's kept connection without its read buffer, an idle TLS connection's buffers given
back, `pool = "shared"`, the proxy's answer path, a busy connection's buffers lent per answer, the proxy
settings of the control plane; and the alpha.146 report's F1, F2, F3 and notes). Nothing found. The release
build: unit, integration (874, isolation, the cookbook, `shared-pool.sh`, `proxy-streaming.sh`,
`h3-attacks.py`, `h2-streamed-bodies.py` and `pseudo-header-bytes.py` inside it), reload (29), control (28),
pools (26), auth (51, in `agensio-devbox:php` with its network) and Pebble (21) pass; the builds without
OpenSSL, without libxcrypt, without libbrotli and without libzstd link and pass their unit tests (TSan's
too, on the field-value change); the sanitizer build (`build-asan`, GCC 14): unit, the integration suite
(874) and Pebble (21) clean, no sanitizer report in the 650 files the runs wrote under `bench/tmp` nor in
their logs. The Arch build (`scripts/arch-check.sh`, OpenSSL 4.1.0, GCC 16.2.1): 10 of 10; 87 compiler
warnings against 86, the one more being `_FORTIFY_SOURCE redefined` for the new translation unit
`upstream/shared_pool.cpp` (makepkg's flags and agensio's hardening both define it, once per file).
`scripts/fuzz-all.sh -t 300`, every target (twenty-six, twenty-four at once, one process each, five
minutes): 622.0 M runs, no finding. The A/B against alpha.146 in the devbox (`--network none`, load average
2.4 to 2.6 at the start): `bench/ab.sh v0.1.0-alpha.146 -3 -r 4` (`ab-20261117-211846.md`) 0.954 to 1.039;
`-2 -P -C -r 3` (`ab-20261117-212559.md`) the proxied 100 KB body 0.755, the same through compression 0.753,
the uncompressed proxied page 0.861, the 512 KB pages 0.938 and 0.963 (the series' work), every other row
0.970 to 1.030. `perf stat` on the rows above 1.03 and on `https /`, the binaries alternated three times
(`perfstat-release-147-20261117.md`): the same instructions a request for `https /style.css`, `comp /` and
h3 at 64 streams (the last two with about 20 % more L1i misses: layout); `https /` 330 to 460 more user
instructions a request (1.2 to 1.6 % of the whole, the kernel's identical, cycles overlapping), bisected to
two steps of about 200: 8b12bf19 (the TLS coalescing buffer lent per answer, the price of 45 KB less a busy
TLS connection) and 800e3356 (F2: HTTP/1.1 over TLS now runs the certificate-name check HTTP/2 and HTTP/3
always ran).

| target | runs | edges | result |
|---|---|---|---|
| fuzz_archive | 18.88 M | 640 | clean |
| fuzz_auth_users | 10.37 M | 499 | clean |
| fuzz_chunked | 72.96 M | 63 | clean |
| fuzz_compressed_body | 0.60 M | 606 | clean |
| fuzz_cron_lines | 10.86 M | 120 | clean |
| fuzz_dotenv | 1.24 M | 2361 | clean |
| fuzz_fcgi | 66.99 M | 96 | clean |
| fuzz_fields | 2.54 M | 591 | clean |
| fuzz_h2_bodies | 0.04 M | 9446 | clean |
| fuzz_h2_conn | 0.74 M | 12081 | clean |
| fuzz_hpack | 2.35 M | 529 | clean |
| fuzz_hpack_roundtrip | 0.38 M | 466 | clean |
| fuzz_http_head | 55.34 M | 152 | clean |
| fuzz_json | 8.73 M | 550 | clean |
| fuzz_log_line | 5.37 M | 773 | clean |
| fuzz_parser | 37.55 M | 240 | clean |
| fuzz_path | 8.83 M | 236 | clean |
| fuzz_php_constraint | 13.56 M | 755 | clean |
| fuzz_qpack | 6.95 M | 646 | clean |
| fuzz_quic_conn | 0.41 M | 1813 | clean |
| fuzz_quic_packet | 22.24 M | 217 | clean |
| fuzz_redirect | 4.86 M | 1238 | clean |
| fuzz_refuse | 3.06 M | 875 | clean |
| fuzz_response_headers | 0.54 M | 3362 | clean |
| fuzz_sql_scan | 9.38 M | 159 | clean |
| fuzz_transport_params | 276.15 M | 211 | clean |

2026-11-13, the release check of 0.1.0-alpha.144, before the tag, on 754d2a5b and the fix it led to (the
alpha.143 report: `Retry-After` on a queue's 503, an oversized head and a lone origin out of passive
health, the info line for an HTTP/3 connection that ends idle with an answer unfinished, four log and
reference texts). The check found one fault, in the last of those commits: the unit tests of the build
without OpenSSL did not link, `quic_buffers_note()` being defined inside the QUIC-only block of
`server.cpp` while the test calls it in every build (the server binaries were not affected); moved out of
the block, nothing else changed. On 754d2a5b, the release build: unit, integration (859, isolation, the
cookbook, `h3-attacks.py` and `h2-streamed-bodies.py` inside it), reload (29), control (28), pools (26),
auth (51, in `agensio-devbox:php` with its network) and Pebble (21) pass; the builds without libxcrypt,
without libbrotli and without libzstd link and pass their unit tests; the sanitizer build (`build-asan`,
GCC 14): unit, the integration suite (859) and Pebble (21) clean, no sanitizer report in the 617 files
the runs wrote under `bench/tmp` nor in their logs. After the fix: the release build and the five others
(without OpenSSL, libxcrypt, libbrotli, libzstd; the sanitizer build) rebuilt, their unit tests pass, the
release build's integration suite again (859), and `h2-streamed-bodies.py` and `h3-attacks.py` under the
sanitizer build, all rows, no report. `scripts/fuzz-all.sh -t 300` on the fixed code, every target
(twenty-six, twenty-three at once, one process each, five minutes): 679.0 M runs, no finding. The A/B
against alpha.143 in the devbox (`--network none`), on a machine that was not quiet (load average 4 to 9
at the start of the runs: the editor's indexer on a full core, a VM, other containers): `bench/ab.sh
v0.1.0-alpha.143 -3 -r 4` (`ab-20261113-031901.md`) 0.938 to 1.065, the h3 rows 0.938 to 1.006, `http
/big.bin` at 1.065 from its first two rounds; `-2 -P -r 3` (`ab-20261113-032613.md`) 0.946 to 1.048, the
h2 rows 0.946 to 1.035, the proxy rows 0.987 to 1.047, `https /`, `https /style.css` and `http /big.bin`
at 1.046 to 1.048 where the first run had the two https rows at 0.973 and 0.977. `perf stat` on the four
rows above 1.03, the two binaries alternated three times each (`perfstat-release-20261113-034000.md`):
the same instructions a request on both sides for `http /big.bin` (3.35 to 3.40 M), `https /` (29.0 to
29.1 k) and `https /style.css` (198.6 to 199.8 k); `proxy /json` 47.1 to 47.3 k against 47.2 to 47.6 k
(0.3 to 1.0 % in each pair, the ranges overlapping) with about 50 more L1i misses, and no code a proxied
request runs changed between the tags (the diff is in `UpstreamRequest::fail()` alone): layout, not work.
Cycles a request were higher on either side by turns on every row.

| target | runs | edges | result |
|---|---|---|---|
| fuzz_archive | 11.07 M | 645 | clean |
| fuzz_auth_users | 21.93 M | 499 | clean |
| fuzz_chunked | 125.10 M | 63 | clean |
| fuzz_compressed_body | 0.78 M | 606 | clean |
| fuzz_cron_lines | 10.95 M | 120 | clean |
| fuzz_dotenv | 1.19 M | 2363 | clean |
| fuzz_fcgi | 58.28 M | 96 | clean |
| fuzz_fields | 4.67 M | 580 | clean |
| fuzz_h2_bodies | 0.03 M | 9335 | clean |
| fuzz_h2_conn | 0.64 M | 12151 | clean |
| fuzz_hpack | 2.31 M | 529 | clean |
| fuzz_hpack_roundtrip | 0.38 M | 466 | clean |
| fuzz_http_head | 53.34 M | 152 | clean |
| fuzz_json | 6.59 M | 554 | clean |
| fuzz_log_line | 4.60 M | 774 | clean |
| fuzz_parser | 41.82 M | 239 | clean |
| fuzz_path | 7.98 M | 236 | clean |
| fuzz_php_constraint | 11.99 M | 728 | clean |
| fuzz_qpack | 7.32 M | 646 | clean |
| fuzz_quic_conn | 0.41 M | 1832 | clean |
| fuzz_quic_packet | 25.51 M | 217 | clean |
| fuzz_redirect | 4.82 M | 1238 | clean |
| fuzz_refuse | 3.10 M | 874 | clean |
| fuzz_response_headers | 0.96 M | 3415 | clean |
| fuzz_sql_scan | 5.61 M | 158 | clean |
| fuzz_transport_params | 267.61 M | 211 | clean |

2026-11-10, the release check of 0.1.0-alpha.143, before the tag, on 6e8bdb54 (HTTP/3's GSO burst limit,
the alpha.142 report's F1 to F4, the dropped-datagram count in status, no resend of what the client has,
a slow client no longer cut as its application's `read_timeout`, the file windows capped per connection).
The release build: unit, integration (856, isolation, the cookbook, `h3-attacks.py` and
`h2-streamed-bodies.py` inside it), reload (29), control (28), pools (26), auth (51, in
`agensio-devbox:php` with its network) and Pebble (21) pass. The builds without OpenSSL, without
libxcrypt, without libbrotli and without libzstd link and pass their unit tests. The sanitizer build
(`build-asan`, GCC 14): unit, the integration suite (856) and Pebble (21) clean, no sanitizer report in
the 23,029 files the runs wrote. `scripts/fuzz-all.sh -t 300`, every target (twenty-six, twenty-four at
once, one process each, five minutes): 634.2 M runs, no finding; `fuzz_quic_conn`, which answers files
through the connection's windows since this release, at 1,832 edges (1,713 at alpha.142). The A/B
against alpha.142 in the devbox (`--network none`): `bench/ab.sh v0.1.0-alpha.142 -3 -r 4`
(`ab-20261109-235913.md`) 0.997 to 1.034, the h3 rows among them; `-2 -P -C -r 3`
(`ab-20261109-234527.md`) 0.936 to 1.058, the four h2 rows at 1.032 to 1.058, though no HTTP/2 code
changed. `-2 -r 4` again (`ab-20261110-000657.md`): the h2 rows 0.925 to 1.021, the static
rows 0.969 to 1.037 but `http / c=64` at 1.117, from one round of four in which the new side's first
four rows were all slow (2.75, 7.28, 3.41 and 22.55 µs; the two runs before had the row at 1.042 and
1.029, each from one high round). `perf
stat` on that row, the two binaries alternated twice (`perfstat-plain-20261110-001900.md`): 18.4 to
18.5 k instructions a request on both, the same or fewer cycles and 261 L1i misses against 273 to 277
on the new side: the same work, noise.

| target | runs | edges | result |
|---|---|---|---|
| fuzz_archive | 16.75 M | 641 | clean |
| fuzz_auth_users | 12.38 M | 497 | clean |
| fuzz_chunked | 92.28 M | 63 | clean |
| fuzz_compressed_body | 0.57 M | 606 | clean |
| fuzz_cron_lines | 10.49 M | 120 | clean |
| fuzz_dotenv | 1.18 M | 2363 | clean |
| fuzz_fcgi | 54.10 M | 96 | clean |
| fuzz_fields | 4.47 M | 588 | clean |
| fuzz_h2_bodies | 0.03 M | 9238 | clean |
| fuzz_h2_conn | 0.67 M | 11985 | clean |
| fuzz_hpack | 2.23 M | 530 | clean |
| fuzz_hpack_roundtrip | 0.35 M | 466 | clean |
| fuzz_http_head | 56.86 M | 152 | clean |
| fuzz_json | 5.60 M | 552 | clean |
| fuzz_log_line | 5.18 M | 772 | clean |
| fuzz_parser | 39.88 M | 240 | clean |
| fuzz_path | 6.49 M | 236 | clean |
| fuzz_php_constraint | 11.32 M | 766 | clean |
| fuzz_qpack | 7.00 M | 646 | clean |
| fuzz_quic_conn | 0.39 M | 1832 | clean |
| fuzz_quic_packet | 21.45 M | 217 | clean |
| fuzz_redirect | 4.58 M | 1232 | clean |
| fuzz_refuse | 3.01 M | 875 | clean |
| fuzz_response_headers | 0.51 M | 3355 | clean |
| fuzz_sql_scan | 7.23 M | 158 | clean |
| fuzz_transport_params | 269.15 M | 211 | clean |

2026-11-09, the release check of 0.1.0-alpha.142, before the tag, on c4574f48 (HTTP/3 carrying streamed
answers through the send blocks with the keep-alive PING, the reset fixes, compression in pieces over
HTTP/3, the weekly CI run's suite fixes). The release build: unit, integration (851, isolation and the
cookbook inside it), reload (29), control (28), pools (26), auth (51, in `agensio-devbox:php`; with
`--network none` the container has loopback alone and the suite skips its plain-HTTP rows, 49) and Pebble
(21) pass. The builds without OpenSSL, without libxcrypt, without libbrotli and without libzstd link and
pass their unit tests. The sanitizer build (`build-asan`, GCC 14): unit, the integration suite (851, the
proxy section with the origin built beside the binary) and Pebble (21) clean, no sanitizer report in the
608 files the runs wrote. `scripts/fuzz-all.sh -t 300`, every target (twenty-six, twenty-two at once as the
free memory held them, one process each, five minutes): 652.9 M runs, no finding; `fuzz_quic_conn`, which
answers through the send blocks since this release, at 1,713 edges (1,555 at alpha.129). The A/B against
alpha.141 in the devbox (`--network none`: a tool on the host holds the upstream's port 9100):
`bench/ab.sh v0.1.0-alpha.141 -3 -r 4` (`ab-20261109-142651.md`) 0.979 to 1.020, the h3 rows 0.985 to
1.016; `-2 -P -C -r 3` (`ab-20261109-143404.md`) 0.939 to 1.035, but for `proxy-comp-plain /page` at 1.074
from one round of three (10.56 µs against 8.8 to 9.0). The first run of each, two rounds and three
(`ab-20261109-141158.md`, `ab-20261109-142109.md`), had rows at 1.05 to 1.20, each from rounds the second
runs did not repeat; what changed on a cached answer's path is flag tests and an empty vector's clear.

| target | runs | edges | result |
|---|---|---|---|
| fuzz_archive | 19.03 M | 642 | clean |
| fuzz_auth_users | 13.56 M | 498 | clean |
| fuzz_chunked | 134.62 M | 63 | clean |
| fuzz_compressed_body | 0.40 M | 606 | clean |
| fuzz_cron_lines | 11.91 M | 120 | clean |
| fuzz_dotenv | 1.29 M | 2362 | clean |
| fuzz_fcgi | 55.50 M | 96 | clean |
| fuzz_fields | 2.60 M | 588 | clean |
| fuzz_h2_bodies | 0.04 M | 9217 | clean |
| fuzz_h2_conn | 0.72 M | 12023 | clean |
| fuzz_hpack | 2.26 M | 528 | clean |
| fuzz_hpack_roundtrip | 0.39 M | 466 | clean |
| fuzz_http_head | 55.74 M | 152 | clean |
| fuzz_json | 6.51 M | 550 | clean |
| fuzz_log_line | 5.24 M | 775 | clean |
| fuzz_parser | 46.08 M | 240 | clean |
| fuzz_path | 9.23 M | 236 | clean |
| fuzz_php_constraint | 14.90 M | 772 | clean |
| fuzz_qpack | 7.69 M | 646 | clean |
| fuzz_quic_conn | 0.44 M | 1713 | clean |
| fuzz_quic_packet | 23.21 M | 217 | clean |
| fuzz_redirect | 5.14 M | 1240 | clean |
| fuzz_refuse | 4.18 M | 875 | clean |
| fuzz_response_headers | 1.02 M | 3389 | clean |
| fuzz_sql_scan | 5.50 M | 159 | clean |
| fuzz_transport_params | 259.11 M | 211 | clean |

2026-11-07, the release check of 0.1.0-alpha.137 (7dee8ae5, response compression's step 6: answers
compressed in pieces, `CompressedBody`, the new `fuzz_compressed_body`), finished after the tag.
`scripts/fuzz-all.sh -t 300`, every target at once (twenty-five, one process each on 24 cores, five
minutes): 664.8 M runs, no finding. Before it, `fuzz_compressed_body` alone on 8 workers: two
ten-minute campaigns (the first found only its harness's empty pieces, which a source reads as its
end) and 2.9 M runs on the final code, clean. The sanitizer build (`build-asan`, GCC 14): unit and the
integration suite (850 checks; no sanitizer report): clean. The release build: unit, integration
(850, isolation 53 inside it), reload (29), pools (26), control (28), auth (51, in
`agensio-devbox:php`, after a root-owned `bench/tmp/authsuite` of a run of 2026-11-05 was removed: its
first attempt failed 48 rows on the leftover, not on the code) and Pebble (21) pass. The builds
without OpenSSL, without libxcrypt, without libbrotli and without libzstd link and pass their unit
tests; the one without libzstd first failed to compile the unit tests (a zstd frame-size check guarded
at run time only), fixed after the tag. The release workflow's `packages` job failed its unit tests on
Ubuntu 22.04: its libzstd 1.4.8 holds more at levels 5 and 6 (4.5 and 5.6 MB) than the per-level table
measured on Debian 13's 1.5.7 (3.9), and a test held the table to that; the budget now counts what the
library reports once it allocated (`StreamEncoder::run`), the table only the admission estimate, so
alpha.137's release carries only the Debian 13 and Arch packages (no Debian 12/Ubuntu .deb, no Fedora
package, no APT update) and the fix goes out as alpha.138. The A/B against alpha.136, `bench/ab.sh v0.1.0-alpha.136 -P
-C` in the devbox (a Dart tool held the upstream's port 9100 on the host): 0.930 to 1.054 on every
existing row (`ab-20261107-000304.md`), the new 512 KB row the cost of compressing it.

2026-11-05, the release check of 0.1.0-alpha.129, before the tag, on the tree with the log placement (row 59)
and the alpha.128 report's three fixes (row 58). The release build: unit, integration (every row; h2spec h2c 145 of
146, the one the suite tolerates), the file tools' (27), tasks (135), reload (29), isolation (48), auth (49,
`--network none`), control (28), pools (26), the provisioning helper's (68), protection (33), trash (27), Pebble
(21), the package (14, with the log directory's new owners) and the cookbook (553) pass; the builds without OpenSSL
and without libxcrypt link and pass their unit tests. The sanitizer build (`build-asan`, GCC 14): unit, the
integration suite and Pebble (21) clean, no sanitizer report in what the runs wrote; its first unit run found a
stack-use-after-scope in the new `log_view_of` (a temporary's `items()` iterated after its death), fixed before
this run. `scripts/fuzz-all.sh -t 300`, every target at once (twenty-four, one process each on 24 cores, five
minutes): 524.2 M runs, no finding, no timeout. The A/B against alpha.128, `bench/ab.sh v0.1.0-alpha.128 -r 3`
in the devbox (`ab-20261105-155529.md`): 0.981 to 1.019, as expected of changes with no request-path code (the plain 10 MB row's 1.019 is one round of three; the other two were level).

| target | runs | edges | result |
|---|---|---|---|
| fuzz_archive | 11.35 M | 641 | clean |
| fuzz_auth_users | 18.45 M | 497 | clean |
| fuzz_chunked | 104.94 M | 63 | clean |
| fuzz_cron_lines | 12.12 M | 120 | clean |
| fuzz_dotenv | 1.25 M | 2359 | clean |
| fuzz_fcgi | 59.29 M | 96 | clean |
| fuzz_fields | 3.85 M | 588 | clean |
| fuzz_h2_conn | 0.72 M | 11979 | clean |
| fuzz_hpack | 2.46 M | 529 | clean |
| fuzz_hpack_roundtrip | 0.36 M | 466 | clean |
| fuzz_http_head | 59.00 M | 152 | clean |
| fuzz_json | 5.83 M | 550 | clean |
| fuzz_log_line | 5.13 M | 768 | clean |
| fuzz_parser | 41.68 M | 240 | clean |
| fuzz_path | 8.21 M | 236 | clean |
| fuzz_php_constraint | 10.68 M | 760 | clean |
| fuzz_qpack | 6.60 M | 646 | clean |
| fuzz_quic_conn | 0.47 M | 1555 | clean |
| fuzz_quic_packet | 24.49 M | 217 | clean |
| fuzz_redirect | 4.54 M | 1216 | clean |
| fuzz_refuse | 3.05 M | 874 | clean |
| fuzz_response_headers | 0.51 M | 3357 | clean |
| fuzz_sql_scan | 2.34 M | 158 | clean |
| fuzz_transport_params | 136.82 M | 211 | clean |

2026-11-04, the release check of 0.1.0-alpha.124, after the tag (cefe191e), on the tag plus the fixes
after it: two fuzz targets for what a site's account writes and the root helper reads (`fuzz_dotenv`, the
`.env` reader with every change read back and the masking of its diff; `fuzz_cron_lines`, the crontab
reader of the scheduler's visibility), and the four bugs reading the code for them found in the tag's
code, each shown failing there by a unit test built on the tag (a rotation removed the name, `export` lost
on a short name, a variable appended inside a quote never closed, a value's line shown as a name in a
masked diff, plain or commented). The release build: unit, integration (830), the file tools' (24),
tasks (122), reload (29), isolation (45), auth (49, `--network none`), control (28), pools (26), the
provisioning helper's (57), protection (33) and Pebble (21) pass; the builds without OpenSSL and without
libxcrypt link and pass their unit tests. The sanitizer build (`build-asan`, GCC 14): unit, the
integration suite (830) and Pebble (21) clean, no sanitizer report in what the runs wrote. The
integration suite first failed one check on both builds, `hsts_ramp` missing: the suite's 30-day
certificates were made again a week before they expired, and from 14 days left (2026-11-03 23:39 UTC)
health calls one `certificate_expiring`, which holds back the findings that need a certificate without
trouble; the suite now makes them again fifteen days before. The two new targets for an hour each, one
process: `fuzz_dotenv` 17.59 M runs, 2413 edges, `fuzz_cron_lines` 271.7 M runs, 120 edges, clean.
`scripts/fuzz-all.sh -t 300`, every target at once (twenty-four, one process each on 24 cores, five
minutes): 524.0 M runs, no finding, no timeout. The A/B against alpha.123, `bench/ab.sh
v0.1.0-alpha.123 -r 3` in the devbox (`ab-20261104-021401.md`): 0.995 to 1.020, as expected of
changes with no request-path code.

| target | runs | edges | result |
|---|---|---|---|
| fuzz_archive | 15.86 M | 642 | clean |
| fuzz_auth_users | 27.87 M | 497 | clean |
| fuzz_chunked | 96.07 M | 63 | clean |
| fuzz_cron_lines | 13.38 M | 120 | clean |
| fuzz_dotenv | 1.32 M | 2339 | clean |
| fuzz_fcgi | 60.87 M | 96 | clean |
| fuzz_fields | 2.91 M | 588 | clean |
| fuzz_h2_conn | 0.77 M | 11919 | clean |
| fuzz_hpack | 2.31 M | 529 | clean |
| fuzz_hpack_roundtrip | 0.34 M | 466 | clean |
| fuzz_http_head | 55.97 M | 152 | clean |
| fuzz_json | 6.28 M | 550 | clean |
| fuzz_log_line | 5.18 M | 775 | clean |
| fuzz_parser | 36.93 M | 240 | clean |
| fuzz_path | 7.85 M | 236 | clean |
| fuzz_php_constraint | 11.05 M | 760 | clean |
| fuzz_qpack | 7.65 M | 646 | clean |
| fuzz_quic_conn | 0.47 M | 1556 | clean |
| fuzz_quic_packet | 21.27 M | 217 | clean |
| fuzz_redirect | 4.93 M | 1231 | clean |
| fuzz_refuse | 3.07 M | 874 | clean |
| fuzz_response_headers | 0.51 M | 3367 | clean |
| fuzz_sql_scan | 2.73 M | 158 | clean |
| fuzz_transport_params | 138.42 M | 211 | clean |

2026-11-03, the release check of 0.1.0-alpha.121 (dce3ad8f, the alpha.120 report's fixes: a flag
per listen key, the listen findings' fix, the file tools' dry run), the suites before the tag and the
sanitizer, fuzz and A/B items after it, so that none shared the cores with the release build. The
release build: unit, integration (828), the file tools' (14, as root), reload (29: one row had to
follow the per-key flag, it expected both keys named on a reload that added `listen_plain`), isolation
(45), auth (49, `--network none`), control (28), pools (26), the provisioning helper's (57) and
Pebble (21) pass; the builds without OpenSSL and without libxcrypt link and pass their unit tests.
The sanitizer build (`build-asan`, GCC 14): unit and the integration suite (828) clean, no sanitizer
report in what the run wrote. `scripts/fuzz-all.sh -t 60`, every target at once (twenty-two, one
minute each): 120.8 M runs, no finding. The A/B against alpha.120, `bench/ab.sh v0.1.0-alpha.120 -r
3` in the devbox (`ab-20261103-141516.md`): 0.950 to 1.018, the static rows within the noise band,
as expected of a change with no request-path code (the 0.950 is the plain 10 MB stream's round-to-
round spread). The first A/B attempt ran on the host, where port 8080 is a production container's,
and stopped before measuring.

2026-11-03, the release check of 0.1.0-alpha.120, before the tag. `scripts/fuzz-all.sh -t 300`,
every target at once (twenty-two, one process each on 24 cores, five minutes): 519.7 M runs, no
finding, no timeout. The fuzz build had stopped compiling with the access log's format step
(2026-11-02: `fuzz_h2_conn` read the `json` field that `vhost_combined` replaced, so the script built
nothing), fixed before this run. The sanitizer build (`build-asan`, GCC 14): unit, the integration
suite (827 checks, the HTTP/3 attack suite with Retry auto and always among them; no sanitizer
report in any of the 17,389 files the run wrote under bench/tmp), the Pebble suite (21): clean. The
release build: unit, integration (827), reload (25), auth (49, `--network none`), pools (26), control
(28), isolation (45), protection (33), the provisioning helper's (57) and Pebble (21) pass; the builds
without OpenSSL and without libxcrypt link and pass their unit tests (the one without OpenSSL first
failed to compile on the branch for the server's own TLS address without a site, which named the
listener's TLS context: guarded before this run). The A/B against alpha.119, `bench/ab.sh
v0.1.0-alpha.119 -P -A -2 -r 3`, ran twice (`ab-20261103-001708.md` beside VS Code's C++ indexer at a
full core, re-indexing the A/B worktree, 0.922 to 1.079; `ab-20261103-004339.md` with the fuzz
processes still winding down at load 12.9, 0.867 to 1.122), each with its first round polluted on a
few rows; the quiet check of the plain 1 KB and the access rows at five rounds
(`ab-20261103-005912.md`) is 0.980 to 1.015, the `baseline` row that both runs had put at 1.03 to
1.06 at 1.008, and nothing of alpha.120 runs on a static request's path. The HTTP/3 rows
(`ab-20261103-002954.md`, `-3 -r 3`): 0.964 to 1.055, the 1.055 the sixty-four-stream row with one
round of three at 0.82 against 0.75 and 0.70.

| target | runs | edges | result |
|---|---|---|---|
| fuzz_archive | 15.98 M | 645 | clean |
| fuzz_auth_users | 17.66 M | 499 | clean |
| fuzz_chunked | 121.34 M | 63 | clean |
| fuzz_fcgi | 59.76 M | 96 | clean |
| fuzz_fields | 4.43 M | 589 | clean |
| fuzz_h2_conn | 0.69 M | 11926 | clean |
| fuzz_hpack | 2.16 M | 529 | clean |
| fuzz_hpack_roundtrip | 0.35 M | 466 | clean |
| fuzz_http_head | 49.12 M | 152 | clean |
| fuzz_json | 7.16 M | 551 | clean |
| fuzz_log_line | 5.92 M | 770 | clean |
| fuzz_parser | 35.81 M | 240 | clean |
| fuzz_path | 7.69 M | 236 | clean |
| fuzz_php_constraint | 12.25 M | 758 | clean |
| fuzz_qpack | 7.14 M | 646 | clean |
| fuzz_quic_conn | 0.45 M | 1556 | clean |
| fuzz_quic_packet | 19.00 M | 217 | clean |
| fuzz_redirect | 4.72 M | 1248 | clean |
| fuzz_refuse | 3.17 M | 874 | clean |
| fuzz_response_headers | 0.52 M | 3359 | clean |
| fuzz_sql_scan | 2.88 M | 159 | clean |
| fuzz_transport_params | 141.48 M | 211 | clean |

2026-11-01, the release check of 0.1.0-alpha.118, before the tag. `scripts/fuzz-all.sh -t 300`,
every target at once (twenty-two, one process each on 24 cores, five minutes): 526.6 M runs, no
finding, no timeout. The fuzz build had stopped linking with response compression's step 2
(2026-10-30: the fuzzing copy of the core took the core's definitions but not libzstd and
libbrotlienc, so `fuzz_h2_conn` and `fuzz_response_headers` failed to link and the script ran
nothing), fixed before this run. The sanitizer build (`build-asan`, GCC 14): unit, the integration
suite (797 checks, the HTTP/3 attack suite with Retry auto and always among them; no sanitizer line in
the 70 logs the run wrote), the Pebble suite (21): clean. The release build: unit, integration (797),
reload (25), auth (50, with a network: `--network none` leaves loopback alone and two plain-HTTP rows
skip), pools (26), control (27) and Pebble (21) pass; the builds without OpenSSL, without libxcrypt,
without libbrotli and libzstd, and without zlib link and pass their unit tests, and the one without
brotli and zstd refuses a `codings` list naming brotli with the package and offers gzip alone by
default. The A/B against alpha.117: `bench/ab.sh v0.1.0-alpha.117 -P -A -2 -r 3` (`ab-20261031-221151.md`)
ran beside KDE's file indexer and VS Code's C++ indexer, both kept busy by the A/B worktrees under
bench/tmp, and put three rows at 1.07 to 1.12; on a quiet machine, by hand (`release-118-rows-20261101.md`),
they are 1.005 to 1.013, and plain HTTP 1 KB read 1.022 with every new round above every base round. That
new side was `build/agensio`, configured with the HttpArena handler, which `bench/ab.sh` takes as its new
side whatever the base's options: built alike (`release-118-clean-20261101.md`), alpha.118 against
alpha.117 is 1.004 to 1.016 on four rows with the same instructions and instruction-cache misses per
request (the arena handler's code had moved the layout: one source, 279 to 292 misses built one way, 309
to 316 the other). The HTTP/3 rows (`ab-20261031-225221.md`, `-3 -r 3`): 1.001 to 1.021; that run's
plain 100 KB row at 1.066 is 1.010 by hand.

| target | runs | edges | result |
|---|---|---|---|
| fuzz_archive | 16.46 M | 646 | clean |
| fuzz_auth_users | 25.18 M | 498 | clean |
| fuzz_chunked | 97.24 M | 63 | clean |
| fuzz_fcgi | 63.85 M | 96 | clean |
| fuzz_fields | 3.83 M | 591 | clean |
| fuzz_h2_conn | 0.71 M | 11760 | clean |
| fuzz_hpack | 2.21 M | 528 | clean |
| fuzz_hpack_roundtrip | 0.34 M | 466 | clean |
| fuzz_http_head | 53.29 M | 152 | clean |
| fuzz_json | 6.62 M | 550 | clean |
| fuzz_log_line | 5.39 M | 725 | clean |
| fuzz_parser | 44.13 M | 240 | clean |
| fuzz_path | 7.64 M | 236 | clean |
| fuzz_php_constraint | 12.96 M | 760 | clean |
| fuzz_qpack | 7.52 M | 646 | clean |
| fuzz_quic_conn | 0.48 M | 1551 | clean |
| fuzz_quic_packet | 21.39 M | 217 | clean |
| fuzz_redirect | 4.99 M | 1252 | clean |
| fuzz_refuse | 3.27 M | 874 | clean |
| fuzz_response_headers | 0.53 M | 3352 | clean |
| fuzz_sql_scan | 2.95 M | 158 | clean |
| fuzz_transport_params | 145.60 M | 211 | clean |

2026-10-25, the release check of 0.1.0-alpha.116, before the tag. `scripts/fuzz-all.sh -t 300`,
every target at once (twenty-two, one process each on 24 cores, five minutes): 553 M runs, no
finding, no timeout. Before it, on their own: `fuzz_h2_conn` ten minutes on eight processes (26.7 M
runs) after the stalled-writer fix, `fuzz_qpack` ten minutes on six (269.3 M) after the static-table
fix, both clean. The sanitizer build (`build-asan`, GCC 14): unit, the integration suite (777 checks,
no sanitizer line), the HTTP/3 attack suite with Retry auto and always, the Pebble suite (21): clean.
The release build: unit, integration (777), reload (25), auth (50), pools (26), control (27; its MCP
counts had stayed at sixteen read tools since `php_versions` was added in alpha.107, fixed) and Pebble
(21) pass; the builds without OpenSSL and without libxcrypt link and pass their unit tests.
The A/B against alpha.115 (`bench/ab.sh v0.1.0-alpha.115 -2 -3 -r 3`, `ab-20261025-210334.md`): flat
but the ten-stream HTTP/2 row over TLS at 1.070, which five rounds of the HTTP/2 rows put at 0.993
(`ab-20261025-211135.md`, every row 0.964 to 1.007).

| target | runs | edges | result |
|---|---|---|---|
| fuzz_archive | 12.89 M | 640 | clean |
| fuzz_auth_users | 20.87 M | 497 | clean |
| fuzz_chunked | 100.69 M | 63 | clean |
| fuzz_fcgi | 55.18 M | 96 | clean |
| fuzz_fields | 6.67 M | 571 | clean |
| fuzz_h2_conn | 0.78 M | 11,826 | clean |
| fuzz_hpack | 2.60 M | 529 | clean |
| fuzz_hpack_roundtrip | 0.37 M | 466 | clean |
| fuzz_http_head | 64.89 M | 152 | clean |
| fuzz_json | 7.53 M | 554 | clean |
| fuzz_log_line | 5.58 M | 746 | clean |
| fuzz_parser | 48.14 M | 240 | clean |
| fuzz_path | 11.07 M | 235 | clean |
| fuzz_php_constraint | 16.34 M | 771 | clean |
| fuzz_qpack | 6.10 M | 646 | clean |
| fuzz_quic_conn | 0.54 M | 1,551 | clean |
| fuzz_quic_packet | 22.88 M | 217 | clean |
| fuzz_redirect | 4.88 M | 1,232 | clean |
| fuzz_refuse | 3.50 M | 875 | clean |
| fuzz_response_headers | 0.59 M | 3,356 | clean |
| fuzz_sql_scan | 3.10 M | 158 | clean |
| fuzz_transport_params | 158.25 M | 211 | clean |

2026-10-21, a new target before its commit: `fuzz_php_constraint` (the Composer constraints and the
`composer.json` and `version.php` readers of row 46), twenty minutes alone on 24 processes
(`scripts/fuzz-all.sh -t 1200 php_constraint`, ASan and UBSan, clang 19): 1,187.50 M runs, 767 edges,
a corpus of 1,471 inputs, no finding, no timeout. The next release check runs it with the other
twenty-one.

2026-10-17, the release check of 0.1.0-alpha.97 (97cef77), run after the tag. Two hours of fuzzing
with `scripts/fuzz-all.sh -t 600`, twelve rounds of ten minutes on one corpus that grew from round to
round, every target at once (twenty-one, one process each on 24 cores), the container capped at 13 GB
(8.2 GB used): 15.1 G runs, no finding, no timeout, no sanitizer line in any log, the coverage still
growing in the second hour (`fuzz_response_headers` 2,955 to 3,049 edges, `fuzz_archive` 642 to 660,
`fuzz_h2_conn` 11,293 to 11,341). The unit tests, the integration suite (737 checks) and the Pebble
suite on the sanitizer build (`build-asan`, GCC 14): clean, no report in the suite's output or any
server's own. The release build: unit, reload (24), auth (48), pools (26), control (27) and Pebble
(21) pass; the builds without OpenSSL and without libxcrypt link and pass their unit tests. The A/B
against alpha.96 (`ab-20261017-002309.md`, `ab-20261017-003454.md` for HTTP/3): flat.

| target | runs | edges | result |
|---|---|---|---|
| fuzz_archive | 477.93 M | 660 | clean |
| fuzz_auth_users | 635.06 M | 499 | clean |
| fuzz_chunked | 1,936.66 M | 63 | clean |
| fuzz_fcgi | 1,686.63 M | 96 | clean |
| fuzz_fields | 356.23 M | 579 | clean |
| fuzz_h2_conn | 13.20 M | 11,341 | clean |
| fuzz_hpack | 60.12 M | 530 | clean |
| fuzz_hpack_roundtrip | 9.13 M | 466 | clean |
| fuzz_http_head | 1,664.31 M | 152 | clean |
| fuzz_json | 357.94 M | 557 | clean |
| fuzz_log_line | 184.28 M | 753 | clean |
| fuzz_parser | 1,487.91 M | 240 | clean |
| fuzz_path | 559.68 M | 236 | clean |
| fuzz_qpack | 189.00 M | 647 | clean |
| fuzz_quic_conn | 12.24 M | 1,581 | clean |
| fuzz_quic_packet | 969.92 M | 217 | clean |
| fuzz_redirect | 166.23 M | 1,230 | clean |
| fuzz_refuse | 97.48 M | 875 | clean |
| fuzz_response_headers | 7.92 M | 3,049 | clean |
| fuzz_sql_scan | 209.78 M | 129 | clean |
| fuzz_transport_params | 4,024.47 M | 211 | clean |

2026-10-16, the release check of 0.1.0-alpha.96 (4819aab), which also covers alpha.94 and alpha.95:
both were tagged with no run recorded here. Every target five minutes on its corpus
(`scripts/fuzz-all.sh -t 300`, ASan and UBSan, clang), twenty targets: no finding, no timeout, no
sanitizer line in any log. The unit tests, the integration suite (735 checks) and the Pebble suite
on the sanitizer build (`build-asan`, GCC 14): clean, no report in the suite's output or in any
server's own output file. The release build: unit, reload (24), auth (48), pools (26), control (27)
and Pebble (21) suites pass; the reload suite first failed on a `bench/tmp/reload` left by a run as
root, which the account the suite runs as could not write (removed, then 24 of 24). The builds
without OpenSSL and without libxcrypt link and pass their unit tests. The A/B against alpha.95
(`ab-20261016-022440.md` with every row set but HTTP/3, `ab-20261016-025547.md` for HTTP/3): flat.

| target | runs | edges | result |
|---|---|---|---|
| fuzz_archive | 21.62 M | 641 | clean |
| fuzz_auth_users | 28.10 M | 498 | clean |
| fuzz_chunked | 206.05 M | 63 | clean |
| fuzz_fcgi | 102.48 M | 96 | clean |
| fuzz_fields | 15.14 M | 571 | clean |
| fuzz_h2_conn | 1.13 M | 11,277 | clean |
| fuzz_hpack | 3.92 M | 529 | clean |
| fuzz_hpack_roundtrip | 0.45 M | 466 | clean |
| fuzz_http_head | 109.91 M | 152 | clean |
| fuzz_json | 8.64 M | 554 | clean |
| fuzz_log_line | 8.84 M | 725 | clean |
| fuzz_parser | 75.74 M | 240 | clean |
| fuzz_path | 19.74 M | 236 | clean |
| fuzz_qpack | 11.68 M | 647 | clean |
| fuzz_quic_conn | 0.86 M | 1,545 | clean |
| fuzz_quic_packet | 46.10 M | 217 | clean |
| fuzz_redirect | 9.68 M | 1,230 | clean |
| fuzz_refuse | 5.03 M | 875 | clean |
| fuzz_response_headers | 1.50 M | 2,964 | clean |
| fuzz_transport_params | 284.96 M | 211 | clean |

2026-10-14, the security pass over the response headers (`[[site.response_headers]]`, alpha.89 to
alpha.92): every target twenty minutes on its corpus, twelve at once (`scripts/fuzz-all.sh -t 1200`),
ASan and UBSan, clang; the new `fuzz_response_headers` among them. No finding, no timeout, no
sanitizer line in any log. Then `fuzz_h2_conn` with the response header rules in its site and a
head over one frame on `b.test`'s `/dir` (fifteen minutes on ten processes, `-fork=10`): 2.34 M runs,
11,449 edges, clean, after the CONTINUATION fix of alpha.93; a head over one frame was a
`FRAME_SIZE_ERROR` before it (found by the integration check, not the fuzzer, whose site had no head
that large). The unit tests under ASan and UBSan (`build-asan`, GCC 14) found a use after free in
three of the tests themselves (a pointer into the vector `health_findings` returns, kept past the
temporary), fixed. The integration suite on that build found one in the server: a heap use after
free in `~Server` at every stop of a server with TLS (the certificate watch's timer, declared before
`workers_`, destroyed after worker 0's context; the HTTP/3 attack suite had counted the same report
as a failed row), fixed in alpha.93 with a check that the main server stops with exit 0 and no
report; and two checks that failed on the timing of a pipe (`-t | grep -q` under `pipefail`), not on
the server, rewritten with two more of the same form. Rerun after the fixes: the unit tests and the
integration suite (716 checks, the HTTP/3 attack suite with both Retry modes among them) pass on
that build with no report in any server's stderr. The builds without OpenSSL and without libxcrypt
link and pass their unit tests, the first after a test fix: since alpha.84 one check there expected
a TLS site among the canonical probes, which that build leaves out on purpose.

| target | runs | edges | result |
|---|---|---|---|
| fuzz_parser | 368.92 M | 240 | clean |
| fuzz_chunked | 870.98 M | 63 | clean |
| fuzz_fcgi | 492.30 M | 96 | clean |
| fuzz_http_head | 456.89 M | 152 | clean |
| fuzz_path | 96.18 M | 236 | clean |
| fuzz_json | 51.20 M | 557 | clean |
| fuzz_archive | 90.83 M | 646 | clean |
| fuzz_hpack | 12.35 M | 530 | clean |
| fuzz_hpack_roundtrip | 1.05 M | 466 | clean |
| fuzz_qpack | 41.18 M | 647 | clean |
| fuzz_quic_packet | 221.94 M | 217 | clean |
| fuzz_transport_params | 1,137.38 M | 211 | clean |
| fuzz_quic_conn | 3.36 M | 1,560 | clean |
| fuzz_refuse | 10.08 M | 875 | clean |
| fuzz_redirect | 20.52 M | 1,230 | clean |
| fuzz_fields | 51.07 M | 610 | clean |
| fuzz_auth_users | 95.56 M | 498 | clean |
| fuzz_log_line | 21.63 M | 753 | clean |
| fuzz_response_headers (new) | 5.00 M | 2,905 | clean |
| fuzz_h2_conn | 3.35 M, then 2.34 M in 15 min on 10 with the rules | 10,519, 11,449 | clean |

2026-10-12, the campaign after the UBSan correction and the five HTTP/2 fixes (d85b590), with
undefined behaviour fatal for the first time: every target thirty minutes on its corpus, one
process each and eighteen at once (`scripts/fuzz-all.sh -t 1800 -j 18`), ASan and UBSan, clang
19; then the two connection fuzzers an hour each on ten processes (libFuzzer's `-fork=10`) from
those corpora. No finding, no timeout, no UBSan line in any log. The machine was not idle (other
work held about four of its 24 threads). Coverage counts are not comparable with the rows before
this date: the instrumentation changed with `-fno-sanitize-recover`.

| target | runs | edges | result |
|---|---|---|---|
| fuzz_parser | 323.40 M | 240 | clean |
| fuzz_chunked | 766.40 M | 63 | clean |
| fuzz_fcgi | 402.64 M | 96 | clean |
| fuzz_http_head | 462.93 M | 152 | clean |
| fuzz_path | 96.17 M | 236 | clean |
| fuzz_json | 57.34 M | 557 | clean |
| fuzz_archive | 119.12 M | 646 | clean |
| fuzz_hpack | 16.46 M | 529 | clean |
| fuzz_hpack_roundtrip | 1.00 M | 464 | clean |
| fuzz_qpack | 40.14 M | 645 | clean |
| fuzz_quic_packet | 201.92 M | 217 | clean |
| fuzz_transport_params | 1,096.14 M | 211 | clean |
| fuzz_quic_conn | 3.18 M, then 33.99 M in 1 h on 10 | 1,559, 1,579 | clean |
| fuzz_refuse | 10.37 M | 875 | clean |
| fuzz_fields | 67.61 M | 574 | clean |
| fuzz_auth_users | 195.05 M | 498 | clean |
| fuzz_log_line | 21.39 M | 750 | clean |
| fuzz_h2_conn | 3.74 M, then 18.26 M in 1 h on 10 | 10,382, 10,566 | clean |

2026-10-12, `fuzz_h2_conn`: the HTTP/2 connection as an h2c listener runs it, over a socket
pair, in front of the server's own dispatcher, static handler, cache and logs, a proxy and a
FastCGI location whose origins are not there, and time moved by the fuzz-build hook
`Http2Connection::fuzz_age` (the release code section byte-identical with and without it).
Beyond ASan and UBSan it checks what the server sends against RFC 9113 and 7541 and that the
connection ends with its client (`docs/design-http2.md` 8.2). The first run, five minutes on
twenty processes, made 8.0 M runs to 15,319 edges and stopped 1,676 times in five classes;
two of them were the target's own checks being wrong (a HEAD answer carries content-length
and no body, read now from the request block the client really sent; an RST_STREAM answering
a PRIORITY that makes an idle stream depend on itself is what h2spec 5.3.1 expects), the other
three came from two server bugs, and the log held a third, UBSan's `memcpy` report (1,675
times; not yet fatal in that build). With those fixed in the working tree every one of the
1,676 inputs replayed clean but eleven, a fourth bug, and the twenty-minute run after it
(41.3 M runs, 15,376 edges) found a fifth in its last seconds. The five, each fixed in its own change of alpha.72 and kept
as an input under `tests/fuzz/regressions/h2_conn/`: a closed stream queued again by a
WINDOW_UPDATE, a SETTINGS window change or a pull completion, then pooled while the writer's
list still held it (a blank 200 head on the stream just reset, the queue behind it cut off, a
freed stream in the list when the pool was full or shed); a second GOAWAY naming a higher last
stream id than the first (RFC 9113 6.8); a HEADERS served on a stream the server had reset
while idle (RFC 9113 5.1); `memcpy` from a null pointer in the constructor for an empty
hand-over (UBSan); and a WINDOW_UPDATE of zero for an empty DATA frame while a window was low,
a connection error for the client on stream 0 (RFC 9113 6.9).

2026-10-12, a correction: until today UBSan in the fuzz builds printed its report and let the
target go on, so libFuzzer exited 0, left no input, and `scripts/fuzz-all.sh` called the run
clean. The log of the 2026-10-11 campaign holds four reports from `fuzz_log_line`, all signed
overflow in `parse_since` (`control/loglines.cpp` lines 141 and 155: a relative time with too
many digits, or too large for its unit); the first five-minute run of the new targets that day
also had a JSON log line's `status` of 1e30 converted to `int` (line 107). Its row below said
clean. The logs kept since 2026-10-07 hold no other report but the JSON finding of that day,
which its assertion caught and the record names. Every fuzz
target is now built with `-fno-sanitize-recover=undefined`: undefined behaviour stops the run and
leaves its input, as a memory error does (three inputs that reach those lines exit 1 now, 0
before). The parser was fixed the same day (a relative time further back than a century is the
beginning, a status outside 0 to 999 is 0); the three inputs are its regression files, and
`fuzz_log_line` then ran 2.75 M inputs in 120 s from the campaign's corpus with no report.

2026-10-11, four new targets for the parsers the audit's list did not reach (alpha.72):
`fuzz_refuse` (patterns compiled, capped and indexed as the loader does, then paths through the
normaliser: the indexed set's answer is the answer of every pattern alone, and the hit it names
matches), `fuzz_fields` (`Range` against four body sizes, `If-Range`, `Accept-Encoding` and its
q values, `X-Forwarded-For` and `-Proto` behind three trusted ranges, CIDRs: a satisfiable range
lies inside the body, an encoding is never one the entry lacks, the client address parses back to
the one recorded, a parsed CIDR contains its own address), `fuzz_auth_users` (the htpasswd lines
with `expires=` and `note=`, the dates, the Basic field: names without `:` or a newline) and
`fuzz_log_line` (the three log formats `logs` reads, moved for it from `control/commands.cpp`
to `control/loglines.*`; the escaped text is valid UTF-8, unchanged when the line was, and
escaping it again changes nothing; `since`). `fuzz_auth_users` is built only with libxcrypt.
Every target five minutes on its corpus, twelve at once, ASan and UBSan, clang 19:

| target | runs | edges | result |
|---|---|---|---|
| fuzz_parser | 72.48 M | 286 | clean |
| fuzz_chunked | 193.80 M | 72 | clean |
| fuzz_fcgi | 79.82 M | 133 | clean |
| fuzz_http_head | 97.85 M | 195 | clean |
| fuzz_path | 13.53 M | 305 | clean |
| fuzz_json | 7.46 M | 646 | clean |
| fuzz_archive | 23.38 M | 808 | clean |
| fuzz_hpack | 3.09 M | 708 | clean |
| fuzz_hpack_roundtrip | 0.48 M | 601 | clean |
| fuzz_qpack | 14.07 M | 859 | clean |
| fuzz_quic_packet | 38.13 M | 192 | clean |
| fuzz_transport_params | 259.78 M | 185 | clean |
| fuzz_quic_conn | 0.75 M | 2,350 | clean |
| fuzz_refuse | 4.25 M | 1,135 | clean |
| fuzz_fields | 13.35 M | 710 | clean |
| fuzz_auth_users | 32.93 M | 609 | clean |
| fuzz_log_line | 4.52 M | 901 | four UBSan reports, missed (2026-10-12 above) |

2026-10-13, `fuzz_redirect` (alpha.82, `[[site.redirect]]`, `core/redirect.hpp`): rules compiled as
the loader does, request targets normalised and looked up as the dispatcher does. The index must
agree with a scan of every rule for the most specific one, and every Location written holds no
control character, space or backslash; a relative one never starts with `//` or `/\` (another host
to a browser), an absolute one starts with exactly the target's origin and then `/`, so no path or
query moves it to another host. 120 s beside `fuzz_refuse` and `fuzz_path`, three at once, ASan and
UBSan (`scripts/fuzz-all.sh -t 120 -j 3 redirect refuse path`): `fuzz_redirect` 3.46 M runs and
1,212 edges, `fuzz_refuse` 2.11 M, `fuzz_path` 4.08 M, all clean.

2026-10-09, the password users (step 4b of design section 25): the unit tests, `tests/auth.sh`
(27 checks) and `tests/provision.sh` with the sanitizer build, its reports kept with
`ASAN_OPTIONS=log_path=` since the helper suite's own directory is removed at its end. One
finding, older than the step: `Server::restart_timer_` and `trash_timer_` were declared before
`workers_`, so at every exit with the helper running (which arms the trash timer) the timer was
destroyed after its worker's `io_context` had freed the timer service, a heap use-after-free in
`~basic_waitable_timer`. Moved after `workers_`; `tests/provision.sh` now stops the server
with SIGTERM, waits for it and fails on any sanitizer report in its stderr (it failed before
the move, passes after). `AcmeManager` holds a timer the same way but resets it in `stop()`,
which `Server::stop()` calls first.

2026-10-07, the security audit's campaign (`docs/security-audit-2026-10-07.md`), the first
with the targets' assertions compiled in (every fuzz build before defined `NDEBUG`, so the
recorded runs above checked memory safety only): every target five minutes on its corpus
through `scripts/fuzz-all.sh`, ASan and UBSan, clang 19.

| target | runs | edges | result |
|---|---|---|---|
| fuzz_parser | 7.95 M | 286 | clean |
| fuzz_chunked | 35.56 M | 72 | clean |
| fuzz_fcgi | 9.43 M | 133 | clean |
| fuzz_http_head | 121.13 M | 195 | clean |
| fuzz_path | 16.51 M | 297 | clean |
| fuzz_json | 16.61 M | 646 | one finding before the fix, clean after (below) |
| fuzz_archive | 20.56 M | 808 | clean |
| fuzz_hpack | 0.60 M | 709 | clean |
| fuzz_hpack_roundtrip | 0.48 M | 601 | clean |
| fuzz_qpack | 11.93 M | 859 | clean |
| fuzz_quic_packet | 5.50 M | 192 | clean |
| fuzz_transport_params | 276.69 M | 185 | clean |
| fuzz_quic_conn | 0.84 M | 2,346 | clean |

The finding: a number literal whose exponent overflows a double parsed to infinity and was
written back as `inf`, and a whole number above 2^63 was converted to `long long` (UBSan,
undefined behaviour); fixed in `services/json.hpp`, the input kept as
`tests/fuzz/regressions/json/overflow-exponent`. The first pass ran all thirteen targets at
once next to an eight-job sanitizer build, and seven reported timeouts after 11 to 22
seconds on inputs that replay in under 5 ms; rerun alone they were clean (the counts above).
Rule: the campaign runs on an otherwise idle machine. The sanitizer build passed the unit
tests, the integration suite (588 checks, the server's stderr empty) and the reload suite
(20); the ACME suite was not run (it needs Pebble through `docker compose`). Two suite
defects were found on the way, both hidden by the Release build: two sites the SNI and
authority checks need were defined only when the binary had the HttpArena handler, and four
checks piped `agensio ctl protection` into `grep -q`, which fails under pipefail when the
writer is slower than grep (the sanitizer build's `ctl` lost to SIGPIPE every time).

2026-09-25, the QPACK encoder, `alt-svc`, reload and connection-fuzzer step:
`fuzz_quic_conn` (design 9.2: a connection established by a fuzz-build hook, the
fuzzer's frames sealed with its keys, the timers stepped) 431 k runs in 120 s on its
first day, which found an ACK delay field that overflowed the clock's arithmetic on its
way to a duration (bounded now), then 213 k runs in 61 s on the tree with the
`alt-svc` fast paths with no finding (corpus 861 inputs, 2,321 edges); `fuzz_hpack` 1.13 M runs in 61 s (473 inputs,
708 edges) after the encoder's `alt-svc` memo; `fuzz_qpack` 5.44 M runs in 91 s feeding
the encoder's decoder-stream parser too. The release and sanitizer builds ran the
integration suite (534 checks) and the twenty-one-row attack suite (the reload row
included) with no report, the reload suite 18 checks, and the sanitizer build served
h2load over QUIC (one and sixty-four streams, 2.5 M requests) clean.

2026-09-25, the HTTP/3 stability step: `fuzz_quic_packet` 20.58 M runs in 121 s
(`-max_len=2048`, corpus 378 inputs, 195 edges), `fuzz_transport_params` 121.37 M runs
(corpus 119, 185 edges), `fuzz_qpack` 11.72 M runs (corpus 333, 386 edges), all under
ASan and UBSan with no findings; the corpora are checked in under
`tests/fuzz/regressions/`. The same day the release and sanitizer builds ran the
integration suite (530 checks, the lossy relay's two included) and the twenty-row attack
suite with no report, and the sanitizer build served h2load over QUIC (one and sixty-four
streams per connection, 64 connections, 3.3 M requests) clean.


2026-09-20, F9 (site-install): `fuzz_archive` 14.73 M runs in 121 s (`-max_len=65536`,
seeded with a tar and a zip), no finding. Unit tests, `tests/install.sh` and
`tests/provision.sh` under `-fsanitize=address,undefined`: clean.

2026-09-19, the run that closed F7: `fuzz_json` 5.83 M runs in 121 s (`-max_len=4096`),
no finding. Unit, integration, root-role, reload and Pebble suites under
`-fsanitize=address,undefined`: one finding, a use-after-free at shutdown in the ACME
manager's second `stop()` (timer cancelled after its io_context was destroyed), fixed;
all suites clean afterwards. Repeat both before every tag, every fuzzer since 2026-10-07
(the security audit found tags alpha.45 to alpha.50 shipped with no recorded run, and the
list named two of the thirteen targets):

```
cmake -B build-san -DAGENSIO_SANITIZE=address,undefined -DAGENSIO_TESTS=ON && cmake --build build-san
build-san/agensio_tests && tests/integration.sh build-san/agensio && tests/acme.sh build-san/agensio
scripts/fuzz-all.sh -t 300      # every target, five minutes each on its corpus; the table goes below
```

`scripts/fuzz-all.sh` configures `build-fuzz-all` with clang++ and TLS on, so `fuzz_quic_conn`
is built where OpenSSL has the QUIC API (3.5, the devbox); new inputs go to a scratch
corpus under `bench/tmp/`, and an input worth keeping is copied into
`tests/fuzz/regressions/<target>/` by hand. It sizes the run to the machine (2026-10-17): as many
processes as the cores, or as the free memory holds at 600 MB each, every target at once when they
fit, so the campaign takes one `-t`, and the processes left over shared among the targets through
libFuzzer's `-jobs` on one corpus each: a single target after a parser change gets them all
(`scripts/fuzz-all.sh -t 30 sql_scan` ran 24 processes at 1.2 M runs a second, against 47 k on one
core). `-j` and `-w` set the targets at once and the processes per target by hand. The weekly CI job
(`.github/workflows/fuzz.yml`) runs the same script and the sanitizer build on Ubuntu 24.04, without
`fuzz_quic_conn`.


## HTTP/2 (phase G)

The request-path threats of HTTP/2 (Rapid Reset, MadeYouReset, CONTINUATION floods, HPACK
bombs and the 2026 HTTP/2 Bomb, slow reads and window dribbles, PING, SETTINGS and empty
frame floods, priority trees, request smuggling over the HTTP/1.1 downgrade) and the
bound each one meets are the table of `docs/design-http2.md` section 8; the limits are
constants at the top of `src/http2/connection.hpp` and derive from `max_header_size`,
`max_requests_per_connection`, `idle_timeout`, `body_timeout` and the body limits. Fuzz
record: `fuzz_hpack` (decoder, persistent decoder, encoder round trip, Huffman round trip) and
`fuzz_h2_conn` (the connection itself, 2026-10-12, recorded below).
The attack suite (`tests/h2-attacks.py`) and the differential fuzz against nghttp2 are
step G3 of the roadmap.

## HTTP/3 (phase I)

The QUIC transport and the HTTP/3 layer (`src/quic/`, `src/http3/`) follow the threat table
of `docs/design-http3.md` section 9: the anti-amplification limit before the address is
validated, Initial packets under 1,200 bytes dropped, the packet number spaces' frame
rules, flow-control and stream limits enforced as FLOW_CONTROL_ERROR and STREAM_LIMIT_ERROR,
CRYPTO data bounded per level, an acknowledgement of a packet never sent closing the
connection, the QPACK dynamic table bounded at 4 KB with at most 16 sections waiting for it
(a section beyond the table is refused, an insert larger than it or a reference to an
evicted entry closes the connection), control-stream rules of RFC 9114 (SETTINGS first, one of each critical stream,
request frames refused on control streams), unread bodies drained up to 64 KB then
STOP_SENDING. Since the transport step of 2026-09-24 (design 6.3, 6.4, 6.9): address
validation with Retry (`http3.retry`: tokens sealed under a per-hour key from the
process secret, bound to the address, the original id and the time, valid ten seconds;
an Initial with a token that does not open is answered with INVALID_TOKEN and forgotten;
"auto" sends Retry once a worker has 512 handshakes in progress and drops Initials at
1,024), stateless resets for ids nobody knows (tokens computed from the process secret,
a reset always smaller than the packet, at most 1,000 per second per worker), at most
four connection ids each way with replacements after RETIRE_CONNECTION_ID (a retirement
of an id never issued or of the id the packet came to is PROTOCOL_VIOLATION, a fifth
active id of the peer's is CONNECTION_ID_LIMIT_ERROR, at most 64 issued per connection),
key update with the previous keys kept three PTOs and a second update before the first
is acknowledged refused with KEY_UPDATE_ERROR, path validation when a client's address
changes (three times the bytes received on the new path until PATH_RESPONSE, one
validation at a time, the previous address restored when it fails), the reset budget
(RESET_STREAM and STOP_SENDING past `http2.max_concurrent_streams` in one second close
with H3_EXCESSIVE_LOAD) and the glitch budget (100 credit updates that raise nothing).
`tests/h3-attacks.py` (aioquic, in the devbox image; the integration suite runs it where
aioquic is installed) asserts twenty-four rows of the design's table against the release and
sanitizer builds (and a twenty-fifth on request, `handshake-budget`: 1,024 half-open clients
held to the deadline): the handshake deadline (a half-open connection silent or fed
undecryptable packets, and one fed Initial packets that open, closed at `idle_timeout` of its
creation), new connections over `server.max_connections` refused with CONNECTION_REFUSED
while TCP holds the slots, the handshake, Retry in both modes, a garbage token, a key update and a
second one before the first is acknowledged, a client that changes its port, retired ids,
a stateless reset, 3,000 forged packets on a live id, 200 stream resets in a second, 300
streams beyond the limit, a second SETTINGS, 1,500 Initials in a second, and, as raw
frames written into aioquic's packets, 101 credit updates that raise nothing, an
acknowledgement of a packet never sent, a fifth connection id, retiring an unissued and
the in-use id, data beyond a stream's window; a reload row rewrites the configuration
without h3 and sends SIGHUP, expecting GOAWAY and a close with H3_NO_ERROR on its open
connection and no QUIC server on the port after, then brings h3 back with another reload;
the last row opens a connection and sends the server SIGINT, expecting GOAWAY and a close
with H3_NO_ERROR at once. The loss proxy
`tests/quic-lossy.py` sits between curl and the server in the integration suite (3 % of
the datagrams dropped, 5 % delayed up to 3 ms, both ways; the 10 MB file must arrive).
The transport's parsers are fuzzed: `fuzz_quic_packet` (headers, coalescing, the frames
of every space), `fuzz_transport_params` (decode and the round trip through the encoder),
`fuzz_qpack` (the encoder stream, a section against the table, the decoder stream's
answers); runs recorded below.

The QUIC interop runner (`bench/quic-interop/run.sh`, design 9.2), agensio as the server
against the quic-go and ngtcp2 clients through the ns-3 simulator, 2026-09-25
(`bench/results/interop-20260925-061102.md`):

| case | quic-go | ngtcp2 | what it proves |
|---|---|---|---|
| handshake, transfer, longrtt (750 ms), http3, ipv6 | pass | pass | the handshake, streams and flow control, HTTP/3 over both address families |
| chacha20 | pass | pass | the ChaCha20-Poly1305 suite for the packets |
| multiplexing (2,000 files on one connection) | pass | pass | stream limits raised as streams close; a request retransmitted after loss is not refused as stale |
| retry | pass | pass | Retry with the sealed token, the client's Initial with the token accepted |
| resumption | pass | pass | TLS session resumption on a second connection |
| keyupdate | pass | pass | the client's key update followed, the header-protection key kept |
| amplificationlimit | pass | pass | three times the bytes received until the address is validated |
| blackhole (the path goes dark, then returns) | pass | pass | probes, timers and the congestion controller recover |
| handshakeloss, handshakecorruption (50 connections at 30 % loss or corruption) | pass | pass (one run counted 51 handshakes for 50 connections: the client restarted an attempt) | probes carry the oldest unacknowledged data (RFC 9002 6.2.4) |
| transferloss, transfercorruption | pass | pass | loss recovery and retransmission on a busy connection |
| rebind-port, rebind-addr | pass | pass | path validation when the client's address changes |
| zerortt, ecn, v2, connectionmigration | unsupported by choice (exit 127) | same | early data, ECN, version 2 and active migration are the design's I4 |

Three server bugs the runner found before the table came out like this, all fixed the same
day: no Version Negotiation was ever sent (the header parser applied version 1's rules to
an unknown version), the closed-stream window of 64 indices refused retransmitted
requests, and don't-fragment was set for IPv4 sockets only, so the MTU search went past a
1,500-byte link on fragments. Still the design's I2: a connection-level fuzzer and the
amplification row of the attack suite (a spoofed source). `"h3"` stays off by default
until the design's checkpoint.
