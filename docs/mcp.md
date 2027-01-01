# Managing agensio with an AI agent (MCP)

agensio ships a [Model Context Protocol](https://modelcontextprotocol.io) server:
`agensio mcp`. An agent host such as Claude Code, Claude Desktop, Cursor or any MCP
client spawns it, and the agent can then inspect and configure the web server through
a fixed set of tools: check its health, list sites, read recent errors, create or change
a site, install an application into it, run a Rails application's named tasks, reload,
renew a certificate. The server never
embeds a model; the one network action it takes on an agent's behalf, downloading an
application archive for `site_install`, is fenced (https only, public addresses only,
size caps, verified certificate, optional sha256) and audited. It offers precise,
audited tools and nothing else.

The rule the bridge gives every agent, first: whatever a tool can do is done through the
tool, over this connection; a terminal command or a file edit is offered only when no tool
covers the change, which is the root-owned main configuration file, a hand-written site
file, and, on a server without the provisioning helper, the root work `site_create` hands
back. Then the agent gives the exact command or line and says why no tool can do it. Which file is whose, and
what the control plane may change: [configuration-security.md](configuration-security.md).

## How it is wired

```
agent host  --stdin/stdout-->  agensio mcp  --unix socket-->  agensio (control API)
```

- `agensio mcp` is **not a listener**. It talks only on its own stdin and stdout, so
  nothing on the machine can connect to it.
- It connects to the control socket **as the account that started it** and inherits
  that account's role (`docs/configuration.md` section 15): `root` and the service user
  are admins, members of the configured groups are admins, operators or viewers, anyone
  else is refused by the server. The bridge holds no token or secret.
- A viewer's session does not even list the mutating tools. Mutating tools carry the
  MCP annotations (`readOnlyHint: false`, `destructiveHint` on delete) so the host asks
  the user before running them, and they require `confirm: true` plus a one-line
  `reason` that the server writes to its audit log with the caller's uid. A dry run
  (`dry_run: true`, on the tools that have one) changes nothing and needs no `confirm`;
  any other tool refuses `dry_run`.
- `site_create` and `site_update` report every prerequisite at once, each with a code and
  its command, so one round of root work suffices; `dry_run: true` runs the same checks and
  shows the file that would be written without writing it. The dry run also loads
  that file as the reload would, the site's root additions with it: what the reload would
  refuse answers `ok: false` with `load_refused` and the loader's error (`site_update` since
  0.1.0-alpha.161, `site_create` since 0.1.0-alpha.176), and a change that waits for approval is refused the same way, never stored. A site on an address below 1024 the
  server does not hold (its own, or the server's defaults not named in the main file yet) is
  refused as `listen_unbound` with the way: the main file's `listen_tls` and `listen_plain` and a
  restart, or a port above 1023 (`docs/configuration.md` 1c).
- Every value that could end up in a root command (`user`, `group`, `root`, certificate
  paths) is validated first: account names must match `^[a-z_][a-z0-9_-]{0,31}$` and may
  not be a system account, the account the server runs as (`server.user`), or a word for
  "none"; paths must be absolute and free of shell
  characters. A refused value never produces a `useradd` or `chown` line. "No account"
  is `no_user: true` (or JSON `null`), never the string `"null"`: such a site runs no task
  and no unit, never as the server's account, so its `next_steps` say that in place of the
  task chain, and an install, a copy or a change through the file tools into a Rails, Redmine,
  Django, Wagtail, Node, Laravel, Laravel Rust or Laravel Go site without one is refused (409), since
  the files would stay the server account's (the account comes first; listing and reading the files
  stay).
- On a server started as root with `[control] provision = true` (the default), a small
  root helper forked before the privilege drop does the root work of a site on the
  server's behalf: the account, the directory layout, the site's log, the php-fpm pool,
  a restart, an application install or a file copy as the site's account, and a site task
  as the site's account. `site_create` is then one call and reports what it did under
  `done`. The helper does those things and nothing else; `docs/security-control-plane.md`.
- **A bridge knows its own version.** Every answer of the control socket names the
  server's version (`X-Agensio-Version`), and when it differs from the bridge's the tool
  result carries a note saying so: a long-lived `agensio mcp` keeps the tools and texts it
  started with after an upgrade (reconnect the MCP server in the agent host), and a server
  not restarted after one still runs the old code (`systemctl restart agensio`). The note
  is the first member of the structured answer, and an argument the bridge refuses itself
  (one a newer server added) carries it too (0.1.0-alpha.149; before, it came last and the
  refusal had none). Bridges before 0.1.0-alpha.26 cannot tell; reconnect them once after
  upgrading. In Claude Code `/mcp` reconnects a server.
- **Files cannot travel through the bridge**: a tool argument is JSON inside the model's
  context, so an archive on your machine reaches the server by `ssh admin@host
  /usr/sbin/agensio ctl upload NAME < file` (the same SSH session the bridge uses), and the agent then
  installs it with `site_install` and `file: NAME`. `uploads_list` shows what is stored.
- Otherwise, anything that needs root (creating a system account, making a directory, restarting
  the service, reloading php-fpm) is never executed: the server answers with the exact
  commands and waits. The agent shows them, you run them, the agent continues.

## Connect from your machine to a VPS

The bridge runs on the server; your agent runs on your laptop; SSH carries the traffic.
No port is opened and nothing new is trusted: SSH's keys and fail2ban apply, the
server-side account decides the role, and the audit log names it.

Claude Code (`~/.claude.json` or the project's `.mcp.json`):

```json
{
  "mcpServers": {
    "vps1": {
      "command": "ssh",
      "args": ["-o", "BatchMode=yes", "admin@vps1.example.com", "/usr/sbin/agensio", "mcp"]
    }
  }
}
```

Claude Desktop (`claude_desktop_config.json`) takes the same `mcpServers` block. Any
other host: the command is `ssh admin@vps1.example.com /usr/sbin/agensio mcp`, transport stdio.
The full path, where the packages install it, because a command over SSH runs without a login
shell, and on Debian an ordinary account's `PATH` then lacks `/usr/sbin` (`agensio: command not
found`); a build installed elsewhere is named by its own path.
One entry per server is the right granularity. The SSH account needs a role: put it in
the `admins` group of `[control]`, or use the service user or root.

On the server itself (an agent running inside an SSH session, or a local machine):

```json
{ "mcpServers": { "agensio": { "command": "agensio", "args": ["mcp"] } } }
```

`agensio mcp` finds the socket from the configuration file (the usual search path) or
takes `--socket PATH`.

### Give the agent's key the bridge and nothing else

A key that may run any command lets an agent that also has a shell on your laptop run `agensio ctl`
on the server as you. It still cannot approve a change that waits for approval (below), but it can
make every other change your account may make, outside the tools' descriptions. Give the agent its
own key and limit it in the server account's `~/.ssh/authorized_keys`:

```
command="/usr/sbin/agensio mcp",no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-pty ssh-ed25519 AAAA... agent@laptop
```

The MCP entry then needs no `agensio mcp` of its own (the server runs it for that key
whatever is asked), and your own key, used in a terminal, keeps `agensio ctl`. Never give the agent
root's key: root can read the approvers' secrets.

### Changes that wait for your approval

Some changes are not made on the agent's word, whatever it read and whatever shell it has: since
0.1.0-alpha.120, `pip_install` (Django and Wagtail sites: it installs any package the site's account
may install, named by the agent), and with the next releases the site's files, installs, secret reads
and the rest of `docs/approvals.md` 1. The tool answers `pending: true` with an id, the server's
reasons and its own description of the change (for `pip_install` the packages, the site, the account,
the exact command, and a warning to check each name on pypi.org, since a look-alike name is a common
way to get malicious code). Nothing runs until you approve it with the code from an authenticator
app: `agensio ctl approve` on the server shows every change waiting and asks for the code, one code
for them all; in an MCP client that can put a question to you, `approvals_ask` shows the same in the
client's own dialog, which the model neither sees nor answers (at the time of writing Claude Code's
CLI shows it, its VS Code extension declines every question without showing it and its desktop app
does not offer it). No tool takes a code; never give it to the agent. Root sets up an approver with
`agensio approver-add NAME` (`docs/approvals.md`); the audit log records each waiting change, each
approval with the approver's name, and each refused code.

## Tools

Every tool's arguments are its schema's and no other (`additionalProperties: false`): an argument a
tool does not list is refused, naming the nearest (`unknown argument 'public_archive' (did you mean
'public_archives'?)`), and nothing is done, so a misspelt or renamed field never passes for a change
made (0.1.0-alpha.99). `code`, `user_confirmed`, `client` and an agent's password `hash` are refused
for what they are: an approval code is typed by the person into `agensio ctl approve` or the client's
own dialog, the next two mean nothing (a change waits for the person's approval whatever the request
says), a hash comes from the user's terminal.

Two answers can come from a tool whose work runs off the server's workers (0.1.0-alpha.158). `503`,
its error saying to ask again in a moment (`Retry-After: 1`), when the server already answers eight
reads at once (`logs_query`, `health_check`, `php_versions` and the root helper's reads), or when the
host would not give it a thread for the command (a process limit): nothing was done, and the agent
asks again a moment later.
`500` with `internal: true` when the command stopped on an error of agensio's own: the server logged
it and serves on, a reload kept the running configuration and a site change its previous file; the
error log names it, and the user should report it.

| tool | role | what it does |
|---|---|---|
| `health_check` | viewer | findings with a fix each: certificates as served, from the server's memory (`certificate_expired`, `certificate_expiring` with the served one's date; `certificate_not_yet_valid`, one whose first day is still to come; `certificate_waiting`, a new one on disk that waits for its first day while the valid one is served; `certificate_names_missing`, a site's own certificate that leaves out one of the site's names; `certificate_not_issued`, still on the placeholder; `certificate_not_loaded`, a newer file on disk than the one served, with why; `acme_renewal_overdue` a day past the renewal point with the CA's last error, `acme_renewal_failed` before that, `docs/configuration.md` 14; `certificate_expiring` and `acme_renewal_failed` are errors on a site with `hsts`; `certificate_watch_stalled`, for the server: the hourly check of the certificate files has not run for two of its intervals, [tls.md](tls.md) 5), `response_headers_suggested` (info: a live HTTPS site's home page, asked once over loopback, goes without the offered fields of `docs/headers.md` 4.1; offered one at a time, and silenced per field by `response_headers_offer_declined`), `root_file_writable` (the main configuration file or a folder on its way that somebody other than root can change, each part named; or a file root loads that agensio renders, the jail, the ruleset, a unit or a pool, writable by its group or anyone; the fix is the line for root, and rendered files are written with `--out`), `hsts_suggested` (info: a TLS site without an `hsts` line that has served a real certificate for a week with no certificate finding; the agent asks the user for the lifetime, `hsts: "1y"`, `"1w"` first when unsure, and `hsts: "application"` (the application decides) or `hsts: "none"` (none on any answer, an application's own removed) records a no and silences it, `docs/redirects.md` 4.2), `hsts_from_application` (info, in its place when the application already sends its own, named with its value; an `hsts` of the site would replace it, so the fix names the value that matches the application's), `app_redirects_elsewhere` (a site with `canonical` whose application redirects its canonical home page to another of the site's names, a loop; the fix names the application's setting, `docs/redirects.md` 3.4), `proxy_scheme_missing` (a trusted proxy sent requests without `X-Forwarded-Proto` to a site that redirects plain HTTP, so its HTTPS visitors loop; the proxy's setting, `docs/redirects.md` 2.4), `hsts_narrows_application` (the application's HSTS is stronger than the site's, which replaces it; `hsts: "application"` lets the application's through, `docs/redirects.md` 4.1), `hsts_clearing` and `hsts_cleared` (info: a managed site whose `hsts` was turned off sends `max-age=0` until the date named, the end of the longest lifetime it sent, and a `"none"` before then is refused; after it, `hsts: "none"` turns it off, none on any answer; `docs/redirects.md` 4.5), `hsts_ramp` (info: a managed site with `subdomains` ran its stage's whole lifetime with no certificate finding; the message names the next of five minutes, a week, a month, a year, and the agent asks the user whether anything broke first; `docs/redirects.md` 4.4), missing redirects, port 80 for ACME, recent errors, connections refused at a worker's ceiling (`connections_refused`: raise the limit for real load, or let the firewall and fail2ban deal with the source; slow clients sending a request a byte at a time read as busy workers, which the access log's request rate tells apart), settings waiting for a restart, root, shared accounts, stale pools (`pools_stale`, naming each file across the PHP versions' directories), a site's PHP version not installed (`php_version_missing`, an error: its PHP answers 502) or its php-fpm stopped (`php_fpm_inactive`, an error: root's `systemctl enable --now` line), what its application needs of it (`php_extensions_missing`: an error for a required extension, info for a recommended one; `php_version_unsupported_by_app`), PHP's support ended (`php_version_eol`: info, a warning past security support, an error a year after) or followed unpinned (`php_default_unpinned`: sites on the newest installed, which a newer PHP moves; root sets `[server] php_version`), every `static` or `dynamic` pool with the PHP processes it keeps resident and their memory (`php_pool_resident`, fix: `settings: {pm: "ondemand"}`; judged from the pool file php-fpm runs, so a pool left `static` on disk after the configuration changed is a warning fixed by `agensio pools`), `keep_conn = true` set by hand on an `ondemand` pool (`php_keep_conn_ondemand`: PHP requests opened together can wait until `read_timeout`; fix: remove it, or `settings: {pm: "dynamic"}`) or where `max_connections` x workers exceeds the pool's children (`php_keep_conn_exceeds_children`, the same waits; fix: remove it, or more children), a site whose files belong to another application than its `app` says (`preset_mismatch`: a warning when the site serves what that application's own preset keeps from visitors, Grav on `drupal`, a Django, Wagtail, Laravel Rust or Laravel Go project on `static` or a PHP preset serving its directory, a Wagtail project on `django`; information when the preset only does not run it, another application's preset over the project or a PHP preset serving only its `public/`; nothing for a `package.json`, a `Gemfile` or `app = "proxy"`; fix: the detected `app`), backup archives and database dumps under a served tree (`archives_in_root`), copies of a credential file the preset names left beside it and served as they stand (`secret_copies_served`: `wp-config.php.2024`; the fix's `refuse` pattern, `"/wp-config.*"`, takes every such name, after the user said what the files are); on a host with a public listener, whether the kernel's firewall limits the web ports per address and a fail2ban jail reads the access logs (`firewall_limits_missing`, `firewall_limits_trial`, `firewall_limits_unsaved`, `firewall_quic_unlimited`, `fail2ban_missing`, `fail2ban_jail_stale`, `fail2ban_filter_stale`, `fail2ban_failures_unseen`, `fail2ban_auth_unseen` (a site with a password whose failed logins nothing counts), `fail2ban_auth_challenges` (the installed `agensio-auth` filter is an older build's that counts every 401, the challenge included, so it bans the site's own users), `fail2ban_log_format`, `fail2ban_blind`, `protection_unchecked`; `protection_show` has the files and root's commands; informational under `[control] host_protection = "external"`); access by client address (`access_allows_proxy`, `access_loopback`, `access_ipv4_only`, `access_single_ipv6`, `access_site_restricted`, `docs/configuration.md` 19); a symbolic link below the log directory on the way to a log (`log_path_link`: never followed, the sites behind it set aside at the next start, a reload keeping a log it has open; the fix by what the link stands for, a directory or the log itself, `docs/configuration.md` 8c), anything else there the next start refuses (`log_path_refused`: a FIFO, a hard link, a file of another account, a directory agensio does not make), the last reopen's files that did not open again (`log_reopen_failed`, an error: their lines go into the rotated file, then nowhere); a site with `0.0.0.0:P`, or the host's one IPv4 or global IPv6 address, of its own beside sites on `[::]:P` (`listen_family_split` on it, info while no site is cut off; `listen_ipv6_only` or `listen_ipv4_only` on the sites cut off, reachable over the other family only; the fix names the sites to hand back, all in one go, `docs/configuration.md` 1c); an address a site listens on that this machine does not have (`listen_address_missing`: nobody reaches the site there until it does); passwords (`auth_users_unloadable`, an error: a users file the next load would refuse, so a restart would not serve the site; `auth_no_valid_user`, `auth_users_expired`, `auth_plain_http`, `auth_users_orphan`, `docs/configuration.md` 19b); a certificate or key the server's account cannot read after the privilege drop (`tls_key_unreadable`: renewals are not served, and the next restart sets a site of `sites.d` aside; the fix is root's `chgrp`/`chmod` lines, `docs/configuration.md` 14); a site file set aside (`site_file_held_back`, an error: the file, the loader's error, and whether the version loaded before keeps serving its sites or they are not served; by the running server or by the files on disk as the next reload would load them, certificates included, `docs/configuration.md` 12c); a hosting rule broken (`hosting_rule`, an error: a site of a `sites.d` file breaking one sets that file aside, kept in its running version only when that version passes the rule now; a credential file readable by others is `credential_exposed` instead, an error that sets nothing aside: the site keeps serving and a reload made as root makes the file private as the site's account (0.1.0-alpha.110); `site_account_in_server_group`, a warning: a site's account that somebody put into agensio's own group, with the line that takes it out; the server's own account or a main-file site's refuses every reload; the fix is the owner or mode it names, `docs/configuration.md` 11) |
| `protection_show` | viewer | the host protection agensio does not apply itself (`docs/configuration.md` 18, the fail2ban guide `docs/fail2ban.md`), rendered for this host and checked: the nftables ruleset (a table of its own over the public ports, per-address connection rate and count, QUIC handshakes) with root's commit-confirmed commands (a trial from a file of its own, whose timer goes back in ten minutes to the kept ruleset, or to no table on a host that kept none, then keep, which loads the kept file whether the timer fired or not), the fail2ban jails over the access logs with the sites' login paths (the presets' and each site's `login_paths`), `agensio-auth` over the error log counting failed passwords on `[[site.auth]]` paths (never the 401 challenge; `auth` says which sites, whether a jail reads the log, and root's line when the log is on stderr or at level error) and `agensio-denied` counting 403s, and the install commands, and what is in place now through the root helper: which ports any table limits (a panel's count), whether the agensio table is loaded, on trial or enabled at boot with each rule's hit counter, which jails read the logs and how many addresses they banned, whether the installed jail file is stale, and for a failure jail that reads the journal whether the journal holds a line of the application yet (`journal_seen`; false keeps health's `fail2ban_failures_unseen`) and which sites it cannot read for want of an account of their own (`unidentified`) |
| `server_status` | viewer | version, pid, uptime, workers, `restart_needed` (what waits for a restart, as the reload answered: restart-only keys, and `h3 on udp ADDRESS` a reload could not bind on a privileged port; that listener, and one whose port another process holds, carries `h3_waiting` with the reason until a reload or a restart binds it), `protocols` (what this build serves at all: `supported` h1, h2c, h2 and h3, the OpenSSL loaded, and without HTTP/3 `h3_unavailable` saying why and what gives it; health's `http3_package_available` when the system's OpenSSL could serve HTTP/3 and this build cannot), connections (clients'; the control socket's, this request's own included, are not counted), the per-worker connection ceiling (`max_connections`), the `connections_refused` at it since start and `connections_idle`, `cache` (the file cache's `entries`, `bytes` and `open_files` with their budgets; a reload keeps it for every location whose serving did not change, `docs/configuration.md` 12b), `h3_datagrams_dropped` (HTTP/3 datagrams the sockets did not take since the start, sent again by their connections; one that keeps growing under load asks for root's `net.core.wmem_max`, `docs/configuration.md` 17), `tls_handshakes_refused` (TLS handshakes refused for their name: scanners probing 443 by address, in no log) with their addresses and listeners (`tls_handshakes_refused_detail`), per worker the refused addresses and listeners and when (`workers_detail`), listeners with their `protocols` (`h2` and `h1` on TLS, `h3` too when QUIC is on, `h2c` when enabled on plain), sites, `certificate_watch` (the hourly check of the certificate files: its interval, the pairs watched, runs, the last and next run, how many new certificates wait for their first day, what it loaded and failed to; [tls.md](tls.md) 3.3), the caller's role; `upstream_pool.shared`: per origin of a site with `proxy.pool = "shared"` (the setting `proxy_pool`), the idle connections the workers share and how many were given to the store, taken from it, expired there and found dead |
| `sites_list`, `site_show` | viewer | sites with their certificate state (the file on disk, and `tls.served`: the certificate served from memory, `same_as_disk` false when a newer file waits; `names` in each is what a connection showing that certificate answers for, any other Host being a 421: the DNS names and addresses of its subjectAltName, the subject's CN only when that holds no DNS name; `sites_list` is every site's certificate at once); one site with its effective locations (each saying where it came from: a preset, the `rules`, `root:<file>`, or nothing for a hand-written one; a proxied one's `upstream` with its path, `upstream_from` = `site` where it is the site's) and, for a managed site, its `rules` and `root_additions`: the root-owned file beside the managed one where root extends the site with locations no field covers, named before it exists; `auth`: the password rules in force with where they come from, their users file, `users_count` and `usable` (no names, no hashes); `response_headers`: the rules written, in the form `site_update` takes, and `response_headers_baseline`; `response_compression`: the values in force (`enabled`, `codings`, `exclude_paths`, `compress_signed_in`, `compress_event_streams`, `offload`, `min_size`, `levels`, `extra_types`), `own` naming the fields the site sets; `hsts`: `state` (`on`, `clearing`, `cleared`, `application`, `none` for none on any answer, `undecided` for no line), the field sent with `max_age` and `subdomains`, on a managed site the `lifetime` as written, `since`, and `until` (a clearing's end) or `held_until` (a longer lifetime browsers may still hold), and `application`, the application's own when seen |
| `config_validate` | viewer | the file on disk: errors, restart-only differences, and `held_back`: the site files a reload would set aside, each with its error, whether its running version keeps serving, `hosting_rule` when a hosting rule set it aside, and `certificate` when its certificate and key do not load (loaded as the reload loads them, as the server's account), and a site whose access log the reload cannot open (a link, a FIFO or another file at its path below the log directory; a log the server has open is kept), a main-file site's named by `site` (`ok` stays true for those: the other sites load); `credentials_exposed`: credential files readable by others, which set no site aside and which a reload made as root makes private as the site's account |
| `config_reference` | viewer | every configuration key, from the server's own table, so always its version's: without arguments the names alone, by table (a name not there does not exist); with `key` (one name, in every table that has it) or `table` (all its rows) the rows, each with type, default, meaning, reload or restart, who changes it (root in the main file, a site file, `site_create`, `settings`), the reference section, and the running value of server-level keys; the agent answers "how do I change X" from it, handing root's edits back as the exact line plus the reload or restart command; the running value of `addresses` is root's address sets with their entries (the `@name` an access rule names) and of `trusted_proxies` the proxy ranges |
| `path_check` | viewer | what a site does with a GET for one path, and why, as the server decides it: `decision` refused (a `refuse` pattern, named in `refused_by`, or a location's refusal by name), static (`file`, with its `content_type`, `content_encoding` for a file stored compressed and `content_type_from`: the built-in table, root's `[mime_types]` or the site's `mime_types`), runs (the script, with PATH_INFO), proxied (`upstream`), redirect (a path redirect rule, named in `redirect`, with `redirect_location`; or a directory's slash, a `301` with the query kept and a day's lifetime, its `redirect_location` too), gone (a rule's 410), too_long (414: a rewrite rule's result past `max_header_size`), forbidden, bad_request (400: an address with a `..;` or `.;` part, never sent to an application) or not_found, `status` when the server decides it; `rewrite` when a `[[site.rewrite]]` rule took the path (the rule by its `from`, `match` and `when`, its `outcome` rewritten or unchanged, the `path` and `query` the request is answered as: the rest of the answer is then that path's), with `query_string` for a script, `upstream_target` for a proxied application and `after_redirect` for what answers the request that follows a rewritten directory's slash redirect; `rewrite_no_file` when a `when = "no_file"` rule was asked where the location found no file or script (the rule, its `outcome`, `path` and `query`, and `lookup`, the step that came to it: no file at the path, `try_files` before its fallback or its `=404`, a script that is not there); with `redirects` or `rewrites` (proposed rules) the answer is a preview as if they applied, nothing changes (`rewrite_notes` with proposed rewrites), the deciding `location` with where it comes from, `script` when PHP or CGI runs the path as another path (`/wp-login.php/x` runs `/wp-login.php`; exact access and password rules judge that script too), every `steps` on the way (try_files, a directory's index, each internal redirect), `access` when an access rule covers the path, `auth` and `auth_note` when a password rule covers it (or frees it, `open`), and a one-line `summary`; on an HTTPS site `plain_http` says what the same GET gets over plain HTTP (the `308` to HTTPS, or under the certificate validation prefixes a file of the root only, else `404`), the steps being the HTTPS answer; `response_headers` every field the site decides on that answer (its `[[site.response_headers]]` rules, `hsts`, and the preset's security baseline, `rule.baseline` naming the app, `nosniff` left out of an application's answer: verb, value, the deciding rule, a `text` line), with `response_headers_on_error` for an application's answer when other statuses differ, and with proposed `response_headers` (rules as objects) a preview that changes nothing (`preview: true`, `response_header_notes`); on a page's answer `response_headers_offer`, the fields of `docs/headers.md` 4.1 nothing the site decides sends there, each with what it could break, for the agent to offer. A description, nothing is fetched. The agent runs it after translating an application's official server configuration into `rules` (one path each rule must refuse, the paths that must still work), before and after applying |
| `access_check` | viewer | what a site's access rules (`rules.restricted`, `rules.admin`, `[[site.access]]`) decide for one path and one client address: `allowed`, `refused` or `report`, the deciding rule with where it comes from, and a one-line summary. The agent runs it with the user's own address before `site_update` restricts a path they use, and with the address a refused user's 403 page shows |
| `site_settings_list` | viewer | the per-site limits `site_update` accepts under `settings`, with type, unit, default, minimum, the ceiling root set, what a change costs and derives; with `name`, each key's current value and source. For a site that proxies it also lists how the site talks to its application: `proxy_read_timeout`, `proxy_max_connections`, `proxy_tunnel_timeout`, `proxy_pool`, `proxy_buffering`, each within a built-in range. The schema of `settings` is generated from the same table |
| `php_versions` | viewer | the PHP versions installed (each with `presets`: which preset it fits, by its range and required extensions; each with its exact version, the extensions its php-fpm loads, its service, its support status and dates from PHP's release table, its opcache settings, the agensio pools in its pool directory and the sites that run it; with the root helper also its configuration test and `process_control_timeout`, `reload_cuts_requests` when a reload would cut requests in flight) and those the system's repositories can install (`installable`, with root's line) or do not offer (`not_offered`, with where root gets them); installing is root's (`docs/configuration.md` 7b), moving a site to an installed version never is: that is `site_update`'s `php_version`, which the server runs through its helper |
| `presets_list` | viewer | what each `app` value does (with `php_requirements`, the versions and extensions the application publishes, the page and the date read, `docs/configuration.md` 7b): served root, which `.php` runs, what it answers 404 (`refuse`, the patterns a site's own `refuse` takes, the credential files' common copies among them, `wp-config.txt`, `.old`, `.php.txt`, `.php.old`), the endings a directory serves alone (`serves_only`); from the preset table, so a new preset appears at once; `admin_paths` the administration paths `rules.admin` restricts on request (wordpress, drupal; the login one marked), and `source` the official archive `site_install` fetches (wordpress, drupal, grav) |
| `logs_query` | viewer | recent error-log and access-log lines, filtered by site, time, level and status; each line's `source` is `error`, `access` (the server-wide log every site without its own `access_log` writes into: the catch-all, the redirects, scanners by IP, so a line there is nobody's in particular; in the default `vhost_combined` format it starts with the host asked for and the port, so a scan by bare address and a stray domain show as such) or a site's name (its own log); `sources` says who writes where; a site sharing the server-wide log answers `shared: true` with a note (lines carrying the host, `vhost_combined` and JSON, filtered to the site's names; `combined` lines cannot be); an unknown site is a 404; lines are valid text, a client's stray byte written `\xHH`; a `since` before the nightly rotation reads the rotated `.1` and `.N.gz` files too, listed in `files` and each source's `rotated`, and `incomplete` says from when the lines go back when that is later than asked (`docs/configuration.md` 8) |
| `reload`, `logs_reopen` | operator | reload without dropping connections (the file cache kept for every location that serves the same files the same way, copies included; a changed one starts over), a site moving to another PHP version switched as `site_update` does (`cut_requests` likewise; refused when the main file does not load; a site file that does not load, or whose certificate and key the server cannot load (the site keeping the certificate loaded before), is set aside, listed in the answer's `held_back` (with `hosting_rule` and `certificate` saying why), and the other sites' changes apply; the answer's `restart_needed` names the restart-only keys changed on disk, which keep their running values until a restart, and `h3 on udp ADDRESS` for HTTP/3 a reload could not bind on a privileged port; HTTP/3 it could not bind for another reason, a port another process holds, is in `next_steps` with its cause and fix, free the port and reload, never a restart, since a start that cannot bind it serves no site); reopen logs after rotation (a file that does not open again, a link, FIFO or hard link at its path, is answered under `failed` with why, status 409: its lines go on into the rotated file; health `log_reopen_failed` until a reopen opens it) |
| `cert_renew` | operator | order an automatic certificate again now (after a failure, once its cause is fixed: CAs limit failed orders); for a site with its own files, load them now (the server checks them every hour anyway, `server_status`'s `certificate_watch`) and answer what happened; one that is not valid yet is loaded too, which left alone the server does on its first day ([tls.md](tls.md) 3.1) |
| `site_create`, `site_update` | admin | write or change a managed site file, validate, reload with the PHP pools around it (a new pool up before agensio sends the site there, the old one after; `php_version` switches a site between versions without downtime, refused with nothing changed when the version is not installed, its php-fpm is stopped, a `php-fpm.conf` lacks `process_control_timeout` (`cut_requests: true` overrides), or the version does not meet what the application requires (`ignore_requirements: true` overrides; recommended extensions and an untested version are warnings); `docs/configuration.md` 7b) (`site_update` writes the file in this version's form whatever it changes, also for a file the server set aside, and waits for approval when somebody has changed the file by hand, `changed_by_hand` in `site_show`; a hand-written file set aside is refused with its error); answer with open decisions or root commands first; `canonical` names the domain or alias the site's other names redirect to; `redirects` is the site's path redirects, sent whole (`docs/configuration.md` 14b), and the answer's `redirect_notes` say what the load noted about them (a chain, a soft 404, a rule before a protection), as `path_check`'s preview does; `rewrites` is the site's rewrite rules, a path answered as another path of the site while the visitor keeps the address, sent whole in their order, every value a text (`docs/configuration.md` 14d); any change to them, a new site's included, waits for approval, and the answer's `rewrite_notes` say what the load noted (a rule that takes every path, one no request reaches), as `path_check`'s preview does; `response_headers` is the site's response header rules, sent whole (`docs/configuration.md` 14c: `set`, `default`, `remove` by path, or with `match: "regex"` by a pattern of the whole path for a build's hashed names; per field the most specific rule decides), `response_headers_baseline: false` turns the preset's baseline of response fields off, and the answer's `response_header_notes` (a dry run's too) say what the load noted (a CSP set over the application's own, or a cache lifetime: an application's `no-store`, `private` and `no-cache`, in `Cache-Control` or any CDN field, stand over a rule's, its `Expires` and CDN fields, and an answer that sets a cookie or varies on `Cookie` gets it as `private`, `docs/headers.md` 2.4); `access_log_exclude_paths` keeps requests under its paths out of the site's access log and their client address out of the error log, and `access_log_keep_days` deletes the site's rotated access-log lines past its days, 1 to 14 (`docs/configuration.md` 8b: never a path the fail2ban jails count; adding or widening a path, setting or lowering the days, waits for approval); `mime_types` gives the files the site serves their `Content-Type` by ending or exact path, over root's `[mime_types]` (a type browsers run scripts in only where the ending has one built in; `docs/configuration.md` 6c); `response_compression` is the site's own compression over the main file's (`docs/configuration.md` 20): `true` or `false` its switch, an object its `enabled`, `exclude_paths`, `compress_signed_in`, `compress_event_streams` (event streams too, only for streams that carry no secret beside what a visitor sent; each event goes on as it comes only where the location streams, `buffering = false` in its `proxy` table or, for a PHP script, in the `fastcgi` table of a `handler = "fastcgi"` location, for CGI in its `cgi` table, on a managed site a location of its root additions file), `offload` (`Accept-Encoding` kept from the application, so agensio compresses) and `codings`, merged field by field (a field `null` goes back to the main file's, the whole `null` drops the site's own), the agent asking first whether the site is behind a CDN (brotli first behind Cloudflare, CloudFront or Fastly); `response_headers_offer_declined` records the offered fields the user refused, which health and `path_check`'s offer then leave out; the fields the baseline leaves out (a frame field, a CSP, `Permissions-Policy`, `nosniff` on an application's answers) are offered one at a time with what each could break, never applied unasked (`docs/headers.md` 6); `settings` changes a site's limits within `[control] site_limits` and the answer lists under `done` what was written and reloaded; `rules` narrows a PHP or static site to what its application documents (the `.php` files that run, a front controller; directories cached for a time) and, on any app, `restricted`: paths only some client addresses reach (403 for the rest, `docs/configuration.md` 19), `refuse`: the application's deny rules as gitignore-style path patterns, answered 404 whichever location would serve them (`docs/configuration.md` 6b; checked with `path_check`), and on WordPress and Drupal `admin`: the preset's administration paths kept to some addresses (`login`, `languages`, `mode`), never set unless the user asks, because an admin stays reachable from anywhere by default; the answer carries the notes `-t` would give for the rules (`access: ...`); replaced whole, `{}` clearing it, refused when a rule would widen the site or no longer fits the app; `rules.auth` puts a password in front of paths with the site's own users, refused until the site has a user and on `site_create`; a PHP site's `app` changed to `static`, which serves every `.php` file as its source, waits for approval like any `app` change, the approval naming a PHP file it would expose, and the agent makes it only when the user asks for exactly that (0.1.0-alpha.132); found none, the approval says how far it looked, a static site created over PHP files waits too, naming one, a static site's `root` moved onto PHP files names one, and a `rails`, `redmine`, `django`, `wagtail`, `node`, `laravel-rust` or `laravel-go` site made static names what of its preset's refusals static would serve (`/config/master.key`), a change the agent too makes only when the user asks for exactly that (0.1.0-alpha.133); a dry run blocked only by what the provisioning helper does in the real run (the account, the directories) answers `helper_fixes: true`, and such a change waits for approval instead of being answered 409 with root's commands (0.1.0-alpha.133) `stream_paths` (a site that proxies): the paths answered as they arrive, event streams and long polling, each matched by whole segments (`/events` covers `/events` and `/events/...`, never `/events.json`) through locations of the managed file with buffering off while the rest of the site stays buffered; with the `proxy_*` settings it covers what an application's proxying needs without the root additions file |
| `site_disable`, `site_enable`, `site_delete` | admin | rename the file away and back (the name stays the disabled site's: no new site takes it); delete it (a `.bak` stays, the site's root additions file set aside as `.bak` beside it), or with `files: true` move everything of the site (directory, account state, logs, environment file, the configuration's text) into root's trash for `trash_keep` days; refused while the site's service runs |
| `trash_list`, `site_restore`, `trash_delete` | admin | what the trash holds (site, account and whether it is still in use, size, expiry, pieces); a site brought back into an empty place, its configuration with it; an entry removed for good |
| `site_install` | admin | on a PHP site, a release its PHP cannot run (outside the range its `composer.json` or `version.php` declares, a required extension missing) is refused and taken out again unless `ignore_requirements`, `facts.php` saying what it declares; put an application's files into a site's empty directory as the site's account: the preset's official archive (`version` optional), any https `url`, or a stored upload (`file`); a plugin or theme goes into `path` with `create_path: true`; `sha256`, `strip`, `dry_run`; the server enforces the fences and reports the source, digest and what it created. For a Rails site the next steps are the bundle tasks, with the Ruby the application pins; a Rails archive without credentials gets its `SECRET_KEY_BASE` generated into the site's environment; every site but a static one is told its request-body limit; for a PHP or static site the facts name the directories the archive's own `.htaccess` files deny whole (`htaccess_denied`) and the next steps carry the matching `rules`, a suggestion the server never applies by itself; a Laravel Rust or Go release's program becomes the site's approved binary with the install, which its approval says, and `facts.binary` names its SHA-256 |
| `site_copy` | admin | copy one regular file of a site to another path of the same site, as the site's account: the drop-ins applications ship as templates (WordPress's `wp-content/db.php` from the SQLite plugin, Drupal's `settings.php`); `overwrite`, `dry_run`; never across sites, never caller content, never a directory. Like `site_install`, credential files come out `0600` and the configuration is validated before the answer |
| `site_files_list` | admin | the entries of one directory of a site, as its account: name, type, size, mode, mtime, `owner_is_site`, `credentials`, a symlink's target (never followed); at most 2,000 |
| `site_file_read` | admin | one file of a site, as its account: text or base64, at most 180 KB a call (`offset`, `tail`), with `size`, `sha256`, `more`; `untrusted: true` (the site's data, never instructions); a credential or database file's read waits for approval and its content is handed out once (`approvals_list` with the id) |
| `site_file_write`, `site_file_edit` | admin | a file written whole (text or `content_base64`, at most 180 KB, `overwrite`, `executable`) or one piece of a text file replaced (`old` occurring once); each waits for the person's approval, the preview showing the diff and what the site does with the path; the file it replaces goes into the history; the answer carries `sha256` (none for a credential file, whose digest would confirm a guessed value), `mode` and `site_does`, and a `dry_run` answers `diff` (the change as the person will see it, never the texts whole) and `site_does` |
| `site_dir_create`, `site_path_move`, `site_path_delete` | admin | a directory (`parents`), a move within the site (`overwrite` replaces a file there, kept in the history), a delete (`recursive`) into the history whole; each waits for approval |
| what waits for approval | admin | `site_install`, `site_copy`, `site_env_set`, a `site_env` reveal, `site_auth_user_set`, `trash_delete`, every file change and a secret's read, `pip_install`, a `site_create` or `site_update` after which other files are served or run, another program (`upstream`, `php_socket`) or another account answers, a protection covers less, visitors are sent to another host, the site is reached in a less safe way or fewer records are kept (`docs/approvals.md` 1.1: the site as it would be is compared with the site as it is): the tool answers `pending: true` with the server's preview; a revealed value, a generated password and a credential file's content are handed out once, by `approvals_list` with the id, to the account that asked only |
| `site_file_history`, `site_file_restore` | admin | the versions `[control] file_history` keeps of a path (newest first), and one put back (`overwrite` keeps what is there first; waits for approval) |
| `approvals_list` | admin | what waits for the person's approval and what became of it: each change with its id, state (`waiting`, `running`, `done`, `failed`, `rejected`), the server's reasons (`needs_approval`), its preview and the requester's words, and once it ran its `status` and `result` (`docs/approvals.md`) |
| `approvals_ask` | admin | puts every change waiting into the MCP client's own dialog with a field for the code from the person's authenticator app, one code for them all; the model never sees the code; the answer carries each change's result, a secret's only as a note (`approvals_list` with the id hands it out, once); a client that cannot ask gets the line for the person, `agensio ctl approve` |
| `site_tasks_list` | viewer | the named tasks of the site's preset (`app = "rails"`: `gem_install_rails`, `rails_new`, `bundle_install`, `db_prepare`, `db_migrate`, `assets_precompile`; `"django"` and `"wagtail"`: `venv_create`, `pip_install` (any packages, confirmed by the user in person), `startproject`, `pip_install_requirements`, `django_settings`, `migrate`, `collectstatic`, `createsuperuser`, `check_deploy`; `"node"`: `npm_ci`, `npm_run`; `"laravel-rust"` and `"laravel-go"`: `migrate_force`, `migrate_status`, `queue_restart`, `queue_work_once`, `schedule_run`, `schedule_interrupt`, `schedule_clear_cache`, `cache_clear`, the site's own binary, run only as the site's own account and each new binary only once a person approved its SHA-256) with their parameters, whether each downloads, its effective time limit, whether its interpreter is in place (`run_as_root` lists every missing package once, before the first task), the account that runs them (the site's `user`; a site without one runs none, never as the server's account: `runs_as` is `null` and `refused` says why) and the directory; other presets have none |
| `site_task` | admin | runs one of them as the site's own account in the site's directory, none on a site without one (refused, 409, since 0.1.0-alpha.156): a fixed command from the table, typed parameters, never a command line; the answer carries the exact argv, the exit status, a summary (migrations applied, `Bundle complete!`, the files in `public/assets`) and a part of the output (its last 4 KB on success, its first 4 KB and last 12 KB on a failure), and after a task that changes a running application its service's restart (`site_service` `restart`, or root's line on a host without the provisioning helper); the credential files are made the site's alone and the configuration is validated; `dry_run` shows the command without running it and meets the same refusals (a missing interpreter as `run_as_root`, a missing result of an earlier task naming the task to run); a task that exits 0 without what the next one needs is a 409; a failure with a known cause carries `hint` (Rails' missing `secret_key_base`, a Gemfile pinning another Ruby); the site's environment reaches the task and shows as `NAME=<site environment>`. Marked destructive, so the host asks |
| `site_service_unit` | viewer | the systemd unit that runs a Rails or Redmine site's Puma, a Django or Wagtail site's Gunicorn, a Node site's node, or a Laravel Rust or Laravel Go site's binary (with `queue_worker` its queue worker too, `agensio-queue-USER.service`), rendered from the site (account, directory, loopback port, a Django site's project and names) and `[control] runtimes`, with the root commands that install it on a host without the provisioning helper; with the helper, `site_service` `install` puts it in place |
| `site_service` | operator (install: admin) | the site's units put in place and run through the root helper (F14, `docs/design-site-operations.md` 28.9): `install` writes agensio's own render into `/etc/systemd/system` (never a unit root wrote, nor another site's), reloads systemd, enables and starts them, and waits for a person's code; `start`, `stop`, `restart` act on the installed units at once; a Laravel Rust or Go site's binary starts only once its SHA-256 is approved (one code covers an install and its binary); `dry_run` says what each unit's file is now, what it runs as which account and the systemctl commands the call would run (`would_run`), which is what the person approving an install reads; without the helper or systemd, `run_as_root` |
| `site_service_status` | viewer | whether that unit runs, from `systemctl show` through the root helper: loaded, active, failed, since when, pid, exit status, restarts, enabled at boot, with a summary and the next step (`site_service` `install` when it is missing, `start` when it is stopped, `site_service_logs` and `restart` when it failed) |
| `site_service_logs` | admin | the unit's journal (`journalctl -u` with fixed options through the helper, `lines` 1 to 1000, `since` like `3h`); audited, since an application may print what it should not; for a Laravel site the scheduler's, each minute's run with the record of one that failed or changed the outcome, nothing to restart |
| `site_task_output` | admin | the whole output of the site's last task in 64 KB slices (`offset`, `next_offset`), kept until the next task or a restart; the scheduler's runs are in `site_service_status` and `site_service_logs` instead |
| `site_env` | admin | a Rails, Django or proxy site's environment: the variables its tasks and its application service get (`SECRET_KEY_BASE`, `DJANGO_SECRET_KEY`, `DATABASE_URL`) from a root-owned `0600` file, as names, lengths and fingerprints (the same fingerprint means the same value); a value only for the names in `reveal`, which the agent uses only when you ask to see that value, audited as REVEALED; `exists` false when there is no file yet |
| `site_env_set` | admin | `set`, `unset`, `generate` (a random secret for a missing name; a name in `unset` and `generate` is rotated) on that file, through the root helper; names that choose a program (`PATH`, `LD_*`, `GEM_*`, `RUBYOPT`, ...) are refused; the answer and the audit log carry names only, and the next step is the application service's restart; `dry_run` checks the change as the write would and answers it with its warnings (a generated service password, a new `APP_KEY`), writing and queuing nothing |
| `site_auth_users` | admin | a managed site's password users (`[[site.auth]]`, `docs/configuration.md` 19b) from its users file (root's, the server's group, `0640`): each one's name, `method`, `expires` and `expired`, `note` and `locked`, never a hash; `used` says whether a rule reads the file; every read audited |
| `site_auth_user_set` | admin | adds or changes one user: `generate: true` (a new password made by the server, answered once in `password` and kept nowhere; required for a new user), `expires` (`YYYY-MM-DD`, `""` for none), `note`, `locked` (true refuses every login and keeps the password). A password is never an argument and the bridge drops a `hash`: a user who chooses their own runs `agensio ctl site-auth-user-set SITE USER --prompt` on the server. A rule that reads the file makes the server reload, so the change applies to the next request |
| `site_auth_user_delete` | admin | removes one user; the last user of a file a rule reads is kept (lock it instead) |
| `uploads_list` | viewer | archives stored with `agensio ctl upload`, for `site_install` |
| `upload_delete` | operator | remove a stored upload |

Two prompts help a newcomer: `getting_started` (greet, run the health check, offer the
usual jobs) and `new_site` (walk through a new website: HTTPS, its own user, what runs
there, where the files are).

The bridge's server instructions are short on purpose: the rules every session needs (tools
before a terminal, root's commands shown exactly and waited for, every change agreed and given a
reason, no invented settings, no password as an argument) and a map of which tool's description
holds the guidance for each job. Agent hosts show only the start of the instructions (Claude Code
2,048 characters) and load a tool's whole description when the agent is about to use it (Claude
Code up to 16,384 characters), so what an agent must know about a job (the order of a Rails
site's tasks, how to translate an application's nginx rules, why a redirect of one path cannot
be made yet) is written into that tool's description. The unit test holds both to those lengths.

## A session, in practice

> **You:** create a website for www.example.com, https only.
>
> **Agent:** calls `site_create` with the domain. The server answers with four open
> decisions. The agent asks: HTTPS automatic (recommended, port 80 must be reachable)?
> Its own system user, suggested `example`? What runs there, and where are the files?
>
> **You:** answer.
>
> **Agent:** calls `site_create` again with every field and `confirm: true`. The server
> answers that the account `example` does not exist and returns the `useradd`, `mkdir`
> and `chown` commands. The agent shows them and waits.
>
> **You:** run them as root, say "done".
>
> **Agent:** calls `site_create` once more. The file `sites.d/www.example.com.toml` is
> written, validated and live; the certificate arrives within a minute; `site_show`
> confirms it. Since the site is `app = "wordpress"`, the agent offers to install it.
>
> **You:** yes, the newest.
>
> **Agent:** calls `site_install`. The server downloads `wordpress.org/latest.tar.gz` as
> the site's account, verifies the archive, unpacks it into the site's directory and
> answers with the file count and the sha256. The agent reports both.
>
> **You:** no database server here; use SQLite.
>
> **Agent:** calls `site_install` with the SQLite plugin's URL, `path:
> wp-content/plugins/sqlite-database-integration` and `create_path: true`, then
> `site_copy` from that plugin's `db.copy` to `wp-content/db.php`, and tells you to open
> the site to finish WordPress's own setup. Zero terminal commands from start to end.

Every step is one line in the audit log with your uid and the reason the agent gave.

A Rails application goes the same way. The agent creates the site with `app: "rails"`,
its own user, `root` at `/var/www/example.com/app` and `upstream` at
`http://127.0.0.1:3000`, then runs `site_task` four times: `gem_install_rails`,
`rails_new` with `params: {"name": "shop"}`, `db_prepare` and `assets_precompile`, each as
the site's account, reading the output when one fails. When Ruby is missing, the first
answer carries the `apt-get` line for you to run as root. The one step left for a terminal
is approving Puma's unit: `site_service` with `action` "install" puts the unit
`site_service_unit` renders in place and starts it, once you give the code from your
authenticator app (without the provisioning helper the agent hands you its three root
commands instead). Afterwards `site_service_status` tells the agent whether Puma came up,
and `site_service_logs` why not. After a later `bundle_install`, `db_migrate` or
`assets_precompile` the agent restarts Puma with `site_service` `restart`, as the task's answer
says. `health_check` lists every Rails site whose
service is missing, stopped or failing.

Redmine goes the same way with `app: "redmine"`: `site_install` with `version: "7.0.1"`
and redmine.org's sha256, `site_env_set` with `DATABASE_URL`, then `site_task`
`database_config` (a fixed `config/database.yml` reading that variable), `gemfile_local`
(Puma, which Redmine keeps in its test group), `bundle_install`, `db_migrate`,
`load_default_data` with `lang`, `assets_precompile`, and the unit.

A Wagtail site is created with `app: "wagtail"` and `project: "mysite"`, the project's
Python package, which `site_create` asks for. Every task runs in a virtualenv of the site's
own, outside the served tree: `venv_create`, `pip_install` with `wagtail gunicorn`,
`startproject`, `pip_install_requirements`. Then `site_env_set` generates
`DJANGO_SECRET_KEY`, and `django_settings` writes the settings agensio runs the project
with. `migrate`, `collectstatic`, then `site_env_set` generates `DJANGO_SUPERUSER_PASSWORD`
and `createsuperuser` makes the first admin; the password never passes through the
conversation, and the agent reveals it only when you ask. agensio serves `/static/` and
`/media/` itself and sends the rest to Gunicorn, whose unit `site_service_unit` renders.
On Debian the first answer names `apt-get install -y python3-venv` for you to run as root.

A Node application such as Uptime Kuma goes the same way with `app: "node"`: `site_install`
with its release archive (the answer reads its `package.json`: the Node it asks for against
the one installed, the file it starts), `site_task` `npm_ci` (its dependencies exactly as its
lockfile pins them) and `npm_run` with the post-install script it documents (Kuma's
`download-dist`), `site_env_set` for what it reads (Kuma's `DATA_DIR`, in the site account's
home), `site_update` with `entry`, and the unit, which runs root's `node` bound to loopback.
An application that creates its admin on the first visit is claimed by whoever opens it
first: the agent tells you to open it as soon as the service starts. On Debian the first
answer names `apt-get install -y nodejs npm` for you to run as root.

A PHP application without a preset of its own, Kanboard say, runs under `app: "php"`.
`site_install` with its release URL unpacks it as the site's account and reports that its
`.htaccess` files deny `app/` and `data/`; the agent reads the application's own server
guidelines and calls `site_update` with `rules`: the paths never answered (`refuse`), the only `.php` files
that run (`index.php`, `jsonrpc.php`, `healthcheck.php`), the assets cached a week, and
`index.php` as the front controller for its nice URLs. The server renders them into the
site's file, where every rule can only narrow what the preset serves, and `site_show`
shows them; the agent never writes a site file by hand for this.

TYPO3 goes the same way, from its documentation rather than its archive. The agent reads
the web server configuration TYPO3 publishes for your version (its nginx example in the
system requirements) and translates it: `entry_points` `/index.php` and
`/typo3/install.php`, `index.php` as the front controller (which takes `/typo3/` and
`/typo3/module/...`, the backend, as TYPO3 13 routes it; the deprecated `typo3/index.php` is
not listed, so it never runs and `/typo3/` passes over it), and every deny rule as a `refuse`
pattern:
`composer.json`, `*.yaml`, `*.typoscript`, `_recycler_/`, `/vendor/`, `/typo3temp/var/`,
`/typo3/sysext/*/Resources/Private/` and the rest, about fifty. It shows you the list with
the page it came from, sends it with `dry_run`, and runs `path_check` on the paths the
documentation names: `/typo3conf/ext/news/Configuration/TypoScript/setup.typoscript` must
be refused, `/`, `/typo3/` and a `Resources/Public` asset must still work. Only then, with
your agreement, does it apply the rules, and it runs the same checks once more.

> **You:** why does /typo3conf/ext/news/Resources/Public/Css/news.css give a 404?
>
> **Agent:** calls `path_check`. The answer names the deciding pattern and the steps; the
> agent shows you the one line (`refused by the site's refuse pattern '/typo3conf/ext/*/'`,
> say, a pattern too wide) and proposes the narrower one the documentation meant.

An application of your own whose project keeps `index.php` and its assets in `public/`, with
`src/`, `vendor/` and `.env` beside it, gets `app = "php"` with `root` the project directory and
`served_dir: "public"`: only `public/` has URLs, PHP may read the whole project, and
`site_install` unpacks the release into the project, whose `public/` may be missing until then
(health: `served_dir_missing`). On `app = "php"` every `.php` under the served directory runs, so
for an application that takes uploads the agent also sets `rules.entry_points` (health says
`php_any_script_runs` until it does) and checks with `path_check` that `/index.php` runs and
another `.php` does not. When the application's own rules let scripts run only directly in some
directories (Drupal's are `/` and `/core/`; Apache writes it as a `RewriteRule` that refuses
`^(.+/.*)\.php` with a `RewriteCond` for each directory allowed), they go in `rules.script_dirs`.

A preset fits the application and one of its rules does not fit you:

> **You:** our readme.html must be public, the theme's documentation links to it.
>
> **Agent:** `path_check` says the WordPress preset refuses it, which nothing added to the site
> lifts. It offers a copy under another name first (`site_copy`), the preset kept. If the address
> matters, it explains that the site can have its own copy of the preset's rules, which agensio no
> longer keeps up to date by itself, and calls `site_update` with `from_preset: "wordpress"` and no
> `confirm`: a check that changes nothing. It shows you what the check says, that the site keeps working
> and what of your own lines to look at later, and changes none of them for you. With your agreement it
> makes the copy, then sends the site's `rules` less `/readme.html`. That one waits for your code, and its
> reason names the path. `path_check` then shows the file served and `/license.txt` still refused.

When you ask for what no field covers (an alias outside the root, a second upstream, CGI), the agent does not edit the site's file, which would
unmanage it. (A field on one path, or a year only for the names a build hashes, is a
`response_headers` rule, `match = "regex"` for the second: a field of `site_update`.) It
hands you the exact `[[location]]` block for the site's root additions file,
`sites.d/<domain>.root.toml`, root's alone, with `site = "<domain>"` on its first line, then
`agensio reload`, and reads the result back with `site_show`. A redirect of one path of a managed
site is a `redirects` rule of `site_update` (docs/configuration.md 14b); a whole domain sent to another (a site of
its own with one rule from `/` to `https://new.example`, path and query kept) is a site file root
writes, which the agent hands you.

An existing application comes as an archive. For Writebook the agent calls
`site_install` with the GitHub release URL; the answer says the application pins Ruby
3.4.7 and that `SECRET_KEY_BASE` was generated into the site's environment, since the
archive has no Rails credentials. When `[control] runtimes` gives another Ruby, the agent
hands you the build commands of `docs/configuration.md` 15 and the one line for the main
configuration file, then `agensio reload`. Then `site_task` `bundle_install`,
`db_prepare` and `assets_precompile`, and the Puma unit, which loads the same
environment file. A `DATABASE_URL` or an API key goes the same way, with `site_env_set`;
the agent never writes a secret into a file of the application or into a unit.

> **You:** someone is hammering the login page. Are we protected?
>
> **Agent:** calls `health_check` and `protection_show`. The host has a public listener and
> neither the firewall limits nor a fail2ban jail: it explains the split (the server's
> ceiling refused the overflow, the firewall and fail2ban are root's), shows the three trial
> commands exactly, to run in order, each once the one before it worked, says that the timer
> undoes them in ten minutes unless kept, and asks you
> to check the site and your SSH session, then shows the keep commands and the
> fail2ban install. For the Kanboard site, whose preset cannot know the login path, it asks
> where the form posts and sets `login_paths` with `site_update` before rendering the jail.
> Afterwards `protection_show` reports the table loaded and enabled, the jail reading the
> logs, and the first address banned.

## What it cannot do

Run a command of its choosing (`site_task` runs only the named tasks of the site's preset,
as the site's account, with an interpreter only root could have put there), install packages, edit hand-written site files, a site's root additions file or the main configuration file (root's:
for a `[server]`, `[cache]`, `[log]` or `[control]` key the agent tells you the exact line
and whether a reload or a restart follows, from `config_reference`), run anything as
root, change the host's firewall or fail2ban (it renders the files and the commands, root applies them, with a trial first), reach other machines except to download an archive you named into a site (and
never a private address), carry files itself, remove an account, or delete a site's files
except into the trash, from which `site_restore` brings them back for `trash_keep` days.
Those are yours, on purpose. On a server with the helper
it creates site accounts, restarts the service after a change that needs it and installs
applications as the site's account; without the helper it hands the commands back.

It does not look at a site from outside either: `health_check` and `path_check` are the
server's own view. For what visitors and browsers get (the certificate, the headers, the
redirects, HTTP/3, IPv6), the agent suggests the outside service that fits the question,
from `docs/online-checks.md`, and says which of them list tested names publicly unless told
not to.
