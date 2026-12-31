# Configuration cookbook

Practical recipes for the jobs a system administrator does with agensio: a site on HTTPS, a PHP
application, an application behind the proxy, an admin kept to the office, a staging site
behind a password, a shared host with one account per site. Each recipe is a complete
configuration that loads as shown; `tests/examples.sh` holds every one of them to the binary,
so a recipe that stops working fails the test suite instead of misleading you.

The cookbook shows how to do a job. The reference says what every key does:
[configuration.md](configuration.md) section by section, [keys.md](keys.md) as one table,
and `agensio ctl reference` (MCP `config_reference`) with the values the running server uses.

## How a recipe reads

- **When:** the situation it is for, in a sentence or two.
- **The configuration:** one or two TOML blocks. Each starts with a comment naming the file it
  goes in: `/etc/agensio/agensio.toml` is the main file (root's), a site goes into
  `/etc/agensio/sites.d/<domain>.toml`. When a recipe needs something in the main file (a set
  of addresses, `[server] acme` for automatic certificates) it shows that part in its own
  block; the rest of your main file stays as it is.
- **What it does:** what a request meets, and the parts that are easy to get wrong.
- **Check it:** `agensio -t`, `agensio ctl path-check`, `curl`: how to see that it works.
- **On a managed site:** the same through the control plane, for a site that `site-create`
  wrote (`agensio ctl` in a shell, the MCP tools for an agent). A managed site's file is
  rewritten by the tools: change it through them, never by hand. What no tool covers goes into
  the site's root additions file ([configuration.md 15](configuration.md#15-control-socket)).
- **Reference:** the section of the reference that explains every key used.

Names and addresses are the documentation ranges (`example.com`, `203.0.113.0/24`,
`198.51.100.0/24`, `2001:db8::/32`), so nothing here points at a real host. Sites live under
`/var/www/<domain>/`, the default `sites_root`. A recipe on HTTPS shows its TLS site; the
plain-HTTP site that redirects port 80 to it is the same for every domain and shown once, in
[basics](examples/basics.md#https-with-a-certificate-agensio-obtains-itself).

## Applying a recipe

```sh
agensio -t -c /etc/agensio/agensio.toml          # validates everything, names any problem; --strict fails on a site file set aside
agensio -t --explain -c /etc/agensio/agensio.toml   # the effective configuration, presets expanded
agensio reload                                   # applies it; no connection is dropped
```

`agensio -t` warns when a php-fpm pool or an application it should talk to is not running yet;
start them and the warning goes. What a key needs (a reload, a restart, root) is in the
`applies` and `via` columns of [keys.md](keys.md).

## Basics: static sites, HTTPS, headers, logs

[examples/basics.md](examples/basics.md)

- [A static site](examples/basics.md#a-static-site): the smallest site; what `index` and hidden files do, and `/.well-known/` served anyway.
- [HTTPS with a certificate agensio obtains itself](examples/basics.md#https-with-a-certificate-agensio-obtains-itself): `[server] acme`, `tls = "auto"`, and the port-80 redirect every other recipe assumes.
- [HTTPS with certificate files you manage](examples/basics.md#https-with-certificate-files-you-manage): `tls = { cert, key }`, renewal by `agensio reload`, and a key the server's account can read.
- [Certificates from certbot](examples/basics.md#certificates-from-certbot): a wildcard over DNS-01, the key the server's account must read, renewals loaded by themselves or by a deploy hook, an existing `--webroot` certbot.
- [One canonical host](examples/basics.md#one-canonical-host): the bare name redirected to www in one hop, or the reverse.
- [Pages and sections that moved, and a domain that moved](examples/basics.md#pages-and-sections-that-moved-and-a-domain-that-moved): `[[site.redirect]]` rules, exact or a whole section, a POST kept, 410 for what is gone, and an old domain sent to its new host in one hop.
- [An address kept while its files moved](examples/basics.md#an-address-kept-while-its-files-moved): `[[site.rewrite]]` rules, a section, one page and a pattern with groups answered as other paths of the site, the visitor's address unchanged.
- [Several sites on one address, and the catch-all](examples/basics.md#several-sites-on-one-address-and-the-catch-all): sites matched by name, certificates by SNI, 421 for unknown names, and one catch-all.
- [IPv6 for every site: the host's addresses](examples/basics.md#ipv6-for-every-site-the-hosts-addresses): `[server] listen_tls` and `listen_plain`, `[::]` for both families, restart-only; files written before alpha.120 handed back with `--listen-default`; one restart for the host.
- [A mistake in one site's file](examples/basics.md#a-mistake-in-one-sites-file): one file set aside, the other sites served, its last good version kept on reload; `-t --strict`, health.
- [Long cache lifetimes for assets, and HSTS](examples/basics.md#long-cache-lifetimes-for-assets-and-hsts): the site's `hsts` key, and a year's `Cache-Control` on `/assets/` as a `when = "success"` rule, so a missing asset's 404 is never kept.
- [A year for hashed names, minutes for the rest of a directory](examples/basics.md#a-year-for-hashed-names-minutes-for-the-rest-of-a-directory): a `[[site.response_headers]]` pattern (`match = "regex"`) for Vite's, Django's or webpack's hashed names, over a short lifetime on their directory.
- [The security baseline a preset site gets](examples/basics.md#the-security-baseline-a-preset-site-gets): what a site with `app` sends without a rule (`Referrer-Policy` where none, `nosniff` on agensio's own answers, no `X-Powered-By`, `no-cache` on a static site's HTML), and `response_headers_baseline = false`.
- [Security fields by path](examples/basics.md#security-fields-by-path): `[[site.response_headers]]` on every answer, PHP and error pages too: `set` replaces the application's copy, `default` fills a gap, `remove` drops `X-Powered-By`, and a deeper rule changes only the fields it names.
- [Fields by kind of file](examples/basics.md#fields-by-kind-of-file): `endings` on a rule, the files agensio serves by their ending (an SVG that runs no script, fonts for another origin), never a page PHP makes.
- [A single-page application](examples/basics.md#a-single-page-application): `try_files` to the shell, with missing assets still answered 404.
- [An access log per site, and JSON logs](examples/basics.md#an-access-log-per-site-and-json-logs): `access_log`, `[log] format`, log rotation, and why JSON costs you fail2ban.
- [Requests kept out of the log, and fewer days kept](examples/basics.md#requests-kept-out-of-the-log-and-fewer-days-kept): `access_log_exclude_paths` and `access_log_keep_days`, for a privacy notice's promise.
- [Larger uploads for one site](examples/basics.md#larger-uploads-for-one-site): a site's own `max_body_size`, the 413 and its error-log line, and the PHP pool's upload limits.
- [Pre-compressed files for clients that accept them](examples/basics.md#pre-compressed-files-for-clients-that-accept-them): `.br` and `.gz` copies beside a file, and `[cache] precompressed`.
- [Content types the built-in table gets wrong](examples/basics.md#content-types-the-built-in-table-gets-wrong): `[mime_types]` and a site's `mime_types`, by ending or exact path, with a coding for files stored compressed.
- [Dumps and archives under a site's root: published, or kept private](examples/basics.md#dumps-and-archives-under-a-sites-root-published-or-kept-private): health judges each by what a request gets; `public_archives` for the ones published on purpose, `refuse` for the ones kept in the tree.

## PHP applications

[examples/php.md](examples/php.md)

- [WordPress on its own account](examples/php.md#wordpress-on-its-own-account): `user` and the php-fpm pool agensio generates, what the preset runs and refuses, `agensio pools` and the php-fpm reload.
- [A WordPress network in subdirectories](examples/php.md#a-wordpress-network-in-subdirectories): the two `no_file` rules of a multisite network's `.htaccess`, a sub-site's admin, login and assets, and a network installed below `/network/`.
- [Laravel](examples/php.md#laravel): the project as `root` with `public/` served, only `/index.php` runs, and the project's secrets kept private.
- [Drupal](examples/php.md#drupal): the PHP that Drupal's own `.htaccess` lets run, `sites/default/files`, and `site-install` plus `site-copy` for `settings.php`.
- [Old addresses with /index.php/ in them](examples/php.md#old-addresses-with-indexphp-in-them): one rule from `/index.php/` to `/`, so old links move to the clean addresses while `/index.php` itself, which forms post to, runs as before.
- [Clean addresses for scripts that read the query](examples/php.md#clean-addresses-for-scripts-that-read-the-query): pattern rules that run a script with their groups in its query, an `"unchanged"` exception, and what the script is told.
- [Files a script makes the first time they are asked for](examples/php.md#files-a-script-makes-the-first-time-they-are-asked-for): a `when = "no_file"` rule, the place of `.htaccess` rules under `!-f`: the file once it is there, the script before.
- [DokuWiki](examples/php.md#dokuwiki): its nice addresses from its `.htaccess.dist`, five `always` rules and a `no_file` catch-all, its private directories, and an editor that posts to the page's address.
- [PrestaShop](examples/php.md#prestashop): its nginx page as rules: product images by their stem in eight pattern rules, category images, the webservice at `/api`, two `no_file` front controllers, the source directories and refused endings.
- [Magento](examples/php.md#magento): `nginx.conf.sample` as a site served from `pub/`, its seven entry points, the static files' version segment and `static.php` for a file not made yet, `get.php` for media.
- [Grav](examples/php.md#grav): only `index.php` runs, Grav's private directories, and why the preset must be the application's.
- [A PHP application without a preset, from its own rules](examples/php.md#a-php-application-without-a-preset-from-its-own-rules): `app = "php"` narrowed to Kanboard's entry points, front controller, cached assets and `refuse` patterns, or the same as `rules`.
- [A PHP application with a public/ directory](examples/php.md#a-php-application-with-a-public-directory): `served_dir` serves `public/` while `root` stays the project, which PHP may read and `site-install` fills; its one entry point, so an uploaded `.php` never runs.
- [Laravel from release directories](examples/php.md#laravel-from-release-directories): each release in `releases/<id>/`, `shared/` beside them, `served_dir` the switch; a deploy is one upload, one approval for the install, the switch and the deletes, then `migrate_force` and `optimize` in the live release.
- [Use a php-fpm pool you already run](examples/php.md#use-a-php-fpm-pool-you-already-run): `php = { socket }`, socket permissions, and pool keys that need a generated pool.
- [php-fpm in a container](examples/php.md#php-fpm-in-a-container): `remote_root`, a port published on 127.0.0.1 only, and `keep_conn` kept off through Docker.
- [Raise the upload and PHP limits of one site](examples/php.md#raise-the-upload-and-php-limits-of-one-site): `max_body_size`, the pool's PHP limits and `read_timeout`, or `--set` within `site_limits`.
- [Run one site on another PHP version](examples/php.md#run-one-site-on-another-php-version): `php = { version }` beside `[server] php_version`, a pool per site in its version's php-fpm, `php_versions`.
- [Send PHP's output as it is produced](examples/php.md#send-phps-output-as-it-is-produced): `buffering = false` and what it costs in PHP children.
- [PHP in one directory of a static site](examples/php.md#php-in-one-directory-of-a-static-site): a `.php` suffix location for the scripts directly in `/forms/` (`scripts_only_directly_in`); every other `.php` is 404 by itself.
- [Run only the scripts directly in some directories](examples/php.md#run-only-the-scripts-directly-in-some-directories): a `.php` suffix location per directory with `scripts_only_directly_in`, Drupal's rule on `app = "php"`; a script below them is 404. On a managed site, `--script-dir`.
- [Add response fields to a preset's directory](examples/php.md#add-response-fields-to-a-presets-directory): a `[[site.response_headers]]` rule at its path; the preset's location and its own rules stay. On a managed site, the `response_headers` field.
- [Publish a file a preset keeps back](examples/php.md#publish-a-file-a-preset-keeps-back): WordPress's `readme.html` under another name with `site-copy`, or at its own address: a managed site's own copy of the preset (`--from-preset`), a site file written without `app` from what `--explain` prints.
- [Serve files a preset keeps back at an address of their own](examples/php.md#serve-files-a-preset-keeps-back-at-an-address-of-their-own): an `alias` location with `allow_suffixes` (a Grav theme's `.json`), the preset kept. Root additions on a managed site.

## Applications behind the proxy

[examples/proxy.md](examples/proxy.md)

- [A Node.js application](examples/proxy.md#a-nodejs-application): `app = "node"`, the project's files refused at the edge, Node's 5 s keep-alive, the rendered unit.
- [A Laravel Rust or Laravel Go application](examples/proxy.md#a-laravel-rust-or-laravel-go-application): `app = "laravel-go"` or `"laravel-rust"`, the built frontend from disk, answers streamed, the application's side.
- [A Rails application behind Puma](examples/proxy.md#a-rails-application-behind-puma): `app = "rails"`, precompiled assets from disk, Puma kept on loopback.
- [Django or Wagtail behind Gunicorn](examples/proxy.md#django-or-wagtail-behind-gunicorn): `app = "wagtail"`, `/static/` and `/media/` from disk, the upload limit.
- [A chat server with WebSockets (Rocket.Chat)](examples/proxy.md#a-chat-server-with-websockets-rocketchat): what needs nothing, `tunnel_timeout` when wanted, large uploads.
- [An IoT platform with device telemetry (ThingsBoard)](examples/proxy.md#an-iot-platform-with-device-telemetry-thingsboard): many small device posts, the per-worker pool and queue.
- [One path of a PHP site sent to another service](examples/proxy.md#one-path-of-a-php-site-sent-to-another-service): an `/api/` location with the prefix replaced, the root additions file.
- [An application on a unix socket](examples/proxy.md#an-application-on-a-unix-socket): `upstream = "unix:/path"`, with the directory and mode that keep the host's other accounts out.
- [Two application servers with passive health](examples/proxy.md#two-application-servers-with-passive-health): an upstream list, `max_fails`, restarts one at a time.
- [Fewer connections to the application: a pool shared by the workers](examples/proxy.md#fewer-connections-to-the-application-a-pool-shared-by-the-workers): `proxy.pool = "shared"`, when it helps and what it does not change.
- [An origin over HTTPS](examples/proxy.md#an-origin-over-https): `proxy.tls` with `ca` and `server_name`, and why the name matters.
- [Choose the headers the origin and the client see](examples/proxy.md#choose-the-headers-the-origin-and-the-client-see): `host`, `headers`, `hide`, `forwarded`, merged per location.
- [Stream server-sent events and long downloads](examples/proxy.md#stream-server-sent-events-and-long-downloads): `buffering = false`, `request_buffering = false`, `handler = "proxy"`.
- [A legacy CGI script](examples/proxy.md#a-legacy-cgi-script): a CGI location, its interpreter, its index, the account it runs as.

## Protection: addresses, passwords, refused paths, fail2ban

[examples/protection.md](examples/protection.md)

- [Keep the WordPress admin to the office](examples/protection.md#keep-the-wordpress-admin-to-the-office): an address rule on `/wp-admin`, the public parts kept open.
- [Protect one script exactly, the login page included](examples/protection.md#protect-one-script-exactly-the-login-page-included): exact rules, and what PHP runs as the same script.
- [Try an address rule before it locks anyone out](examples/protection.md#try-an-address-rule-before-it-locks-anyone-out): report mode.
- [A staging site behind a password, the office without one](examples/protection.md#a-staging-site-behind-a-password-the-office-without-one): `[[site.auth]]`, `skip_for`, an open health check.
- [Temporary access for a client](examples/protection.md#temporary-access-for-a-client): a generated password with an end date.
- [A password in front of a proxied tool that wants the user's name](examples/protection.md#a-password-in-front-of-a-proxied-tool-that-wants-the-users-name): `$remote_user` in `request_headers`, the password kept from the application.
- [Refuse what an application never serves](examples/protection.md#refuse-what-an-application-never-serves): `refuse` patterns, the application's configuration file among them (`/config.php`, or `/config.*` for every ending).
- [Judge the real client behind a CDN or load balancer](examples/protection.md#judge-the-real-client-behind-a-cdn-or-load-balancer): `trusted_proxies`.
- [Two sites behind two CDNs](examples/protection.md#two-sites-behind-two-cdns): a site's own `trusted_proxies`, the `[addresses]` sets in both lists.
- [Let fail2ban count failed logins](examples/protection.md#let-fail2ban-count-failed-logins): `login_paths` and the rendered jails.

## Hosting: accounts, the control plane, agents

[examples/hosting.md](examples/hosting.md)

- [The main file of a shared host](examples/hosting.md#the-main-file-of-a-shared-host): `[server] user`, `include`, logs in files, `[control]` with its role groups, `sites_root`, `trash_keep`, and a catch-all site.
- [One account per site](examples/hosting.md#one-account-per-site): `user` on each site, the generated php-fpm pools, `agensio pools`, and what `agensio -t` refuses.
- [Create a site through the control plane](examples/hosting.md#create-a-site-through-the-control-plane): `site-create` from its open questions through `--dry-run` to the file it writes, with or without the root helper.
- [Install an application into a managed site](examples/hosting.md#install-an-application-into-a-managed-site): `site-install` from the preset's archive, an https URL or an upload, plus a drop-in copied with `site-copy`.
- [Something no field covers: the root additions file](examples/hosting.md#something-no-field-covers-the-root-additions-file): an alias outside the root and another upstream, in `<domain>.root.toml`.
- [Delete a site and get it back](examples/hosting.md#delete-a-site-and-get-it-back): disable, `site-delete --files`, the trash, `site-restore`, `trash_keep`.
- [Who may do what: roles and the audit log](examples/hosting.md#who-may-do-what-roles-and-the-audit-log): admins, operators and viewers by group, the reads only an admin gets, and the audit line.
- [Let an AI agent manage the host](examples/hosting.md#let-an-ai-agent-manage-the-host): `agensio mcp` over SSH on a key that may run the bridge and nothing else.
- [Change a page of a site, the favicon or robots.txt](examples/hosting.md#change-a-page-of-a-site-the-favicon-or-robotstxt): `site-file-read`, `site-file-edit`, `site-file-write` as the site's account, one approval code for both changes, `site-file-history` to undo.
- [A host a panel manages](examples/hosting.md#a-host-a-panel-manages): site files a panel writes in the recommended layout, and `host_protection = "external"`.

## Protocols and capacity: HTTP/2, HTTP/3, limits

[examples/protocols.md](examples/protocols.md)

- [HTTP/2 on every HTTPS site](examples/protocols.md#http2-on-every-https-site): on by default over TLS, what a client gets, `max_concurrent_streams`.
- [Switch HTTP/2 off while a client misbehaves](examples/protocols.md#switch-http2-off-while-a-client-misbehaves): `protocols = ["h1"]`, and the info lines that name the trouble.
- [HTTP/2 without TLS on a backend network](examples/protocols.md#http2-without-tls-on-a-backend-network): h2c on one private listener behind a load balancer.
- [HTTP/3 next to HTTP/2](examples/protocols.md#http3-next-to-http2): `"h3"`, UDP in the firewall, the buffer sysctl, `alt_svc` and `retry`.
- [Different protocols for one site](examples/protocols.md#different-protocols-for-one-site): a site's own `protocols`, and why it needs an address of its own.
- [Workers and connection limits on a small VPS](examples/protocols.md#workers-and-connection-limits-on-a-small-vps): `workers`, `max_connections`, `idle_timeout`, and what a refused client gets.
- [Request size and time limits](examples/protocols.md#request-size-and-time-limits): `max_header_size`, `max_body_size` per site, `body_timeout`; 431 and 413.
- [The file cache for a site with many large files](examples/protocols.md#the-file-cache-for-a-site-with-many-large-files): `[cache]` sizes, open descriptors, revalidation.
- [Reload without dropping a connection](examples/protocols.md#reload-without-dropping-a-connection): what a reload applies and what needs a restart.

## Compression: smaller answers for the browsers that take them

[examples/compression.md](examples/compression.md)

- [Compress one site](examples/compression.md#compress-one-site): `response_compression = true`; static copies, PHP and proxied answers, what passes through untouched.
- [Compress every site of the host, one kept off](examples/compression.md#compress-every-site-of-the-host-one-kept-off): the main file's `[response_compression]` with `enabled = true`, managed sites included, and a site's `false`.
- [A shop: account and checkout pages left uncompressed](examples/compression.md#a-shop-account-and-checkout-pages-left-uncompressed): `exclude_paths` against BREACH, the Laravel pages to name.
- [Behind Cloudflare, CloudFront or Fastly: brotli first](examples/compression.md#behind-cloudflare-cloudfront-or-fastly-brotli-first): a site's own `codings` while the others keep zstd first.
- [An application that compresses its own answers](examples/compression.md#an-application-that-compresses-its-own-answers): `offload` keeps `Accept-Encoding` from it, so agensio compresses with zstd or brotli; or the application's own switch.
- [Server-sent events, compressed as they come](examples/compression.md#server-sent-events-compressed-as-they-come): `compress_event_streams`, each event sent at once, when the stream carries no secret.
- [A staging site behind a password, compressed anyway](examples/compression.md#a-staging-site-behind-a-password-compressed-anyway): the signed-in guard and `compress_signed_in`.
- [A type the built-in list leaves out](examples/compression.md#a-type-the-built-in-list-leaves-out): `extra_types` with `mime_types`, for NDJSON and YAML.
- [Fewer bytes or less CPU: the levels](examples/compression.md#fewer-bytes-or-less-cpu-the-levels): `levels` in the main file and per site, with the measured trade.

## Adding a recipe

A change that adds or changes something an administrator configures adds or updates its
recipe in the same change (CLAUDE.md, working agreement). A recipe is a `## ` heading in the
category's file, listed here with a one-line summary. Its TOML blocks must load with
`agensio -t` as written: `tests/examples.sh build/agensio` moves the paths they name into a
scratch tree, creates the directories, certificates and users files there, and fails on any
warning but an unreachable php-fpm or origin. A recipe that shows a warning on purpose names
it on a `# expect: TEXT` line; one that shows a refused configuration, on a
`# expect-error: TEXT` line. `agensio ctl` lines are checked against `agensio ctl --help`, the
names on a `**MCP:**` line against the MCP server, and every link, anchor included.
