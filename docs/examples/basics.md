# Basics: static sites, HTTPS, headers, logs

Recipes for the first jobs on a new host: a site from a directory, HTTPS with a certificate
agensio obtains itself or one you bring, one canonical host name, cache and security headers,
several sites on one address, logs per site, larger uploads and pre-compressed files. Every
other recipe of the cookbook builds on these; a TLS site on port 443 sends plain HTTP visitors
to https by itself (its `http` key, the second recipe). The
[cookbook's index](../examples.md) says how a recipe is laid out and how to apply one.

## A static site

**When:** a directory of HTML, CSS, images and scripts, nothing that runs on the server. The
smallest configuration that serves something.

```toml
# /etc/agensio/agensio.toml: the main file, root's (once per host)
include = ["sites.d/*.toml"]   # one file per site

[server]
user = "agensio"               # started as root: bind the ports, open the logs, then run as this account

[log]
access = "/var/log/agensio/access.log"
error = "/var/log/agensio/error.log"
```

```toml
# /etc/agensio/sites.d/example.com.toml
[[site]]
server_name = ["example.com", "www.example.com"]   # the Host names this site answers
root = "/var/www/example.com/web"
```

**What it does.** A request for either name on port 80 is served from the root: `/` gets
`index.html` (the default `index`), `/docs` answers `301` to `/docs/`, a directory without an
index file is `403`, a missing file `404`. Files and directories whose name starts with a dot
(`.env`, `.git/`) are `404` whatever exists, except `/.well-known/` at the root, which is
public by definition (`security.txt`, app links) and served like any directory, while a dot
segment below it stays hidden; agensio answers its own certificate validation under
`/.well-known/acme-challenge/` itself. GET, HEAD and OPTIONS are served, anything else gets `405` with `Allow`.
Files up to 4 MB are held in memory and larger ones streamed, a changed file shows within a
second, and Range requests work. A Host no site lists gets `421` (see the catch-all recipe
below). The package installs this main file (with a `[control]` table for `agensio ctl`) and a
`sites.d/default.toml` that answers every other name on port 80 from `/var/www/html`; delete
that file once your own sites are in place.

**Check it.**

```sh
agensio -t -c /etc/agensio/agensio.toml && agensio reload
curl -sI http://example.com/ | head -1                # 200
curl -sI http://example.com/.env | head -1            # 404, whatever exists
agensio ctl path-check example.com /docs              # 301 to /docs/: a directory
```

**On a managed site.** `site-create` writes the site file; with `--https auto` instead of
`none` it is the next recipe:

```sh
agensio ctl site-create --domain example.com --alias www.example.com --app static --root /var/www/example.com/web --user example --https none --yes --reason "new site"
```

**MCP:** `site_create` with `domain`, `aliases`, `app` `"static"`, `root`, `user` and `https`
`"none"`.

**Reference:** [Static site](../configuration.md#1-static-site),
[Locations](../configuration.md#6-locations-the-reference).

## HTTPS with a certificate agensio obtains itself

**When:** the site's names resolve to this host and port 80 is reachable from the internet.
This is the HTTPS every other recipe assumes; the plain port 80 comes with the TLS site.

```toml
# /etc/agensio/agensio.toml: the main file, root's (once per host)
include = ["sites.d/*.toml"]

[server]
acme = { email = "admin@example.com" }   # the CA's contact for expiry warnings; enables tls = "auto"
# while testing, the CA's staging service (no rate limits, a chain browsers do not trust):
# acme = { email = "admin@example.com", directory = "https://acme-staging-v02.api.letsencrypt.org/directory" }
```

```toml
# /etc/agensio/sites.d/example.com.toml
[[site]]
server_name = ["example.com", "www.example.com"]
root = "/var/www/example.com/web"
tls = "auto"                   # one certificate for every name above, obtained and renewed by agensio
# http is left out: "redirect", so the site also answers on the server's listen_plain (port 80) and sends plain HTTP to HTTPS
```

**What it does.** One block serves both schemes. On port 80 every request gets a `308` to
`https://` with the same name, path and query, kept by browsers for a day
(`Cache-Control: max-age=86400`), so a mistake is undone within one. The CA's validation
requests, `/.well-known/acme-challenge/...`, are answered by agensio before any site or location
rule, and a file there or under `/.well-known/pki-validation/` in the site's root is served over
plain HTTP too (certbot's webroot mode, a CA's file check), so the redirect never gets in their
way; only files: anything else under those two prefixes is a `404`, and no application runs over
plain HTTP. At the first start a self-signed placeholder lets the TLS listener come up and an order is
placed at once; the certificate replaces the placeholder through a reload, with no connection
dropped. Once an hour the certificates are checked and renewed when a third of their lifetime
is left; a failed order is logged with the CA's reason and tried again an hour later, then less and
less often, once a day in the end ([tls.md](../tls.md) 2.2), while the current certificate keeps
serving. No client to install, no cron job, no reload hook. The key and the chain live in
`/var/lib/agensio/acme/<first server_name>/`, the one tree to back up.
Easy to get wrong: every name in `server_name` must resolve here, since the CA fetches the
challenge for each; wildcard names and hosts without port 80 need DNS-01 or TLS-ALPN-01, which
this release does not have; adding a name orders a new certificate at the next reload. To keep
plain http serving the site too, `http = "serve"`; `http = "off"` opens no plain listener (port 80
belongs to something else on the machine). Before 0.1.0-alpha.76 this took a second `[[site]]` on
port 80 with `redirect = "https"`; that form is refused now, naming this one.

**Check it.**

```sh
agensio -t -c /etc/agensio/agensio.toml && agensio reload
agensio ctl logs --since 10m                          # "acme: certificate issued for example.com", or the CA's reason
agensio ctl sites                                     # each certificate: issuer, names, days left, still the placeholder or not
curl -sI 'http://example.com/a?b=1' | grep -i location   # https://example.com/a?b=1
agensio ctl health                                    # tls = "auto" without port 80, no redirect, certificate problems
```

**On a managed site.** `site-create` writes the same one block; `[server] acme` must already be in
the main file, root's, or `--https auto` is refused. `--no-redirect` keeps plain http serving
(`http = "serve"`, refused with `--hsts`).

```sh
agensio ctl site-create --domain example.com --alias www.example.com --app static --root /var/www/example.com/web --user example --https auto --yes --reason "new site"
agensio ctl cert-renew example.com --yes --reason "order again after the DNS fix"
```

**MCP:** `site_create` with `https` `"auto"` (`redirect_http` false keeps plain http serving, `http = "serve"`);
`sites_list` for the certificate's state; `cert_renew` to order again now.

**Reference:** [Automatic certificates](../configuration.md#automatic-certificates),
[HTTPS only](../configuration.md#https-only).

## HTTPS with certificate files you manage

**When:** the certificate comes from elsewhere: a commercial or company CA, an ACME client you
already run, a host without port 80.

```sh
install -d -m 750 -o root -g agensio /etc/ssl/example.com
cp fullchain.pem privkey.pem /etc/ssl/example.com/
chown root:agensio /etc/ssl/example.com/privkey.pem && chmod 640 /etc/ssl/example.com/privkey.pem
```

```toml
# /etc/agensio/sites.d/example.com.toml
[[site]]
server_name = ["example.com", "www.example.com"]
root = "/var/www/example.com/web"
tls = { cert = "/etc/ssl/example.com/fullchain.pem", key = "/etc/ssl/example.com/privkey.pem" }
# port 80 beside it redirects to HTTPS (http, left out), as in the recipe above
```

**What it does.** A client that asks for one of the site's names gets this certificate;
`fullchain.pem` is the certificate first, then the intermediates, in PEM. `agensio -t` loads the
pair as the start does and names a site whose files do not load (missing, not PEM, a key that is
not the certificate's): its file is set aside, or for a site of the main file the configuration is
refused. The certificate must name every name in
`server_name`: visitors of one it leaves out get a certificate error, then `421`, and `agensio -t`, the
error log and health (`certificate_names_missing`) name it. They also say when the certificate has expired or is
not valid yet, which every browser refuses. A new one may be put in place before its first day: the server serves the
one it has until then ([tls.md](../tls.md) 3.1). It checks the
files every hour and loads a renewed certificate by itself, without a reload; your ACME client's
renewal hook can run `agensio ctl cert-renew example.com --yes` to load it at once. It reads the
files as the account the server runs as, not as root, so with a key only root can read this site is not
served (since 0.1.0-alpha.176; before, a start read it as root and no later load did); hence the group read above. `agensio -t` and health (`tls_key_unreadable`) say so
ahead of time, with the `chgrp` and `chmod` lines for every directory and file on the way. Before
0.1.0-alpha.64 that refused every reload. Sites with automatic and with managed
certificates share one listener.

**Check it.**

```sh
agensio -t -c /etc/agensio/agensio.toml && agensio reload
agensio ctl sites                                     # the site's certificate: issuer, names, days left
agensio ctl health                                    # warns of a name the certificate leaves out, and 14 days before it expires
openssl s_client -connect example.com:443 -servername www.example.com </dev/null 2>/dev/null | openssl x509 -noout -subject -enddate
```

**On a managed site.** The files must exist first:

```sh
agensio ctl site-create --domain example.com --alias www.example.com --app static --root /var/www/example.com/web --user example --cert /etc/ssl/example.com/fullchain.pem --key /etc/ssl/example.com/privkey.pem --yes --reason "certificate from our CA"
```

**MCP:** `site_create` or `site_update` with `https` = `{"cert": "/etc/ssl/example.com/fullchain.pem", "key": "/etc/ssl/example.com/privkey.pem"}`.

**Reference:** [TLS](../configuration.md#14-tls),
[Which site answers a request](../configuration.md#1b-which-site-answers-a-request),
[TLS certificates](../tls.md#3-your-own-certificate-files).

## Certificates from certbot

**When:** certbot already manages the host's certificates, or a site needs a wildcard
certificate (`*.example.com`), which takes DNS-01: certbot does it with a plugin for your DNS
provider, agensio's own client does not. For names that resolve here with port 80 open,
`tls = "auto"` needs no certbot at all.

```sh
# A wildcard over DNS-01 (Cloudflare's plugin here; certbot has one for most DNS providers).
certbot certonly --dns-cloudflare --dns-cloudflare-credentials /root/.secrets/cloudflare.ini \
  -d example.com -d '*.example.com' --deploy-hook 'agensio ctl cert-renew example.com --yes --reason certbot'
# certbot makes live/ and archive/ 0700 and the key 0600; the server's account reads them after the start.
chmod 0755 /etc/letsencrypt/live /etc/letsencrypt/archive
chgrp agensio /etc/letsencrypt/live/example.com/privkey.pem && chmod 640 /etc/letsencrypt/live/example.com/privkey.pem
agensio -t -c /etc/agensio/agensio.toml   # names anything on the way still closed to it, with the line to run
```

```toml
# /etc/agensio/sites.d/example.com.toml
[[site]]
server_name = ["example.com", "www.example.com"]
root = "/var/www/example.com/web"
tls = { cert = "/etc/letsencrypt/live/example.com/fullchain.pem", key = "/etc/letsencrypt/live/example.com/privkey.pem" }
```

```toml
# /etc/agensio/sites.d/shop.example.com.toml: another site under the same wildcard
[[site]]
server_name = ["shop.example.com"]
root = "/var/www/shop.example.com/web"
tls = { cert = "/etc/letsencrypt/live/example.com/fullchain.pem", key = "/etc/letsencrypt/live/example.com/privkey.pem" }
```

**What it does.** certbot proves the names through DNS and writes the certificate under
`/etc/letsencrypt/live/example.com/`, links to the current files in `archive/`. Both sites serve
it; a site lists its names exactly (`server_name` takes no `*.` pattern), and the wildcard covers
each of them. When certbot renews it points the links at new files, and agensio loads them by
itself within the hour; the deploy hook, which certbot runs after each renewal and keeps for the
next ones, makes it at once. One `cert-renew` loads the files for every site that names them.

Easy to get wrong: the server starts as root and then runs as `agensio`, and every load after
the start reads the files as `agensio`, the start too for a site file in `sites.d`. With certbot's
own modes such a site is set aside, and one of the main file would serve the start's certificate
until it expired; the two commands above open the directories (certbot's own documentation
suggests `0755` for them) and give the key the server's group, which certbot keeps on every
renewal. `agensio -t` and health (`tls_key_unreadable`) name whatever is still closed, with the
lines that open it.

An existing certbot that renews with `--webroot` works through agensio too: Let's Encrypt asks
over port 80, and the site's plain port serves `/.well-known/acme-challenge/` from the site before
it redirects anything else, so the file certbot wrote is answered there, also for a certificate
the site does not have yet. With `-w` pointing at the site's own root nothing more is needed; with
certbot's own directory a location maps it. agensio answers its own orders' tokens first, so this
never disturbs a `tls = "auto"` site.

```toml
# On each site the certificate covers, for: certbot renew --webroot -w /var/lib/letsencrypt/webroot
[[site.location]]
path = "/.well-known/acme-challenge/"
alias = "/var/lib/letsencrypt/webroot/.well-known/acme-challenge/"
```

**Check it.**

```sh
agensio ctl cert-renew example.com --yes     # "loaded the certificate valid until ...", or "unchanged"
certbot renew --dry-run                      # the renewal itself works
agensio ctl site shop.example.com            # tls.served: the certificate in memory, same_as_disk true
agensio ctl sites                            # every site's certificate at once, on disk and served
agensio ctl status                           # certificate_watch: the hourly check of the files, its last and next run
agensio ctl health                           # certificate_not_loaded or tls_key_unreadable if something waits
```

**On a managed site.** `site-create` with `--cert` and `--key` naming the files under
`/etc/letsencrypt/live/`; the webroot location goes into the site's root additions file
(`site-show` names it), since no field of `site-update` writes a location.

**MCP:** `site_create` with `https` = `{"cert": "/etc/letsencrypt/live/example.com/fullchain.pem",
"key": "/etc/letsencrypt/live/example.com/privkey.pem"}`; `cert_renew` loads renewed files at once;
`health_check` for what waits.

**Reference:** [TLS certificates](../tls.md#34-certbot), [TLS](../configuration.md#14-tls).

## One canonical host

**When:** the site should live at one name, `www.example.com` here, and the other name should
send visitors and search engines there with a single redirect.

```toml
# /etc/agensio/agensio.toml: the main file, root's (once per host)
include = ["sites.d/*.toml"]

[server]
acme = { email = "admin@example.com" }
```

```toml
# /etc/agensio/sites.d/example.com.toml
[[site]]
server_name = ["example.com", "www.example.com"]
canonical = "www.example.com"          # the other names redirect here
root = "/var/www/example.com/web"
tls = "auto"                           # one certificate for both names: browsers check it before they follow a redirect
```

**What it does.** `https://example.com/x?y`, `http://example.com/x?y` and
`http://www.example.com/x?y` all answer `308` to `https://www.example.com/x?y`, one hop each (scheme
and host together), kept by browsers for a day so a wrong choice is undone within one; only
`https://www.example.com` serves the site. Swap the names to make the bare name canonical. Choose
once: search engines treat the two as separate hosts and rank neither higher, but changing the
choice later costs months of settling and logs every visitor out (cookies belong to a host). Tell
the application the same address (WordPress `home` and `siteurl`, Laravel `APP_URL`, Drupal
`$base_url`), or it redirects back and the two loop. With `hsts` a plain request for the
bare name goes to its own HTTPS first and then to `www`, so the bare name learns HSTS too. A domain
you moved away from entirely is another site with one rule from `/` to the new host (the recipe
below).

**Check it.**

```sh
curl -sI 'http://example.com/x?y=1' | grep -i location      # https://www.example.com/x?y=1
curl -sI 'https://example.com/x?y=1' | grep -i location     # the same
curl -sI https://www.example.com/ | head -1                 # 200
```

**On a managed site.** `--canonical` names the domain or one of its aliases:

```sh
agensio ctl site-create --domain example.com --alias www.example.com --canonical www.example.com --app static --root /var/www/example.com/web --user example --https auto --yes --reason "canonical www"
agensio ctl site-update example.com --canonical example.com --yes --reason "the bare name instead"
```

The domain, its `www.` form and names below it need no more than that. An alias of another domain
(`example.org` on `example.com`) is different: whether `canonical` names it, or it is one of the names
sent to `example.com`, visitors of one domain end on another, so the change waits for a person's code
from an authenticator app ([approvals.md](../approvals.md)). An alias of another domain on a site with no
`canonical` and no redirect to a host needs none.

**MCP:** `site_create` or `site_update` with `canonical` = `"www.example.com"` (`""` clears it).

**Reference:** [HTTPS only](../configuration.md#https-only), where the same shape is explained,
and [redirects.md](../redirects.md) 3.

## Pages and sections that moved, and a domain that moved

**When:** addresses changed in a redesign or a move, and old links, bookmarks and search engines
should land on the new ones.

```toml
# /etc/agensio/agensio.toml: the main file, root's (once per host)
include = ["sites.d/*.toml"]

[server]
acme = { email = "admin@example.com" }
```

```toml
# /etc/agensio/sites.d/example.com.toml
[[site]]
server_name = ["example.com"]
root = "/var/www/example.com/web"
tls = "auto"

[[site.redirect]]
from = "/blog"                 # the section and everything below it: /blog/2024/x -> /news/2024/x
to = "/news"
status = 301

[[site.redirect]]
from = "/about-us"
match = "exact"                # this page alone
to = "/about"
status = 301

[[site.redirect]]
from = "/?p=123"               # WordPress's plain permalinks: the page was in the query
match = "exact"
to = "/2024/hello-world/"
status = 301

[[site.redirect]]
from = "/contact/send"         # a form handler that moved: 308 keeps the POST a POST
match = "exact"
to = "/api/contact"
status = 308

[[site.redirect]]
from = "/press-2019"
status = 410                   # gone, nothing replaces it
```

```toml
# /etc/agensio/sites.d/old-shop.com.toml: a domain that moved, kept for a year or more
[[site]]
server_name = ["old-shop.com", "www.old-shop.com"]
tls = "auto"                   # its https:// links show the redirect, not a certificate error

[[site.redirect]]
from = "/"
to = "https://shop.example.com"
status = 301
```

**What it does.** `/blog/2024/x?y=1` answers `301` to `/news/2024/x?y=1`, `/blogger` is served (only
whole segments match), `/?p=123&utm_source=x` goes to `/2024/hello-world/` (the parameters a rule
names must be there, others are ignored, and the old query is dropped), a POST to `/contact/send`
is resent to `/api/contact`, and anything under `/press-2019` is `410 Gone`. The most specific rule
decides, never the order they are written in, and matching is case-sensitive. A plain-HTTP request
takes scheme and rule in one hop: `http://www.old-shop.com/item/7` answers `301` to
`https://shop.example.com/item/7`. Permanent redirects carry `Cache-Control: max-age=86400`, so a
mistake is undone within a day (`cache = "30d"` once the rule is right); use `302` or `307` while
testing. Easy to get wrong: a rule to a path another rule redirects again is a chain (`agensio
-t` names it); sending every old page to the home page (`from = "/"` with `remainder = "drop"`)
looks like a soft 404 to search engines.

**Check it.**

```sh
agensio -t -c /etc/agensio/agensio.toml       # refuses loops and duplicates, notes chains
curl -sI 'https://example.com/blog/2024/x?y=1' | grep -iE '^(HTTP|location|cache-control)'
curl -sI 'http://www.old-shop.com/item/7' | grep -i location     # https://shop.example.com/item/7, one hop
```

**On a managed site.** The flags give the target and the status as the last two words; given
together they replace the site's rules. `path-check` with proposed rules is a preview that
changes nothing.

```sh
agensio ctl path-check example.com /blog/2024/x --redirect "/blog /news 301"          # the preview first
agensio ctl site-update example.com --redirect "/blog /news 301" --redirect-exact "/about-us /about 301" --gone /press-2019 --yes --reason "the redesign's moves"
agensio ctl site-update example.com --redirects-file moves.json --yes --reason "the old site's sitemap"   # [{"from": ..., "to": ..., "status": 301}, ...]
agensio ctl path-check example.com /blog/2024/x                                         # the rule, the Location, the one hop
```

**MCP:** `site_update` with `redirects` = `[{"from": "/blog", "to": "/news", "status": 301}, ...]`
(the list whole, `[]` clears it); `path_check` with `redirects` to preview; `site_show` lists them.

**Reference:** [Path redirects](../configuration.md#14b-path-redirects-siteredirect),
[redirects.md](../redirects.md) 5 and 6.

## An address kept while its files moved

**When:** files moved on disk, or were always kept somewhere else, and the addresses visitors
know must go on answering as they are: no redirect, nothing in the address bar changes. (When the
visitor should learn the new address, it is a redirect: the recipe above.)

```toml
# /etc/agensio/agensio.toml: the main file, root's (once per host)
include = ["sites.d/*.toml"]

[server]
acme = { email = "admin@example.com" }
```

```toml
# /etc/agensio/sites.d/example.com.toml
[[site]]
server_name = ["example.com"]
root = "/var/www/example.com/web"
tls = "auto"

[[site.rewrite]]
from = "/downloads"            # the section: /downloads/2024/report.pdf is the file archive/2024/report.pdf
to = "/archive"

[[site.rewrite]]
from = "/about"
match = "exact"                # this address alone
to = "/pages/about.html"

[[site.rewrite]]               # a pattern describes the whole path; its groups are placed in `to`
match = "regex"
from = '^/photos/(\d{4})/([\w-]+)\.jpg$'
to = "/media/$1/full/$2.jpg"
```

**What it does.** `/downloads/2024/report.pdf` answers `200` with the file
`archive/2024/report.pdf`, `/downloadsx` is untouched (only whole segments match), `/about` is the
file `pages/about.html`, and `/photos/2024/harbour.jpg` is `media/2024/full/harbour.jpg`. A rule is
asked once and its result is never matched again, so rules cannot loop and need no flags. Which
rule decides: an exact rule, else the first pattern in the order written, else the longest
prefix. The site's `refuse` patterns, address rules and password rules judge the address asked
for and then the path it became, so a rule never opens what the site protects. Easy to get wrong:
a pattern is the whole path from its first `/` (a rule copied from an `.htaccess` file gets the
slash and its directory put back, and `agensio -t` refuses one that could never match); `$10` is
written `${10}`; a directory reached through a rule is redirected to the address asked for with
its `/` added (`/downloads` to `/downloads/`), which a prefix rule takes and an exact rule does
not, so map a directory with a prefix rule.

**Check it.**

```sh
agensio -t -c /etc/agensio/agensio.toml       # refuses a pattern that cannot match, notes a rule another one hides
curl -sI https://example.com/downloads/2024/report.pdf | grep -iE '^(HTTP|location)'   # 200, no Location
agensio ctl path-check example.com /photos/2024/harbour.jpg    # the rule, the path it became, the file that answers
agensio ctl path-check example.com /downloads                  # the redirect to /downloads/, and what answers that
```

**On a managed site.** The flags give the target as the last word; given together they replace
the site's rules, in the order given. A change to the rules waits for a person's code from an
authenticator app ([approvals.md](../approvals.md)), so check the list with `path-check` first: with
proposed rules it is a preview that changes nothing.

```sh
agensio ctl path-check example.com /photos/2024/harbour.jpg --rewrite-regex '^/photos/(\d{4})/([\w-]+)\.jpg$ /media/$1/full/$2.jpg'   # the preview first
agensio ctl site-update example.com --rewrite "/downloads /archive" --rewrite-exact "/about /pages/about.html" --rewrite-regex '^/photos/(\d{4})/([\w-]+)\.jpg$ /media/$1/full/$2.jpg' --yes --reason "the old addresses kept"
agensio ctl site-update example.com --no-rewrites --yes --reason "the rules are no longer needed"
```

**MCP:** `site_update` with `rewrites` = `[{"from": "/downloads", "to": "/archive"}, {"from":
"/about", "match": "exact", "to": "/pages/about.html"}, ...]` (the list whole, in its order, every
value a text, `[]` clears it); `path_check` with `rewrites` to preview and to name the rule that
took a path and what it became; `site_show` lists them.

**Reference:** [Rewrite rules](../configuration.md#14d-rewrite-rules-siterewrite),
[design-rewrite.md](../design-rewrite.md).

## Several sites on one address, and the catch-all

**When:** one host serves several domains on the same ports, and you decide what a request for
any other name, or for the bare IP address, gets.

```toml
# /etc/agensio/agensio.toml: the main file, root's (once per host)
include = ["sites.d/*.toml"]

[server]
listen_tls = ["[::]:443"]      # the addresses every site takes unless its file names its own (1c)
listen_plain = ["[::]:80"]     # IPv4 and IPv6 on one socket each; a site without tls, and the redirect port
acme = { email = "admin@example.com" }
```

```toml
# /etc/agensio/sites.d/example.com.toml
[[site]]
server_name = ["example.com", "www.example.com"]
root = "/var/www/example.com/web"   # no listen: the server's [::]:443, and [::]:80 redirecting to HTTPS
tls = "auto"
```

```toml
# /etc/agensio/sites.d/docs.example.com.toml
[[site]]
server_name = ["docs.example.com"]
root = "/var/www/docs.example.com/web"
tls = "auto"                   # a certificate of its own, chosen by the name the client asks for
```

```toml
# /etc/agensio/sites.d/default.toml: replaces the package's catch-all
[[site]]
server_name = ["*"]            # every Host no other site on this address lists, and requests by IP address
listen = ["[::]:80"]           # its own: the plain port alone, no certificate to offer by address

[[site.redirect]]
from = "/"
to = "https://www.example.com"
status = 302                   # for now: a catch-all's target may change
```

**What it does.** A request goes to the site that lists its Host, compared without regard to
case and without the port. Each site on the TLS port presents its own certificate, picked by
the name the client sends (SNI). A name no site lists is not served by whichever site happens
to come first. On port 80 it reaches the catch-all, here a redirect to the main site, and
without a catch-all it gets `421` with `Cache-Control: no-store`, so forged Host headers never
reach an application. On port 443 the handshake for an unknown name ends with
`unrecognized_name` and no other site's certificate is ever shown; a connection opened for one
certificate's names answers `421` for any other Host. A catch-all is `server_name = ["*"]`, or
`default = true` on a site that also lists its names, one per address: a second catch-all, or a
name two files claim on one address, sets one of the files aside (the next recipe). The package's
`sites.d/default.toml` is one (it serves `/var/www/html`), which is why this file takes its
name. On the TLS port a catch-all serves only clients that send no name, since an unknown name
ends the handshake, and `tls = "auto"` cannot have `*`. Monitors that check the bare address
need a catch-all or the host name.

**Check it.**

```sh
agensio ctl status                                          # each listener and its catch-all site, or null
curl -sI http://203.0.113.10/ | grep -i location             # by address: https://www.example.com/
curl -sI -H 'Host: other.example.com' http://203.0.113.10/ | grep -i location   # the same
curl -sI https://docs.example.com/ | head -1                 # 200 with docs.example.com's own certificate
```

**On a managed site.** Each `site-create` writes one domain's file with both sites, and warns
when it adds the first site to a listener without a catch-all. The catch-all itself stays a file
root writes by hand: `--domain` and `--alias` take host names, and `*` is refused.

**MCP:** `server_status` names each listener's catch-all site; `sites_list` marks it. An agent cannot
make one: it gives you the file above.

**Reference:** [Which site answers a request](../configuration.md#1b-which-site-answers-a-request).

## IPv6 for every site: the host's addresses

**When:** the host has an IPv6 address and every site should answer on both families; or the
sites were created before 0.1.0-alpha.120, when each managed file was written with its own
`listen = ["0.0.0.0:443"]`, and should follow the server from now on.

```toml
# /etc/agensio/agensio.toml: the main file, root's (once per host)
include = ["sites.d/*.toml"]

[server]
listen_tls = ["[::]:443"]      # one dual-stack socket per port: IPv4 and IPv6 clients alike
listen_plain = ["[::]:80"]     # restart-only: bound at start as root, so no reload ever binds a privileged port
acme = { email = "admin@example.com" }
```

```toml
# /etc/agensio/sites.d/example.com.toml: a site on the server's addresses names none
[[site]]
server_name = ["example.com", "www.example.com"]
root = "/var/www/example.com/web"
tls = "auto"
```

```sh
# The main file's keys first, and one restart (the server's [::] sockets open beside the sites'
# 0.0.0.0 ones, which keep every IPv4 connection of their port: visitors notice nothing):
agensio -t && systemctl restart agensio
# Files written before alpha.120 carry an address of their own: hand each back, all in one go (a site
# handed back answers over IPv6 only until the last leaves 0.0.0.0 and that socket closes):
agensio ctl site-update example.com --listen-default --yes --reason "the server's addresses"
agensio ctl site-update docs.example.com --listen-default --yes --reason "the server's addresses"
ss -ltnp | grep agensio            # *:443 and *:80 held by agensio, no 0.0.0.0 socket left
curl -4 -sS -o /dev/null -w '%{http_code} %{remote_ip}\n' https://example.com/
curl -6 -sS -o /dev/null -w '%{http_code} %{remote_ip}\n' https://example.com/
agensio ctl status                 # listeners [::]:443 and [::]:80, every site on them
agensio ctl health                 # no listen_ipv6_only, listen_ipv4_only or listen_family_split
```

**What it does.** The two keys are the addresses every site takes unless its file names its own
(`[::]` is the built-in default too, so a new install needs none of this). They are restart-only:
the server binds them at start, as root, before dropping privileges, which is why they come first:
a reload cannot bind the server's `[::]:443` once root is dropped, so in the other order the first
`--listen-default` is refused (`listen_unbound`). The kernel hands every IPv4 connection of a port
to a `0.0.0.0` socket while one exists, so a site handed back answers over IPv6 only until the last
site leaves `0.0.0.0` and that socket closes; `-t`, the dry run and health say `listen_family_split`
on each site that keeps one and `listen_ipv6_only` on each site cut off, the fix naming the sites
to hand back: do them all in one go. Where the host has no IPv6, or its IPv6
sockets take no IPv4 (`net.ipv6.bindv6only = 1`), the server binds `0.0.0.0` in place of, or
beside, `[::]` and says so (`ipv6_unavailable`). The firewall limits the package renders cover
IPv6 sources per /64, and the jails read IPv6 clients from the logs as they are.

**On a managed site.** `site_create` and `site_update` write no `listen` unless given
`listen_tls` or `listen_plain`; `--listen-default` (MCP: `listen_tls: ""`, `listen_plain: ""`)
hands a site with its own back. A site's own address is for one address of a host with several,
a loopback-only or another port, never a family: an address below 1024 the server does not hold
is refused with the way, since once the server dropped root only a restart can bind it.

**MCP:** `site_update` with `listen_tls: ""` and `listen_plain: ""`; `server_status` lists the
listeners; `health_check` for `listen_family_split`, `listen_ipv6_only`, `listen_ipv4_only` and `ipv6_unavailable`.

**Reference:** [The server's addresses and a site's own](../configuration.md#1c-the-servers-addresses-and-a-sites-own),
[Reload without restart](../configuration.md#12b-reload-without-restart).

## A mistake in one site's file

**When:** a host with many sites, one file each under `sites.d/`, and an edit to one of them
goes wrong: a misspelt key, a broken TOML line, a name another site already answers on the same
address, a root additions file left writable by its group. You want the other sites untouched
and the mistake named.

**What it does.** Each file under `sites.d/` loads on its own; the main file
(`agensio.toml`) is still all or nothing. A file that does not load is set aside with all its
sites, and everything else loads:

- at start its sites are not served and the server starts with the others, so a reboot never
  takes the whole host down for one file (the packaged unit runs `agensio -t` first, which
  warns and passes);
- on reload a file whose sites were being served keeps serving the version that loaded before,
  and the other files' changes apply, certificate renewals included; fix the file and reload;
- a site whose root additions file or password users file does not load is set aside whole,
  never served without the rule that protected part of it;
- a site with its own account (`user`) that breaks a hosting rule (a root others can write
  into, a credential file readable by others, a socket of another account) is set aside too;
  on reload it keeps its running version only when that version passes the rules, so a root
  opened to others while it serves takes that site down until it is fixed (health
  `hosting_rule`, with the `chown` or `chmod` to run);
- a site whose certificate or key does not load (not PEM, a key that is not the certificate's,
  unreadable) is set aside too; on reload a served one keeps the certificate it loaded before;
- when two files claim one name (or both a catch-all) on one address, the one already serving
  keeps it and the other is set aside, at a restart too (the server keeps a record of the files
  it serves); between files neither served, the later in alphabetical order yields;
- a name stays with its file while the file is set aside: a duplicate that yielded to it does
  not take the name over at the next start without its rules, the name answers `421` until the
  file loads.

Each file set aside is a line in the error log at every start and reload and an error in
health (`site_file_held_back`) with the loader's own message, for example `unknown key 'refsue'
(did you mean 'refuse'?)`, and whether the old version still serves.

**Check it.**

```sh
agensio -t -c /etc/agensio/agensio.toml            # exit 0: "warning: ... set aside, its sites not loaded: ..."
agensio -t --strict -c /etc/agensio/agensio.toml   # exit 1 for the same, for scripts and CI
agensio ctl health                                 # site_file_held_back: the file, the error, what serves meanwhile
cat /var/lib/agensio/.server/served                # the site files served, by which a restart settles a conflict as the last reload did
agensio ctl validate                               # held_back: what the next reload would set aside
```

**On a managed site.** The tools never leave a managed file set aside: `site-create`,
`site-update` and `site-enable` reload with their own file required to load, and when it would
not they undo the change (a new file removed, the previous version put back) and answer with
the loader's error. A hand-written file or a root additions file is fixed by root, then
`agensio reload`.

**MCP:** `health_check` and `config_validate` name each file set aside; `reload` lists them in
its answer.

**Reference:** [One broken site file never stops the others](../configuration.md#12c-one-broken-site-file-never-stops-the-others).

## Long cache lifetimes for assets, and HSTS

**When:** the site's build writes assets with a content hash in the name
(`app.3f9a1c2b.js`), so a browser may keep them for a year, and the site is on HTTPS for good.

```toml
# /etc/agensio/agensio.toml: the main file, root's (once per host)
include = ["sites.d/*.toml"]

[server]
acme = { email = "admin@example.com" }
```

```toml
# /etc/agensio/sites.d/example.com.toml
[[site]]
server_name = ["example.com", "www.example.com"]
root = "/var/www/example.com/web"
tls = "auto"
hsts = "1y"                    # Strict-Transport-Security: max-age=31536000 on every HTTPS answer of the site

[[site.response_headers]]
path = "/assets/"
when = "success"               # 2xx and 304 only: a missing asset's 404 is never kept for a year
set = { "Cache-Control" = "public, max-age=31536000, immutable" }
```

**What it does.** `hsts` puts `Strict-Transport-Security` on every answer the site gives over
HTTPS (pages, files, PHP, a proxied application, error pages and redirects), replacing one the
application sends itself, and never on a plain-HTTP answer. It is never on by default: once a
browser has seen it, it refuses plain http for that host until `max-age` runs out, so add it when
https is known to work. The value is that lifetime, seconds or a duration (`"1w"` for a first try,
`"1y"`, `"2y"`; `true`, which named none, is refused); `hsts = { max_age = "2y", subdomains = true }`
adds `includeSubDomains`, only when every subdomain has https too, best raised in stages from `"5m"`
([redirects 4.4](../redirects.md#44-subdomains)). Removing the line later does not
undo it for browsers that saw it: `hsts = 0` tells each returning browser to forget it, and stays
until the old lifetime has run out (on a managed site `--no-hsts` does that by itself and names the
date, [redirects 4.5](../redirects.md#45-turning-it-off)). Deciding against it is `hsts = "application"`
when the application sets HSTS itself (its field goes out unchanged), or `hsts = "none"` for none on any
answer, an application's own removed ([redirects 4.2](../redirects.md#42-when-health-suggests-it-and-the-two-decisions-without-a-lifetime)).
A `[[site.response_headers]]`
rule cannot send HSTS: it is the site's `hsts` key, on every HTTPS answer of the site. The `Cache-Control` rule is on every successful answer under `/assets/`, a `304`
revalidation included, whichever location serves it, and replaces a lifetime the application or a
preset sends there; a 404 carries none (a lifetime without `when = "success"` is refused at load).
It never loosens an application's answer: its `no-store`, `private` or `no-cache` stands, and an
answer that sets a cookie or answers a request with `Authorization` gets the lifetime as `private`,
so no CDN hands it to the next visitor ([response headers, 2.4](../headers.md#24-cache-fields-when--success-and-what-the-application-says)).
`immutable` belongs only on names that change when the content does; give other directories a
short `max-age`, or nothing. A response field is always such a rule, decided by the address
asked for (a location's `add_headers`, which reached only that location's answers, is gone since
0.1.0-alpha.161; [response headers](#security-fields-by-path)).

**Check it.**

```sh
curl -sI https://example.com/ | grep -i strict-transport
curl -sI https://example.com/assets/app.3f9a1c2b.js | grep -i -e cache-control -e strict-transport
agensio ctl path-check example.com /assets/app.3f9a1c2b.js   # each field and the rule that decides it
```

**On a managed site.** `--hsts 1y` writes `hsts = "1y"` as above (`--hsts-subdomains` adds
`includeSubDomains`; at most two years); `--cache` writes the rule above for a directory,
`Cache-Control: public, max-age=N` on its successful answers, and `,immutable` after the seconds
adds `immutable` (0.1.0-alpha.101) for a directory whose names change with their content. A file
missing there is a 404 and never the front controller's page, which browsers would keep for the
lifetime; a directory whose files the application makes on request takes the rule through
`--response-header` instead. On a site where every `.php` runs, add `--refuse '/assets/**/*.php'` when
none may run in that directory.
A `response_headers` rule naming `Cache-Control`
at the same directory is refused: one of the two says it. Each flag replaces its own part of the site's rules and keeps the others
(passwords, address rules, refused paths; before 0.1.0-alpha.61 `--cache` alone dropped them):

```sh
agensio ctl site-update example.com --hsts 1y --cache /assets/=31536000,immutable --yes --reason "long-lived assets, HSTS"
```

**MCP:** `site_update` with `hsts: "1y"` and `rules` = the site's current rules from `site_show`
with `"cache": [{"path": "/assets/", "max_age": 31536000, "immutable": true}]` added: the tool
replaces the whole rules object, so a part left out is removed. Another field on one path (a
lifetime on every answer of the path, a 404 too, or a field that is not a cache one) is a rule in
`site_update`'s `response_headers`, the same `[[site.response_headers]]` as above ([response
headers](#security-fields-by-path)).

**Reference:** [Response headers](../configuration.md#14c-response-headers-siteresponse_headers),
[Locations](../configuration.md#6-locations-the-reference),
[HTTPS only](../configuration.md#https-only), [application rules](../configuration.md#15-control-socket) (`rules.cache`).

## A year for hashed names, minutes for the rest of a directory

**When:** a build writes names that carry their content's hash beside names that do not, in one
directory: Vite's `public/build/assets/app-B-Oa6b95.css` beside `public/build/manifest.json`,
Django's `collectstatic` keeping `base.css` beside `base.55e7cbb9ba48.css`. A year on the whole
directory would keep the plain names in browsers after they change; a few minutes on all of it
asks the server again for files that never change.

```toml
# /etc/agensio/sites.d/example.com.toml
[[site]]
server_name = ["example.com", "www.example.com"]
root = "/var/www/example.com/web"

[[site.response_headers]]
path = "/build/"                                     # every file of the build: five minutes
when = "success"
set = { "Cache-Control" = "public, max-age=300" }

[[site.response_headers]]
path = '^/build/assets/.+-[A-Za-z0-9_-]{8}\.[a-z0-9]+$'     # Vite's name-<8 characters>.ext: a year
match = "regex"
when = "success"
set = { "Cache-Control" = "public, max-age=31536000, immutable" }
```

**What it does.** The first rule covers the directory; the second is a pattern of the whole path and
decides `Cache-Control` for the paths it takes: for each field an exact rule decides first, then a
pattern, then the longest prefix. So `/build/assets/app-B-Oa6b95.css` gets the year and
`/build/manifest.json` the five minutes, and any other field a rule gives `/build/` reaches both.
`when = "success"` keeps a missing file's 404 out of caches. The pattern belongs to the tool that
writes the names; write it in single quotes, so its backslashes stay, from `^/` to `$`
([pattern syntax](../configuration.md#14d-rewrite-rules-siterewrite)):

| Build tool | Its names | The pattern's `path` |
|---|---|---|
| Vite (Laravel, Statamic, most front ends) | `app-B-Oa6b95.css` | `'^/build/assets/.+-[A-Za-z0-9_-]{8}\.[a-z0-9]+$'` |
| Django's ManifestStaticFilesStorage (Wagtail) | `base.55e7cbb9ba48.css` | `'^/static/.+\.[0-9a-f]{12}\.[^./]+$'` |
| webpack's `[name].[contenthash].js` | `main.4c9a1b7e2f3d5a6b8c0e.js` | `'^/assets/.+\.[0-9a-f]{20}\.[^./]+$'` |

Easy to get wrong: a pattern that also takes a name without a hash (`app.css`, `index.html`), whose
old content browsers would then keep for a year; `agensio -t`, the error log and health say so
(`header_pattern_plain_name`). Vite's form cannot tell a hash from a word of eight letters after a
dash (`menu-language.css`), so give such a file another name; the pattern covers `assets/` alone,
where Vite writes nothing but its hashed names, so plain names beside it (`/build/manifest.json`,
`/build/logo-original.svg`) keep the directory's five minutes. A pattern keeps the case of its
letters, where a prefix takes any. Several patterns are asked in the order they are written.

**Check it.**

```sh
curl -sI http://example.com/build/assets/app-B-Oa6b95.css | grep -i cache-control   # max-age=31536000, immutable
curl -sI http://example.com/build/manifest.json | grep -i cache-control              # max-age=300
agensio ctl path-check example.com /build/assets/app-B-Oa6b95.css                     # response_headers: each field and the rule that decides it
```

**On a managed site.** The same two rules, from a JSON list:

```sh
cat > rules.json <<'EOF'
[{"path": "/build/", "when": "success", "set": {"Cache-Control": "public, max-age=300"}},
 {"path": "^/build/assets/.+-[A-Za-z0-9_-]{8}\\.[a-z0-9]+$", "match": "regex", "when": "success",
  "set": {"Cache-Control": "public, max-age=31536000, immutable"}}]
EOF
agensio ctl site-update example.com --response-headers-file rules.json --yes --reason "a year for hashed names"
```

**MCP:** `site_update` with `response_headers` set to that list, the site's other rules beside them (the
list is sent whole); `path_check` with the same list shows the answer before anything changes.

**Reference:** [Response headers](../configuration.md#14c-response-headers-siteresponse_headers),
[headers.md](../headers.md) 3.5.

## The security baseline a preset site gets

**When:** you want to know which security fields a site sends without any rule, or a site must send
none of them.

```toml
# /etc/agensio/agensio.toml: the main file, root's (once per host)
include = ["sites.d/*.toml"]

[server]
acme = { email = "admin@example.com" }
```

```toml
# /etc/agensio/sites.d/example.com.toml
[[site]]
server_name = ["example.com"]
root = "/var/www/example.com/web"
app = "wordpress"
php = { socket = "unix:/run/php/php-fpm.sock" }
tls = "auto"

[[site]]
server_name = ["docs.example.com"]
root = "/var/www/docs.example.com/web"
app = "static"
tls = "auto"

[[site]]
server_name = ["legacy.example.com"]
root = "/var/www/legacy.example.com/web"
app = "static"
response_headers_baseline = false                       # the baseline off for this site
tls = "auto"
```

**What it does.** A site with `app` gets, without a rule, only what cannot break a page that works
today: `Referrer-Policy: strict-origin-when-cross-origin` on every answer that has none (WordPress's
own on its admin pages wins), `X-Content-Type-Options: nosniff` on the files and error pages agensio
serves (never on what PHP answers, where a script sent with the wrong type would stop working), and
no `X-Powered-By`. The static site also sends `Cache-Control: no-cache` on its HTML pages, so a deploy
shows at once (browsers revalidate and get a `304` when nothing changed). A frame field, a
Content-Security-Policy and `nosniff` on PHP's answers are left out: each can break a working page
(the next recipe adds them where you know it does not). A `[[site.response_headers]]` rule naming one
of these fields decides instead; `response_headers_baseline = false` turns the whole baseline off, and a site
without `app` gets none.

**Check it.**

```sh
agensio -t --explain -c /etc/agensio/agensio.toml | grep 'security baseline'   # one comment per site that has it
agensio ctl path-check docs.example.com /index.html                           # each field, "(baseline static)"
curl -sI https://docs.example.com/ | grep -iE '^(referrer-policy|x-content-type-options|cache-control)'
```

**On a managed site.** The baseline is on for every managed site (a static one names `app =
"static"` in its file since 0.1.0-alpha.94, at its next change); it is turned off, and back on, by
one field (MCP `site_update` with `response_headers_baseline: false`, `null` back on):

```sh
agensio ctl site-update legacy.example.com --no-response-headers-baseline --yes --reason "the application sends its own"
agensio ctl site-update legacy.example.com --response-headers-baseline --yes
```

**Reference:** [Response headers](../configuration.md#14c-response-headers-siteresponse_headers),
[headers.md](../headers.md) 4.

## Security fields by path

**When:** the site should send the same security fields on every answer, PHP pages and error
pages too, with one path that differs (a page other sites may frame), and drop what the
application discloses about itself.

```toml
# /etc/agensio/agensio.toml: the main file, root's (once per host)
include = ["sites.d/*.toml"]

[server]
acme = { email = "admin@example.com" }
```

```toml
# /etc/agensio/sites.d/example.com.toml
[[site]]
server_name = ["example.com"]
root = "/var/www/example.com/web"
app = "php"
php = { socket = "unix:/run/php/php-fpm.sock" }
tls = "auto"

[[site.response_headers]]
path = "/"
set = { "Referrer-Policy" = "strict-origin-when-cross-origin", "X-Content-Type-Options" = "nosniff" }
default = { "X-Frame-Options" = "SAMEORIGIN" }   # the application's own wins where it sends one
remove = ["X-Powered-By"]

[[site.response_headers]]
path = "/embed/"
remove = ["X-Frame-Options"]                     # only this field changes below /embed/
```

**What it does.** Every answer of the site, a static file, a PHP page, agensio's own 404 or 403,
gets `Referrer-Policy` and `nosniff` (`set`: an application's own copy is replaced, so the browser
never sees two), `X-Frame-Options: SAMEORIGIN` where the application sent none (`default`), and no
`X-Powered-By`. Below `/embed/` the frame field is removed and the other two stay: per field the
most specific rule naming it decides, and the order of the rules does not matter, unlike nginx,
where an `add_header` in a nested block drops every field inherited from above. Easy to get wrong:
a `Content-Security-Policy` on an application site belongs in `default` (`set` would replace the
application's own policy, `-t` notes it), and a cache lifetime needs `when = "success"`. With `app` the
site already has the baseline of the recipe above; these rules decide over it, so `nosniff` here
reaches PHP's answers too, a choice made knowing the application's scripts carry their types.

**Check it.**

```sh
agensio -t -c /etc/agensio/agensio.toml      # refuses a field the server owns, a variable, a lifetime on errors
curl -sI https://example.com/missing | grep -iE '^(referrer-policy|x-content-type-options|x-frame-options)'
curl -sI https://example.com/embed/w.html | grep -ic x-frame-options     # 0
```

**On a managed site.** The same rules through `site_update` (0.1.0-alpha.94): MCP `response_headers`
with the rules as objects, or the flags, which make the whole list (one prefix rule per path):

```sh
agensio ctl site-update example.com \
    --response-header "/ set Referrer-Policy=strict-origin-when-cross-origin" \
    --response-header "/ set X-Content-Type-Options=nosniff" \
    --response-header "/ default X-Frame-Options=SAMEORIGIN" \
    --response-header-remove "/ X-Powered-By" \
    --response-header-remove "/embed/ X-Frame-Options" --yes --reason "security fields"
agensio ctl site example.com                     # response_headers: the list in the form site_update takes
agensio ctl path-check example.com /             # each field's decision, and response_headers_offer
```

The agent offers what the baseline leaves out one field at a time, with what each could break (a
frame field only after asking whether another site embeds the pages), never all at once
([headers.md](../headers.md) 6). Health's `response_headers_suggested` names what a live HTTPS
site's home page goes without, the application's own fields counted; a field the user refuses is
recorded so it is no longer suggested (in a site file, `response_headers_offer_declined =
["X-Frame-Options"]`):

```sh
agensio ctl health                                                    # response_headers_suggested, per site
agensio ctl site-update example.com --decline-response-header X-Frame-Options --yes --reason "posts are embedded elsewhere"
```

**Reference:** [Response headers](../configuration.md#14c-response-headers-siteresponse_headers),
[headers.md](../headers.md) 2.

## Fields by kind of file

**When:** some kinds of file need a field of their own wherever they are: an uploaded SVG can hold
JavaScript that would run as the site if the file is opened directly, and web fonts must be
loadable from another of your origins. Shopware, Joomla and FreshRSS ship the first, PrestaShop,
TYPO3 and Craft the second.

```toml
# /etc/agensio/agensio.toml: the main file, root's (once per host)
include = ["sites.d/*.toml"]

[server]
acme = { email = "admin@example.com" }
```

```toml
# /etc/agensio/sites.d/example.com.toml
[[site]]
server_name = ["example.com"]
root = "/var/www/example.com/web"
app = "php"
php = { socket = "unix:/run/php/php-fpm.sock" }
tls = "auto"

[[site.response_headers]]
path = "/"
endings = ["svg"]
set = { "Content-Security-Policy" = "script-src 'none'" }

[[site.response_headers]]
path = "/"
endings = ["woff", "woff2", "ttf", "otf"]
set = { "Access-Control-Allow-Origin" = "https://shop.example.com" }
```

**What it does.** Every SVG file agensio serves, under any directory, carries a policy that runs no
script, and every font a CORS field for the shop's origin. `endings` reads the file agensio
serves, after `try_files` and a directory's index, never the address: a page PHP makes is never
touched, whatever its URL ends with, and a missing file's 404 gets nothing. At one path a rule with
endings decides before one without, and a longer path before both. A rule's value is fixed text:
several allowed origins need the server to echo the request's `Origin` with `Vary: Origin`, which
is the application's, so a list in one field is refused, and so is `*` with credentials. Easy to
get wrong: `endings = ["php"]` on a PHP site is refused (PHP runs those files; a rule for PHP's
answers has no endings).

**Check it.**

```sh
agensio -t -c /etc/agensio/agensio.toml
curl -sI https://example.com/uploads/logo.svg | grep -i content-security-policy
curl -sI https://example.com/fonts/inter.woff2 | grep -i access-control-allow-origin
```

**On a managed site.** Rules with `endings` (or `match`, `when`) come from a JSON list, the same
objects MCP `site_update` takes as `response_headers`:

```sh
cat > rules.json <<'EOF'
[{"path": "/", "endings": ["svg"], "set": {"Content-Security-Policy": "script-src 'none'"}},
 {"path": "/", "endings": ["woff", "woff2", "ttf", "otf"], "set": {"Access-Control-Allow-Origin": "https://shop.example.com"}}]
EOF
agensio ctl site-update example.com --response-headers-file rules.json --yes --reason "fields by kind of file"
```

**Reference:** [Response headers](../configuration.md#14c-response-headers-siteresponse_headers),
[headers.md](../headers.md) 3.3.

## A single-page application

**When:** a client-side application (React, Vue, Svelte) routes on the browser, so
`/settings/profile` exists only for the script, and a reload on that URL must get the
application's shell.

```toml
# /etc/agensio/agensio.toml: the main file, root's (once per host)
include = ["sites.d/*.toml"]

[server]
acme = { email = "admin@example.com" }
```

```toml
# /etc/agensio/sites.d/app.example.com.toml
[[site]]
server_name = ["app.example.com"]
root = "/var/www/app.example.com/dist"
tls = "auto"
try_files = ["$uri", "$uri/", "/index.html"]   # a file, a directory's index, else the shell

[[site.location]]
path = "/assets/"
try_files = ["$uri", "=404"]   # a missing script is a 404, not the shell

[[site.response_headers]]
path = "/assets/"
when = "success"
set = { "Cache-Control" = "public, max-age=31536000, immutable" }
```

**What it does.** A path that is a file is served; any other path gets `/index.html` with
`200`, and the script draws the route. Without the `/assets/` location a missing or
mistyped bundle would get the shell too, HTML where the browser expects JavaScript, which
fails in the browser with a confusing error instead of a 404. The location gives `/assets/`
its own `try_files`, so a file missing there is `404`; with a year's lifetime there that matters
twice, since the shell would be kept a year under the bundle's address, and `-t` notes a long
lifetime on a path the fallback answers (`header_cache_over_fallback`). Plain HTTP on port 80 redirects to
https by itself (the second recipe).

**Check it.**

```sh
curl -s -o /dev/null -w '%{http_code} %{content_type}\n' https://app.example.com/settings/profile   # 200 text/html
curl -s -o /dev/null -w '%{http_code}\n' https://app.example.com/assets/missing.js                  # 404
agensio ctl path-check app.example.com /settings/profile                                            # the try_files steps to /index.html
```

**Reference:** [Static site](../configuration.md#1-static-site) (`try_files`),
[Locations](../configuration.md#6-locations-the-reference).

## An access log per site, and JSON logs

**When:** each site's traffic should be read on its own (by you, by the site's owner, by a
tool), or a log collector wants one JSON object per line.

```toml
# /etc/agensio/agensio.toml: the main file, root's (once per host)
include = ["sites.d/*.toml"]

[server]
acme = { email = "admin@example.com" }

[log]
access = "/var/log/agensio/access.log"   # every site without an access_log of its own
format = "json"                          # every access log; the default is "vhost_combined", which fail2ban reads
error = "/var/log/agensio/error.log"
level = "warn"
```

```toml
# /etc/agensio/sites.d/example.com.toml
[[site]]
server_name = ["example.com", "www.example.com"]
root = "/var/www/example.com/web"
tls = "auto"
access_log = "/var/log/agensio/sites/example.com.log"   # the port-80 redirects in the same file
```

**What it does.** Each site writes the file its `access_log` names, or the server-wide one;
`access_log = "off"` writes nothing for that site. Lines are buffered per worker and written
every second. A JSON line has `time`, `remote`, `host`, `method`, `target`, `proto`, `status`,
`bytes`, `referer` and `user_agent`, plus `user` behind a password and `upstream` (the outcome
of a PHP or proxied request) when there is one. The default, `vhost_combined`, is Apache's text
line with `host:port` in front (`example.com:443 203.0.113.7 - - [...] "GET / HTTP/1.1" 200 ...`),
so a shared file tells sites apart too, and a scan by bare address shows as `203.0.113.9:80`;
`combined` is the classic line without the prefix, for a pipeline that expects exactly it. The
format is one setting for every access log, and the trade-off of JSON is fail2ban: its filters
read the two combined forms, so with JSON no jail can count login attempts (`agensio ctl health`
says `fail2ban_log_format`). A site with its own
`user` gets its log made `agensio:<site group>` `0640` at start, so the account can read it; a site
without one `agensio:agensio`. The package's logrotate rule rotates `/var/log/agensio/*.log` and the
sites' own logs, `/var/log/agensio/sites/*.log` (where `site-create` puts them), keeping each site
log's group so the account goes on reading it, and sends `SIGUSR1`, which reopens every file; a log
elsewhere needs a rule of its own with the same `postrotate`. Where a log may be: `sites/<name>.log`
of the log directory for every site file; any path only in the main file, or in a site file of root's in a
folder that root alone can change, which `sites.d` is not
([section 11](../configuration.md#11-hosting-one-user-per-site)); the log's directory is then yours to
keep root's ([configuration guide 8c](../configuration.md#8c-where-a-log-may-be)).

**Check it.**

```sh
tail -f /var/log/agensio/sites/example.com.log
agensio ctl logs --site example.com --status all --since 10m     # read back, by site
agensio ctl logs-reopen --yes --reason "after moving a log"      # what SIGUSR1 does
```

**On a managed site.** A site created with a user gets its own log without asking:
`sites/<domain>.log` in the directory of `[log] access`, so `/var/log/agensio/sites/example.com.log`
with the package's main file. The format stays in the main file, root's.

**MCP:** `logs_query` with `site` and `status`; `logs_reopen` after a rotation.

**Reference:** [Logging](../configuration.md#8-logging),
[Hosting: one user per site](../configuration.md#11-hosting-one-user-per-site),
[fail2ban](../fail2ban.md).

## Requests kept out of the log, and fewer days kept

**When:** the site promises its visitors that some requests leave no record (a privacy notice: "the
server keeps no record of these requests"), or that its logs are gone after a week; or a monitor's
probe fills the log with lines nobody reads.

```toml
# /etc/agensio/agensio.toml: the main file, root's (once per host)
include = ["sites.d/*.toml"]

[server]
acme = { email = "admin@example.com" }

[log]
access = "/var/log/agensio/access.log"   # its directory's sites/ holds the sites' own logs
```

```toml
# /etc/agensio/sites.d/example.com.toml
[[site]]
server_name = ["example.com", "www.example.com"]
root = "/var/www/example.com/web"
tls = "auto"
access_log = "/var/log/agensio/sites/example.com.log"
access_log_exclude_paths = [
    "/api/notices/",   # every copy of the app fetches it daily; the privacy notice promises no record
    "/healthz",        # the load balancer's probe every 10 s
]
access_log_keep_days = 7   # rotated lines older than 7 days are deleted (logrotate keeps 14)
```

**What it does.** A request under `/api/notices/` or `/healthz` (and `/healthz/live`, never
`/healthzx`) writes no access-log line, on every method, and the error log's lines about it say `-`
where the client's address would be. The paths are matched on the cleaned path, the one routing
judges, so `/api/notices/../../wp-login.php` is logged as the login attempt it is. A login path, a
path behind a `[[site.auth]]` password and one an `[[site.access]]` rule restricts cannot be
excluded: the fail2ban jails count those, and the load says which rule is in the way. Every hour
agensio deletes the site's rotated files that hold a line older than 7 days (`example.com.log.7.gz`
and older); the current file is logrotate's, rotated daily. The days need the site's own log in
`sites/` beside `[log] access`, as a managed site with its own account has. The application keeps
whatever it logs itself; agensio's keys cover agensio's logs. Lines written before a path was
excluded stay until their file goes.

**Check it.**

```sh
curl -s -o /dev/null https://example.com/api/notices/1.json
sleep 1; grep -c '/api/notices/' /var/log/agensio/sites/example.com.log   # 0: no line for it
agensio ctl path-check example.com /api/notices/1.json                    # what answers it: unchanged
agensio ctl health                                                         # access_log_excluded names the paths
ls /var/log/agensio/sites/example.com.log*                                 # within the hour: nothing past .6.gz
```

**On a managed site.** Both are fields of `site-update` (and `site-create`); adding or widening a
path, or setting or lowering the days, waits for a person's approval, since less is kept and deleted
lines do not come back:

```sh
agensio ctl site-update example.com --access-log-exclude /api/notices/ --access-log-exclude /healthz --access-log-keep-days 7 --yes --reason "privacy notice"
agensio ctl site-update example.com --no-access-log-exclude --access-log-keep-days none --yes --reason "logs as before"   # does not wait
```

**MCP:** `site_update` with `access_log_exclude_paths` (the list sent whole) and
`access_log_keep_days`, then `approvals_ask`; `site_show` lists both.

**Reference:** [Fewer records](../configuration.md#8b-fewer-records-access_log_exclude_paths-access_log_keep_days),
[Logging](../configuration.md#8-logging), [Approvals](../approvals.md).

## Larger uploads for one site

**When:** one site takes large uploads (a media library, attachments) and the rest of the host
should keep the small default of 1 MB per request body.

```toml
# /etc/agensio/agensio.toml: the main file, root's (once per host)
include = ["sites.d/*.toml"]

[server]
acme = { email = "admin@example.com" }
```

```toml
# /etc/agensio/sites.d/blog.example.com.toml
[[site]]
server_name = ["blog.example.com"]
root = "/var/www/blog.example.com/web"
app = "wordpress"
user = "blog"
tls = "auto"
max_body_size = "64MB"         # this site only; the others keep [server] max_body_size (1MB)
```

**What it does.** A request body above the limit is answered `413` before the application sees
the request: up front when the client declares the length, as soon as the limit is passed when
it does not. The error log names the site, the size, the address and the limit
(`site blog.example.com: a request body of 80 MB from ... refused with 413: its max_body_size
is 64 MB`), the line to look for when someone says the upload "just fails". The limit holds on
HTTP/1.1, HTTP/2 and HTTP/3 alike. A body above 256 KB is spilled to an unlinked temporary file
on its way to PHP, so a large upload costs little memory. With `user` the site's
generated php-fpm pool takes the same value as `upload_max_filesize` and `post_max_size`:
`agensio pools` rewrites it and says when php-fpm needs a reload. A site on a php-fpm pool of
your own (`php = { socket = ... }`) needs those two raised in that pool as well.

**Check it.**

```sh
agensio -t -c /etc/agensio/agensio.toml && agensio reload && agensio pools
agensio ctl settings blog.example.com                     # max_body_size: the value in force and where it comes from
agensio ctl logs --level warn --since 1d | grep 'refused with 413'
```

**On a managed site.** A site's limits are settings, raised up to the ceiling in
`[control] site_limits` (512 MB unless root changes it); the answer lists the site file, the
pool and the reloads it did:

```sh
agensio ctl site-update blog.example.com --set max_body_size=64MB --yes --reason "media uploads"
```

**MCP:** `site_settings_list` with `name` for the current value and the ceiling, then
`site_update` with `settings` = `{"max_body_size": "64MB"}`.

**Reference:** [Hosting: one user per site](../configuration.md#11-hosting-one-user-per-site),
[PHP and FastCGI options](../configuration.md#7-php-and-fastcgi-options),
[Control socket](../configuration.md#15-control-socket) (settings).

## Pre-compressed files for clients that accept them

**When:** the build writes `.br` and `.gz` copies of its scripts and styles (Vite, webpack, or
the `brotli` and `gzip` tools), and agensio should send them instead of compressing anything
per request.

```sh
cd /var/www/example.com/web
find assets -type f \( -name '*.js' -o -name '*.css' -o -name '*.svg' \) -exec brotli -k -f {} \; -exec gzip -k -f -9 {} \;
```

```toml
# /etc/agensio/agensio.toml: the main file, root's (once per host)
include = ["sites.d/*.toml"]

[server]
acme = { email = "admin@example.com" }

[cache]
precompressed = true           # the default; false stops the lookup on every site
```

```toml
# /etc/agensio/sites.d/example.com.toml
[[site]]
server_name = ["example.com", "www.example.com"]
root = "/var/www/example.com/web"
tls = "auto"
```

**What it does.** For a file that has `name.br` or `name.gz` beside it, a client whose
`Accept-Encoding` takes one gets it with `Content-Encoding` and `Vary: Accept-Encoding` (`br`
wins a tie, `q=0` refuses one); any other client gets the file itself, also with `Vary`. The
file itself must be there: a twin alone is never chosen. A twin older than its file is ignored,
since it is a build that was not redone, and adding, replacing or removing one shows within a
second. Only files up to `[cache] max_file_size` (4 MB) have their twins served; larger ones go
out as stored. Nothing is compressed at request time, so a file without twins is sent as it is.
Nothing to set on a managed site: the lookup is on for every site.

**Check it.**

```sh
curl -sI -H 'Accept-Encoding: br, gzip' https://example.com/assets/app.3f9a1c2b.js | grep -i -e content-encoding -e vary   # br
curl -sI https://example.com/assets/app.3f9a1c2b.js | grep -i content-encoding                                         # nothing
```

**Reference:** [Static site](../configuration.md#1-static-site) (pre-compressed files),
[keys](../keys.md#cache).

## Content types the built-in table gets wrong

**When:** a file the site serves comes with the wrong `Content-Type`: a file without an ending (an
app's `/.well-known/apple-app-site-association`), a format the built-in table does not know, or
what an application's `.htaccess` sets with `AddType` and `AddEncoding` (TYPO3's compressed
`.js.gzip` and `.css.gzip` files), which agensio does not read.

```toml
# /etc/agensio/agensio.toml: the main file, root's (once per host)
include = ["sites.d/*.toml"]

[server]
acme = { email = "admin@example.com" }

[mime_types]                   # for every site, over the built-in table
"jxl" = "image/jxl"
```

```toml
# /etc/agensio/sites.d/example.com.toml
[[site]]
server_name = ["example.com", "www.example.com"]
root = "/var/www/example.com/web"
tls = "auto"

[site.mime_types]              # this site's, over [mime_types]
"/.well-known/apple-app-site-association" = "application/json"
"js.gzip" = { type = "text/javascript; charset=utf-8", encoding = "gzip" }
"css.gzip" = { type = "text/css; charset=utf-8", encoding = "gzip" }
"sh" = "text/plain; charset=utf-8"
```

**What it does.** Each layer adds to the one below and overrides only what it names: the site's
table, then root's `[mime_types]`, then the built-in table (nginx's `mime.types`). An ending is
matched in any case and the longest one of a file's name decides, so `app.js.gzip` takes `js.gzip`;
an exact path names one file, a directory's index by its own name. `encoding` is for a file stored
compressed: it goes out as `Content-Encoding`, with no `Vary`, and the browser decodes it. Quote an
ending with a dot, or TOML reads it as a table. Two things are refused, both silent elsewhere: a
site giving an ending a type browsers run scripts in when its built-in type is not one (`txt` as
`text/html` would make every uploaded `.txt` a page on the site), and an encoding on an archive's
ending (`gz`, `zip`, `tar.gz`: the browser would unpack the download). Only the files agensio serves
are touched; PHP and a proxied application keep the type they send.

**Check it.**

```sh
agensio ctl path-check example.com /assets/app.js.gzip     # content_type, content_encoding, and which table gave them
curl -sI https://example.com/.well-known/apple-app-site-association | grep -i content-type    # application/json
```

**On a managed site.** `--mime-type` takes `ENDING=TYPE` or `PATH=TYPE`, `; encoding=gzip` after
the type for a file stored compressed; given together they replace the site's table, and
`--no-mime-types` clears it:

```sh
agensio ctl site-update example.com --mime-type '/.well-known/apple-app-site-association=application/json' \
  --mime-type 'js.gzip=text/javascript; charset=utf-8; encoding=gzip' --yes --reason "types the application's .htaccess sets"
```

An agent sends the same as `site_update`'s `mime_types` (`{"js.gzip": {"type": "text/javascript;
charset=utf-8", "encoding": "gzip"}}`), takes the current table from `site_show` first, and checks
with `path_check`. Root's `[mime_types]` is in the main file only.

**Reference:** [Content types](../configuration.md#6c-content-types-mime_types),
[keys](../keys.md#top-level).

## Dumps and archives under a site's root: published, or kept private

**When:** health names a database dump or an archive under a site's root (`archives_in_root`), and
the file is one of two things: published for download on purpose (an open dataset, the sample
database of a tutorial), or a file the application needs where it is but nobody downloads.

```toml
# /etc/agensio/sites.d/data.example.com.toml
[[site]]
server_name = ["data.example.com"]
root = "/var/www/data.example.com/web"
app = "static"
public_archives = ["/downloads/world-cities.sql.gz", "/datasets/"]   # published on purpose
refuse = ["/backups/"]                                                 # kept in the tree, never served
```

**What it does.** Health searches every served tree for backups and dumps (on a static site, or one
without `app`, for dumps alone: a `.sql` that holds data, `.sql.gz` and the other compressed dumps,
`.sqlite`, `.db`, pg_dump's `.dump`, and any of them inside an archive, `export.sql.zip`; any other
`.zip` there is a download offered on purpose), and judges each by what a request for it gets
today: a warning when anyone can download it, information when only the preset's defaults or an
address or password rule keep it, nothing when the site's own `refuse` covers it. The finding names
each file with its path as served, the form both keys take. A file under `public_archives` (a path,
or every file below a directory ending in `/`) is counted as public on purpose; serving does not
change. A file under `refuse` is answered 404 whatever exists, so it is kept from everyone and the
finding is silent. A backup or a dump nobody needs belongs in neither: move it out of the root, or
delete it. A path in both keys is a contradiction `-t` names (`public_archive_refused`).

**Check it.**

```sh
agensio -t -c /etc/agensio/agensio.toml && agensio reload
agensio ctl health | grep -A3 archives_in_root        # nothing, or only what is neither published nor refused
agensio ctl path-check data.example.com /backups/site.sql   # 404, refused by the site's refuse pattern
```

**On a managed site.** Each flag is repeatable; given together they replace the list:

```sh
agensio ctl site-update data.example.com --public-archive /downloads/world-cities.sql.gz --public-archive /datasets/ --yes --reason "published on purpose"
agensio ctl site-update data.example.com --refuse /backups/ --yes --reason "kept in the tree, never served"
```

`--no-public-archives` and `--no-refuse` clear them.

**MCP:** `site_update` with `public_archives` `["/downloads/world-cities.sql.gz", "/datasets/"]`
once the user has confirmed that each file is meant to be downloaded by anyone, or with `rules`
`{"refuse": ["/backups/"]}` for what stays in the tree; the agent asks which, never decides.

**Reference:** [Static site](../configuration.md#1-static-site) (dumps served as they stand),
[Refused paths](../configuration.md#6b-refused-paths-refuse), [keys](../keys.md) (`public_archives`).
