# TLS certificates in agensio

How a site gets its certificate, how a renewed one reaches the clients, what health tells you
about it and what to do when something goes wrong. Written for the administrator of a host:
what to configure, what the server does on its own, and what it needs from you.

The reference for each key is `docs/configuration.md` section 14 (TLS) and `docs/keys.md`; the
recipes are in the cookbook, [HTTPS with a certificate agensio obtains
itself](examples/basics.md#https-with-a-certificate-agensio-obtains-itself), [HTTPS with
certificate files you manage](examples/basics.md#https-with-certificate-files-you-manage) and
[Certificates from certbot](examples/basics.md#certificates-from-certbot). The decisions behind
section 4 are in `docs/design-site-operations.md` section 26. This document describes what the
code does as of 0.1.0-alpha.64. Whose each file of the configuration is, and what it may decide:
[configuration-security.md](configuration-security.md).

## 1. Two ways to get a certificate

| | Automatic: `tls = "auto"` | Your own files: `tls = { cert, key }` |
|---|---|---|
| Who obtains it | agensio, from Let's Encrypt or any ACME CA | you: certbot, another ACME client, a company or commercial CA |
| What you install | nothing | the client that obtains them |
| Validation | HTTP-01 over port 80, answered by agensio | whatever your client uses (DNS-01 for a wildcard) |
| Renewal | by agensio, at a third of the lifetime left | by your client; agensio picks the new files up (section 3.3) |
| Wildcards (`*.example.com`) | no (they need DNS-01) | yes |
| Fits | a site whose names resolve here, port 80 open | wildcards, no port 80, a CA without ACME, an existing certbot |

Both kinds can share one listener: each site's certificate is chosen by the name the client asks
for (SNI). A listen address is either plain or TLS for every site on it.

## 2. Automatic certificates

### 2.1 What you need

```toml
# /etc/agensio/agensio.toml: once per host
[server]
acme = { email = "admin@example.com" }
```

```toml
# /etc/agensio/sites.d/example.com.toml
[[site]]
server_name = ["example.com", "www.example.com"]
root = "/var/www/example.com/web"
tls = "auto"
```

- Every name in `server_name` resolves to this host, and port 80 reaches it from the internet:
  the CA fetches `http://<name>/.well-known/acme-challenge/<token>`. A site on port 443 listens
  on port 80 beside it by itself (`http`, left out, is `"redirect"`: plain HTTP gets a `308` to
  HTTPS, docs/configuration.md 14); agensio answers the challenge itself, before any site,
  location, redirect or access rule, so nothing in your configuration can get in its way, and a
  file under `/.well-known/acme-challenge/` or `/.well-known/pki-validation/` in the site's root
  is served before the redirect too (certbot's webroot mode, a CA's file check); only a file,
  else `404`, with nothing run there over plain HTTP. Health warns
  (`acme_needs_port_80`) when nothing answers plain HTTP on port 80 for the names
  (`http = "off"`, or a TLS port other than 443 without `http = { listen = [...] }`).
- Real host names: no `*` and no wildcard (they need DNS-01, which agensio does not do yet).
- An email for the account: the CA sends expiry warnings there; it never appears in a
  certificate.

### 2.2 What happens

1. **Start.** A site without a certificate yet gets a self-signed placeholder (issuer `agensio
   placeholder`, valid seven days), so its listener comes up at once, and an order is placed.
   Browsers warn about the placeholder; health says `certificate_not_issued` until the order
   succeeds.
2. **Validation.** The CA fetches the token over port 80 for every name; agensio answers it and asks
   the CA how it went for up to a minute: once a second, or as often as the CA suggests
   (`Retry-After`), every ten seconds at least.
3. **Issue.** A new P-256 key is made for each certificate, the CA signs it for all the site's
   names, and the key and the chain are written to the storage (2.3). While the CA works on it
   agensio asks again when the CA says, else once a second, for five minutes at most (before
   0.1.0-alpha.170 one minute). The orders of a server's other sites wait their turn meanwhile.
4. **Switch.** The server loads the new certificate through the certificate refresh (section 4):
   `certificates refreshed: site example.com: loaded the certificate valid until ...` in the
   error log. New connections get it; connections in flight finish on the old one.
5. **Renewal.** Once an hour the manager looks at every automatic certificate and orders again
   when a third of its lifetime is left: day 60 of a 90-day certificate, day 4 of a 6-day one,
   so shorter certificates need nothing changed. A name added to `server_name` orders a new
   certificate at once.
6. **Failure.** A failed order is logged with the CA's reason (`acme: example.com: ... (next try in
   an hour)`); the current certificate keeps serving. The next one goes out an hour later, and each
   failure after that doubles the wait, up to a day: 1, 2, 4, 8, 16, 24 hours. A CA that says when to
   come back (`Retry-After`, over a rate limit or for an order it still works on after those five minutes) is
   not asked before that. `cert-renew`, a change of
   the site's names or of `acme.directory`, and a restart order at once. Before 0.1.0-alpha.167 an
   order that could not succeed went out every hour for ever, against [Let's Encrypt's
   advice](https://letsencrypt.org/docs/integration-guide/) of once a day at most, and its [rate
   limits](https://letsencrypt.org/docs/rate-limits/) stop answering for a name after about fifty
   days of that. A refused nonce (`badNonce`) is no failure: the request is sent again at once with
   the new one, five times at most. Health shows the
   last failure and when the next try is (`acme_renewal_failed`, or in `certificate_not_issued` for a
   site that has none yet) and, a day past the renewal point, raises it to an error
   (`acme_renewal_overdue`) with the CA's message, weeks before the certificate expires.
7. **A stop.** A stop or a restart of the server does not wait for the CA: the order on its way is
   dropped, which is no failure, and the next start places another. Only a lookup of the CA's name
   that gets no answer can hold it, as long as the system's resolver tries. Before 0.1.0-alpha.168 a
   stop waited for every order that was due, up to minutes with a CA that did not answer, and the
   visitors of the first worker waited with it.

`agensio ctl cert-renew example.com` (MCP `cert_renew`) orders again at once, for example after
fixing DNS. Fix the cause first: Let's Encrypt takes five failed validations of a name an hour and
issues five certificates for the same names a week.

### 2.3 Where the files are, and backups

Everything lives under `[server] acme.storage`, `<state_dir>/acme` by default
(`/var/lib/agensio/acme`): `account.key`, then per certificate a directory named after the
site's first name with `key.pem` (0600) and `fullchain.pem`. Started as root with
`server.user`, the tree is given to that account, so renewals work after the privilege drop.
To keep them on another disk, set `storage` to the folder there: a link in place of `acme`, of a
site's directory or of a file in it refuses the start ([configuration.md](configuration.md) 11).
The storage is all there is to back up: restored on another host, renewals continue without a
new account or order. Deleting a site's directory orders a new certificate at the next start.

### 2.4 Other authorities, and testing

`acme = { email, directory }` names any RFC 8555 CA: ZeroSSL, Buypass, Google, a private
step-ca. While testing a new host, Let's Encrypt's staging directory
(`https://acme-staging-v02.api.letsencrypt.org/directory`) avoids its production rate limits;
its certificates are not trusted by browsers. `ca = "..."` trusts a private CA's own TLS for the
directory; only for private CAs and tests.

### 2.5 Not in this release

DNS-01 (and so wildcards), TLS-ALPN-01 (a host without port 80), external account binding,
OCSP stapling. For a wildcard today, use certbot with a DNS plugin (section 3.4).

### 2.6 On a managed site

`agensio ctl site-create --domain example.com --alias www.example.com --https auto ...` (MCP
`site_create` with `https: "auto"`) writes both sites; the server's main file needs `[server]
acme` once, which only root edits.

### 2.7 HSTS, once HTTPS works

`hsts = "1y"` on the site (`agensio ctl site-update example.com --hsts 1y`, MCP `site_update` with
`hsts: "1y"`) tells browsers to use only HTTPS for the host for a year: every answer the site gives
over HTTPS carries `Strict-Transport-Security`, PHP pages and errors included. The value is that
lifetime, written by you (RFC 6797 11.2): seconds or a duration (`"1w"`, `"2y"`; at most two years
on a managed site, ten in a site file), so a first try can be `"1w"`, raised once nothing broke.
Turn it on only once the certificate has renewed at least once without trouble: from then on an
expired or wrong certificate is a hard error in those browsers, with no way to click past it, until
it is fixed, for as long as the lifetime runs. `docs/configuration.md` 14 has the other forms
(`subdomains`, `hsts = 0` to make browsers forget it); `hsts = true`, which named no lifetime, is
refused since 0.1.0-alpha.101. Turning it off is not instant: browsers keep it until their lifetime
ends, so on a managed site `--no-hsts` first sends `max-age=0`, which each returning browser takes as
"forget it", until the last lifetime the site sent has run out, and names that date; a second
`--no-hsts` after it turns the field off ([redirects.md](redirects.md) 4.5). Health suggests it (`hsts_suggested`, section 5) once a site has served a real
certificate for a week with no certificate finding. Deciding against it is one of two values, each of
which silences the suggestion: `hsts = "application"` (`--hsts application`) when the application sets
HSTS itself, its own field going out unchanged; `hsts = "none"` (`--no-hsts`) for none on any answer, an
application's own removed (0.1.0-alpha.104; [redirects.md](redirects.md) 4.2). With `hsts` on,
`certificate_expiring` and `acme_renewal_failed` are errors, not warnings.

## 3. Your own certificate files

### 3.1 The files

`cert` is the certificate followed by the intermediates (`fullchain.pem`), `key` its private
key, both PEM. The key has no password: nobody is there to type it when the server starts.
`openssl pkey -in KEY -out NEW` writes one without, and `agensio -t` says so for a key that has one
(before 0.1.0-alpha.176 it waited for somebody to type it). The certificate must cover every name in
`server_name`: a request for a name it does not cover is answered `421`, over HTTP/1.1, HTTP/2 and
HTTP/3 alike. Its names are the DNS
names and addresses of its subjectAltName; the subject's CN counts only for a certificate whose
subjectAltName holds no DNS name, every CN of it, each read as text whatever its encoding, as
RFC 6125 and OpenSSL 3 read one. Browsers ignore the CN altogether, and so does OpenSSL 4 by
default (RFC 9525, which replaced RFC 6125): a client that verifies refuses a certificate named
only by its CN, so give every name in the subjectAltName. The CN still counts here so that a
self-signed certificate made with `-subj /CN=name` alone serves its site to a client that does
not verify (`curl -k`). Before 0.1.0-alpha.147 only the first CN was read, a CN written as a BMPString
named nothing, and an HTTP/1.1 request on a server without `trusted_proxies` was held to the
certificate only after something else on its connection had needed the connection's details. `agensio ctl sites` and `agensio ctl site NAME` print the names a certificate
is served for (`tls.names` for the file, `tls.served.names` for the one in memory). A TLS client asking for a name no site lists is refused
during the handshake (`unrecognized_name`), so another site's certificate is never shown.
`agensio ctl status` counts those refusals (`tls_handshakes_refused`, with the addresses).

A site whose files are missing, or exist but do not load (not PEM, a key that is not the
certificate's, unreadable), is set aside with its file and the other sites load (section 4); in
the main file it stops the start. `agensio -t` loads each pair as the start does, so it says the
same ahead of time: a warning per file set aside, and `-t --strict` fails. Run it as the account
that starts the server (root, with `server.user`): run as another account, it cannot read a key
only root reads and says it did not check it (`note: ... not checked`). `agensio ctl validate`
(MCP `config_validate`) and health do the same for the next reload, reading the files as the
server's account does: a file the reload would set aside for its certificate is in `held_back`
with `certificate: true` before you reload. On a managed site, `site-create` and `site-update` load
the pair before anything is written, in a dry run too: `certificate_missing` for a file that is not
there, `certificate_not_loaded` for one that does not load, with root's lines where the server's
account cannot read it (3.2).

The certificate must name **every** name of the site. A visitor of a name it leaves out gets a
certificate error in the browser, and `421` from the server when they go past it (section 6). Such
a site is served all the same, with a warning, since its other names work. With

```toml
[[site]]
server_name = ["shop.example.com", "www.shop.example.com"]
tls = { cert = "/etc/ssl/shop/fullchain.pem", key = "/etc/ssl/shop/privkey.pem" }   # names shop.example.com alone
```

`agensio -t`, the error log at a start, a reload and a certificate refresh, health
(`certificate_names_missing`) and the answers of `site-create` and `site-update` (`warnings`, in a
dry run too) say:

```
site shop.example.com: the certificate does not name www.shop.example.com, so its visitors get a certificate error and then 421; it names shop.example.com; fix: use a certificate with every name of the site, or tls = "auto"
```

`*.example.com` names `shop.example.com`, but neither `example.com` nor `www.shop.example.com`: a
wildcard stands for one label (RFC 6125 6.4.3).

The same places say when the certificate's dates are wrong, one that is bought ahead of its first day or one that
has run out (`certificate_not_yet_valid`, `certificate_expired`). Every visitor gets a certificate error then; the site
is served all the same. Since 0.1.0-alpha.170; before, nothing said a word of the first, and `agensio -t` and the error
log none of the second.

```
site shop.example.com: the certificate is not valid before 2027-02-01 00:00 UTC, so visitors get a certificate error until then, unless the server already serves a valid one from these files, which it keeps until that day; fix: use the previous certificate until then, or tls = "auto"; if that time has passed, the server's clock is wrong
```

**A new certificate may be put in place ahead of its first day** (since 0.1.0-alpha.170). Say the site serves a
certificate that is valid until 2027-02-20, and you copy over its files one that is valid from 2027-02-01:

```toml
tls = { cert = "/etc/ssl/shop/fullchain.pem", key = "/etc/ssl/shop/privkey.pem" }
```

The server keeps the certificate it serves, through its hourly check (3.3), a reload and a restart, and loads the new
one by itself on 2027-02-01. Until then health says `certificate_waiting` with both dates (a warning when the one
served ends first, because visitors get a certificate error between the two), and so does the error log, once. Nothing is
to be done.

The certificate served is in no file of yours any more, so for a restart the server keeps a copy of it and its key,
`<state_dir>/.server/certificate-....pem`, readable by the server's account alone; it is there only while a new
certificate waits. What does not wait:

- `agensio ctl cert-renew shop.example.com` loads the files now, whatever their dates: that is what it is asked to do;
- another file name in the configuration (`cert = "/etc/ssl/shop/2027.pem"`) is taken at the next reload, as written;
- when the certificate served is not valid itself, or the site is new or was disabled meanwhile, there is nothing to
  keep;
- a server that did not stop but was cut off (a power cut, `kill -9`) in the hour between your copying the files and its
  check has no copy yet, and starts with the files it finds. The same when its account cannot read the new
  certificate file (3.2).

### 3.2 Who must be able to read them

With `server.user` (the normal setup: started as root, then running as `agensio`), **the certificates are
read as `agensio`**, its group and its supplementary groups included. What a site of the main file names, the
start alone reads as root: a key only root can read works at boot there and is never read
again, so every renewal waits for a restart, and the certificate served runs out. What a site file in `sites.d` names
is read as `agensio` at the start too (0.1.0-alpha.176; before, a start read those as root as well): that folder is
the account's to write, and a server somebody had taken over could have root load any key of the machine. With a key
it cannot read such a site is set aside, and the others are served. agensio checks
this ahead of time: `agensio -t`, the start and health (`tls_key_unreadable`) name the file and
every directory on the way that the account cannot read, with root's lines, for example:

```sh
chgrp agensio /etc/ssl/example.com && chmod g+x /etc/ssl/example.com
chgrp agensio /etc/ssl/example.com/privkey.pem && chmod 640 /etc/ssl/example.com/privkey.pem
```

Layouts that work:

- a directory of its own, `root:agensio 0750`, the key `root:agensio 0640`, the chain `0644`;
- Debian's `/etc/ssl/private` (`root:ssl-cert 0710`, keys `root:ssl-cert 0640`) with the server's
  account in `ssl-cert` (`usermod -aG ssl-cert agensio`, then a restart);
- certbot's tree with its directories opened and the key given the group (the cookbook's certbot
  recipe); certbot keeps the key's group and group read bit on every renewal.

### 3.3 Renewal: picked up by itself

The server stats every certificate and key file once an hour and loads the pairs whose files
changed: a `cp` over the file, a new file moved into place, certbot pointing its `live/` link at
a new version. Nothing else is needed: no reload, no restart, no hook. For a renewal to be served
at once, the client's hook runs

```sh
agensio ctl cert-renew example.com --yes --reason renewal
```

which loads that site's files now and answers what happened: `loaded the certificate valid until
...`, `unchanged` (the files are the certificate served), or why they could not be loaded, the
certificate served staying (exit status 1). Run as root (certbot's hooks are) it needs no other
permission. `agensio reload` loads them too, but reads every configuration file as well; the
refresh reads none (section 4).

The watch writes to the error log only when it acts: `certificates refreshed: site ...: loaded the
certificate valid until ...`, or `certificate refresh: site ...: the certificate could not be
loaded: ...` (once per change of the files, not every hour). A run that finds nothing changed is
silent. To see it at work, `agensio ctl status` (MCP `server_status`) carries `certificate_watch`:

| field | means |
|---|---|
| `interval_s` | how often it runs: 3600 |
| `pairs` | the certificate and key pairs it watches, one per distinct pair the sites name |
| `runs` | runs since the start; the first comes an hour after it, or on the first day of a certificate that waits (3.1) when that is sooner |
| `waiting` | the new certificates on disk whose first day is still to come (3.1) |
| `last_run_s_ago`, `next_run_in_s` | when it last ran (null before its first run) and when it runs next |
| `loaded`, `failed` | since the start: renewed pairs it loaded, and changed pairs it could not load (health's `certificate_not_loaded` says why) |
| `last_run` | what the last run found: `changed` pairs, and of those `loaded`, `unchanged` (the files hold the certificate served), `waiting`, `failed` |

Health reports `certificate_watch_stalled` when the watch has not run for two of its intervals
(section 5). Every site's certificate at once, the file on disk and the one served, is `agensio ctl
sites` (MCP `sites_list`).

### 3.4 certbot

The cookbook's [Certificates from certbot](examples/basics.md#certificates-from-certbot) recipe
covers the two common cases: a wildcard over DNS-01 with a certbot DNS plugin (nothing of
agensio's is involved in the validation), and an existing certbot that renews with
`--webroot` through agensio. Use `tls = "auto"` instead when agensio can validate over port 80
itself: one program less.

### 3.5 On a managed site

The files must exist first; `agensio ctl site-create --domain example.com --cert
/etc/ssl/example.com/fullchain.pem --key /etc/ssl/example.com/privkey.pem ...` (MCP
`site_create` or `site_update` with `https: {"cert": "...", "key": "..."}`).

## 4. How a new certificate reaches the clients

A new certificate is loaded through the **certificate refresh**: the running configuration's
certificates are read again from their files, and no configuration file is read. So a mistake
in the main file or in any site's file, which refuses a reload, never keeps a renewal waiting.
The ACME manager uses it after every order, the hourly check for the files that changed, and
`cert-renew` for one site. New connections get the new certificate; connections already open
finish on the old one; nothing is dropped.

When a certificate's files cannot be loaded, the server keeps serving the certificate it loaded
before, with the reason in the error log (`the certificate loaded before keeps serving`) and in
health (`certificate_not_loaded`), until the files load. The cases:

- **on reload or refresh, a site that was serving**: it keeps its certificate; nothing else
  changes for it, and every other site's change applies;
- **at start, or a site that is new**: there is no certificate to keep, so that site's file is
  set aside and not served, and every other site starts (health `site_file_held_back`); a site
  in the main file stops the start instead;
- **a key only root can read** (3.2): read at start, then kept, with the lines to fix it.

Before 0.1.0-alpha.64 a certificate that did not load refused the whole reload (every other
site's change and every renewal with it), at start kept the server from starting, and nothing
watched the files.

## 5. What health tells you

Health (`agensio ctl health`, MCP `health_check`) judges the certificate each site **serves**,
read from the server's memory, not the file on disk: a renewal written but not loaded is not
mistaken for one in service.

| Finding | Severity | Means | Do |
|---|---|---|---|
| `certificate_expired` | error | the certificate served has expired | automatic: see `acme_renewal_*`; your own: install a renewed one, `cert-renew` |
| `certificate_not_yet_valid` | error | the first day of the certificate served is still to come: every visitor gets a certificate error until then (3.1) | your own: put the previous one back until that day, and `cert-renew NAME`; if the day has passed, or on an automatic site, correct the server's clock |
| `certificate_expiring` | warn, error with `hsts` | your own certificate served expires within 14 days | renew it; the hourly check or `cert-renew` loads it |
| `certificate_names_missing` | warn | your own certificate served does not name one of the site's names: that name's visitors get a certificate error, then `421` (3.1) | a certificate with every name of the site, or `tls = "auto"` |
| `certificate_not_issued` | error | an automatic site still serves its placeholder | names resolving here, port 80 reachable; the acme lines of the error log |
| `certificate_not_loaded` | warn, error under 7 days left | the file on disk is newer than the certificate served; the message says why: loaded at the next hourly check (or now with `cert-renew`), or the server could not load it, with the error | `cert-renew NAME`; if it could not be loaded, the fix of `tls_key_unreadable` or the file corrected |
| `certificate_waiting` | info, warn when the one served ends first | a new certificate of your own is on disk and its first day is still to come: the valid one is served until then, through a restart too (3.1) | nothing; when the one served ends first, a certificate that begins earlier |
| `certificate_watch_stalled` | warn | the hourly watch of the certificate files (3.3) has not run for two of its intervals, so a file renewed by another tool waits; for the server, not a site | `cert-renew NAME` loads a site's files now; a restart starts the watch again. A watch that stops is a bug: report it with the error log around its last run |
| `acme_renewal_failed` | warn, error with `hsts` | the last automatic order failed, with the CA's message and when the next is tried (an hour later, then less and less often, once a day in the end) | correct what the CA says (DNS, port 80, a firewall, a CDN in front), then `cert-renew NAME` |
| `acme_renewal_overdue` | error | a day past the renewal point (a third of the lifetime left), with the last failure | the same, now |
| `acme_needs_port_80` | warn | `tls = "auto"` but nothing answers plain HTTP on port 80 for the names | remove `http = "off"`, or name port 80: `http = { listen = ["0.0.0.0:80"] }` (2.1) |
| `tls_key_unreadable` | warn | the server's account cannot read a certificate or key after the start | root runs the lines given (3.2) |
| `site_file_held_back` | error | a site's file is set aside; a certificate that did not load is one reason, named in the message | the message's error |
| `no_http_redirect` | info | a TLS site on a port other than 443, without `http`: plain HTTP is not redirected | `http = { listen = ["0.0.0.0:80"] }`, the redirect keeps the TLS port |
| `hsts_suggested` | info | a TLS site with no `hsts` line has served a real certificate for 7 days with no certificate finding | `hsts = "1y"` once you accept what it commits to (2.7), `"1w"` first when unsure; `hsts = "application"` or `hsts = "none"` records a no and silences it |
| `hsts_from_application` | info | in place of `hsts_suggested`: the application sends its own `Strict-Transport-Security` (named, with its value), which agensio passes on; seen on its answers, or on health's own request for `/` when none came since the start | nothing; `hsts = "application"` records it; an `hsts` of the site would replace it, so the fix gives the value that matches the application's |
| `hsts_narrows_application` | warn | the application sends a stronger `Strict-Transport-Security` than the site's `hsts` (a longer max-age, `includeSubDomains`, `preload`), and the site's replaces it | the site's `hsts` set to the value meant, or `hsts = "application"` to let the application's through |
| `hsts_clearing` | info | a managed site turned `hsts` off and sends `max-age=0` until the date named, the end of the longest lifetime it sent | nothing until then, and keep HTTPS working; after it, `--no-hsts` again (2.7) |
| `hsts_cleared` | info | that date has passed: no browser enforces the site's HSTS any more | `agensio ctl site-update NAME --no-hsts` stops sending the field (none on any answer); `--hsts application` leaves it to the application instead |
| `hsts_ramp` | info | a managed site with `subdomains` has sent its lifetime for the whole of it with no certificate finding | when nothing broke (subdomains on other servers too), the next stage it names: `5m`, `1w`, `30d`, `1y` ([redirects.md](redirects.md) 4.4) |
| `proxy_scheme_missing` | warn | a trusted proxy sent requests without `X-Forwarded-Proto` to a site that redirects plain HTTP: its HTTPS visitors loop | the proxy sends `X-Forwarded-Proto`, or reaches the site over TLS ([redirects.md](redirects.md) 2.4) |
| `app_redirects_elsewhere` | warn | a site with `canonical` whose application redirects its canonical home page to another of the site's names: a redirect loop | the application's own address set to the canonical name (the fix names the setting) |

`agensio ctl site NAME` (MCP `site_show`) shows both: `tls` describes the file on disk and
`tls.served` the certificate in memory, `same_as_disk` false while a newer file waits; both with `not_before` and
`not_after`.

## 6. Troubleshooting

**Browsers say the certificate has expired.** `agensio ctl health`. On an automatic site,
`acme_renewal_overdue` carries the CA's last error; the usual causes are a name that no longer
resolves here, port 80 closed by a firewall or a cloud security group, a CDN or proxy in front
answering `/.well-known/acme-challenge/` itself, or the CA's rate limits (its message says
which). On your own certificate, `certificate_not_loaded` says whether a renewed file is waiting
and why.

**Browsers say the certificate is not valid yet.** Your own certificate starts on a later day
(`certificate_not_yet_valid`, 3.1), or the visitor's clock is behind.

**certbot renewed, but the old certificate is still served.** The server loads it within the
hour; `agensio ctl cert-renew NAME` loads it now and says what happened. If it answers that the
key could not be loaded, run the lines `tls_key_unreadable` gives (3.2).

**An automatic site stays on the placeholder.** As above: `certificate_not_issued`, the acme
lines of the error log (`agensio ctl logs --level info`), DNS and port 80. While trying things,
use the staging directory (2.4) so as not to reach the CA's limits.

**A name answers 421.** It is not in the site's `server_name`, or the certificate does not cover
it (health's `certificate_names_missing`, 3.1). `openssl s_client -connect HOST:443 -servername NAME </dev/null | openssl x509 -noout
-subject -ext subjectAltName` shows the names of the certificate served.

**After changing a site's certificate paths, the site is not served (or serves the old one).**
Its file was set aside because the new files did not load: on a reload it keeps serving its
previous version, at start it is not served. Health's `site_file_held_back` gives the error.

**What exactly is served?** `agensio ctl site NAME` (`tls.served`: issuer, expiry, whether it is
the file on disk), or `openssl s_client -connect HOST:443 -servername NAME </dev/null | openssl
x509 -noout -issuer -enddate -fingerprint -sha256`.

## 7. Commands at a glance

```sh
agensio -t -c /etc/agensio/agensio.toml         # loads every pair as the start does; names files the server's account cannot read
agensio ctl health                              # every finding of section 5
agensio ctl sites                               # every site's certificate at once: tls and tls.served
agensio ctl site example.com                    # tls (the file) and tls.served (the certificate in memory)
agensio ctl status                              # certificate_watch: the hourly check of the files, its last and next run
agensio ctl cert-renew example.com --yes        # automatic: order now; your own files: load them now
agensio ctl logs --level info --since 1d        # the acme lines and the refreshes
```

MCP: `health_check`, `site_show`, `sites_list`, `server_status`, `cert_renew`, `logs_query`.
