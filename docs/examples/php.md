# PHP applications

Recipes for sites that run PHP: an application preset on an account of its own, an application
without a preset, a php-fpm pool you run yourself or in a container, larger limits, streamed
output, and changes to what a preset does. A preset decides which `.php` files run and what is
never served; `agensio -t --explain` prints what it expands to and `agensio ctl path-check` says
what one path meets, so every rule here can be seen before a visitor meets it. The
[cookbook's index](../examples.md) says how a recipe is laid out and how to apply one.

## WordPress on its own account

**When:** a WordPress site on a host that runs more than one site, or one you want kept apart
from the server: its PHP runs as an account of its own, which owns the site's files and reads
nothing of the others.

```toml
# /etc/agensio/agensio.toml: the main file, root's (once per host)
include = ["sites.d/*.toml"]

[server]
user = "agensio"                          # the packaged file has it; its group is the one that may connect to the pools
acme = { email = "admin@example.com" }
```

```toml
# /etc/agensio/sites.d/blog.example.com.toml
[[site]]
server_name = ["blog.example.com"]
root = "/var/www/blog.example.com/web"
app = "wordpress"
user = "blog"                    # PHP runs as blog, in a php-fpm pool agensio writes
tls = "auto"
max_body_size = "64MB"           # media uploads: 413 above it; also the pool's upload_max_filesize and post_max_size
```

**What it does.** `user` gives the site a php-fpm pool of its own, which `agensio pools`
writes into the php-fpm of the site's PHP version (the newest installed here; [another
version](#run-one-site-on-another-php-version) says how to choose): PHP runs as `blog` and listens
on `/run/php/agensio-blog-44cb3f3e-8.4.sock` (`0660`, `blog` and the server's group, so only
agensio connects), starts children on demand (8 at most, none kept while the site is quiet) and
keeps uploads in progress, temporary files and sessions under
`/var/lib/agensio/blog/php/blog.example.com/`, with `open_basedir` at the site's directory and
those two. The preset
decides what runs: any `.php` (`wp-login.php`, `wp-admin/`, `wp-cron.php`, plugin endpoints),
and a path without a file reaches `/index.php` (permalinks). Nothing under
`wp-content/uploads/` or `wp-includes/` ever runs or is sent as source, in any spelling
(`x.PHP`, `x.phtml`, `x.php~`), and both are cached (7 and 30 days). What the preset refuses holds
below a location you add too, and `--explain` lists it all as `refuse` patterns. `wp-admin/includes/`,
`wp-includes/theme-compat/`, `wp-config.php`, `readme.html`, `license.txt` and the `wp-content`
drop-ins (`db.php`, `advanced-cache.php`, `object-cache.php`) answer 404, and so do the common
copies of the password file: `wp-config.txt`, `wp-config.old`, `wp-config.php.txt`,
`wp-config.php.old`, and any file ending in `.bak`, `.orig`, `.save`, `.swp` or `~`. A copy under
another name is served if it is there, and health names it (`secret_copies_served`);
`refuse = ["/wp-config.*"]` takes every ending.

What is easy to get wrong: until `agensio pools` has written the pool and php-fpm has reloaded,
every PHP request answers 502 and `-t` warns that the socket is missing. `agensio pools` exits
with 3 when it changed a file, so do not chain the reload behind it with `&&`. A php-fpm reload
stops the PHP requests in flight on every site unless php-fpm's `process_control_timeout` is set
(health reports `php_fpm_hard_reload`). The site's directory must be `blog`'s with the server's
group (`2750`; `-t` prints the `chown` and `chmod`), and `wp-config.php` must be readable by
nobody else: WordPress's installer writes it with php-fpm's umask, and `agensio -t`, so every
reload, refuses the configuration while it is open to others, naming the file. Make it `0600`
(or `0640` with the site's own group).

**Check it.**

```sh
agensio -t --explain -c /etc/agensio/agensio.toml | less      # the pool file and every location the preset adds
agensio pools -c /etc/agensio/agensio.toml                    # writes agensio-blog-44cb3f3e.conf; exit 3 when something changed
systemctl reload php8.4-fpm                                   # the reload it prints
agensio ctl path-check blog.example.com /wp-content/uploads/2026/10/shell.php   # 404: nothing under uploads runs
agensio ctl path-check blog.example.com /wp-login.php                           # runs the script
curl -sI https://blog.example.com/wp-config.php.bak | head -1                   # 404
```

**On a managed site.** With the provisioning helper (the default when agensio starts as root)
`site-create` makes the account, the directory and the pool and reloads php-fpm itself, and
lists what it did under `done`; without it the answer lists the commands for root. `site-install`
with no source takes WordPress's official archive and unpacks it as `blog`:

```sh
agensio ctl site-create --domain blog.example.com --https auto --user blog --app wordpress --root /var/www/blog.example.com/web --set max_body_size=64MB --yes --reason "new blog"
agensio ctl site-install blog.example.com --yes --reason "WordPress from wordpress.org"
```

**MCP:** `site_create` with `domain`, `https`, `user`, `app`, `root` and `settings`, then
`site_install`; `path_check` on the paths above afterwards.

**Reference:** [WordPress](../configuration.md#4-wordpress-app--wordpress),
[Hosting: one user per site](../configuration.md#11-hosting-one-user-per-site).

## A WordPress network in subdirectories

**When:** a WordPress multisite network whose sites are subdirectories of one name
(`example.com/shop2/`): the two rules of the `.htaccess` WordPress gives a network made with
WordPress 3.5 or later. A network in subdomains needs no rule.

```toml
# /etc/agensio/agensio.toml: the main file, root's (once per host)
include = ["sites.d/*.toml"]

[server]
user = "agensio"
acme = { email = "admin@example.com" }
```

```toml
# /etc/agensio/sites.d/example.com.toml
[[site]]
server_name = ["example.com"]
root = "/var/www/example.com/web"
app = "wordpress"
user = "net"
tls = "auto"

[[site.rewrite]]               # /shop2/wp-admin/, /shop2/wp-includes/js/..., /shop2/wp-content/...
match = "regex"
when = "no_file"
from = '^/[_0-9a-zA-Z-]+/(wp-(?:content|admin|includes).*)$'
to = "/$1"

[[site.rewrite]]               # /shop2/wp-login.php, /shop2/wp-admin/post.php, /shop2/wp-cron.php
match = "regex"
when = "no_file"
from = '^/[_0-9a-zA-Z-]+/(.*\.php)$'
to = "/$1"
```

**What it does.** A sub-site's address with no file behind it drops its first segment before
`wp-admin`, `wp-content`, `wp-includes` and any `.php`: `/shop2/wp-admin/` runs
`wp-admin/index.php`, `/shop2/wp-login.php` runs `wp-login.php`, `/shop2/wp-includes/js/jquery/jquery.min.js`
is that file. WordPress reads the sub-site from `REQUEST_URI`, which stays as the visitor sent it,
so the dashboard, the login and its form are `shop2`'s. Every other address (`/shop2/`, a
sub-site's pages) reaches `/index.php` through the preset's `try_files`, as for one site.
`/shop2/wp-admin` without its slash is the server's own redirect to `/shop2/wp-admin/`. Easy to
get wrong: both rules are `no_file`, so the main site's own `/wp-admin/` and every file there is
served as before and never asked. A directory named as a sub-site is no stop here, as it is in
WordPress's `.htaccess`: without an index it goes to the rules and to `/index.php`, so the
sub-site's home answers. Each sub-site's login address is what the access log shows: name
them in `login_paths` for the login jail ([fail2ban.md](../fail2ban.md)).

A network installed below a directory (`/network/`) carries it in each `from` and each `to`
(`'^/network/[_0-9a-zA-Z-]+/(wp-(?:content|admin|includes).*)$'` to `"/network/$1"`), and its
own front controller in a location, since the preset's is `/index.php`:

```toml
[[site.location]]
path = "/network/"
try_files = ["$uri", "$uri/", "/network/index.php?$query_string"]
```

A network made before WordPress 3.5 also serves its uploads through `wp-includes/ms-files.php`
(`/files/2020/01/photo.jpg`, `/shop2/files/...`), a script below a directory where the preset runs
none, and nothing a site adds lifts that. WordPress's own hardening guide says the same of its rule
for `wp-includes/`: a multisite of that time leaves it out. Such a network is written without
`app`, with the preset's patterns as its own, as in [Publish a file a preset keeps
back](#publish-a-file-a-preset-keeps-back), where `"/wp-includes/**/*.php"` becomes
`"/wp-includes/*/**/*.php"`: the scripts directly in `wp-includes/` run, any deeper is still 404.
A third rule sends the addresses there. As in WordPress's `.htaccess` of that time, it comes before
any file test (`when` left at `always`) and drops the request's own query (no `QSA`); on the
preset itself `-t` notes that its result is refused:

```toml
# expect: the wordpress preset's refuse '/wp-includes/**/*.php' answers 404 there
[[site.rewrite]]               # /files/..., /shop2/files/...
match = "regex"
from = '^/(?:[_0-9a-zA-Z-]+/)?files/(.+)$'
to = "/wp-includes/ms-files.php?file=$1"
query = "drop"
```

**Check it.**

```sh
agensio -t -c /etc/agensio/agensio.toml
agensio ctl path-check example.com /shop2/wp-admin/post.php    # rewrite_no_file: /wp-admin/post.php runs
agensio ctl path-check example.com /shop2/wp-includes/js/jquery/jquery.min.js
```

**On a managed site.** The rules are given in a file; the change waits for a person's code from
an authenticator app ([approvals.md](../approvals.md)). WP-CLI, run as the site's account, makes
the network (`wp core multisite-install`) and its sites (`wp site create --slug=shop2`). The
`/network/` location goes into the site's root additions file
(`sites.d/example.com.root.toml`, root's; [its form](#serve-files-a-preset-keeps-back-at-an-address-of-their-own)).
A network from before 3.5 is a site file of root's.

```sh
agensio ctl site-create --domain example.com --https auto --user net --app wordpress --root /var/www/example.com/web --yes --reason "the network"
agensio ctl site-install example.com --yes --reason "WordPress from wordpress.org"
agensio ctl site-update example.com --rewrites-file multisite-rewrites.json --yes --reason "the network's subdirectories"   # the two rules above as objects
```

**MCP:** `site_create`, `site_install`, then `site_update` with `rewrites` = the two rules as
objects (`[{"match": "regex", "when": "no_file", "from":
"^/[_0-9a-zA-Z-]+/(wp-(?:content|admin|includes).*)$", "to": "/$1"}, {"match": "regex", "when":
"no_file", "from": "^/[_0-9a-zA-Z-]+/(.*\\.php)$", "to": "/$1"}]`); `path_check` with `rewrites`
previews them.

**Reference:** [Rewrite rules](../configuration.md#14d-rewrite-rules-siterewrite),
[WordPress](../configuration.md#4-wordpress-app--wordpress).

## Laravel

**When:** a Laravel or Statamic application, deployed as its project directory (`artisan`,
`.env`, `vendor/`, `public/`).

```toml
# /etc/agensio/agensio.toml: the main file, root's (once per host)
include = ["sites.d/*.toml"]

[server]
acme = { email = "admin@example.com" }
```

```toml
# /etc/agensio/sites.d/crm.example.com.toml
[[site]]
server_name = ["crm.example.com"]
root = "/var/www/crm.example.com/project"   # the project, not its public/: the preset serves public/
app = "laravel"
user = "crm"
tls = "auto"
```

**What it does.** agensio serves the project's `public/`. A request for a file there gets the
file; anything else reaches `/index.php` with its query string, the one script that ever runs.
Any other `.php` under `public/`, existing or not, answers 404 before anything is read from disk,
so a stray `info.php` or an uploaded script is neither run nor sent as source. `/build/`, Vite's
hashed output, is cached for a year (`immutable`). Dotfiles answer 404. `public/storage` is a
symlink into the project, which is why symlinks are followed by default; on a project without
it, `symlinks = "deny"` refuses any file whose real path leaves `public/`. PHP's
`open_basedir` is the whole project, so the application reaches `storage/` and `vendor/`.

What is easy to get wrong: `root` pointing at `public/` itself is refused (`-t` looks for
`public/public`). With `user`, `agensio -t` and every reload refuse the configuration while the
project's `.env`, `config/`, `storage/` or `.git` can be read by other users or by the server's
group, naming each: a deployment into the site's `2750` directory usually leaves them readable
by the server's group, so make the files `0600` and the directories `2710` (the server may pass through `storage/` to
the `public/storage` link's target, never list it). An application with several entry points
is not Laravel: run it under `app = "php"` with its own rules (below). Statamic needs nothing
else: its control panel at `/cp` goes through `/index.php`; raise `max_body_size` for asset
uploads.

**Check it.**

```sh
agensio ctl path-check crm.example.com /info.php          # 404: only /index.php runs
agensio ctl path-check crm.example.com /customers/12      # runs /index.php
curl -sI https://crm.example.com/build/assets/app-4f3a9c.js | grep -i cache-control
```

**On a managed site.** Laravel has no official archive: deploy the project into the directory
as the site's account, or upload an archive of it (`agensio ctl upload`) and install that:

```sh
agensio ctl site-create --domain crm.example.com --https auto --user crm --app laravel --root /var/www/crm.example.com/project --yes --reason "CRM"
agensio ctl site-install crm.example.com --file crm-release.tar.gz --yes --reason "CRM release"
```

**MCP:** `site_create` with `app` set to `laravel` and `root` the project, then `site_install`
with `file` (the user runs `agensio ctl upload` for it; the bridge carries no files).

**Reference:** [Laravel](../configuration.md#3-laravel-app--laravel),
[Hosting: one user per site](../configuration.md#11-hosting-one-user-per-site).

## Drupal

**When:** Drupal 10 or 11, from a composer project (with `web/` inside) or from the release
archive.

```toml
# /etc/agensio/agensio.toml: the main file, root's (once per host)
include = ["sites.d/*.toml"]

[server]
acme = { email = "admin@example.com" }
```

```toml
# /etc/agensio/sites.d/magazine.example.com.toml
[[site]]
server_name = ["magazine.example.com"]
root = "/var/www/magazine.example.com/project"   # a composer project's web/ is served when it holds index.php; a release archive as it is
app = "drupal"
user = "magazine"
tls = "auto"
```

**What it does.** PHP runs where Drupal's own `.htaccess` lets it: a script directly in the web
root (`index.php`, `update.php`), a script directly in `core/` (`install.php`, `authorize.php`,
`rebuild.php`), and `core/modules/statistics/statistics.php`. Every other `.php`, a module's, a
theme's, one a plugin left behind, and `autoload.php` answer 404 and never reach php-fpm. A path
without a file reaches `/index.php` (`/node/1`), also below `sites/default/files/`, where Drupal
makes image styles and aggregated CSS and JS on the first request; a file that exists there is
served, and nothing PHP-like there ever runs. agensio never reads `.htaccess`, so what Drupal's
refuses under Apache is refused natively: `settings.php`, `services.yml`, the composer and
package files, templates (`.twig`), module source (`.module`, `.inc`, `.install`), `.yml`,
dumps, SQLite files and editor backups. `settings.php`, `settings.local.php` and `services.yml`
are the site's secrets: with `user`, `-t` refuses them while others can read them.

What is easy to get wrong: a module whose documentation asks for a script of its own to be
reachable gets nothing by default; give that one script an exact location (`match = "exact"`,
`handler = "fastcgi"`), in the root additions file on a managed site. The admin is open to
everyone until you restrict it ([protection](protection.md#keep-the-wordpress-admin-to-the-office),
`--restrict-admin` works on Drupal too).

**Check it.**

```sh
agensio ctl path-check magazine.example.com /core/install.php                                    # runs the script
agensio ctl path-check magazine.example.com /core/lib/Drupal.php                                 # 404
agensio ctl path-check magazine.example.com /sites/default/files/styles/thumbnail/public/a.jpg   # runs /index.php while the file is missing
```

**On a managed site.** `site-install` takes the release archive from drupal.org; Drupal's
installer then wants `sites/default/settings.php`, which `site-copy` makes from the template as
the site's account, `0600`:

```sh
agensio ctl site-create --domain magazine.example.com --https auto --user magazine --app drupal --root /var/www/magazine.example.com/project --yes --reason "magazine"
agensio ctl site-install magazine.example.com --yes --reason "Drupal from drupal.org"
agensio ctl site-copy magazine.example.com --from sites/default/default.settings.php --to sites/default/settings.php --yes --reason "the installer needs settings.php"
```

**MCP:** `site_create`, `site_install`, then `site_copy` with `from` and `to`.

A theme's files cached for a week, on a managed site:

```sh
agensio ctl site-update magazine.example.com --cache /themes/=604800 --yes --reason "theme assets for a week"
agensio ctl path-check magazine.example.com /themes/custom/news/css/style.css      # the file, public for a week
agensio ctl path-check magazine.example.com /themes/custom/news/news.theme         # 404: PHP source
agensio ctl path-check magazine.example.com /themes/custom/news/news.info.yml      # 404
```

The rule gives a lifetime, answers 404 for a file missing below `/themes/`, and opens nothing: what Drupal refuses below `/themes/`, every PHP
spelling, `.module`, `.theme`, `.install`, `.yml`, `.twig`, the backups and dumps, `composer.json`,
`package.json` and the other manifests, is the preset's `refuse` list (`--explain` prints it),
which no location changes.
MCP: `site_update` with `rules` `{"cache": [{"path": "/themes/", "max_age": 604800}]}`, the
site's other rules sent with it.

**Reference:** [Drupal](../configuration.md#4c-drupal-app--drupal),
[Control socket](../configuration.md#15-control-socket) (`site-install`, `site-copy`, root additions).

## Old addresses with /index.php/ in them

**When:** a PHP application (Drupal, Symfony, Shopware, Laravel) once answered its pages as
`/index.php/node/1` and now has clean addresses (`/node/1`), and links, bookmarks and search
engines should move to the clean ones. This is the `rewrite ^/index.php/(.*) /$1 permanent;` of
Drupal's nginx recipe, written as a rule.

```toml
# /etc/agensio/agensio.toml: the main file, root's (once per host)
include = ["sites.d/*.toml"]

[server]
acme = { email = "admin@example.com" }
```

```toml
# /etc/agensio/sites.d/magazine.example.com.toml
[[site]]
server_name = ["magazine.example.com"]
root = "/var/www/magazine.example.com/project"
app = "drupal"
user = "magazine"
tls = "auto"

[[site.redirect]]
from = "/index.php/"           # ends in '/': only the paths below it, never /index.php itself
to = "/"
status = 301
```

**What it does.** `/index.php/node/1?page=2` answers `301` to `/node/1?page=2`, the rest of the
path and the query kept, and the clean address then runs the front controller as always. `/index.php`
itself, with or without a query, runs as before: forms post to it, and a redirect would turn a POST
into a GET. Easy to get wrong: `from = "/index.php"` without the slash covers `/index.php` too.

**Check it.**

```sh
agensio -t -c /etc/agensio/agensio.toml
curl -sI 'https://magazine.example.com/index.php/node/1?page=2' | grep -iE '^(HTTP|location)'   # 301, /node/1?page=2
agensio ctl path-check magazine.example.com /index.php/node/1     # the rule and its Location
agensio ctl path-check magazine.example.com /index.php            # runs the front controller
```

**On a managed site.** The rule is one flag; `path-check` with it first is a preview that changes
nothing:

```sh
agensio ctl path-check magazine.example.com /index.php/node/1 --redirect "/index.php/ / 301"
agensio ctl site-update magazine.example.com --redirect "/index.php/ / 301" --yes --reason "clean addresses"
```

**MCP:** `path_check` with `redirects` first, then `site_update` with `redirects`.

**Reference:** [Path redirects](../configuration.md#14b-path-redirects-siteredirect),
[Drupal](../configuration.md#4c-drupal-app--drupal).

## Clean addresses for scripts that read the query

**When:** an application's own scripts take their input in the query (`product.php?id=42`), its
documentation or its `.htaccess` file gives rewrite rules for clean addresses, and those rules
name more than one script, so a single front controller (`try_files`) does not cover them.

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
root = "/var/www/shop.example.com/web"
app = "php"
user = "shop"
tls = "auto"

[[site.rewrite]]               # /product/42 and /product/42/red-shoes
match = "regex"
from = '^/product/(\d+)(?:/[\w-]*)?$'
to = "/product.php?id=$1"

[[site.rewrite]]               # /api, /api/ and /api/orders/7, never /apiculture
match = "regex"
from = '^/api(?:/(.*))?$'
to = "/webservice.php?route=$1"

[[site.rewrite]]               # the manual's own images and stylesheets stay files...
match = "regex"
from = '^/manual/(?:img|css)/.*$'
to = "unchanged"

[[site.rewrite]]               # ...and every other address below /manual/ is a page of the script
match = "regex"
from = '^/manual/(.+)$'
to = "/manual.php?page=$1"
```

**What it does.** `/product/42/red-shoes?color=red` runs `product.php` with `QUERY_STRING`
`id=42&color=red`: what the rule writes comes first, the request's own query follows (`query =
"drop"` leaves it out). `REQUEST_URI` stays `/product/42/red-shoes?color=red`, the address as the
visitor sent it, which is what nginx and Apache give and what applications that build links
expect. A group placed in the query is percent-encoded, so `/api/a&admin=1` gives
`route=a%26admin%3D1` and can never add a parameter. Patterns are asked in the order written and
the first that matches decides: the `"unchanged"` rule stands before the rule it is an exception
to and leaves `/manual/img/logo.png` to be served as the file it is. A result is not matched
again, and it meets the site's own rules like any request: a rule into a script the site does not
run is `404`. Easy to get wrong: a rule under `RewriteCond %{REQUEST_FILENAME} !-f` (only where no
file answers) is a `when = "no_file"` rule, as in the next recipe, and one front controller for
every missing path is `try_files`, as in the recipe above. An Apache rule without `QSA` whose
target holds a query, and an nginx replacement ending in `?`, drop the request's query: `query =
"drop"`.

**Check it.**

```sh
agensio -t -c /etc/agensio/agensio.toml
curl -s 'https://shop.example.com/product/42/red-shoes?color=red' | head -5
agensio ctl path-check shop.example.com /api/orders/7          # the rule, the script and the query it is given
agensio ctl path-check shop.example.com /manual/img/logo.png   # the "unchanged" rule took it: the file
```

**On a managed site.** The list in a file, in its order, every value a text as in the tables
above, replaces the site's rules; the change waits for a person's code from an authenticator app
([approvals.md](../approvals.md)), so preview a rule with `path-check` first.

```sh
agensio ctl path-check shop.example.com /api/orders/7 --rewrite-regex '^/api(?:/(.*))?$ /webservice.php?route=$1'   # the preview first
agensio ctl site-update shop.example.com --rewrites-file shop-rewrites.json --yes --reason "the shop's clean addresses"   # [{"match": "regex", "from": "^/product/...", "to": "/product.php?id=$1"}, ...]
```

**MCP:** `site_update` with `rewrites` = the four rules as objects, `[{"match": "regex", "from":
"^/product/(\\d+)(?:/[\\w-]*)?$", "to": "/product.php?id=$1"}, ...]`; `path_check` with `rewrites`
to preview, and to name the rule that took a path, the script and the query it is given.

**Reference:** [Rewrite rules](../configuration.md#14d-rewrite-rules-siterewrite),
[Plain PHP](../configuration.md#2-plain-php-app--php).

## Files a script makes the first time they are asked for

**When:** a script makes a file on its first request and writes it where the next request finds
it (thumbnails, resized images, compiled stylesheets), and the application's `.htaccess` sends a
path to the script only under `RewriteCond %{REQUEST_FILENAME} !-f`, or its nginx configuration
does it in a `try_files ... @rewrite` block.

```toml
# /etc/agensio/agensio.toml: the main file, root's (once per host)
include = ["sites.d/*.toml"]

[server]
acme = { email = "admin@example.com" }
```

```toml
# /etc/agensio/sites.d/photos.example.com.toml
[[site]]
server_name = ["photos.example.com"]
root = "/var/www/photos.example.com/web"
app = "php"
user = "photos"
tls = "auto"

[[site.rewrite]]               # /thumbs/2024/beach-640.jpg: the file once it is there, the script before
match = "regex"
when = "no_file"
from = '^/thumbs/(.+)-(\d+)\.(jpe?g|png|webp)$'
to = "/thumb.php?src=$1.$3&width=$2"
```

**What it does.** `/thumbs/2024/beach-640.jpg` is served as the file `thumbs/2024/beach-640.jpg`
when it is there, with nothing asked. When it is not, the rule is asked where the location would
answer `404`, and the request runs `thumb.php` with `QUERY_STRING` `src=2024/beach.jpg&width=640`;
the script makes the file, and from then on the file answers. A path the rule does not take is
`404` as before. The rule is asked once, with the path that was looked up: its result is not
matched again, so `thumb.php` missing too is a `404`, never a loop. `refuse`, the address rules
and the password rules judge the result as they judged the address asked for. Easy to get wrong: a
`no_file` rule is asked only where a location looks for a file or a script; on a proxied site it
is never asked (`agensio -t` says so, `rewrite_no_lookup`). On a site with a front controller
(`try_files` ending in `/index.php`), the rule is asked before the front controller, and a path it
does not take still reaches `/index.php`.

**Check it.**

```sh
agensio -t -c /etc/agensio/agensio.toml
agensio ctl path-check photos.example.com /thumbs/2024/beach-640.jpg   # rewrite_no_file: the lookup, the script, its query
```

**On a managed site.** A `no_file` rule is given in a file (the ctl flags make rules asked for
every request); the change waits for a person's code from an authenticator app
([approvals.md](../approvals.md)).

```sh
agensio ctl site-update photos.example.com --rewrites-file thumbs.json --yes --reason "thumbnails made on first request"   # [{"match": "regex", "when": "no_file", "from": ..., "to": ...}]
```

**MCP:** `site_update` with `rewrites` = `[{"match": "regex", "when": "no_file", "from":
"^/thumbs/(.+)-(\\d+)\\.(jpe?g|png|webp)$", "to": "/thumb.php?src=$1.$3&width=$2"}]`; `path_check` names the
`no_file` rule that took the path, the lookup that came to it, and the script and query it led to,
and with `rewrites` previews a list before it is applied.

**Reference:** [Rewrite rules](../configuration.md#14d-rewrite-rules-siterewrite).

## DokuWiki

**When:** a DokuWiki wiki with its nice addresses (`/wiki:syntax` rather than
`/doku.php?id=wiki:syntax`): the rules of its own `.htaccess.dist`, the files it denies by name and
the directories whose `.htaccess` files deny them.

```toml
# /etc/agensio/agensio.toml: the main file, root's (once per host)
include = ["sites.d/*.toml"]

[server]
acme = { email = "admin@example.com" }
```

```toml
# /etc/agensio/sites.d/wiki.example.com.toml
[[site]]
server_name = ["wiki.example.com"]
root = "/var/www/wiki.example.com/web"   # the DokuWiki directory itself: doku.php, conf/, data/, lib/
app = "php"
user = "wiki"
tls = "auto"
refuse = ["/bin/", "/conf/", "/data/", "/inc/", "/vendor/", "/README", "/VERSION", "/COPYING"]

[[site.rewrite]]               # the start page
match = "exact"
from = "/"
to = "/doku.php"

[[site.rewrite]]
match = "exact"
from = "/index.php"
to = "/doku.php"

[[site.rewrite]]               # /_media/wiki:logo.png, resized with ?w=
match = "regex"
from = '^/_media/(.*)$'
to = "/lib/exe/fetch.php?media=$1"

[[site.rewrite]]
match = "regex"
from = '^/_detail/(.*)$'
to = "/lib/exe/detail.php?media=$1"

[[site.rewrite]]               # /_export/raw/wiki:syntax
match = "regex"
from = '^/_export/([^/]+)/(.*)$'
to = "/doku.php?do=export_$1&id=$2"

[[site.rewrite]]               # any other address no file answers is a page
match = "regex"
when = "no_file"
from = '^/(.*)$'
to = "/doku.php?id=$1"
```

**What it does.** `/wiki:syntax` runs `doku.php` with `id=wiki%3Asyntax`, which PHP reads as
`wiki:syntax`; the page's editor posts its form to the same address (`/wiki:syntax?do=edit`), which
reaches `doku.php` the same way. `/` is the start page at once, with no redirect. The images,
stylesheets and scripts under `lib/` are files and are served as such, and `lib/exe/css.php` and
`js.php` run. `conf/` (the users' password hashes), `data/` (the pages, the media, the attic) and
the other refused paths answer `404` whatever they hold, and no rule is asked for them. DokuWiki
writes the nice addresses only once it is told to: `$conf['userewrite'] = 1;` in `conf/local.php`,
or Admin, Configuration Settings, "Use nice URLs", `.htaccess`. Easy to get wrong: the last rule is
`no_file`; asked for every request it would take every stylesheet and image to `doku.php`. DokuWiki
writes namespaces with a colon; with `$conf['useslash'] = 1` it writes `/wiki/syntax`, which the
same rule gives it as `id=wiki/syntax`. Its installer, `install.php`, is deleted once the wiki is
set up, as DokuWiki's own page says.

**Check it.**

```sh
agensio -t -c /etc/agensio/agensio.toml
agensio ctl path-check wiki.example.com /wiki:syntax              # rewrite_no_file: /doku.php, id=wiki%3Asyntax
agensio ctl path-check wiki.example.com /_media/wiki:logo.png     # the always rule: lib/exe/fetch.php
agensio ctl path-check wiki.example.com /conf/users.auth.php      # 404, whatever exists
```

**On a managed site.** `site-install` fills the empty site from DokuWiki's archive, pinned by its
checksum; its facts name the directories the archive's `.htaccess` files deny, which become
`refuse` patterns with the files `.htaccess.dist` denies by name. The rules are given in a file; the
change waits for a person's code from an authenticator app ([approvals.md](../approvals.md)).

```sh
agensio ctl site-create --domain wiki.example.com --https auto --user wiki --app php --root /var/www/wiki.example.com/web --yes --reason "the team's wiki"
agensio ctl site-install wiki.example.com --url https://download.dokuwiki.org/src/dokuwiki/dokuwiki-2026-07-14d.tgz --sha256 7fcbffd115f53155525f243e591b492198df47c7244fc67a47cbe767e4a608b1 --yes --reason "DokuWiki 2026-07-14d"
agensio ctl site-update wiki.example.com --refuse /bin/ --refuse /conf/ --refuse /data/ --refuse /inc/ --refuse /vendor/ --refuse /README --refuse /VERSION --refuse /COPYING --rewrites-file dokuwiki-rewrites.json --yes --reason "DokuWiki's own rules"   # the six rules above as objects
```

**MCP:** `site_create`, `site_install` with `url` and `sha256`, then `site_update` with
`rules.refuse` and `rewrites` = the six rules as objects (`[{"match": "exact", "from": "/", "to":
"/doku.php"}, ..., {"match": "regex", "when": "no_file", "from": "^/(.*)$", "to":
"/doku.php?id=$1"}]`); `path_check` with `rewrites` previews them, and `site_file_write` sets
`conf/local.php`.

**Reference:** [Rewrite rules](../configuration.md#14d-rewrite-rules-siterewrite),
[Plain PHP](../configuration.md#2-plain-php-app--php).

## PrestaShop

**When:** a PrestaShop 9 shop with friendly addresses: the rules of PrestaShop's own nginx page
(its product and category images under their names, the webservice at `/api`, everything else to
`index.php`), the source directories that page denies and the endings it refuses.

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
root = "/var/www/shop.example.com/web"   # the shop itself: index.php, img/, modules/, the admin folder
app = "php"
user = "shop"
tls = "auto"
max_body_size = "16MB"                   # product images and imports; PrestaShop's page says 16M
refuse = ["/app/", "/bin/", "/cache/", "/classes/", "/config/", "/controllers/", "/docs/", "/localization/",
          "/override/", "/src/", "/tests/", "/tools/", "/translations/", "/var/", "/vendor/",
          "/modules/**/vendor/", "*.tpl", "*.twig", "*.sass", "*.yml",
          "/img/**/*.php", "/upload/**/*.php"]   # a script uploaded there never runs

[[site.rewrite]]               # /2-home_default/mug.jpg is img/p/2/2-home_default.jpg
match = "regex"
from = '^/((\d)(?:-[\w-]*)?)/.+\.(jpe?g|png|webp|avif)$'
to = "/img/p/$2/$1.$3"

[[site.rewrite]]               # one rule a digit more, to product 99,999,999
match = "regex"
from = '^/((\d)(\d)(?:-[\w-]*)?)/.+\.(jpe?g|png|webp|avif)$'
to = "/img/p/$2/$3/$1.$4"

[[site.rewrite]]
match = "regex"
from = '^/((\d)(\d)(\d)(?:-[\w-]*)?)/.+\.(jpe?g|png|webp|avif)$'
to = "/img/p/$2/$3/$4/$1.$5"

[[site.rewrite]]
match = "regex"
from = '^/((\d)(\d)(\d)(\d)(?:-[\w-]*)?)/.+\.(jpe?g|png|webp|avif)$'
to = "/img/p/$2/$3/$4/$5/$1.$6"

[[site.rewrite]]
match = "regex"
from = '^/((\d)(\d)(\d)(\d)(\d)(?:-[\w-]*)?)/.+\.(jpe?g|png|webp|avif)$'
to = "/img/p/$2/$3/$4/$5/$6/$1.$7"

[[site.rewrite]]
match = "regex"
from = '^/((\d)(\d)(\d)(\d)(\d)(\d)(?:-[\w-]*)?)/.+\.(jpe?g|png|webp|avif)$'
to = "/img/p/$2/$3/$4/$5/$6/$7/$1.$8"

[[site.rewrite]]
match = "regex"
from = '^/((\d)(\d)(\d)(\d)(\d)(\d)(\d)(?:-[\w-]*)?)/.+\.(jpe?g|png|webp|avif)$'
to = "/img/p/$2/$3/$4/$5/$6/$7/$8/$1.$9"

[[site.rewrite]]
match = "regex"
from = '^/((\d)(\d)(\d)(\d)(\d)(\d)(\d)(\d)(?:-[\w-]*)?)/.+\.(jpe?g|png|webp|avif)$'
to = "/img/p/$2/$3/$4/$5/$6/$7/$8/$9/$1.${10}"

[[site.rewrite]]               # /c/3-category_default/clothes.jpg is img/c/3-category_default.jpg
match = "regex"
from = '^/c/([\w.-]+)/.+\.(jpe?g|png|webp|avif)$'
to = "/img/c/$1.$2"

[[site.rewrite]]               # the webservice; /apiculture stays a page of the shop
match = "regex"
from = '^/api(?:/(.*))?$'
to = "/webservice/dispatcher.php?url=$1"

[[site.rewrite]]               # the administration's own front controller: name its folder
from = "/admin4f7k2x9q/"
when = "no_file"
to = "/admin4f7k2x9q/index.php"
remainder = "drop"

[[site.rewrite]]               # every other address no file answers: the shop's
from = "/"
when = "no_file"
to = "/index.php"
remainder = "drop"
```

**What it does.** A product image is asked for under the product's words
(`/2-home_default/mug-the-best-is-yet-to-come.jpg`) and served as the file
`img/p/2/2-home_default.jpg`; any words do, the stem decides. `/api/products` runs
`webservice/dispatcher.php` with `url=products`, and its own `401` asks for the key. A product's
or a category's friendly address (`/1-1-hummingbird-printed-t-shirt.html`) is no file, so the last
rule runs `index.php`, which reads the address from `REQUEST_URI` as the visitor sent it. Files are
served as files: the themes' stylesheets, the modules' scripts, `img/`. The source directories, the
templates and the theme's `.yml` answer `404`, and a `.php` put below `img/` or `upload/` is never
run. Easy to get wrong: the two last rules are `no_file`; asked for every request they would send
every image and stylesheet to `index.php`. The installer renames the administration's folder to a
name of its own and removes `install/`; that name goes into the rule above it. The installer page's
sandbox rule (`/install/sandbox/`) is for the installer alone and is left out. With several
languages PrestaShop writes `/en/...` itself; no rule is needed for it.

**Check it.**

```sh
agensio -t -c /etc/agensio/agensio.toml
agensio ctl path-check shop.example.com /2-home_default/mug.jpg      # rewrite: /img/p/2/2-home_default.jpg
agensio ctl path-check shop.example.com /1-1-hummingbird-printed-t-shirt.html   # rewrite_no_file: /index.php
agensio ctl path-check shop.example.com /app/config/parameters.php  # 404, whatever exists
```

**On a managed site.** PrestaShop's release is one archive holding the shop's archive and its own
unpacker; `site-install` puts both in the empty site, and the unpacker runs when its page is opened
(`https://shop.example.com/`): it unpacks the shop in place and removes itself. The installer page
follows, or its command-line form as the site's account (`php install/index_cli.php`). The
directories and the endings are the site's `refuse` patterns; the rules are given in a file
(the twelve above as objects), and the change waits for a person's code from an authenticator app
([approvals.md](../approvals.md)). `rules.front_controller` is not used: it must be one of
`rules.entry_points`, and PrestaShop runs more scripts than such a list should name (its
administration, its modules, the webservice); the `no_file` rules run no script the site would not.

```sh
agensio ctl site-create --domain shop.example.com --https auto --user shop --app php --root /var/www/shop.example.com/web --set max_body_size=16MB --yes --reason "the shop"
agensio ctl site-install shop.example.com --url https://api.prestashop-project.org/assets/prestashop-classic/9.2.2-7.0/prestashop.zip --sha256 05bc1506ff79b280ee25c4f30e995521354d865042054ebb64235b916fc9ba6b --yes --reason "PrestaShop 9.2.2"
agensio ctl site-update shop.example.com --refuse /app/ --refuse /bin/ --refuse /cache/ --refuse /classes/ --refuse /config/ --refuse /controllers/ --refuse /docs/ --refuse /localization/ --refuse /override/ --refuse /src/ --refuse /tests/ --refuse /tools/ --refuse /translations/ --refuse /var/ --refuse /vendor/ --refuse '/modules/**/vendor/' --refuse '*.tpl' --refuse '*.twig' --refuse '*.sass' --refuse '*.yml' --refuse '/img/**/*.php' --refuse '/upload/**/*.php' --rewrites-file prestashop-rewrites.json --yes --reason "PrestaShop's own rules"
```

**MCP:** `site_create`, `site_install` with `url` and `sha256`, then `site_update` with
`rules.refuse` and `rewrites` = the twelve rules as objects (`[{"match": "regex",
"from": "^/((\\d)(?:-[\\w-]*)?)/.+\\.(jpe?g|png|webp|avif)$", "to": "/img/p/$2/$1.$3"}, ..., {"from":
"/", "when": "no_file", "to": "/index.php", "remainder": "drop"}]`); `path_check` with `rewrites`
previews them.

**Reference:** [Rewrite rules](../configuration.md#14d-rewrite-rules-siterewrite),
[Refused paths](../configuration.md#6b-refused-paths-refuse),
[Plain PHP](../configuration.md#2-plain-php-app--php).

## Magento

**When:** a Magento Open Source 2.4 shop: its `nginx.conf.sample` as a site, served from `pub/`,
the seven scripts that file runs, its private media directories, and its static files made by
`static.php` the first time a page asks for them.

```toml
# /etc/agensio/agensio.toml: the main file, root's (once per host)
include = ["sites.d/*.toml"]

[server]
acme = { email = "admin@example.com" }
```

```toml
# /etc/agensio/sites.d/store.example.com.toml
[[site]]
server_name = ["store.example.com"]
root = "/var/www/store.example.com/magento"   # the project: app/, bin/, vendor/, pub/
served_dir = "pub"                            # only pub/ has addresses
app = "php"
user = "store"
tls = "auto"
try_files = ["$uri", "$uri/", "/index.php?$query_string"]   # the shop's pages and its administration
php = { memory_limit = "756M" }               # what nginx.conf.sample gives PHP
refuse = ["/media/customer/", "/media/downloadable/", "/media/import/", "/media/custom_options/",
          "/media/theme_customization/**/*.xml", "/errors/**/*.xml", "*.phtml"]

[[site.location]]            # the scripts nginx.conf.sample runs, and only these
path = "/index.php"
match = "exact"
handler = "fastcgi"

[[site.location]]
path = "/get.php"
match = "exact"
handler = "fastcgi"

[[site.location]]
path = "/static.php"
match = "exact"
handler = "fastcgi"

[[site.location]]
path = "/errors/report.php"
match = "exact"
handler = "fastcgi"

[[site.location]]
path = "/errors/404.php"
match = "exact"
handler = "fastcgi"

[[site.location]]
path = "/errors/503.php"
match = "exact"
handler = "fastcgi"

[[site.location]]
path = "/health_check.php"
match = "exact"
handler = "fastcgi"

[[site.location]]            # any other .php is 404, never run
path = ".php"
match = "suffix"
handler = "deny"

[[site.rewrite]]               # /static/version1797568621/frontend/... is /static/frontend/...
match = "regex"
from = '^/static/version\d*/(.*)$'
to = "/static/$1"

[[site.rewrite]]               # a static file not made yet: static.php makes it
match = "regex"
when = "no_file"
from = '^/static/(.*)$'
to = "/static.php?resource=$1"

[[site.rewrite]]               # a media file that is not there: get.php (database storage, resizes)
from = "/media/"
when = "no_file"
to = "/get.php"
remainder = "drop"
```

**What it does.** The project stays the site's directory (PHP may read `app/` and `vendor/`) and
only `pub/` has addresses, so `app/etc/env.php` and `setup/` have none. A page names its
stylesheets under a version segment (`/static/version1797568621/frontend/Magento/luma/en_US/css/styles-m.css`);
the first rule drops it, and where the file is not made yet the second runs `static.php`
with `resource=frontend/Magento/luma/en_US/css/styles-m.css`, which in developer mode makes the
file; from then on the file answers, under any version. A media file that is not there runs
`get.php`, which reads the address from `REQUEST_URI`. The shop's pages and `/admin` reach
`index.php`; the seven scripts run and any other `.php` is `404`. Easy to get wrong: the
`/static/` rules are two, an `always` one for the version and a `no_file` one for the script; one
`no_file` rule from the versioned address would run `static.php` for every file on every request.
In production mode the static files are made once by `bin/magento setup:static-content:deploy`,
and the second rule is then asked only for a file that is missing. The cache fields of
`nginx.conf.sample` (a year for `/static/`, `no-store` for archives) are
[response headers](../headers.md), not rules.

**Check it.**

```sh
agensio -t -c /etc/agensio/agensio.toml
agensio ctl path-check store.example.com /static/version1/frontend/Magento/luma/en_US/css/styles-m.css   # rewrite, then the file or static.php
agensio ctl path-check store.example.com /media/catalog/product/none.jpg    # rewrite_no_file: /get.php
agensio ctl path-check store.example.com /media/customer/a.txt              # 404
```

**On a managed site.** The site is created with its served directory; `site-install` fills the
project from Magento's tag on GitHub, pinned by its checksum, Composer installs its dependencies
as the site's account, and `bin/magento setup:install` follows. The scripts are the site's
`entry_points` with `index.php` its front controller, the rest `refuse` patterns; the
rules are given in a file, and the change waits for a person's code from an authenticator app
([approvals.md](../approvals.md)). A managed pool's `memory_limit` is held to `[control]
site_limits` (512M by default).

```sh
agensio ctl site-create --domain store.example.com --https auto --user store --app php --root /var/www/store.example.com/magento --served-dir pub --set memory_limit=512M --yes --reason "the store"
agensio ctl site-install store.example.com --url https://github.com/magento/magento2/archive/refs/tags/2.4.9.tar.gz --sha256 d0d6538a27ab4c5cbe547827c417ba88b1dce0713730d23c3a58063ae540a6da --yes --reason "Magento 2.4.9"
agensio ctl site-update store.example.com --entry-point /index.php --entry-point /get.php --entry-point /static.php --entry-point /errors/report.php --entry-point /errors/404.php --entry-point /errors/503.php --entry-point /health_check.php --front-controller /index.php --refuse /media/customer/ --refuse /media/downloadable/ --refuse /media/import/ --refuse /media/custom_options/ --refuse '/media/theme_customization/**/*.xml' --refuse '/errors/**/*.xml' --refuse '*.phtml' --rewrites-file magento-rewrites.json --yes --reason "Magento's own rules"   # the three rules above as objects
```

**MCP:** `site_create` with `served_dir`, `site_install` with `url` and `sha256`, then
`site_update` with `rules` = `{"entry_points": [...the seven...], "front_controller": "/index.php",
"refuse": [...]}` and `rewrites` = the three rules as objects; `path_check` with
`rewrites` previews them.

**Reference:** [Rewrite rules](../configuration.md#14d-rewrite-rules-siterewrite),
[Plain PHP](../configuration.md#2-plain-php-app--php) (`served_dir`),
[Refused paths](../configuration.md#6b-refused-paths-refuse).

## Grav

**When:** a Grav site, the admin plugin included.

```toml
# /etc/agensio/agensio.toml: the main file, root's (once per host)
include = ["sites.d/*.toml"]

[server]
acme = { email = "admin@example.com" }
```

```toml
# /etc/agensio/sites.d/docs.example.com.toml
[[site]]
server_name = ["docs.example.com"]
root = "/var/www/docs.example.com/web"   # the Grav directory itself: index.php, system/, user/
app = "grav"
user = "docs"
tls = "auto"
```

**What it does.** Only `/index.php` runs, and every page route reaches it, `/admin` included.
Grav's private directories answer 404 whatever they hold: `logs/`, `backup/` (a backup archive
there is the whole site, accounts and salt included), `cache/`, `bin/`, `tests/`, `tmp/`,
`webserver-configs/`, `user/config/`, and the `config/`, `accounts/` and `data/` of each site of a
multisite below `user/env/`. Below `system/`, `vendor/` and `user/`
only assets are served, never `.yaml`, `.md`, `.json`, `.twig` or scripts; `user/accounts/`
answers avatar images and nothing else, `user/data/` public media and nothing else. `images/`
and `assets/` never serve a script, and a file missing there reaches Grav, which makes it. The
release's `LICENSE.txt`, `README.md`, `CHANGELOG.md` and composer files answer 404.
`user/config/security.yaml` (the signing salt) and any copy of it lie below `user/config/`, so
nothing there is ever answered.

What is easy to get wrong: the preset must be the application's. A Grav site run under another
preset gets that preset's refusals and none of Grav's, so `logs/` and `backup/` are served;
`agensio ctl health` reports such a site as `preset_mismatch`, with the `app` to set.

**Check it.**

```sh
agensio ctl path-check docs.example.com /user/config/system.yaml          # 404, whatever exists
agensio ctl path-check docs.example.com /user/pages/01.home/default.md    # 404: pages are not files to fetch
agensio ctl path-check docs.example.com /admin                            # runs /index.php
```

**On a managed site.** `site-install` takes the newest `grav-admin` release from getgrav.org,
or the one `--version` names:

```sh
agensio ctl site-create --domain docs.example.com --https auto --user docs --app grav --root /var/www/docs.example.com/web --yes --reason "docs site"
agensio ctl site-install docs.example.com --version 1.7.48 --yes --reason "Grav with the admin plugin"
```

**MCP:** `site_create`, then `site_install` with `version`; `health_check` reports a preset that
does not match the files.

**Reference:** [Grav](../configuration.md#4d-grav-app--grav).

## A PHP application without a preset, from its own rules

**When:** an application with no preset of its own (`agensio ctl presets` lists the presets):
Kanboard, phpBB, TYPO3, Nextcloud. Its documentation publishes an nginx or Apache
configuration, or it ships `.htaccess` files, saying which scripts run and what is never
served. Kanboard here: it runs `index.php`, `jsonrpc.php` and `healthcheck.php`, routes nice
URLs to `index.php`, and its own files say to deny `app/` and `data/`.

```toml
# /etc/agensio/agensio.toml: the main file, root's (once per host)
include = ["sites.d/*.toml"]

[server]
acme = { email = "admin@example.com" }
```

```toml
# /etc/agensio/sites.d/tasks.example.com.toml
[[site]]
server_name = ["tasks.example.com"]
root = "/var/www/tasks.example.com/web"
app = "php"
user = "tasks"
tls = "auto"
try_files = ["$uri", "$uri/", "/index.php?$query_string"]   # nice URLs reach the front controller
refuse = ["/app/", "/data/", "/libs/", "/vendor/", "/tests/", "/cli",
          "/composer.json", "/ChangeLog", "/Makefile", "/Dockerfile"]

[[site.location]]            # the scripts the application runs, and only these
path = "/index.php"
match = "exact"
handler = "fastcgi"

[[site.location]]
path = "/jsonrpc.php"
match = "exact"
handler = "fastcgi"

[[site.location]]
path = "/healthcheck.php"
match = "exact"
handler = "fastcgi"

[[site.location]]            # replaces the preset's .php location: any other .php is 404, never run, never sent as source
path = ".php"
match = "suffix"
handler = "deny"

[[site.response_headers]]    # the static assets are cached a week
path = "/assets/"
when = "success"
default = { "Cache-Control" = "public, max-age=604800" }
```

**What it does.** The bare `php` preset runs every `.php` under the root, the application's
internals included (`/app/Core/Base.php`), and refuses its database files only by their ending.
The site narrows that to the application's rules: three exact locations run, a suffix location
with the preset's path and match replaces the preset's, so every other `.php` anywhere (a
plugin's under `plugins/` too) answers 404, and a path without a file goes to `/index.php`
(`/login`, `/board/1`). The `refuse` patterns answer 404 before any location is chosen, on every
internal redirect and on a directory's index too, so no location can step around them.

What is easy to get wrong: translate the rules of the version you run, and read regexes
closely: nginx's `location ~ ^vendor` refuses nothing as written (a path always starts with
`/`), the intent is `/vendor/`. A pattern that would refuse the site's front controller, or
every name of its index, is refused by `-t` with both names. agensio never reads the application's
`.htaccess` files when serving; `site-install` names the directories they deny whole, for you
to add.

**Check it.**

```sh
agensio ctl path-check tasks.example.com /app/Core/Base.php     # 404, names the pattern
agensio ctl path-check tasks.example.com /plugins/X/Plugin.php  # 404, the .php location that denies
agensio ctl path-check tasks.example.com /login                 # runs /index.php
agensio ctl path-check tasks.example.com /assets/css/app.css    # the file, cached a week
```

**On a managed site.** The same as the site's `rules`, which the control plane renders into the
lines above. Try it with `--dry-run` first, which shows the file it would write:

```sh
agensio ctl site-update tasks.example.com --entry-point /index.php --entry-point /jsonrpc.php --entry-point /healthcheck.php --front-controller /index.php --cache /assets/=604800 --refuse /app/ --refuse /data/ --refuse /libs/ --refuse /vendor/ --refuse /tests/ --refuse /cli --refuse /composer.json --dry-run --yes --reason "Kanboard's own rules"
```

**MCP:** `site_update` with `rules` = `{"entry_points": ["/index.php", "/jsonrpc.php",
"/healthcheck.php"], "front_controller": "/index.php", "cache": [{"path": "/assets/",
"max_age": 604800}], "refuse": ["/app/", "/data/", ...]}` and `dry_run` first; `path_check` on
one path each rule must refuse and on the paths that must still work, before and after.

**Reference:** [Plain PHP](../configuration.md#2-plain-php-app--php),
[Refused paths](../configuration.md#6b-refused-paths-refuse),
[Control socket](../configuration.md#15-control-socket) (application rules),
[Refuse what an application never serves](protection.md#refuse-what-an-application-never-serves).

## A PHP application with a public/ directory

**When:** a PHP application without a preset whose project is split in two: `public/` holds
`index.php` and the assets, and beside it `src/`, `vendor/`, `config/` and `.env` must never be
served, though `public/index.php` loads them (`require __DIR__ . '/../vendor/autoload.php'`).
Slim, Mezzio, a Symfony application and most applications built on Composer are laid out this
way.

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
root = "/var/www/app.example.com/app"   # the project directory
served_dir = "public"                   # the directory of it that is served
app = "php"
user = "app"
tls = "auto"
try_files = ["$uri", "$uri/", "/index.php?$query_string"]   # nice URLs reach the front controller

[[site.location]]            # the only script that runs, also as /index.php/old/link (PATH_INFO)
path = "/index.php"
match = "exact"
handler = "fastcgi"

[[site.location]]            # every other .php is 404, one uploaded into public/ included
path = ".php"
match = "suffix"
handler = "deny"
```

**What it does.** Requests are answered from `public/` only: no URL names `src/`, `vendor/` or
`.env`, so nothing has to be refused for them. `root` stays the project directory: PHP's
`open_basedir` starts there (with the pool's own temporary and session directories), so the
`require` above works, and `site-install` unpacks the release there. The project's `.env` and
`.git` are held to the hosting rules like Laravel's (`0600`, or `0640` with the site's own
group). The served directory may be missing until the install fills the project; health says
`served_dir_missing` meanwhile, and every request is 404. `served_dir` is a plain path inside
the project (`web/public` works too); one that leaves it, through `..` or a symlink, is refused.

What is easy to get wrong: on `app = "php"` every `.php` under the served directory runs. For an
application that lets its users upload files (avatars, attachments), that includes a script one
of them disguises as a picture, so name the scripts that run, as above; health says
`php_any_script_runs` until a site does, refuses `.php` where uploads go
(`refuse = ["/uploads/**/*.php"]`) or [runs only the scripts directly in some
directories](#run-only-the-scripts-directly-in-some-directories). Old links of the form `/index.php/old/link` run the front
controller with `PATH_INFO = /old/link`, since an exact `.php` location takes its path-info form;
to move them to clean addresses, see [Old addresses with /index.php/ in them](#old-addresses-with-indexphp-in-them).

**Check it.**

```sh
agensio ctl site app.example.com                             # served_dir and project_directory
agensio ctl path-check app.example.com /index.php            # runs public/index.php
agensio ctl path-check app.example.com /uploads/avatar.php   # 404, the .php location that denies
```

**On a managed site.** The site, the release unpacked into its project directory, then its
entry point and front controller as `rules`:

```sh
agensio ctl site-create --domain app.example.com --app php --root /var/www/app.example.com/app --served-dir public --user app --https auto --yes --reason "the shop's application"
agensio ctl site-install app.example.com --url https://example.com/releases/app-1.0.tar.gz --yes --reason "first release"
agensio ctl site-update app.example.com --entry-point /index.php --front-controller /index.php --yes --reason "only the front controller runs"
```

**MCP:** `site_create` with `app: "php"`, `root` the project directory and `served_dir: "public"`,
`site_install` into it, then `site_update` with `rules` = `{"entry_points": ["/index.php"],
"front_controller": "/index.php"}` and `path_check` on `/index.php` and on a `.php` that must not
run.

**Reference:** [Plain PHP](../configuration.md#2-plain-php-app--php),
[Locations](../configuration.md#6-locations-the-reference),
[Hosting: one user per site](../configuration.md#11-hosting-one-user-per-site).

## Laravel from release directories

**When:** a Laravel application deployed as releases: each version unpacked into its own
`releases/<id>/`, `shared/` beside them for what outlives a release (`.env`, `storage/`), the switch
to a new release one field, and artisan's commands run in the live release without a shell on the
server. A deploy script on the developer's machine drives it over SSH with `agensio ctl`, and the
owner types one approval code per deploy.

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
root = "/var/www/app.example.com"           # the site's folder: releases/ and shared/ live here
served_dir = "releases/20261104-1/public"   # the live release's public/
env_file = "shared/.env"                    # the application's .env: site-env-set writes it, root's, 0640
app = "php"
user = "app"
tls = "auto"
try_files = ["$uri", "$uri/", "/index.php?$query_string"]

[[site.location]]            # Laravel's one entry point
path = "/index.php"
match = "exact"
handler = "fastcgi"

[[site.location]]            # every other .php is 404
path = ".php"
match = "suffix"
handler = "deny"
```

**What it does.** `root` stays the site's folder, so PHP's `open_basedir` covers `shared/` as well
as every release, and only the live release's `public/` is served: no URL reaches `shared/`,
another release or a release's `.env`. The application finds `shared/` by its place, from its own
`bootstrap/app.php` (`useEnvironmentPath`, `useStoragePath`); agensio does not link anything.
Laravel's tasks run as the site's account in the release that holds `artisan`, the nearest
directory from `served_dir` up (`releases/20261104-1/`), with the command-line binary of the site's
own PHP version, never the host's default `php`. They run in the live release, so a deploy switches
first and migrates after. `served_dir` names the release itself, never a `current` link to it: the
tasks follow no symbolic link, and refuse naming it.

**On a managed site.** A deploy is an upload, then three changes that wait for one approval, then
the tasks:

```sh
agensio ctl upload app.example.com-20261104-1.tar.gz build/app-20261104-1.tar.gz
agensio ctl site-install app.example.com --file app.example.com-20261104-1.tar.gz --path releases/20261104-1 --create-path --yes --reason "release 20261104-1"
agensio ctl site-update app.example.com --served-dir releases/20261104-1/public --yes --reason "switch to 20261104-1"
agensio ctl site-path-delete app.example.com releases/20261101-1 --recursive --yes --reason "older than the last three"
agensio ctl approve
agensio ctl site-task app.example.com migrate_force --yes --reason "release 20261104-1"
agensio ctl site-task app.example.com optimize --yes --reason "release 20261104-1"
```

`agensio ctl approve` shows the three changes and asks one code for them; they run in the order they
were queued, and the first that fails stops the rest, so a release that did not install is never
switched to. Over SSH it needs a terminal: `ssh -t host /usr/sbin/agensio ctl approve`. A deleted release goes
into the site's history (`[control] file_history`) and leaves the disk when that is pruned. The
`.env` is written by `site-env-set`, never through a file write, so a secret never passes through an
agent: once at setup, and again whenever a setting changes, followed by `optimize`:

```sh
agensio ctl site-env-set app.example.com --generate APP_KEY --set APP_ENV=production --set APP_DEBUG=false --yes --reason "setup"
agensio ctl site-env app.example.com                  # names, lengths and fingerprints, no value
agensio ctl site-task app.example.com optimize --yes --reason "new .env"
```

The scheduler, once: agensio renders it and puts it in place, and it runs `schedule:run` in whichever
release is live, so a deploy needs nothing more of root.

```sh
agensio ctl site-service app.example.com      # is a scheduler there already? (a timer, or a cron line)
agensio ctl site-service app.example.com install --yes --reason scheduler   # the timer in place and started; waits for a code
```

On a host without the provisioning helper root puts the two units `site-unit` renders in place
instead (`--out` for the `.service` and the `.timer`, then `systemctl daemon-reload` and
`systemctl enable --now` the timer).

**MCP:** `site_install` with `path` and `create_path`, `site_update` with `served_dir`,
`site_path_delete` with `recursive`, then `approvals_ask` once for the three; `site_env_set` for
every secret of the `.env`; `site_task` with
`migrate_force` and `optimize` after it; `site_tasks_list` names the release and the PHP binary the
tasks use; `site_service_status` before `site_service` with `action` "install", so a scheduler is never
made twice.

**Reference:** [Laravel](../configuration.md#3-laravel-app--laravel),
[Plain PHP](../configuration.md#2-plain-php-app--php),
[Control socket](../configuration.md#15-control-socket).

## Use a php-fpm pool you already run

**When:** a single-tenant server whose php-fpm pool exists already (the distribution's `www`
pool, a pool you tuned), or a site moved from nginx with its pool.

```toml
# /etc/agensio/sites.d/www.example.com.toml
[[site]]
server_name = ["www.example.com", "example.com"]
root = "/var/www/www.example.com/web"
app = "wordpress"
tls = { cert = "/etc/ssl/www.example.com/fullchain.pem", key = "/etc/ssl/www.example.com/privkey.pem" }
php = { socket = "unix:/run/php/php8.4-fpm.sock" }   # the pool's listen; nothing is generated
```

```ini
; /etc/php/8.4/fpm/pool.d/www.conf: the pool's socket, opened for agensio's group
listen = /run/php/php8.4-fpm.sock
listen.owner = www-data
listen.group = agensio
listen.mode = 0660
```

**What it does.** agensio connects to the pool's socket and leaves the pool to you: its user,
`pm`, children, `memory_limit` and upload sizes are php-fpm's settings, in its pool file. The
socket must be one agensio's account can open; if it is not, every PHP request answers 502 and
the error log names the socket's owner, group and mode against agensio's account. `agensio -t`
connects once and warns with the reason.

What is easy to get wrong: the pool keys of `php = { ... }` (`children`, `pm`, `memory_limit`,
`max_execution_time`, ...) belong to a pool agensio generates. Without `user`, `-t` refuses them;
with `user` next to a `socket`, nothing is generated and they change nothing. With `user`, the
hosting rules check your socket too: it must belong to that account, with the server's group and
mode `0660`, so a pool shared by several sites cannot serve a site with its own account. Kept
connections (`keep_conn`) are off for a pool you run: php-fpm ties a child to each kept
connection, so turn them on only with `max_connections` times the workers below the pool's
`pm.max_children`, and never for a pool with `pm = ondemand`, whose children are forked one per
event on its socket: requests that open connections together wait until `read_timeout`.

**Check it.**

```sh
agensio -t -c /etc/agensio/agensio.toml                 # warns when the socket cannot be opened, and why
curl -sI https://www.example.com/ | head -1
agensio ctl logs --level error --since 10m             # a fastcgi line names the socket and what refused it
```

**On a managed site.**

```sh
agensio ctl site-create --domain www.example.com --alias example.com --https auto --no-user --app wordpress --root /var/www/www.example.com/web --php-socket unix:/run/php/php8.4-fpm.sock --yes --reason "existing pool"
```

**MCP:** `site_create` with `php_socket` and `no_user`.

**Reference:** [PHP and FastCGI options](../configuration.md#7-php-and-fastcgi-options),
[Hosting: one user per site](../configuration.md#11-hosting-one-user-per-site).

## php-fpm in a container

**When:** PHP runs in Docker (the official `wordpress:fpm` image, a compose or ddev project)
and agensio on the host serves the site.

```toml
# /etc/agensio/sites.d/wp.example.com.toml
[[site]]
server_name = ["wp.example.com"]
root = "/var/www/wp.example.com/web"            # the files on this host, bind-mounted into the container
app = "wordpress"
tls = { cert = "/etc/ssl/wp.example.com/fullchain.pem", key = "/etc/ssl/wp.example.com/privkey.pem" }
php = { socket = "127.0.0.1:9000", remote_root = "/var/www/html" }   # the published port; the same directory as the container sees it
```

```sh
docker run -d --name wp-fpm -p 127.0.0.1:9000:9000 -v /var/www/wp.example.com/web:/var/www/html wordpress:fpm
```

**What it does.** agensio reads static files from the host's directory, as for any site. For a
script it checks locally that the file exists (a script only the container has is 404), then
sends php-fpm `SCRIPT_FILENAME`, `DOCUMENT_ROOT` and `PATH_TRANSLATED` with the local root
replaced by `remote_root`. Over TCP agensio sets `TCP_NODELAY` on the connection.

What is easy to get wrong: publish the port on `127.0.0.1` only. FastCGI has no
authentication: whoever reaches the port can have php-fpm run any file it can read. Keep
`keep_conn` off through Docker's published port: kept connections stalled large answers there,
and agensio's fix for that cannot reach inside the container. A unix socket in a directory
bind-mounted from the host is the faster transport (about half the CPU per request of the TCP
port): `socket = "unix:/path/on/the/host.sock"` with the same `remote_root`. `remote_root` is a
site-file key; the control plane has no field for it.

**Check it.**

```sh
agensio -t -c /etc/agensio/agensio.toml                 # warns while nothing listens on the port
agensio ctl path-check wp.example.com /wp-login.php     # runs the script (the local file decides)
curl -sI https://wp.example.com/wp-login.php | head -1
```

**Reference:** [php-fpm in a container](../configuration.md#9-php-fpm-in-a-container),
[PHP and FastCGI options](../configuration.md#7-php-and-fastcgi-options).

## Raise the upload and PHP limits of one site

**When:** one site needs more than the defaults (1 MB request bodies, 256M of memory, 60 s per
script): a shop importing large files, a media library taking video, a report that runs for
minutes.

```toml
# /etc/agensio/sites.d/shop.example.com.toml
[[site]]
server_name = ["shop.example.com"]
root = "/var/www/shop.example.com/web"
app = "wordpress"
user = "shop"
tls = { cert = "/etc/ssl/shop.example.com/fullchain.pem", key = "/etc/ssl/shop.example.com/privkey.pem" }
max_body_size = "256MB"          # 413 above it, before PHP sees a byte; also the pool's upload_max_filesize and post_max_size
php = { memory_limit = "512M", max_execution_time = 300, max_input_time = 300, read_timeout = 300 }
```

**What it does.** agensio checks `max_body_size` itself: a declared body above it gets 413 at
once, and the generated pool's `upload_max_filesize` and `post_max_size` follow it.
`memory_limit`, `max_execution_time` and `max_input_time` (how long an upload may take to
arrive) go into the generated pool as `php_admin_value` lines, which the application cannot
raise with `ini_set`. `read_timeout` is agensio's own: how long it waits for php-fpm to send
something (60 s by default) before answering 504.

What is easy to get wrong: a script allowed 300 s that sends nothing until it is done needs
`read_timeout` raised too, or the visitor gets 504 after a minute while PHP goes on. The pool
keys apply only to a pool agensio generates (`user` and no `socket`), and only after `agensio
pools` and a php-fpm reload. A site without its own `max_body_size` takes `[server]
max_body_size`.

**Check it.**

```sh
agensio -t --explain -c /etc/agensio/agensio.toml | grep 'php_admin_value'   # the values the pool file gets
agensio pools -c /etc/agensio/agensio.toml
systemctl reload php8.4-fpm
agensio ctl settings shop.example.com     # each limit, where its value comes from, and the ceiling
```

**On a managed site.** The limits are the site's settings. Each value is checked against
`[control] site_limits` in the main file (by default 512MB, 512M, 300 s, 300 s, 32 children) and
refused above it, naming the ceiling; the answer's `done` names the pool written and the php-fpm
reload. `read_timeout` is not among the settings: a managed site keeps 60 s.

```sh
agensio ctl site-update shop.example.com --set max_body_size=256MB --set memory_limit=512M --set max_execution_time=300 --set max_input_time=300 --yes --reason "product imports"
```

**MCP:** `site_settings_list` for the keys, values and ceilings, then `site_update` with
`settings` = `{"max_body_size": "256MB", "memory_limit": "512M", "max_execution_time": 300}`.

**Reference:** [Hosting: one user per site](../configuration.md#11-hosting-one-user-per-site)
(the pool keys), [PHP and FastCGI options](../configuration.md#7-php-and-fastcgi-options).

## Run one site on another PHP version

**When:** most sites run the distribution's PHP, and one needs another: Grav or a new
application on PHP 8.5, an old one held on 8.3 until it is updated.

```toml
# /etc/agensio/agensio.toml: the main file, root's
include = ["sites.d/*.toml"]

[server]
user = "agensio"
acme = { email = "admin@example.com" }
php_version = "8.4"              # every site that names no version; pinned, so installing 8.5 moves nothing by itself
```

```toml
# /etc/agensio/sites.d/grav.example.com.toml
[[site]]
server_name = ["grav.example.com"]
root = "/var/www/grav.example.com/web"
app = "grav"
user = "grav"
tls = "auto"
php = { version = "8.5" }        # this site's own
```

**What it does.** Each site with a user has its own php-fpm pool, written into the pool directory
of its version and run by that version's php-fpm: this one in `/etc/php/8.5/fpm/pool.d` as
`agensio-grav-32ab1770.conf`, listening on `/run/php/agensio-grav-32ab1770-8.5.sock`; the other
sites in 8.4's. One account may run each of its sites on another version, and each site's limits
are its own. Each version keeps one compiled-code cache (opcache) for all of its pools, so a second
version costs one more cache, not one per site.

What is easy to get wrong: the version must be installed with the extensions the application needs.
`php_versions` says per installed version which presets it fits and which required extensions it
lacks, named as `php-fpm -m` prints them; finding the package is yours (on Debian with Ondřej Surý's
repository, Grav's on 8.5: `apt install php8.5-fpm php8.5-curl php8.5-gd php8.5-xml php8.5-zip
php8.5-mbstring`). A move to a version without one of Grav's required extensions, or outside the range
its `composer.json` declares, is refused, naming what is missing; `--ignore-requirements` goes ahead
once you accept it. A version that is not installed keeps the site
loaded but its PHP answers 502, and health reports `php_version_missing`. Without `php_version` in
`[server]`, the sites that name no version follow the newest installed, so installing 8.5 would
move all of them at the next reload (health's `php_default_unpinned`).

Moving a live site to another version is a switch without downtime: its pool comes up in 8.5's
php-fpm first, then agensio sends the site there, then the 8.4 pool goes. It is refused, with
nothing changed, while 8.5's php-fpm is stopped or a version's `php-fpm.conf` lacks
`process_control_timeout`, without which every php-fpm reload cuts the requests in flight on its
sites. The one line root adds, in the `[global]` section of each version's `php-fpm.conf`:

```ini
process_control_timeout = 10s
```

**Check it.**

```sh
agensio ctl php                                             # the versions installed, their extensions, support dates and which presets each fits
agensio pools -c /etc/agensio/agensio.toml                  # writes each pool into its version's directory, tests it
systemctl reload php8.5-fpm                                 # the reloads it prints
agensio ctl site grav.example.com | grep -A4 '"php"'        # version 8.5, version_from site
```

**On a managed site.** `site-update` with `--php-version` runs the switch: the answer's `done`
names the pool with its version, up before agensio switched to it, and how long each phase took.
A refusal lists the problems and root's line. `--cut-requests` goes ahead when the only problem is
a missing `process_control_timeout`, cutting the requests in flight.

```sh
agensio ctl site-update grav.example.com --php-version 8.5 --yes --reason "Grav on PHP 8.5"
```

**MCP:** `php_versions` for what is installed and installable and which presets each version fits,
then `site_update` with `php_version` = `"8.5"` (`cut_requests` or `ignore_requirements` only when the
user accepts what the refusal named); `site_show` says which version a site runs and why;
`presets_list` shows each preset's `php_requirements`.

**Reference:** [PHP versions](../configuration.md#7b-php-versions).

## Send PHP's output as it is produced

**When:** a page must reach the browser while the script still runs: server-sent events, a
progress page, a large export that should start downloading at once.

```toml
# /etc/agensio/sites.d/reports.example.com.toml
[[site]]
server_name = ["reports.example.com"]
root = "/var/www/reports.example.com/web"
app = "php"
user = "reports"
tls = { cert = "/etc/ssl/reports.example.com/fullchain.pem", key = "/etc/ssl/reports.example.com/privkey.pem" }
php = { buffering = false, read_timeout = 300 }   # every PHP answer of the site streamed; at most 5 minutes between two pieces
```

**What it does.** By default agensio collects php-fpm's whole answer (in memory up to 1 MB,
then in a temporary file) and frees the PHP child at once, then sends the answer at the
client's pace: a slow client never holds PHP, but nothing reaches the browser before the script
has finished. With `buffering = false` each piece goes on as php-fpm sends it.

What is easy to get wrong: the child then stays busy until the client has taken the answer, so
while 8 slow downloads run, a pool of 8 children serves nothing else. The key is the site's: every PHP
answer of the site is streamed. `read_timeout` is the longest silence between two pieces; an
event stream sends a comment line more often than that. The script must still flush its own
output, or PHP keeps it. On a Laravel site the same line streams its event routes, since only
`/index.php` runs there anyway.

**Check it.**

```sh
curl -N https://reports.example.com/progress.php          # lines arrive as the script prints them
```

**Reference:** [PHP and FastCGI options](../configuration.md#7-php-and-fastcgi-options),
[Customising a preset](../configuration.md#5-customising-a-preset) (Laravel with server-sent events).

## PHP in one directory of a static site

**When:** a static site with one PHP part: a contact form, a small tool under `/forms/`. PHP must
run there and nowhere else, and no `.php` elsewhere may be sent as text.

```toml
# /etc/agensio/sites.d/info.example.com.toml
[[site]]
server_name = ["info.example.com"]
root = "/var/www/info.example.com/web"
user = "info"                    # a fastcgi location without a socket of its own: agensio generates the pool
tls = { cert = "/etc/ssl/info.example.com/fullchain.pem", key = "/etc/ssl/info.example.com/privkey.pem" }
refuse = ["*.phtml", "*.phar", "*.inc", "*~", "*.bak"]   # PHP's other endings and backups: nothing runs them, so they would be sent as text

[[site.location]]                # the one directory where PHP runs: the scripts directly in it
path = ".php"
match = "suffix"
handler = "fastcgi"
scripts_only_directly_in = "/forms/"

[[site.location]]                # /forms/ itself is its index.php
path = "/forms/"
index = ["index.php", "index.html"]
```

**What it does.** The `.php` location runs a script directly in `/forms/` (`/forms/send.php`, and
`/forms/`, its `index.php`). Every other `.php` of the site, one in `/forms/old/` too, is 404: since
the site runs PHP, agensio adds the location that answers so (`--explain` shows it, marked `from
agensio`). Everything that is not a `.php` is a file of the site's, `/forms/style.css` as well.

What is easy to get wrong: `.php` is covered in any case and with trailing dots, and only `x.php` as
written runs (`x.PHP` is 404), but PHP's other endings are not: without the
`refuse` line `x.phtml`, `x.phar` or an `.inc` would be sent as text. A `"*.php"` in that list
is no shortcut: refused paths are judged before any location, so it would refuse the scripts in
`/forms/` too (and next to an exact location that runs a script, `-t` refuses it outright). For a
single script an exact location takes this one's place (`path = "/contact.php"`,
`match = "exact"`, `handler = "fastcgi"`).

**Check it.**

```sh
agensio ctl path-check info.example.com /forms/send.php     # runs the script
agensio ctl path-check info.example.com /old/test.php       # 404: no location runs it
agensio ctl path-check info.example.com /forms/X.PHP        # 404
agensio ctl path-check info.example.com /forms/style.css    # the file
```

**Reference:** [Locations, the reference](../configuration.md#6-locations-the-reference),
[PHP and FastCGI options](../configuration.md#7-php-and-fastcgi-options).

## Run only the scripts directly in some directories

**When:** an application whose pages are `.php` files in its top directory and in `admin/`,
and whose own server rules let nothing deeper run: its libraries, its plugins' files and
whatever an upload form leaves under `uploads/` are never scripts a visitor may call. Drupal's
rule is the same, for `/` and `/core/`, and its preset writes it this way.

```toml
# /etc/agensio/sites.d/gallery.example.com.toml
[[site]]
server_name = ["gallery.example.com"]
root = "/var/www/gallery.example.com/web"
app = "php"
user = "gallery"
tls = { cert = "/etc/ssl/gallery.example.com/fullchain.pem", key = "/etc/ssl/gallery.example.com/privkey.pem" }

[[site.location]]                # a script directly in the top directory: /index.php, /album.php
path = ".php"
match = "suffix"
handler = "fastcgi"
scripts_only_directly_in = "/"

[[site.location]]                # and directly in admin/: /admin/index.php, never /admin/lib/db.php
path = ".php"
match = "suffix"
handler = "fastcgi"
scripts_only_directly_in = "/admin/"
```

**What it does.** The two suffix locations have the preset's path and match, so they replace
the `php` preset's `.php` location, which runs a script anywhere. Each takes a script only when
it lies directly in its directory, the path info after it kept (`/index.php/album/3`). Any
other `.php` (`/uploads/2026/shell.php`, `/plugins/x/y.php`, `/admin/lib/db.php`) is taken by
neither and is 404, never run, never sent as source: a last `.php` location with
`handler = "deny"` is added for them (`--explain` shows it), without `app` as well.

What is easy to get wrong: the directory
is matched as written, case included, so `/Admin/` is another one. A `.php` location that takes
every directory, a second pool for the rest say, comes after these: the first written whose
directory matches takes the request, and `-t` refuses one written before them, which would
leave them nothing.

**Check it.**

```sh
agensio ctl path-check gallery.example.com /album.php                # runs the script
agensio ctl path-check gallery.example.com /admin/index.php          # runs the script
agensio ctl path-check gallery.example.com /admin/lib/db.php         # 404
agensio ctl path-check gallery.example.com /uploads/2026/shell.php   # 404
```

**On a managed site.** The directories are a rule, `script_dirs`; no root additions:

```sh
agensio ctl site-update gallery.example.com --script-dir / --script-dir /admin/ --yes --reason "scripts directly in these two"
```

The file it writes holds the two locations above and the denying one. Beside `--entry-point`, which
names one script wherever it lies, the two lists together are what runs. A change of either waits for
approval.

**MCP:** `site_update` with `rules.script_dirs` = `["/", "/admin/"]`; `path_check` asks the four paths
above; `presets_list` shows Drupal's directories. Health's `php_any_script_runs` sends an agent here
when an application's own rules allow scripts by directory.

**Reference:** [Locations, the reference](../configuration.md#6-locations-the-reference),
[Drupal](../configuration.md#4c-drupal-app--drupal).

## Add response fields to a preset's directory

**When:** part of a preset's site needs extra response fields: `nosniff` and a policy that
blocks scripts on WordPress's uploads, so an uploaded HTML or SVG file cannot run script under
your domain.

```toml
# /etc/agensio/sites.d/blog.example.com.toml
[[site]]
server_name = ["blog.example.com"]
root = "/var/www/blog.example.com/web"
app = "wordpress"
user = "blog"
tls = { cert = "/etc/ssl/blog.example.com/fullchain.pem", key = "/etc/ssl/blog.example.com/privkey.pem" }

[[site.response_headers]]        # a rule for the addresses: the preset's location stays as it is
path = "/wp-content/uploads/"
default = { "X-Content-Type-Options" = "nosniff", "Content-Security-Policy" = "script-src 'none'" }
```

**What it does.** A response field is a rule for the addresses it names, every answer there, a
404 too; `default` adds the field where an answer does not carry it already (a file there carries
neither, so every file gets both), where `set` would replace what the application sends and `-t`
says so. The preset's location for `/wp-content/uploads/` is not touched, nor
its own rule's 7-day `Cache-Control` (`--explain` prints it as `# preset:wordpress`).
A rule of the site's naming `Cache-Control` at that path would decide it instead, field by field.

What is easy to get wrong: a `[[site.location]]` at `/wp-content/uploads/` is a location of the
site's own and replaces the preset's, with the preset's rules for there: the week's lifetime is
gone, and a missing file is asked of WordPress unless the location says `try_files = ["$uri",
"=404"]`. (No script runs there all the same: that is the preset's `refuse`.) Fields
need no location (`add_headers`, a location's key before 0.1.0-alpha.161, is refused as an unknown
key).

**Check it.**

```sh
agensio -t --explain -c /etc/agensio/agensio.toml | grep -B1 -A4 'path = "/wp-content/uploads"'   # the site's rule and the preset's
agensio ctl path-check blog.example.com /wp-content/uploads/2026/10/photo.jpg      # each field and the rule that decides it
curl -sI https://blog.example.com/wp-content/uploads/2026/10/photo.jpg | grep -i 'content-security-policy\|cache-control'
```

**On a managed site.** The rule is a field, `response_headers`; no root additions:

```sh
agensio ctl site-update blog.example.com \
    --response-header "/wp-content/uploads/ default X-Content-Type-Options=nosniff" \
    --response-header "/wp-content/uploads/ default Content-Security-Policy=script-src 'none'" \
    --yes --reason "no script in uploads"
agensio ctl site blog.example.com          # response_headers, and response_headers_preset: the preset's own
```

**MCP:** `site_update` with `response_headers`; `site_show` lists the site's rules and the
preset's (`response_headers_preset`), `path_check` the field each decides.

**Reference:** [Response headers](../configuration.md#14c-response-headers-siteresponse_headers),
[Customising a preset](../configuration.md#5-customising-a-preset).

## Publish a file a preset keeps back

**When:** a path the preset answers 404 for should be public at that very address: WordPress's
`readme.html`, which the preset keeps back because it names the installed version. If another
address will do, keep the preset and copy the file to a name it does not refuse (`agensio ctl
site-copy blog.example.com --from readme.html --to about-wordpress.html --yes --reason "the readme
is public"`), or see [the next
recipe](#serve-files-a-preset-keeps-back-at-an-address-of-their-own) for a directory.

```toml
# /etc/agensio/sites.d/blog.example.com.toml: WordPress without app, its preset written out
[[site]]
server_name = ["blog.example.com"]
root = "/var/www/blog.example.com/web"
user = "blog"
tls = { cert = "/etc/ssl/blog.example.com/fullchain.pem", key = "/etc/ssl/blog.example.com/privkey.pem" }
index = ["index.php"]
try_files = ["$uri", "$uri/", "/index.php?$query_string"]
login_paths = ["/wp-login.php", "/xmlrpc.php"]
refuse = [                       # the preset's list as -t --explain prints it, less "/readme.html"
  "*.phtml", "*.phar", "*.pht", "*.phtm", "*.php2", "*.php3", "*.php4", "*.php5", "*.php6", "*.php7", "*.php8", "*.phps",
  "*.inc", "*.bak", "*.orig", "*.save", "*.swp", "*.swo", "*~", "*.log", "*.sql", "*.db", "*.db-wal", "*.db-shm", "*.db-journal",
  "*.sqlite", "*.sqlite-wal", "*.sqlite-shm", "*.sqlite-journal", "*.sqlite3", "*.sqlite3-wal", "*.sqlite3-shm", "*.sqlite3-journal",
  "/wp-admin/includes/", "/wp-includes/theme-compat/", "/wp-config.php", "/wp-config-sample.php", "/license.txt",
  "/wp-content/db.php", "/wp-content/advanced-cache.php", "/wp-content/object-cache.php",
  "/wp-config.txt", "/wp-config.old", "/wp-config.php.txt", "/wp-config.php.old",
  "/wp-content/uploads/**/*.php", "/wp-includes/**/*.php",
  "/wp-admin/css/**/*.php", "/wp-admin/js/**/*.php", "/wp-admin/images/**/*.php"]

[[site.location]]                # every other .php runs
path = ".php"
match = "suffix"
handler = "fastcgi"

[[site.location]]                # a missing upload is 404, not a page WordPress makes
path = "/wp-content/uploads/"
try_files = ["$uri", "=404"]

[[site.location]]
path = "/wp-includes/"
try_files = ["$uri", "=404"]

[[site.response_headers]]
path = "/wp-content/uploads/"
when = "success"
default = { "Cache-Control" = "public, max-age=604800" }

[[site.response_headers]]
path = "/wp-includes/"
when = "success"
default = { "Cache-Control" = "public, max-age=2592000" }
```

**What it does.** What a preset refuses is a list of patterns no line of the site lifts, so a site
that must answer one of them does without the preset and says all of it itself: start from what
`agensio -t --explain` prints for the site while it still has `app = "wordpress"`, and leave out
the one pattern. Every other refusal stays, `/license.txt` and the copies of the password file too.

What is easy to get wrong: the site is on its own from here. A later agensio's additions to the
WordPress preset do not reach it, and what hangs on `app` goes: the security baseline's fields
(`nosniff`, `Referrer-Policy`), `-t`'s check that `wp-config.php` is readable by the site alone,
health's search for copies of it, and what `site-install` knows of WordPress. A single file is
seldom worth that.

**Check it.**

```sh
agensio ctl path-check blog.example.com /readme.html                          # the file
agensio ctl path-check blog.example.com /license.txt                          # 404: still in the list
agensio ctl path-check blog.example.com /wp-content/uploads/2026/shell.php    # 404
agensio ctl path-check blog.example.com /wp-login.php                         # runs the script
```

**On a managed site.** The site takes its own copy of the preset's rules, and then leaves one out:

```sh
agensio ctl site-update blog.example.com --from-preset wordpress                      # the check: changes nothing
agensio ctl site-update blog.example.com --from-preset wordpress --yes --reason "our own copy of the rules"
agensio ctl site-update blog.example.com --refuse-remove /readme.html --yes --reason "the readme is public"
```

The first says whether the site keeps working with the copy and which of its own lines to look at later.
The second makes it: the site is `app = "php"` with everything the preset did written as its own `rules`,
and what the preset keeps back stays back (a few other answers differ, the manual's section 15 lists
them). The third waits for a person's approval, whose reason names the path. Here agensio still
knows the files as WordPress's (the credentials, `site-install`, the login jail), so only the updates
of the preset are the site's to fetch: health says `preset_copy_behind` with what is missing, and the
first line again adds it. Back: `agensio ctl site-update blog.example.com --app wordpress --no-rules
--yes --reason "the preset again"`.

**MCP:** `path_check` names the pattern behind a 404 and whose it is; `site_copy` makes the file's
copy; `site_update` with `from_preset`: `"wordpress"` and no `confirm` for the check, whose `summary` the
agent shows you, then with `confirm`, then with the `rules` `site_show` gives less `/readme.html`; `health_check` says `preset_copy_behind` when the preset refuses more than the copy.

**Reference:** [Customising a preset](../configuration.md#5-customising-a-preset),
[Refused paths](../configuration.md#6b-refused-paths-refuse),
[A site's own copy of a preset](../configuration.md#15-control-socket),
[WordPress](../configuration.md#4-wordpress-app--wordpress).

## Serve files a preset keeps back at an address of their own

**When:** a few files the preset refuses by their ending are meant for visitors: a Grav theme
whose script fetches its search index, `user/themes/docs/data/search.json`, where the preset
refuses every `.json` below `user/`.

```toml
# /etc/agensio/sites.d/docs.example.com.toml
[[site]]
server_name = ["docs.example.com"]
root = "/var/www/docs.example.com/web"
app = "grav"
user = "docs"
tls = { cert = "/etc/ssl/docs.example.com/fullchain.pem", key = "/etc/ssl/docs.example.com/privkey.pem" }

[[site.location]]                # /search/search.json is user/themes/docs/data/search.json
path = "/search/"
alias = "/var/www/docs.example.com/web/user/themes/docs/data/"
try_files = ["$uri", "=404"]
allow_suffixes = [".json"]       # and nothing else of that directory
```

**What it does.** The preset's patterns are about addresses: `/user/**/*.json` refuses what is asked
for below `/user/`. The location gives the directory an address of its own, `/search/`, and
`allow_suffixes` keeps it to the `.json` files there, so the site names exactly what it publishes
and everything below `/user/` is answered as before. The theme's script then fetches
`/search/search.json`, a line or a setting of the theme.

What is easy to get wrong: an address the preset refuses still. A location at
`/user/themes/docs/data/` loads, since the directory's images may be served, but its `.json` stays
404: `path-check` names the pattern. The endings the preset refuses everywhere (`.sql`, `.log`,
`.bak`, `.inc`) are 404 below `/search/` too. A theme that cannot be told another address needs the
site written out, as in [the recipe above](#publish-a-file-a-preset-keeps-back).

**Check it.**

```sh
agensio ctl path-check docs.example.com /search/search.json                  # the file
agensio ctl path-check docs.example.com /search/notes.md                     # 404: only .json there
agensio ctl path-check docs.example.com /user/themes/docs/data/search.json   # 404: "/user/**/*.json", preset:grav
agensio ctl path-check docs.example.com /user/pages/01.home/default.md       # 404
```

**On a managed site.** No field covers it, and the managed file is rewritten by every change, so
the location goes into the site's root additions file, root's and writable by root alone:

```sh
cat > /etc/agensio/sites.d/docs.example.com.root.toml <<'EOF'
site = "docs.example.com"

[[location]]
path = "/search/"
alias = "/var/www/docs.example.com/web/user/themes/docs/data/"
try_files = ["$uri", "=404"]
allow_suffixes = [".json"]
EOF
chmod 644 /etc/agensio/sites.d/docs.example.com.root.toml
agensio reload
agensio ctl site docs.example.com          # its root additions: the file and the location it added
```

**MCP:** `site_show` names the root additions file, whose content an agent hands the user, and
lists what the site refuses (`refuse`, `refuse_preset`); `path_check` asks the paths.

**Reference:** [Customising a preset](../configuration.md#5-customising-a-preset),
[Locations, the reference](../configuration.md#6-locations-the-reference),
[Grav](../configuration.md#4d-grav-app--grav).
