# Design: what the presets do, written as keys

Status: proposed 2026-12-19; the owner accepted section 9's proposals the same day. Built: step 0
(section 8), step 1 (section 3), step 2 (section 4), step 3 (section 5, as a pattern) and step 4
(section 6, the hidden rule removed and no key added, the owner's decision of 2026-12-20). It follows
the owner's rule of 2026-12-07: a preset may only expand into configuration a person could write
by hand in a site file and override. An audit of the presets against it (2026-12-19, every finding
checked in the code) found five behaviours that break it on the request path and two minor ones.
This note proposes, for each, the general key or rule that makes it ordinary configuration.

## 1. What the audit found

| # | What a preset does | Presets | Where | A key for it? | Can a person undo it? |
|---|---|---|---|---|---|
| 1 | Backups of the names it never serves are 404 (`wp-config.php~`, `.bak`, `.txt`, `.wp-config.php.swp`, `#wp-config.php#`) | php, drupal, wordpress, grav | `LocationConfig::protects`, filled from `PhpPreset::never` (`config.cpp`, end of `apply_preset`); `backup_of_protected` (`handlers/static.hpp`) | none | no: every location that serves files gets it, hand-written ones too, so WordPress's `/readme.html` or Grav's `/README.md` cannot be served by a location the site writes |
| 2 | A `.php` runs only directly in `/` or `/core/` | drupal | `LocationConfig::script_dir`, `Router::script_in` | none (configuration.md 4c says so) | yes: a `.php` suffix location the site writes replaces both |
| 3 | A static file whose name carries its content's hash gets a year and `immutable`, any other five minutes | django, wagtail | `LocationConfig::hashed_headers`, `content_hashed` (`handlers/static.cpp`) | none (since step 3: `hashed_names`, `add_headers_hashed`; since 0.1.0-alpha.161 a `[[site.response_headers]]` rule with `match = "regex"`, the preset's own) | yes: a `/static/` location the site writes replaces it |
| 4 | A prefix location below a shielded directory keeps the shield's refusals | wordpress, drupal, grav, laravel | the loop after `never` in `apply_preset` | yes, as `deny_suffixes`, `allow_suffixes` and `final` (`final` since alpha.161, the alpha.160 report's F2) | no: it holds even after the site wrote its own location at the shield's path |
| 5 | A prefix location below a directory the preset never answers fails the load | wordpress, grav | the same loop | it refuses configuration | no: the same |
| 6 | The preset's login paths are counted by the fail2ban jail | wordpress, drupal, laravel, grav, redmine, django, wagtail | `preset_login_paths` | `login_paths` adds to them | no: nothing removes one |
| 7 | Certificate validation over plain HTTP serves no file of a proxied preset's root | the proxy family | `finalize_site` (`SiteConfig::validation`) | none | no |

Checked and in line with the rule: WordPress's openings under an admin rule (an access rule with
`allow = ["any"]` or a password rule with `open = true` writes each), the presets' refused endings,
shields, never-answered names and directories as locations (each replaced by a location at its
path), front controllers, the security baseline (`response_headers_baseline`), and `rules`, which
render ordinary locations.

## 2. What the RFCs say

- **A refusal is a 404.** RFC 9110 15.5.5: 404 says the origin server "did not find a current
  representation for the target resource or is not willing to disclose that one exists". What
  items 1, 4 and 5 refuse is answered 404 today and stays so; nothing here changes a status.
- **`immutable` holds only for a representation that cannot change.** RFC 8246 2: the extension
  "indicates that the origin server will not update the representation of that resource during
  the freshness lifetime of the response", and clients "SHOULD NOT issue a conditional request
  during the response's freshness lifetime". A name that carries its content's hash meets that; a
  name that does not would pin an old file in browsers for the lifetime (the report of
  2026-09-28: every file of a Django site was pinned for a year). The lifetime itself is
  `max-age` (RFC 9111 5.2.2.1). Item 3's key keeps that distinction and leaves the values to
  whoever writes them.

## 3. Follow the location in force (items 4 and 5)

Today the loop that gives a prefix location the refusals of the shield above it, and the check that
refuses one below a never-answered directory, look at the preset's table, not at the locations in
force. A site that wrote its own location at a shield's path (documented: "a location with the
same path and match as a preset location replaces it entirely") still has the preset's shield
imposed on every location below it.

**Proposal:** the nearest shield above a location decides, and only while its location is the
preset's own. Once the site writes a location at a shield's path, that shield's subtree is the
site's: a location below it is taken as written, unless a deeper shield the site left in place lies
between (Grav's `/user/accounts/` below `/user/`). A location below a never-answered directory
(WordPress's `/wp-admin/includes/`, Grav's `/logs/`) still fails the load while the preset's
location stands there, and loads once the site wrote its own. Nothing changes where the preset's
location stands, so the alpha.119 report's case (a cache rule on Grav's `user/themes/`, below the
preset's `/user/`) keeps the shield's refusals. A location that only adds response fields joins the
preset's location (section 5 of configuration.md) and replaces nothing, so it changes nothing here
either.

No new key: the override is the one the documentation already promises. Behaviour changes only
for a site that replaced a shield or a never-answered directory and wrote a location below it.
Managed `rules` are not among them once section 8's fix renders each cached directory with its
refusals written out.

**Built 2026-12-19** (step 1): `preset_at` in `apply_preset` asks whether the location at a shield's
or a never-answered directory's path is the preset's before the loop gives its refusals or refuses
the load; the load error names writing one's own location there as the other way. The site_update
tool's text on root additions and the `presets_list` note say what a block at such a path
replaces; the cookbook recipe "Take over a directory a preset shields" (Grav's `user/`, a theme's
`.json`) shows it.

## 4. `scripts_only_directly_in` (item 2)

A key of a suffix location: the script the suffix names must lie directly in this directory, `/`
for the root. It is the field `script_dir` given a name, the name `site_show` already prints for
it:

```toml
[[site.location]]
path = ".php"
match = "suffix"
handler = "fastcgi"
scripts_only_directly_in = "/"

[[site.location]]
path = ".php"
match = "suffix"
handler = "fastcgi"
scripts_only_directly_in = "/core/"
```

- Only on `match = "suffix"` locations; a directory path that starts and ends with `/`, no
  wildcard. Two suffix locations of one ending differ by it, so the duplicate check compares it
  too; two with the same value stay a duplicate. The first in the order written whose ending and
  directory match takes the request, as the router does now.
- A `.php` no such location takes goes to the prefix locations as any other path. The PHP presets'
  root refuses every PHP spelling, so there it is a 404; a site without a preset that uses the key
  refuses `.php` on its `/` itself (`deny_suffixes`), as it must today with any narrowed suffix.
- The Drupal preset expands into these two locations, and `-t --explain` prints the key instead of
  its comment today. Any application whose server rules allow scripts only in some directories
  can write it on `app = "php"` (its official configuration translated, as `rules` are).
- The router is unchanged: `script_in` already reads the field.

**Built 2026-12-19** (step 2): `parse_location` reads the key into `script_dir` (the value must be
its own normalisation, end with `/` and hold no `*`), the duplicate check compares it, and one more
refusal came with it: a location for a directory written after one of the same ending that takes
every directory never answers, so `-t` refuses it and says to write it first. A `.php` suffix
location the site writes, with the key or without, still replaces all of a preset's (the documented
rule, same path and match), so a Drupal site that adds a directory writes all three. The cache's
carry across a reload matches locations by it too. `path_check` names the directory in its step and
its `location`; the cookbook recipe "Run only the scripts directly in some directories".

**Why a key and not a pattern location** (2026-12-19, the owner's question after step 2). Apache
and nginx have no key for this: Drupal's `.htaccess` refuses `^(.+/.*|autoload)\.php($|/)` with a
`RewriteCond` for `/core/[^/]*\.php$`, nginx would need a regex location, and `lib/linre` could
match such a pattern. A location of `match = "regex"` was not built, for five reasons:

1. The router already applied this rule through `script_dir`; naming it changed no request code.
   A pattern location is a fourth kind of location, with its place in the routing order and a
   linre match on the request path, a feature of its own to design and measure.
2. The key judges the script PHP runs, as `core/script_split.hpp` splits it from its path info
   for the handlers and the address rules alike. A pattern matches the whole path and must agree
   with that split by hand: nginx's location regex took a path whose line break its separate
   `fastcgi_split_path_info` did not, which is how php-fpm's CVE-2019-11043 was reached, and
   Caddy's CVE-2026-27590 and CVE-2026-45135 came from a second split.
3. Of two directories the loader proves what it must: a duplicate, a location that an earlier one
   leaves nothing, the cache's carry, and `path_check` names the directory. linre answers
   questions about one pattern (anchors, some match, what every match begins with), not whether
   one covers another.
4. A pattern on the line that decides which PHP runs is easy to write wrong (Drupal's own is
   unanchored on purpose, nginx's Drupal recipe runs more than Drupal's `.htaccess` does), and
   agents write these lines; a directory checked as its own normalisation cannot be.
5. The key costs a comparison on a script already split; a pattern, a table walk per request.

A rule by name rather than by directory (`api_*.php`) or several directories in one line would
need a pattern. No application has asked for one: named scripts are `entry_points` and exact
locations, directories this key, refused subtrees the shields, `deny_suffixes` and `refuse`. If
one does, a pattern location gets its own design: linre, tied to both ends as rewrite rules are,
matched against the split script.

## 5. `hashed_names` and `add_headers_hashed` (item 3)

> Replaced in 0.1.0-alpha.161 (2026-12-20, the alpha.160 report): both keys, with `add_headers`, are
> refused at load, the message naming the rule to write. A name with its content's hash is a
> `[[site.response_headers]]` rule with `match = "regex"` (`docs/headers.md` 2.1, 3.5), the presets'
> fields rules of their own (4.3 there). What follows is the record of the step.

Two keys of a location of files beside `add_headers` (built 2026-12-19): `hashed_names`, the pattern
of a file name that carries its content's hash, and `add_headers_hashed`, the fields such a name
gets, each in place of `add_headers`' field of the same name, the others kept.

```toml
[[site.location]]
path = "/static/"
add_headers = { "Cache-Control" = "public, max-age=300" }
hashed_names = '^.+\.[0-9a-f]{12}\.[^.]+$'
add_headers_hashed = { "Cache-Control" = "public, max-age=31536000, immutable" }
```

The first proposal was `add_headers_hashed` alone, over the presets' own test of the name
(`name.HASH.ext`, `HASH` 8 to 64 lowercase hex digits), said to fit what Django's
`ManifestStaticFilesStorage`, Vite and webpack write. It did not fit Vite: Vite writes a dash and
eight base64url characters (`site-B-Oa6b95.css`, `Edit-BqtxA89X.js`, both in
`bench/statamic/public/build/`), and the test was a second built-in rule a person could not change,
which is what the owner's rule forbids. How the servers do it: nginx a regex `location` or a `map
$uri` (the first regex in order, else the default), Apache `<FilesMatch>` with `Header set`, Caddy a
`path_regexp` matcher with `header`; WhiteNoise, Django's own static server, checks Django's manifest
by default and takes a regex for anything else. Each gives the pattern to the person, so agensio does
too, with the engine its rewrite rules use (linre, linear time, section 14d of the configuration).

- **Asked of the name alone**, the path's last segment, so a pattern says what a hashed name is and
  not where it lies; tied to both ends (`^...$`), as a rewrite rule is, so it describes the whole
  name. Refused: each key without the other, a location that proxies or runs scripts (its
  application sends its own fields), a pattern not tied to both ends, one too large for its match
  table. A pattern that takes an ordinary name (`app.css`, `index.html`, `favicon.ico`) is the
  note `hashed_names_plain` (`-t`, the error log, health): such a file would keep its old content in
  browsers.
- **The Django and Wagtail presets write Django's own form**, `'^.+\.[0-9a-f]{12}\.[^.]+$'`:
  `ManifestStaticFilesStorage` writes the first twelve hex digits of the file's MD5
  (`base.55e7cbb9ba48.css`). Narrower than the old test: a date or another tool's eight digits
  (`report.20261219.css`) is no hash and gets five minutes, which is the safe side.
- **Joins**: a location at a preset's path with only `add_headers`, `hashed_names` and
  `add_headers_hashed` joins the preset's. A field of `add_headers` there replaces the preset's
  value for every name, a hashed one's too unless `add_headers_hashed` names it as well (what the
  old code did: it merged into both lists); a pattern takes the preset's place.
- **The cost**: the merged list is built once the joins are done, so a request picks one list. The
  three (pattern, fields as written, merged list) are one `HashedNames` behind one pointer of
  `LocationConfig`, tested inline; the match (`hashed_fields`) is a call in `handlers/static_methods.cpp`,
  on the worker's matching memory (`WorkerState::match_scratch`, prepared with the rewrite rules', so a
  match allocates nothing). Measured (`bench/results/hashed-instructions-20261219-211259.md`): a location
  without the key 8 instructions fewer, its L1i misses the base's; a Django `/static/` 34 to 49
  instructions fewer than the built-in test, 1 to 2 % more cycles (the matcher's code); a location with
  the key where there was none 238 to 271 instructions. The first form, three members of
  `LocationConfig` and the match beside `add_headers`, cost a location without the key half again its L1
  instruction misses: a larger `LocationConfig` changed what GCC inlined into `Dispatcher::route`.
- **Where an agent finds it**: `path_check` (`hashed_names`, `hashed_name`), `site_show`, the
  `rules.cache` text (a directory holding both kinds goes to the root additions file), and a
  cookbook recipe with Vite's, Django's and webpack's patterns.

## 6. The hidden rule goes, `refuse` does the work (item 1)

The first form of this step was a key, `protected_names`: the list of names a site never serves,
the preset's by default, with today's rule for their spellings kept behind it. It was built and
measured on 2026-12-19 and never committed. Reading it as an administrator, the owner found what is
wrong with it (2026-12-20): `"/config.php"` also refused `/config.txt` and a public `/config.js`,
which nothing in the line says, and no location could open one again; and with the spellings gone the
key is `refuse` under another name. So:

- **`backup_of_protected` is removed**, and `LocationConfig::protects` with it. A site refuses what
  its locations and keys say, and `--explain` prints all of it.
- **No key is added.** What a site refuses itself is `refuse` (configuration.md 6b): `/config.php`
  is that file, `/config.*` every ending of the name, the wildcard in view. What a preset keeps back
  is its exact locations answering 404, `handler = "deny"`, which a site file can write.
- **A location the site writes at a preset's name replaces the preset's**, as at every other path of
  a preset, so a WordPress site publishes its `readme.html` with one location. The hidden rule
  answered 404 there all the same.
- **The credential files' common copies become names of the list**: for each of a preset's `secrets`
  the stem and the whole name with `.txt` and `.old` (WordPress's one file, Drupal's three; Grav's
  lies below `user/config/`, which answers nothing). The copies that end in `.bak`, `.orig`, `.save`,
  `.swp`, `.swo` or `~` are refused by the endings every PHP preset's root and shields list in
  `deny_suffixes`, and those that begin with a dot are hidden files.

What is given up, said in configuration.md 4 and in the changelog: a copy under any other name
(`wp-config.php.2024`, `wp-config.php-old`, emacs's `#wp-config.php#`) is served if somebody leaves
one in the document root, unless the site writes `refuse = ["/wp-config.*"]`; and a copy of a name
that holds no password (`/readme.txt`, `/wp-content/db.txt`) is a file like any other. The names are
matched as written, so a file system that ignores case serves `/WP-CONFIG.TXT`; `refuse` ignores it.

## 7. Minor items

- **Item 7, documentation only.** `configuration.md` 14 already says a proxied preset answers 404 to
  everything under the validation paths (its root is a project directory, which nothing serves);
  the order list at the top of `docs/redirects.md` says "else the site's files there" without the
  exception. Corrected with step 1. No key: a site written by hand with a document root
  of its own serves the files there, which is what the list describes.
- **Item 6, left as it is unless the owner asks (question 4).** `login_paths` adds to the preset's
  paths and nothing removes one. `docs/fail2ban.md` names the cost: a WordPress mobile application
  without Jetpack posts to `/xmlrpc.php` more than ten times in ten minutes and is banned for an
  hour. It is off the request path and never refuses a request.

## 8. Found while writing this: a managed cache rule widens a site

A managed site's `rules` only ever narrow it (configuration.md 5 and 15 say so). `rules.cache`
does not always: `render_site` (`control/sites.cpp`) writes each cached directory as a final prefix
location whose
`deny_suffixes` are the PHP spellings and the generic backup endings (`kSourceBackups`), the same
for every preset. That location wins as the longest prefix, so what the preset refuses there beyond
that list is served, with the rule's public lifetime. Checked on a running server (build of
2026-12-19), the preset alone against the preset plus the location as `render_site` writes it:

| Site | Cached directory | Request | Preset alone | With the rule |
|---|---|---|---|---|
| drupal | `/themes/` | `/themes/custom/x/x.theme` (PHP source) | 404 | 200, `public, max-age=604800` |
| drupal | `/themes/` | `/themes/custom/x/x.info.yml` | 404 | 200, the same |
| grav | `/user/` | `/user/pages/01.home/default.md` | 404 | 200, the same |
| grav | `/user/` | `/user/themes/t/blueprints.yaml` | 404 | 200, the same |

Two causes:

- **Drupal, anywhere.** Its root refuses Drupal's own source endings (`.module`, `.theme`,
  `.install`, `.engine`, `.profile`, `.yml`, `.twig` and the rest of its `.htaccess` FilesMatch,
  `kDrupalSource`); a cached directory refuses only the generic list.
- **At a shield's own path, every preset.** The location replaces the preset's shield (same path),
  and alpha.120's rule gives a shield's refusals only to locations strictly below it, so the
  shield's own endings (Grav's `/user/`, `/system/`, `/vendor/`; the scripts of `/assets/` and
  `/images/`, `/assets/` being the MCP description's own example of a cached directory) and its
  serves-only list (`/user/accounts/`, `/user/data/`) are gone.

**Fixed 2026-12-19** (step 0), a bug fix in its own commit before the steps, test first: `render_site` writes
into a cached directory's location what the preset refuses at that place, spelled out: the PHP
spellings and the preset's own refused endings (what its root carries), and when the directory is a
shield or lies below one, the nearest shield's endings and serves-only list. One function in
`config.cpp` answers "what does this preset refuse at this path" for both the renderer and the
loader, so the lists are never kept twice. A managed file states everything it does, as the
owner's rule asks, and section 3 does not touch it. A site whose file holds such a rule is
rendered again at its next change (a `site_update` with no fields does it); the test VPS gets the
line per site. Writing Drupal's list out needed one form the parser refused: `deny_suffixes` now
takes `"/composer.json"`, a file of that name in any directory below, which the preset used
internally and a site file could not say (`preset_refusals_at` in `config.cpp`, used by the loader's
shields too).

## 9. Questions for the owner

Answered 2026-12-19: every proposal below accepted as written.

1. The three key names: `scripts_only_directly_in` (the name `site_show` prints),
   `add_headers_hashed` and `protected_names` (step 3 added `hashed_names` beside the second, section 5).
2. (Moot since 2026-12-20, with question 3: section 6 adds no key.) A managed site and
   `protected_names`: none now (a managed site keeps its preset's list and root writes nothing about
   it), or a field of `site_update` whose removal of a name waits for approval like any protection
   removed. Proposed: none now.
3. An exact location the site writes at a protected name: today it answers 404 all the same,
   since the backup rule covers the name itself. Proposed: kept, with a load note
   (`protected_name_location`) that the location never answers, so `-t` says why.
4. `login_paths`: kept as an addition (proposed), or made the site's whole list with the preset's
   paths as its default, which a site file that adds to them today would have to write out.

## 10. Steps

One commit each, test first (a test that fails on the code before, then the change), with the
reference row, `docs/keys.md`, `docs/configuration.md` (sections 4b to 4e, 5 and the location
keys), the cookbook recipe, `presets_list` and the MCP texts in the same commit, as CLAUDE.md asks.

0. Section 8's fix (built 2026-12-19). Tests: `check_rules` and `render_site` on a Drupal site cache `/themes/` and a
   Grav site cache `/user/` and `/assets/`, the rendered file loaded and asked by `path_check` for
   the four requests of its table (404 after), and a WordPress cache on `/wp-content/uploads/`
   unchanged.
1. Section 3, with the `docs/redirects.md` correction (built 2026-12-19). Tests: a Grav site with its own `/user/`
   location and a location below it that serves `.md`; a Grav site with its own `/logs/` and a
   location below it, which loads.
2. Section 4 (built 2026-12-19). Tests: a site on `app = "php"` with the two locations above routes as the Drupal
   preset does (`/core/install.php` runs, `/core/modules/x/y.php` is 404), and the Drupal preset's
   `--explain` prints the key.
3. Section 5 (built 2026-12-19, as a pattern). Tests: the keys on a hand-written location, Vite's
   names and plain ones, field by field; the Django preset's names, the narrower form; the
   refusals, the note, both joins, `--explain` and `path_check`.
4. Section 6 (built 2026-12-20, as rewritten that day). Tests: a WordPress site's own location at
   `/readme.html` serves it; the copies of the credential files are the presets' locations, four a
   file; a file that shares only a name's stem is served; `refuse` takes one file or every ending.

Steps 0 to 2 do not change what a request costs: the fields the request path reads exist today and
only how they are filled changes. Step 3 matches a pattern where the old test read the name, and
step 4 takes a check away (`bench/results/never-served-instructions-20261220-032723.md`: 283 to 780
instructions fewer for a file on a PHP preset's site, the same elsewhere). The A/B gate
`bench/ab.sh <ref> -A` ran after step 4 all the same (`bench/results/ab-20261220-031201.md`).
