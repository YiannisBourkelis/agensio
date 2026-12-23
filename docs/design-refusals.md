# Design: refusals before routing, locations only choose a handler

Status: proposed 2026-12-22, after the alpha.162 report's question about `final = false` on a deny
location (2026-12-21), a second opinion from another agent, and a check of the model against
fourteen frameworks' own server rules. The owner's decisions are in section 5. Four bugs found on
the way were fixed first, each its own commit, and are in alpha.163 (section 6). Steps 1 and 2 of
section 12 are built for alpha.164, steps 3 to 5 for alpha.165 (sections 8.3, 8.4 and 10.1 say where
they differ from what was proposed).

## 1. The problem

A site says "never answer this" in four ways today, and only one of them is safe whatever else the
site writes.

```toml
[[site]]
refuse = ["/private/"]          # 1. before routing: no order, no exception

[[site.location]]               # 2. a location that answers 404; final is forced on
path = "/private/"
handler = "deny"

[[site.location]]               # 3. the same, written by hand
path = "/private/"
final = true
try_files = ["=404"]

[[site.location]]               # 4. endings a location answers 404 for
path = "/uploads/"
final = true
deny_suffixes = [".php", ".phtml"]
```

Forms 2 to 4 are locations, so they take part in the routing contest that also chooses PHP, and
`final` (nginx's `^~`) is the one switch that decides who wins, in both directions:

- **Without `final` a refusal loses to a script.** `/private/` beside `.php` lets `/private/x.php`
  run. That was the hole of the alpha.160 report; since alpha.161 a deny prefix is made final
  without a word, so `final = false` written on one says the opposite of what the server does (the
  alpha.162 report's question).
- **With `final` a script's refusal is lost.** A site whose only script is `/index.php` writes an
  exact `fastcgi` location and a `.php` suffix location with `handler = "deny"`. A `final` prefix
  `/assets/` keeps every suffix location out, the deny one too, so `/assets/x.php` was sent with
  its PHP source. nginx has the same trap: `location ^~ /assets/ {}` beside `location ~ \.php$
  { return 404; }`.
- **A location the site writes drops what the preset refused on `/`.** The presets put their
  refused endings (`.phtml`, `.bak`, `.sql`, `.log`, Drupal's `.theme` and `.yml`) on the `/`
  location's `deny_suffixes`, which no other location inherits. Measured on 2026-12-21 (alpha.162
  with c263 to c270) with `[[site.location]] path = "/custom/"`: WordPress served
  `/custom/dump.sql`, `x.bak`, `x.phtml` and `x.PHP`; Drupal served `/custom/x.theme` and
  `/custom/x.yml`; Laravel served `/assets/x.php` with its source, with or without `final` (fixed
  in c272).
- **A script location matches its ending as written.** On a hand-written site with a `.php` FastCGI
  location and nothing refused on `/`, `/x.PHP` and `/y.php.` were sent as files with their PHP
  source (checked 2026-12-22 on alpha.163's tree). On macOS's case-insensitive filesystem `/X.PHP` is
  `x.php` itself. The presets escape it only through the endings their `/` refuses.
- **A location matches the bytes as written.** On Rails `/.env` was a 404 and `/.ENV` went to the
  application. `refuse` ignores case and trailing dots and judges the other readings of a path (a
  `;param` segment, a second decoding, the script before its path info).
- **A proxied prefix loses `.php` to the site's PHP.** With `/api/` proxied on a PHP site,
  `/api/x.php` went to php-fpm, not to the origin.

Form 1 has none of these problems: `refuse` is checked before any location is chosen, again on every
`try_files` hop, on a directory's index and on a rewrite's result (`Dispatcher::judge`).
`refuse = ["/wp-content/uploads/**/*.php"]` answered 404 for `e.php`, `E.PHP`, `e.php.`,
`e.php/x.jpg`, `uploads;a=1/e.php` and `/WP-CONTENT/uploads/e.php`.

## 2. What the RFCs say

- **A refusal is a 404.** RFC 9110 15.5.5: the server "did not find a current representation for
  the target resource or is not willing to disclose that one exists"; 15.5.4: "An origin server
  that wishes to 'hide' the current existence of a forbidden target resource MAY instead respond
  with a status code of 404". Every refusal here stays a 404, for every method (c271).
- **A path is case-sensitive; what a server refuses is its own choice.** RFC 3986 6.2.2.1: the
  scheme and host are case-insensitive, and "the other generic syntax components are assumed to be
  case-sensitive". Routing keeps exact and prefix locations case-sensitive. A refusal that ignores
  case refuses more, never less, and stays within what 15.5.5 lets a server decline; it is what a
  case-insensitive filesystem (macOS, Windows) needs, where `/WP-CONFIG.PHP` is the same file.
- **A segment may carry parameters.** RFC 3986 3.3: "the semicolon (";") and equals ("=") reserved
  characters are often used to delimit parameters and parameter values applicable to that segment".
  Some applications drop them, so `/private;v=1/x` may reach `/private/x`; `refuse` judges that
  reading (`access::other_readings`), a location does not.
- **A script's path info belongs to the script.** RFC 3875 4.1.13: `SCRIPT_NAME` is "some leading
  part of the path component" that identifies the script, and "No PATH_INFO segment ... is included
  in the SCRIPT_NAME value"; 4.1.5: `PATH_INFO` is what follows, and "the server MUST preserve the
  case of the path as presented in the request URI". A suffix location therefore matches an ending at
  the end of the path or before a `/` (`/index.php/extra`), and a script location runs only the
  spelling its ending names (section 7.2): `/x.PHP` is refused rather than handed to php-fpm as
  `SCRIPT_NAME` `/x.PHP`, which names another file on Linux and the same one on macOS.

## 3. What other servers do

| Server | Where a refusal lives | Can a handler rule get around it? | "Every .php but /index.php" |
|---|---|---|---|
| nginx | a location | yes, unless `^~`; and `^~` drops a nested deny unless one is written | `location ~ ^/index\.php(/\|$)` then `location ~ \.php$ { return 404; }` |
| Apache httpd | the authorization phase, before the handler | no | `<FilesMatch "\.php$"> Require all denied` with `<Files "index.php"> Require all granted` (any directory's `index.php`) |
| Caddy | `respond` and `error`, ordered before `php_fastcgi` | no | a matcher `path *.php` with `not path /index.php`, answered 404 |
| lighttpd | `mod_access`, before `mod_fastcgi` | no | `$HTTP["url"] != "/index.php" { url.access-deny = (".php") }` |
| agensio `refuse` | before routing | no | cannot say it: no exceptions |
| agensio deny locations, `deny_suffixes` | a location | yes, decided by `final` | an exact `fastcgi` location and a `.php` suffix deny |

Apache, Caddy and lighttpd refuse in a phase of their own, so nothing written later can reopen a
refused path. nginx mixes refusals into the location contest, and every one of the traps in section
1 is an nginx trap.

## 4. The second opinion

The specialist's report (2026-12-21) agreed that refusals belong in a phase before the handler is
chosen and that `final` should go, and found what my first proposal missed: section 1's third
bullet, the refusals a preset puts on `/` and loses below any location a site writes. Checked
against the code and a running server:

| The report's point | Verdict | Taken |
|---|---|---|
| Removing `final` and letting `deny_suffixes` decide routing would refuse every script on WordPress, Drupal and php, whose `/` lists `.php` | stands | the endings move to `refuse` instead; no location decides routing by its refusals |
| A never-served directory written as `try_files = ["=404"]` runs `.php` without `final` | stands, and happens today on a hand-written one | such a location is refused at load (section 8) |
| Path info (`/x.php/y.jpg`) gets around `deny_suffixes` | overstated: the static handler never runs a script with path info | moot once the endings are `refuse` patterns |
| Laravel and Grav have no catch-all `.php` deny | stands | fixed in c272 |
| Refusals written as locations ignore case and other spellings | partly: `/.ENV` reached Rails | the presets' refusals move to `refuse` |
| A proxy, FastCGI or CGI prefix should take every path below it | stands | section 7.2 |
| A table of which prefix overrides which suffix, computed at load | not taken | not needed once locations refuse nothing |
| A load refusal for an `alias` location on a PHP site | not taken | a load note instead, question 2 of section 14 |
| `refuse` with exceptions (`!`) | rejected by both | `refuse` stays monotonic: no line reopens what another refuses |

## 5. The owner's decisions (2026-12-21 and 2026-12-22)

1. **Refusals live in `refuse`; locations only choose a handler.** `final` is removed.
2. **A site cannot remove a preset's refusal (option A).** To serve something a preset refuses, the
   site is copied from the preset (`from_preset`, section 10) and the copy's `rules.refuse` edited,
   or written by hand without `app` (what `agensio -t --explain` prints).
3. **Endings compare as `refuse` compares them (option a).** A suffix location matches its ending
   in any case and with trailing dots; a location that runs scripts runs only the exact spelling
   and answers 404 to the others.
4. **`deny_suffixes` is folded into `refuse`.** `allow_suffixes` stays: `refuse` cannot say "only
   these endings".
5. **The presets' single files move into `refuse` too**, and `handler = "deny"` is accepted only on
   suffix locations.
6. **A copy command**, `from_preset`, with the managed fields `rules.script_dirs` and
   `rules.only_endings`, and `rules.front_controller` allowed without `entry_points`. PHP presets
   and `static` only; it writes rules only; health `preset_copy_behind`. Built after the rest.
7. **The bugs found on the way were fixed first**, as test-first commits.

## 6. Built before this design (alpha.163)

| Commit | What | Why it stays |
|---|---|---|
| e2f8a952 (c271) | a `handler = "deny"` location answers 404 whatever the method (was 405 to POST, PUT, PATCH, DELETE) | the suffix deny keeps it |
| 0d556a0a (c272) | Laravel, Grav and Drupal end their `.php` routing with a `.php` suffix location, `handler = "deny"` | the form section 7.3 keeps for "every other script" |
| 75312f2d (c273) | Drupal's `vendor/` never answered (it served `composer/installed.json`) | becomes the pattern `/vendor/` |
| 655d9a53 (c274) | a Node `entry` may lie below a directory that begins with a dot (`.next/standalone/server.js`) | unrelated to routing; found by the framework check |

## 7. The model

### 7.1 Phase 1: `refuse`

`refuse` decides what is never answered, before routing, on every `try_files` hop, on a directory's
index and on a rewrite's result. Its patterns are the site's own and the preset's; both are printed
by `agensio -t --explain`, each with where it comes from:

```toml
refuse = [
  # preset:wordpress
  "*.phtml", "*.phar", "*.pht", "*.phtm", "*.php2", "*.php3", "*.php4", "*.php5", "*.php6", "*.php7", "*.php8", "*.phps",
  "*.inc", "*.bak", "*.orig", "*.save", "*.swp", "*.swo", "*~", "*.log", "*.sql", "*.db", "*.sqlite", "*.sqlite3", ...,
  "/wp-content/uploads/**/*.php", "/wp-includes/**/*.php",
  "/wp-admin/css/**/*.php", "/wp-admin/js/**/*.php", "/wp-admin/images/**/*.php",
  "/wp-admin/includes/", "/wp-includes/theme-compat/",
  "/wp-config.php", "/wp-config-sample.php", "/wp-config.txt", "/wp-config.old", "/wp-config.php.txt", "/wp-config.php.old",
  "/readme.html", "/license.txt",
  "/wp-content/db.php", "/wp-content/advanced-cache.php", "/wp-content/object-cache.php",
  # the site's
  "/backups/",
]
```

Nothing changes in how `refuse` matches: gitignore-style patterns, `*` within a segment and one `**`,
case and trailing dots ignored, no order, no exception. A pattern that would refuse the site's index,
a `try_files` target or a script the site runs is refused at load, as today (of the index, since
0.1.0-alpha.167, only where no name of its list is left: a refused one is passed over).

### 7.2 Phase 2: locations choose a handler

1. **An exact location** answers its path (and, for a script, its path-info form: `script_exact`).
2. **Otherwise the longest matching prefix is found. If it runs something** (`proxy`, `fastcgi`,
   `cgi`), it takes the request: `/api/x.php` goes to the origin.
3. **Otherwise a suffix location** whose ending the path has (at its end or before a `/`, in any
   case, trailing dots ignored; within `scripts_only_directly_in` when set) takes it. One that runs
   scripts answers 404 for any spelling but its own: `/x.PHP` and `/x.php.` are refused, `/x.php`
   runs. The first written of one ending decides.
4. **Otherwise the longest prefix** serves the file, or `/`.

This is today's order with two changes: `final` is gone, and a prefix that runs something wins over
a suffix (step 2). No location refuses anything but the suffix deny of 7.3, so no location's
refusals can be dropped by another. A `/` that runs something takes that deny's paths too: said at
load, in the error log and in health with the pattern to write (`suffix_location_not_asked`, the
alpha.164 report's F1).

### 7.3 The three cases, written out

**A directory never answered:**
```toml
refuse = ["/private/"]
```

**Uploads served, no script ever runs there:**
```toml
refuse = ["/uploads/**/*.php"]     # the other PHP spellings are refused site-wide by the preset
```

**Only `/index.php` runs, any other `.php` is 404 wherever it lies** (what the `laravel` and `grav`
presets and a managed site's `rules.entry_points` render):
```toml
[[site.location]]
path = "/index.php"
match = "exact"
handler = "fastcgi"

[[site.location]]
path = ".php"
match = "suffix"
handler = "deny"

[[site.location]]
path = "/assets/"                  # /assets/x.php still reaches the .php deny: 404
```

### 7.4 What a location still says

- `handler`, `upstream`, `root` or `alias`, `index`, `try_files`, `methods`, `hidden_files`,
  `symlinks`, the protocol options: as today.
- `allow_suffixes`: the only endings a static location serves; any other path below it is 404. It
  does not take a script's ending away from its suffix location (step 3 comes before step 4): on a
  site where every `.php` runs, keeping scripts out of such a directory is a `refuse` pattern
  (question 1 of section 14).
- `handler = "deny"`: on a suffix location only.

## 8. What moves where

| Today | After |
|---|---|
| `final = true` | removed: an unknown key |
| `deny_suffixes = [".x"]` on `/` | `refuse = ["*.x"]` |
| `deny_suffixes = [".x"]` on `/dir/` | `refuse = ["/dir/**/*.x"]` |
| `deny_suffixes = ["/composer.json"]` (a name in any directory) | `refuse = ["composer.json"]` |
| `deny_suffixes = ["~"]` | `refuse = ["*~"]` |
| a prefix location with `handler = "deny"`, or whose only `try_files` step is `"=404"` | refused at load, the message naming `refuse = ["/dir/"]` |
| an exact location with `handler = "deny"` | refused at load, the message naming `refuse = ["/file"]` |
| a suffix location with `handler = "deny"` | unchanged |
| a preset's shield (WordPress's `/wp-content/uploads/`, Grav's `/system/`) | its refusals become patterns (`/wp-content/uploads/**/*.php`, `/system/**/*.yaml`); its location goes unless it does something else (a fallback to the front controller, `allow_suffixes`) |
| a preset's never-answered directory or file | a pattern (`/logs/`, `/readme.html`) |
| a preset's refused endings on `/` | patterns (`*.sql`); the `.php` itself is the suffix locations' |
| the proxy presets' deny locations and Node's endings on `/` | patterns (`/.env*`, `/config/master.key`, `*.sqlite3`) |
| a location of the site's below a shield inheriting its refusals and made final | nothing to inherit: the patterns cover the paths |
| a location of the site's below a never-answered directory, refused at load | the general rule: a location a `refuse` pattern covers whole is refused at load, naming the pattern and its origin (a directory's is a warning since 0.1.0-alpha.167, section 9) |
| managed `rules.private` | removed; `rules.refuse` does the job |
| managed `rules.cache` | its header rule (alpha.161); its location shields nothing any more and keeps one job, a missing file's 404 (8.4 item 3) |
| managed `rules.entry_points`, `rules.front_controller` | unchanged |

The load refusals read, for example:

```
a.toml [[site]] #1 [[location]] #2: handler = "deny" is for suffix locations; a path never answered
is refuse = ["/private/"] on the site
a.toml [[site]] #1 [[location]] #3: the location /readme.html can never answer: refuse "/readme.html"
(preset:wordpress) covers it; a preset's refusals stay; copy the preset to change them (from_preset)
or write the site without app
```

`final` and `deny_suffixes` become unknown keys, refused with the nearest key named, as `add_headers`
was (c263); no special message.

### 8.1 The presets after

As built in step 3 (the counts are what `presets_list` gives):

- **php:** the `.php` suffix location runs any script; `refuse` holds the other PHP spellings,
  `kSourceBackups` (with the SQLite files) and `/web.config`: 34 patterns.
- **wordpress:** the `.php` suffix location; the other PHP spellings and `kSourceBackups` (33), the
  five shields' `.php` as `/dir/**/*.php`, the two never-answered directories and the eleven single
  files: 51 patterns. The two cache lifetimes are the preset's header rules already.
- **laravel:** the exact `/index.php` and the `.php` suffix deny (c272); the other PHP spellings and
  `kSourceBackups`: 33 patterns. `/build/`'s lifetime is a header rule already.
- **drupal:** its two `scripts_only_directly_in` suffix locations, the statistics exact location
  and the `.php` suffix deny (c272); the other PHP spellings, `kDrupalSource`, `/vendor/` and the
  single files: 69 patterns, the files an ending or a name in the list refuses already left out.
  `/core/lib/`, `/core/includes/` and `/node_modules/` need no pattern: a script there is not
  directly in `/` or `/core/` and meets the deny.
- **grav:** the exact `/index.php` and the `.php` suffix deny; the never-answered directories, the
  single files and the shields' endings as patterns (`/system/**/*.yaml`, `/user/**/*.md`) beside
  the shared 33: 106 patterns (108 since `/user/env/` became the three private directories of each of its sites, 2026-12-22). `/user/accounts/` and `/user/data/` keep their `allow_suffixes`.
- **rails 18, django 16, wagtail 17, node 25, laravel-rust and laravel-go 18:** their lists as
  patterns; nothing else changes.

The shields' locations stay, without `final` and `deny_suffixes`: each says where a missing file
goes (a 404 below WordPress's `wp-content/uploads/`, the front controller below Drupal's
`sites/default/files/`), which is a location's to say.

### 8.2 The cap

`RefuseSet` indexes its patterns with 8 bits, so a site holds 255 in all. The preset's are counted
apart from the site's own, which may be 128 (64 before step 3; this section first kept 64). The
reason is the copy: a preset written out in a site file is that site's own list, Grav's is 108, and
with 64 neither the printed form of `--explain` nor step 5's `from_preset` would load. Grav's 108 and
128 of the site's make 236.

### 8.3 Found while building step 3

1. **An ending is not asked of what follows a script that runs.** The presets' endings lay on a
   location, so they were asked only of a path that location took: `/pluginfile.php/5/dump.sql` ran
   the script. As patterns they would have refused it. RFC 3875 4.1.5 makes that part of the path the
   script's own (`PATH_INFO`, 4.1.13 the script's name), and no file is looked up there, so
   `refuse::past_script` asks an ending (`*.sql`, `*~`: one `*` and what the name ends with) of the
   script alone. Every other pattern still judges the whole path: `/admin/` and `composer.json` name
   something of the site's, and a front controller reads `/index.php/admin` as `/admin`. It holds
   for a site's own endings too, so one rule reads the same whoever wrote the pattern. Asked only of
   a path an ending matched (`past_script` in `core/refuse.cpp`).
2. **Whose pattern it is** is kept with it (`RefusePattern::preset`) and shown where a refusal is
   shown: `--explain`'s comments, `site_show`'s `refuse_preset`, `path_check`'s `refused_from`, the
   load refusals. A path more than one pattern refuses names one of them, whichever the index
   meets first.
3. **A preset with no `.php` location left to refuse scripts gets the suffix deny.** Laravel, Grav
   and Drupal end in one (c272); a site whose own `.php` locations all have
   `scripts_only_directly_in` had replaced it, and a script elsewhere would have been sent as
   source once the shields' `.php` endings were gone.
4. **`allow_suffixes` is still inherited** by a static location the site writes below Grav's
   `/user/accounts/` or `/user/data/` and gives none: that key serves, it does not refuse, so no
   pattern says it.
5. **A pattern that ends in one name is found by that name's last byte, wherever it is anchored.** Only
   `*.yaml` was; `/user/**/*.yaml` lay in the group of its first segment and split the path again,
   so Grav's eleven below `/user/` cost a file there 7,300 user instructions, 0.3 us. Both kinds are
   in one index now and the directories before the name are compared only when the name fits.
6. **`core/refuse.hpp` was a header compiled into the router and the static handler**, so what only a
   site with patterns runs lay among the code every request runs. The matcher is a file of its own
   now (`core/refuse.cpp`). Counted pinned over eleven fresh copies of each binary, the HTTP/3 rows take
   0.961 and 0.966 of the cycles before the step and the h2c row at ten streams 1.062, 72 cycles a
   request, all with the same instructions: where the code lies, not what it does
   (`bench/results/layout-20261222-080029.md`). In the A/B, unpinned, those rows read 0.996, 1.009 and
   1.015 (`ab-20261222-080537.md`).

### 8.4 Found while building step 4

1. **`/` keeps the two forms a pattern cannot replace.** `try_files = ["=404"]` on `/` says "nothing
   but the site's other locations"; `refuse = ["/"]` would refuse those too, and is refused at load. So
   a lone `"=404"` is refused on every prefix but `/`, and a deny there names that form.
2. **An exact location with `try_files = ["=404"]` still loads.** Section 9 refuses the prefix, whose
   job a pattern does better (every spelling, everything below). The exact one is a way to take one
   path from a longer rule, and a rewrite rule's `no_file` step looks at it.
3. **A cached directory's `.php` is the site's again.** `rules.cache` had rendered a `final` static
   location, which kept scripts from running there as a side effect of its lifetime. With the header
   rule alone, a site where every `.php` runs runs them there too. Nothing is written in its place:
   a lifetime does not say who runs, and `refuse` does. The texts an administrator and an agent read
   (`docs/configuration.md` 15, `site_update`'s `cache`, `ctl` help) say so with the pattern.
   *Corrected in alpha.166 (the test VPS's report on alpha.165, F2).* Built that way, dropping the location dropped
   its other effect too: a file missing below `/assets/` went to the front controller, and where the
   application answers such a path with a 200 page the lifetime went out with it. The location is
   rendered again, a plain one of files (`try_files = ["$uri", "$uri/", "=404"]`), which shields
   nothing: what runs and what is refused stays the site's. Not at or below a location of the preset's
   or of `only_endings`, which stands. Considered and not taken: `when = "file"` on a header rule (a
   value whose one use would be this), and a note alone (an application that answers 404, as Laravel
   does, would be warned of nothing).
4. **The endings a certificate validation path refuses moved to the dispatcher.** That location is
   built by the server and was the last user of a location's refused endings: it answers 404 to a
   script or a backup below `/.well-known/acme-challenge/`, one test on those requests alone
   (`source_ending`).
5. **`rules.refuse` holds 128 patterns**, where `rules.private` held 64 beside `rules.refuse`'s: a site that
   used both to their bounds still fits.
6. **`rules.refuse` was not judged for approval.** Section 10 says that removing a pattern widens the
   site and waits for a person's approval "as today". It did not: `rules_widened`
   (`control/approvals.cpp`) judged the address rules, the administration paths and the passwords. The
   owner's decision of 2026-12-22: a pattern taken out waits, one added does not. A plain path or name
   that a pattern still there covers, the site's own or its preset's, may go at once, since the site
   answers nothing new; a pattern with a wildcard is compared by its text alone, because another may
   cover it in part. Found beside it: `rules` without the entry points a site had did not wait either,
   though every `.php` of an `app = "php"` site runs again after it. It waits now. *Added in alpha.166 (the test
   VPS's report on alpha.165, F1):* rules this version does not read, a site's `private` list from before step 4, are
   in no comparison, so a `site_update` that dropped them was free. Whatever `check_rules` refuses of the rules
   a site has makes any change of them wait, with what it did not read in the reason; no code knows the old key.

## 9. Load-time checks

Each is a load refusal or a note, never a request-path test:

- `handler = "deny"` on an exact or prefix location: refused (section 8).
- A prefix location whose only `try_files` step is `"=404"`, `/` apart: refused, the same message.
- A location a `refuse` pattern covers whole: refused, naming the pattern and its origin. Since
  0.1.0-alpha.167 (the owner's decision of 2026-12-23) that is for an exact and a suffix location; a
  directory's location loads, serves nothing, and `location_refused` names the two lines, as
  `ending_refused` does for an ending that is listed and refused. A refusal at load took the whole
  site down for two lines that contradict each other, where `refuse` says which one holds, and it
  kept a site that refuses one of the preset's directories from its own copy of the preset.
- The existing checks of a `refuse` pattern against the site's index, its `try_files` targets and
  the scripts it runs: unchanged, and run on the preset's patterns by the unit tests. Since
  0.1.0-alpha.167 (the owner, 2026-12-23) the index check asks for one name left and not for all of
  them: `refuse = ["*.html"]` beside `index = ["index.php", "index.html"]` loads, the names being tried
  in order and a refused one passed over, as the static handler always did.
- c264 (a path-only location at a preset location's path) stays for the preset locations that remain;
  c269 (`final = false` below a shield) goes with `final`.

## 10. Managed sites and the copy

`rules.private` is removed; its paths go in `rules.refuse`, which catches more spellings. `rules.cache`
renders its header rule and a location of files, whose missing ones are 404. `site_show` lists the preset's patterns apart from the site's.

**`from_preset`** (a field of `site_create` and `site_update`; `agensio ctl site-update NAME
--from-preset wordpress`): writes the preset's rules into the site as its own and sets `app` to the
preset's base, `php` or `static`, after which the site's `rules.refuse` can be edited like any
site's; removing a pattern widens the site and waits for approval (built with step 5, 8.4 item 6).

```json
{"domain": "blog.example.com", "from_preset": "wordpress", "confirm": true, "reason": "publish readme.html"}
```

- **What the copy writes:** `served_dir`, `login_paths`, the preset's header rules as the site's
  `response_headers`; `rules.refuse` (the preset's patterns less the base's own, which stay the
  base's); `rules.entry_points` and `rules.front_controller`; and two managed fields that render
  existing location keys, no configuration key added:
  - `rules.script_dirs` (Drupal's `/` and `/core/`): `.php` suffix locations with
    `scripts_only_directly_in`, then the catch-all deny;
  - `rules.only_endings` (Grav's `/user/accounts/` and `/user/data/`): a static prefix location with
    `allow_suffixes`.

  `rules.front_controller` is accepted without `entry_points` on a site where every `.php` runs
  (WordPress, Drupal, and Joomla on `php`): it is a script the site runs.
- **Limits:** the PHP presets and `static` only. Rails, Django, Node and the Laravel binaries depend
  on their tasks, units and installer, which a copy would lose, so `from_preset` refuses them with that
  reason. The copy records its source (`copied_from`: the preset and the version), so `site_show`
  says it and `preset_mismatch` does not ask the site to go back to the preset.
- **Health `preset_copy_behind`** (warn): the patterns the preset refuses now that the copy does not,
  so a fix to a preset reaches the copies' owners. One list comparison at health time.

### 10.1 As built (step 5)

`control/preset_copy.*`: functions over the managed specification, called by `apply_request`. The
preset's routing is read as data (`preset_rules` in `config.cpp`, a view of the same table the preset
expands from), so a preset row changed later is copied as it is then.

1. **The copy is what the site would do on the preset with the rules it has, written out.** The site's
   own patterns come first, then the preset's less the ones `app = "php"` brings. Entry points are
   united; `script_dirs` is written only where the site names neither; a directory's endings, a
   lifetime and a front controller of the site's own stay. A copy made on a site that has the preset
   answers a table of paths as before (`test_preset_copy`, each of the four presets).
2. **`static` and `php` have no copy.** They are what a site's rules stand on; the note's "PHP presets
   and `static`" would have been a copy of nothing. Both are refused with that reason.
3. **A field of its own call.** `from_preset` beside `app` or `rules` is refused: two calls, the copy and
   then the change, so the person who approves the second sees that one line in the diff and not the
   forty of the copy.
4. **Copying again** adds the patterns the preset refuses since and nothing else. The copied list is kept
   in `copied_from`, so a pattern the owner took out is not put back, and `preset_copy_behind` does not
   ask for it.
5. **What agensio knows of the files goes by the copied preset's name** (`application(site)`), never by a
   guess from the rules: the credential files (made private, read by approval), the requirements on PHP,
   `rules.admin`, the login jail, the archives' source, `preset_mismatch`. Routing never asks it.
6. **WordPress's public pages below a protected `/wp-admin`** (`admin-ajax.php`, the login page's files)
   are opened by the loader for `app = "wordpress"`. A copy has them as tables of its own, written while
   an address or a password rule covers them, so the file says what it does.
7. **Not the same as the preset**, by the comparison of 2026-12-23 (each preset and its copy over one
   planted tree, 4,062 paths by GET, HEAD and POST; no file or script the preset keeps back was answered):
   a file missing in a directory where the preset runs no script and gives no lifetime
   (`/wp-admin/css/gone.css`) reaches the front controller, since no rule says "404 here" and `refuse`
   would refuse the files that exist (one with a lifetime is 404 since 0.1.0-alpha.166); a copy writes no
   `index`, so a directory with an `index.html` alone is answered with it; a directory asked for without
   its last slash is a 301, where some of the presets' locations answer 404 or ask the application; and
   `/web.config` is 404. The manual's table is in `docs/configuration.md` 15. A root additions location
   below an `only_endings` directory does not inherit its endings.
8. **`ctl --refuse-remove`** was added: `--refuse` replaces the list, so taking one pattern out of a copy
   meant repeating forty.
9. **The check before the copy** (the owner, 2026-12-23, after the test VPS's report on alpha.166: a Grav
   site that refused `*.pdf` could not take its copy, since the preset lists `.pdf` for `/user/data/`).
   The copy is the preset as it is and the site's own rules as they are; nothing is taken out of either to
   make them fit. `from_preset` without `confirm` (ctl: without `--yes`) is a dry run whose `summary` says
   in plain words whether the site keeps working, what the copy brings to look at later with what could be
   written instead, and what waits for approval; or that the copy cannot be made, why, and that the site
   keeps working as it is (`control::copy_summary`). An agent is told to show it before it asks for a yes.
   Two lines that say opposite things are a warning and not a refusal (9, the note of 2026-12-23), so what
   still stops a copy is what no answer could be given for: more than 128 patterns, a script to run that
   the preset refuses, a directory root's additions have a location for already.

## 11. Cost and measurement

- **Requests.** `refuse` already runs on every request of a site that has patterns; every preset site
  will have 16 to 108. The set is bucketed (a pattern that ends in one name by that name's last byte,
  another anchored one by its first segment), so a request reads one bucket a segment and one group:
  TYPO3's 48 patterns cost 2 to 92 ns (2026-10-08). Against that the router loses the presets' exact deny locations (eleven on
  WordPress, twenty-five on Drupal) and the static handler its endings check. Step 1 compares endings
  without regard to case, a few bytes per suffix location.
- **Gate.** `bench/ab.sh <base> -A -2 -r 3` for every step that touches the request path, with
  `bench/rewrite/instructions.sh` where a row moves by a few percent. Step 3 adds `-A` rows that no
  gate run has today: a cached 1 KB file on an `app = "wordpress"` site, the same on `app = "grav"`
  below `/user/themes/` (the largest set) and a refused path on each (a 404).
  The new rows are run on the commit before the step as well, which has both presets.
- **Step 3, measured** (`ab-20261222-080537.md`, `preset-refuse-20261222.md`): every row of the A/B
  between 0.968 and 1.018. WordPress's cached file 2.64 to 2.68 us (280 instructions more), its
  refused `.sql` 2.63 to 2.59 (705 fewer), Grav's file 2.71 to 2.75 (170 fewer), its refused `.yaml`
  2.68 both (300 more). 2,000 WordPress sites hold 254 MB where they held 395, Grav's 307 of 546.
- **Step 4, measured** (`ab-20261222-145451.md`, `refuse-alone-20261222.md`, `layout-20261222-151507.md`):
  every row of the A/B between 0.962 and 1.012, a cached file about twenty instructions less (5013 to
  4990 on a plain site, 7218 to 7198 on WordPress), the layout check's rows 0.985 to 0.997 of the
  cycles. The two tests that left the request path were cheap; the step is for what a line means.

## 12. Steps

Each step its own commit, test first (a test that fails on the code before it), with its docs, its
reference rows, `docs/keys.md`, the cookbook, the MCP texts and the changelog.

1. **Endings compare as `refuse` compares them** (decision 3; built for alpha.164).
   `Router::suffix_hit` ignores ASCII case and trailing dots; a `fastcgi` or `cgi` suffix location
   answers 404 to a script whose name does not end with its ending as written. Behaviour: on a
   hand-written site with a `.php` FastCGI location and no refused endings, `/x.PHP` was sent as a
   file and is a 404; an ending that ends in `.` is refused at load, and two spellings of one ending
   are one location. Gate: A/B.
2. **A prefix that runs something takes its subtree** (7.2 step 2; built for alpha.164, the
   alpha.163 report's F4). Behaviour: `/api/x.php` below a proxied `/api/` goes to the origin, as
   Apache's `ProxyPass` and Caddy's `reverse_proxy` send it; on Laravel, Grav and Drupal it has been
   a 404 since c272. `Router::location` returns such a prefix as it returns a `final` one. Gate: A/B.
3. **The presets' refusals become `refuse` patterns** (sections 8 and 8.1), with the cap of 8.2, the
   origins in `--explain`, `site_show` and `path_check`, and `presets_list` listing the patterns in
   place of `no_php_under`, `never_served_directories` and `never_served` (built for alpha.165;
   section 8.3). Behaviour: a location a
   site writes keeps every refusal (`/custom/dump.sql` is 404 on WordPress); every spelling of a
   refused path is refused (`/.ENV` on Rails); a site's own location at a refused single file is
   refused at load (`/readme.html`, decision 2). Gate: A/B with the new rows.
4. **`final`, `deny_suffixes`, the exact and prefix deny and `rules.private` go** (sections 8 and 9;
   `rules.cache` renders nothing that refuses; built for alpha.165, section 8.4). Behaviour: the load
   refusals of section 9, and a cached directory that runs and refuses as the rest of its
   site. Gate: A/B (the router's `final` branch and the static handler's endings check leave the
   request path).
5. **`from_preset`** (section 10; built for alpha.165, section 10.1). Load and control plane only.

Steps 3 to 5 go out in one alpha tag, so no release leaves a managed site that must publish a file
its preset refuses without the copy (question 3).

## 13. Migration

No old form is kept (the owner's rule for the alphas). Everything but the managed files' rendering
can be converted on the running version, where `refuse` already exists and is the stronger form:

1. **Before the upgrade:** each managed site with `rules.private` moves those paths into `rules.refuse`
   (`site_update` with its whole `rules`). A script for the test VPS (python3, a shebang, runs from
   fish) lists every hand-written site file's `final`, `deny_suffixes`, exact or prefix deny and
   lone-`"=404"` location with the `refuse` line that replaces it; root edits them and runs
   `agensio -t`.
2. **The upgrade.** A managed file whose rendering used `final` or `deny_suffixes` (a `rules.cache`
   location) is set aside at the start; health names it (`site_file_held_back`).
3. **After the upgrade:** `site_update` with no fields writes each such file again in the new form.
   The site is down between 2 and 3: list them before the upgrade, so it is a matter of minutes.

## 14. Questions for the owner

Answered 2026-12-22: yes to 1 and 2 as recommended (both built with step 4, whose keys they concern),
and to one tag for steps 3 to 5, the one after alpha.164.

1. **`allow_suffixes` and scripts.** On a site where every `.php` runs (php, wordpress, drupal), a
   static location with `allow_suffixes` lets its `.php` go to the script location (7.2 step 3 before
   step 4). My recommendation: keep that rule, say it in the key's reference row and in
   `docs/configuration.md`, and leave scripts to `refuse` (`/dir/**/*.php`); no load note, since the
   location says nothing about scripts.
2. **An `alias` location on a site with a script location.** Without `final`, `/downloads/x.php` below
   `alias = "/var/downloads/"` goes to the `.php` location, which looks for the script under the
   site's root, not the alias (nginx without `^~` does the same). My recommendation: a load note
   (`alias_script_location`) that names the `refuse` pattern to write; no refusal, no request cost.
3. **One tag for steps 3 to 5.** My recommendation: yes (section 12).
