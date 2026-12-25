# Design: `[[site.rewrite]]`, a path answered as another path of the site

Status: designed and decided; steps 0 to 5 of section 13 are built: the engine with what the server
asks of a compiled pattern and the rules as a library (2026-12-17, steps 0 and 1), `when = "always"`
on the request path (2026-12-17, step 2), `when = "no_file"` (2026-12-18, step 3), managed sites
(2026-12-18, step 4) and the applications of section 10, each held by a live test at a named release
and given its recipe (2026-12-18, step 5). Step 6, patterns in `[[site.redirect]]`, is not built. The
owner decided the
names on 2026-12-16 (the table
is `[[site.rewrite]]` and its keys are `from` and `to`, as in `[[site.redirect]]`;
`reports/URL rewrite setting names.md` is the research under that choice), then every question of
section 14 as recommended. A second reviewer then read the design twice. Its sixteen findings of
the first round are judged in section 15 and its thirteen of the second in section 16; all are
worked into this text, with the owner's decisions that came of them (9 to 12 on 2026-12-16, 13 to
15 on 2026-12-17; 16, on the gate, the same day). The reviewer's last verdict: ready to build
after the changes of section 16. The engine for pattern rules is `lib/linre`
(`lib/linre/README.md`, measured in `bench/results/regex-20261213.md`).

## 1. Why

Some applications publish addresses that are not files and are not routes of their front
controller either. The address must be answered by a file or a script at another path, and the
visitor must keep seeing the address they asked for. agensio has nothing for that today
(`docs/redirects.md` 12.4, "internal rewrites that drop a segment"; `docs/design-v1.md` F5, A7).

| application | address | answered by |
|---|---|---|
| PrestaShop | `/2-home_default/shirt.jpg` | `/img/p/2/2-home_default.jpg` |
| PrestaShop | `/api/products/12` | `/webservice/dispatcher.php?url=products/12` |
| Magento | `/static/version1702/frontend/a.css` | `/static/frontend/a.css`, or `/static.php?resource=frontend/a.css` while the file is not generated |
| WordPress multisite in subdirectories | `/shop2/wp-admin/post.php` | `/wp-admin/post.php` |
| any site | `/downloads/2019/report.pdf` after the files moved | `/archive/2019/report.pdf` |

A redirect is the wrong tool for these: it changes the address in the browser, costs a second
request, and the application writes the old address into every page again. A preset rule written
in C++ is the wrong tool too: the owner's rule of 2026-12-07 is that nothing a preset does may be
out of reach of the configuration.

## 2. What the server does today

Read from `src/handlers/dispatch.cpp` (`Dispatcher::route`, `serve_static`), `src/handlers/static.cpp`,
`src/handlers/fastcgi.cpp` and `src/handlers/proxy.cpp`.

A request's path is decoded and normalised once (`normalize_target` into `WorkerState::path`).
Then, in this order: the site by Host, `http` and `canonical` redirects, `refuse`,
`[[site.redirect]]`, `[[site.access]]`, `[[site.auth]]`, and only then the location
(`Router::location`). The path can change in exactly two places after that, and both are fixed
texts from the configuration:

- a `try_files` fallback (`/index.php`), which the connection routes again through
  `Dispatcher::serve_static`. That hop judges `refuse`, the access rules and the password rules on
  the new path before it chooses a location, and at most eight hops are taken;
- a directory's index.

Where a location finds nothing for a path (section 5.4 builds on these three):

- **Files, with `try_files`.** The steps are tried in order. `"$uri"` is a regular file and
  nothing else. `"$uri/"` is a directory: its index, or the redirect to the slash form; a
  directory without an index goes on to the next step. A file that cannot be opened goes on as a
  missing one does: no step reads the reason. When no step answers, the last one does: a fallback
  path, or a status.
- **Files, without `try_files`.** 404 when no file can be opened at the path, or when what is
  there is no regular file. A directory without an index is 403.
- **Scripts (PHP, CGI).** The path info is split off (`/index.php/a/b` runs `/index.php`), and the
  answer is 404 when the script is not a file. That check is made on every request today
  (`FcgiHandler::start`).

What each handler is told:

| | from the path as routed | from the target as the client sent it |
|---|---|---|
| static files | the file | |
| PHP and CGI | `SCRIPT_FILENAME`, `SCRIPT_NAME`, `DOCUMENT_URI`, `PATH_INFO` | `REQUEST_URI`, `QUERY_STRING` |
| a proxied application | | the whole request line |
| the access log, `access_log_exclude_paths` | | the request line |
| `[[site.response_headers]]` | | the rule node (the endings go by the file served) |

One rewrite exists already and stays as it is: a proxy location whose `upstream` carries a path
(`upstream = "http://127.0.0.1:3000/"` on the location `/app/`) replaces the location's prefix with
that path (`docs/configuration.md` 12, "Target"). Stripping a prefix for a proxied application
needs nothing from this note. It sends the rest as the client spelled it, or, when the client
spelled the prefix another way, the normalised path escaped again (alpha.159: until then that
second case went out decoded, the bug section 12 names).

## 3. What other servers do, and where their users go wrong

From the research notes (`research_notes/URL rewrite setting names/`), each with its source there;
the file tests from the servers' manuals, read 2026-12-16.

| | nginx | Apache httpd | lighttpd | Caddy |
|---|---|---|---|---|
| the rule | `rewrite regex replacement [flag]` | `RewriteRule Pattern Substitution [flags]` | `url.rewrite-once = ( "regex" => "uri" )` | `rewrite [matcher] to` |
| matched against | the decoded path, anywhere in it | the decoded path, anywhere in it; in `.htaccess` without the directory's part and the leading slash | the request URI with its query | the decoded path (`path_regexp`) |
| a result meets the rules again | `last`: the whole search again, 500 after ten rounds; `break`: no | in `.htaccess` the whole set again until nothing changes (`[END]` stops it); in the server's context one pass, later rules seeing earlier results | `-once` no, `-repeat` yes | no |
| only when nothing is there | `if (!-e ...)`: no file, directory or link; `!-f`: no file; or `try_files` | `RewriteCond %{REQUEST_FILENAME} !-f`: not a regular file; most rule sets add `!-d` | `url.rewrite-if-not-file`: not a regular file ("akin to Apache's `!-f`") | the `file` matcher, or `try_files` |
| a query in the target | the request's own is appended; a final `?` drops it | replaces the request's own; `[QSA]` appends it | written by hand (`${qsa}`) | written by hand |
| becomes a redirect | by a flag, or silently when the replacement starts with a scheme | by `[R]`, or silently when the substitution is a URL | never (`url.redirect`) | never (`redir`) |

Where administrators lose time, by the questions they ask (the report's forum section):

- **A rewrite that turns into a redirect without being asked** (nginx and Apache), and the lay
  phrase for a rewrite being "redirect without changing the URL" (56,076 views).
- **Flow flags**: `last` against `break` (106,502 views), `[L]` that is not final in `.htaccess`,
  the "ENDLESS LOOP" message of lighttpd's `-repeat`. Every one of them exists because a result
  may meet the rules again.
- **Behaviour encoded in letters or in the setting's name**: `[QSA,L]` (133,190 views),
  lighttpd's four names.
- **A pattern that matches in the middle of a path** when the author meant the whole of it.
- **Which rule took the request?** No server answers that without a debug log.

No complaint was found about the word "rewrite" itself.

## 4. What the RFCs say

- **RFC 9110 4.3.1.** "Each origin defines its own namespace and controls how identifiers within
  that namespace are mapped to resources." Which file or script answers an address is the origin's
  own business; a rewrite is such a mapping and no protocol rule constrains it.
- **RFC 9110 7.7** forbids a *proxy* to "modify the absolute-path and query parts of the received
  target URI when forwarding it to the next inbound server except as required by that forwarding
  protocol". agensio in front of an application is not that proxy: it is a gateway (RFC 9110 3.7,
  "a.k.a. reverse proxy"), which "acts as an origin server for the outbound connection but
  translates received requests and forwards them inbound". A rewritten target sent to an
  application is such a translation. What it sends must be a valid request of the protocol it
  speaks to the application: an origin-form target (RFC 9112 3.2.1: `absolute-path [ "?" query ]`).
- **RFC 9112 3.2.** Only a request in origin-form, or in absolute-form with a path, names a path of
  a site. `OPTIONS *` (asterisk-form, 3.2.4) and `CONNECT` (authority-form, 3.2.3) name none and
  never meet the table: today the first is answered 204 and a target that is no path 400, both
  before any rule of a site is looked at.
- **RFC 9110 4.2.3.** "When not being used as the target of an OPTIONS request, an empty path
  component is equivalent to an absolute path of "/"". The rules work on the site path the
  request's own processing produced, so nothing is added for it: the HTTP/1 parser already gives
  an absolute-form target without a path the path `/`, and HTTP/2 and HTTP/3 refuse an empty
  `:path` as malformed (RFC 9113 8.3.1, RFC 9114 4.3.1: it "MUST NOT be empty"). An exact rule
  for `/` takes `GET http://host HTTP/1.1` as it takes `GET / HTTP/1.1`.
- **RFC 3986 2.4.** "Implementations must not percent-encode or decode the same string more than
  once." The path is decoded once, when the request is read; a rule matches the decoded bytes and
  the result is never decoded again. Where a target leaves the server as text (to a proxied
  application) it is encoded once, from the decoded bytes.
- **RFC 3986 2.2 and 7.3.** Data that "would conflict with a reserved character's purpose as a
  delimiter" must be percent-encoded, and "applications must split the URI into its components and
  subcomponents prior to decoding the octets, as otherwise the decoded octets might be mistaken for
  delimiters". A captured piece of a path is data: placed in the result's query it is encoded so
  that it can never end a value or start a parameter; a `?` inside it never starts a query. A
  `to` is split the same way, before anything of it is decoded (5.3). The same section says that
  "URIs that differ in the replacement of a reserved character with its corresponding
  percent-encoded octet are not equivalent": section 6.4 says plainly where a rewritten path sent
  to an application loses that difference.
- **RFC 3986 3.3, 3.4.** The characters a path and a query may hold (`pchar`; a query also `/` and
  `?`): what the writer leaves as it is.
- **RFC 3986 5.3** tells a query that is not there from one that is empty (`/a` and `/a?`). This
  design does not, as the rest of the server does not (the redirect writer; RFC 3875 4.1.7: with
  no query, `QUERY_STRING` "MUST be defined as an empty string"): an empty query is no query
  (6.3).
- **RFC 3986 6.2.2.3, 5.2.4, 7.3.** Dot segments are removed when a path is normalised, and care is
  due "when the URI path interpretation process involves the use of a back-end file system". A
  result is built from pieces, so two pieces can join into a `..` that neither held: the result is
  checked again before any file is looked for (section 6.3).
- **RFC 3875 4.1.13, 4.1.5, 4.1.7.** `SCRIPT_NAME` and `PATH_INFO` are not URL-encoded,
  `QUERY_STRING` is. `REQUEST_URI` is not in the RFC: it is a convention of Apache's that nginx's
  `fastcgi_params` follows, and PHP applications read it as the address the client asked for
  (WordPress routes by it).
- **RFC 9110 15.5.15.** 414 means "the target URI is longer than the server is willing to
  interpret". The RFC asks for no particular answer when a rewrite's result is too long; 414 is
  this design's choice (section 6.3), because a shorter address would have been answered.

## 5. The setting

```toml
[[site.rewrite]]
match = "regex"
from  = '^/((\d)(?:-[\w-]*)?)/.+\.(jpe?g|png|webp|avif)$'
to    = "/img/p/$2/$1.$3"
```

### 5.1 Keys

| key | values | default |
|---|---|---|
| `from` | the path a rule takes, as `match` reads it | required |
| `match` | `"prefix"` (whole segments), `"exact"`, `"regex"` | `"prefix"` |
| `to` | a path of this site, with an optional `?query`; or `"unchanged"`: the path is left as it is | required |
| `when` | `"always"`, or `"no_file"`: only where the location's own lookup for a file or a script comes to its fallback, before that fallback runs (5.4). An application's 404 does not ask it | `"always"` |
| `remainder` | `"keep"` or `"drop"` (prefix rules): the rest of the path after `to` | `"keep"` |
| `query` | `"keep"` or `"drop"`: the query so far, after the query `to` writes | `"keep"` |

`match`, `remainder` and `query` mean what they mean in `[[site.redirect]]`, with the same
defaults: one word, one meaning, in both tables. There is no `status` and no `cache`: a rewrite
never answers the client. There are no flags.

### 5.2 `from`

- **`"prefix"` and `"exact"`** are the redirect table's matchers and its code
  (`redirect::compile_from`, `covers`): a normalised path, case-sensitive, a prefix on whole
  segments (`/old` takes `/old` and `/old/x`, never `/older`). They need no pattern and cannot be
  written wrongly: `from = "/downloads"`, `to = "/archive"` is the whole of the last row of
  section 1. An exact rule takes exactly its path: `/guide` is not `/guide/` (6.5). A rewrite's
  `from` names no query parameters (the redirect table's exact rule may; an old address with a
  query is a redirect's case).
- **`"regex"`** is a `linre` pattern (`lib/linre/README.md`, "The syntax"). It is read as Perl,
  PCRE and RE2 read it, and `linre` is held to RE2 on every pattern both compile. It is a chosen
  subset, not everything those engines take: it has no back-references, no look-around and none
  of several other constructs (`\b` among them). Some of what it leaves out could be matched in
  linear time by other techniques; it is outside this engine's syntax. Each refusal names the
  construct and its place. A pattern is matched against the decoded, normalised path, byte by
  byte, case-sensitive unless it says `(?i)`, never against the query.
- **A pattern describes the whole path.** It must begin at the path's start and end at its end,
  and that is checked on the compiled pattern, not on its text: `^/a|/b$` is refused, because it
  reads as "starts with `/a`, or ends with `/b`", with `^(?:/a|/b)$` offered. Nothing is wrapped or
  reinterpreted silently. A rule for "every path below `/old/`" is written `^/old/.*$`. The
  reasons: a pattern that would have matched in the middle of a path is an error at load, not a
  surprise in production; and anchored rules are the ones a set holds by the hundred in one table
  (rules that may match anywhere: about a dozen a table; `bench/results/regex-20261213.md` 5).
- **The path always begins with `/`, and a pattern that cannot match such a text is refused**
  (decision 12), with the reason. It is the commonest mistake in a copied rule and it fails
  silently everywhere else: a pattern in an `.htaccess` file is written for a path without its
  leading slash and without the directory the file lies in, so `^products/(.*)$` in
  `/shop/.htaccess` is `^/shop/products/(.*)$` here. PrestaShop's own nginx file holds a rule of
  that kind (`rewrite ^images_ie/?...`), which can never match there. The check is asked of the
  compiled pattern, never of its first character: a pattern is refused only when no text that
  begins with `/` can match it. So `^[/]a$`, `^\x2Fa$`, `^(?:b)?/a$`, `^(?:a|/a)$`, `^.(.*)$` and
  `^.*$` load; `^a/(.*)$`, `^[a-z]+$` and `^$` do not.
  Nor does a pattern every match of which holds a control character (`^/a\nb$`; since
  0.1.0-alpha.160, `linre::Regex::takes_some`): a path holding one is answered 400 before routing
  (`normalize_target`), so no request could reach the rule.
- A `from` that starts with `^` under `"prefix"` or `"exact"` is refused with the line to add:
  `match = "regex"`.

### 5.3 `to`

A path of this site: it begins with `/`, may carry a query after `?`, and is written as a URL is
written (a space is `%20`, a byte beyond ASCII its escapes), like the redirect table's `to`.

- **Never another host, never a status.** A `to` with a scheme or a host is refused at load with
  the table to use: `[[site.redirect]]` to send the visitor elsewhere, a proxy location to fetch
  from elsewhere. A fragment is refused (nothing reads it inside the server). So a rewrite cannot
  become a redirect, by any spelling.
- **Read as written, then decoded.** At load the first `?` parts the path from the query, and
  the references are found, both in the text as written. Only then are the path's own pieces
  percent-decoded; the query's are kept as written. Nothing that was decoded, and nothing a group
  gives, is read again as syntax: `to = "/archive/%241/report-$1.pdf"` answers `/report/42` as
  `/archive/$1/report-42.pdf`. The path's checks run on its decoded form: a `.` or `..` segment
  spelled as escapes is refused as the plain one is, and so are `%2F`, `%5C` and the escape of a
  control character (a request that spells a separator as an escape is never rewritten, 6.3, and
  a rule does not write one).
- **Groups** (pattern rules): `$1` to `$9`; `${12}` for a higher number; `${name}` for a group
  written `(?<name>...)`. A group that took no part in the match gives nothing. A reference to a
  group the pattern does not have is refused at load; so is `\1`, with `$1` offered. **`$1`
  directly before a digit is refused**, with both spellings in the message (`${10}` for group
  10, `${1}0` for group 1 and a `0`): `$10` means the second to nginx and Apache, whose
  references end at `$9`, and the first to PCRE's own replacement. `$0` and `${0}` are refused:
  a pattern describes the whole path, so the whole match is the path, and a group says it. At
  most 32 references in one `to`, the number of groups a pattern may have (decision 11). The
  count is a bound on what is compiled; what a rule may write is bounded by the length check of
  6.3.
- **A dollar sign that is not a reference** is written `%24`, as any other byte is escaped in a
  `to`; a bare `$` followed by anything else is refused with that hint. No second escape syntax.
- **A prefix rule** joins the rest of the path to `to` with exactly one `/`, as a prefix redirect
  does (`from = "/old/"`, `to = "/"`: `/old/x` is answered as `/x`).
- **The query.** What `to` writes after `?` comes first. With `query = "keep"` the query so far
  follows it: the request's own, or what an earlier rule made of it (6.1). An `&` stands between
  the two only when both are non-empty. With `"drop"` the query so far is left out, and nothing
  later brings it back. `keep` joins two texts: it knows no parameters, so a name both hold is
  sent twice and which one counts is the application's own rule.
- **A `to` may not end in `?`**, with a query before it or not. It is nginx's way to drop the
  request's query (`/show?user=$1?`), and here it would load as a value that ends in a question
  mark. Refused with `query = "drop"` offered; a query that must end in that character writes
  `%3F`. A `?` anywhere else in a query is data.
- **`to = "unchanged"`** (decisions 10 and 14): the rule takes the path and leaves it, and its
  query, as they are; no other rule of that kind is asked (5.5). It is how a path is kept out of
  a later rule's reach, since a pattern cannot say "every first segment but `api`" (`linre` has
  no look-ahead):

  ```toml
  [[site.rewrite]]
  match = "regex"
  from  = '^/(?:api|assets)(?:/.*)?$'
  to    = "unchanged"

  [[site.rewrite]]
  match = "regex"
  from  = '^/(.*)$'
  to    = "/pages/$1"
  ```

  `to` stays required, so a rule whose `to` was forgotten is an error and never an exception.
  `query` and `remainder` beside it are refused: there is nothing for them to act on. The word
  cannot be a path, since a path begins with `/`; any other word is refused, `false` and `true`
  among them. It is a text and not `false` because the server had `hsts = false` once, with two
  readings ("agensio sends none" and "none on any answer"), and took it out (alpha.104): a
  reader could take `to = false` for a rule switched off, a refusal, or the end of all rules.
  `"unchanged"` says what becomes of the target, and one type serves the file, the control
  plane and the `ctl` flags. It is not `"keep"`, which `query` and `remainder` use for a part.

### 5.4 `when = "no_file"`

A rule that is asked where the location's own lookup for a file or a script comes to its
fallback or its not-found answer, before that fallback runs. It is asked at the exits the lookup
already has (section 2), and nowhere else:

| the location | a `no_file` rule is asked |
|---|---|
| files, with `try_files` | before the last step (the fallback path, or the status), once no step before it answered; at the end of a list that has no such step |
| files, without `try_files` | at its 404 |
| PHP, CGI | where the script, after the path info is split off, is not a file. The rule is given the whole path as routed |
| a proxied location, a `deny` location | never |

**Whatever brought the lookup there** (decision 13): nothing at the path, something that is no
regular file, a directory without an index where `"$uri/"` is listed, a file the server cannot
open. The lookup makes no difference between these today, and the rule never differs from the
fallback it stands before. So no reason is read and no filesystem call is added.

It is not asked where the location answers, or where a rule of the site refuses: a file that is
served, a directory's index, the redirect to the slash form, the 403 of a directory without an
index (a location without `try_files`), a path refused by name or ending. A 404 that is a rule's
answer is not an absence. A method the location does not serve (a form posted to a page's address
where no fallback is listed) asks the rules where nothing is at the path, and a file or a directory
there is `405`, as is a path no rule takes. Neither is an application's own: a front controller that sends a
not-found page has answered, and no rule is asked after it.

**Whether a directory counts is what the location's `try_files` says**, as it is for the front
controller. A location that lists `"$uri/"` answers a directory that has an index itself. A
location that lists `"$uri"` alone finds nothing at a directory, and the rule is asked there.

**It is the nearest thing to the other servers' file tests, and not the same in every corner:**

| at the path | Apache `!-f` with `!-d`, nginx `!-e` | here, `"$uri"` and `"$uri/"` listed | Apache `!-f` alone, lighttpd `-if-not-file` | here, `"$uri"` alone |
|---|---|---|---|---|
| nothing | the rule | the rule | the rule | the rule |
| a regular file | no | no | no | no |
| a directory with an index | no | no | the rule | the rule |
| a directory without an index | no: 403 | the rule, where the fallback goes today | the rule | the rule |
| a file the server cannot read | no: 403 | the rule, where the fallback goes today | no: 403 | the rule, where the fallback goes today |

The two rows that differ are the server's own answers of long standing, not this design's: a
directory without an index gets what a missing index gets (alpha.55), and a file that does not
open is a file not found. To skip the rule for a directory without an index would take one `stat`
more on those requests (the lookup does not know whether the directory is there), and the front
controller would run all the same, so the answer would still not be Apache's 403. Not taken
(decision 13).

So one value is enough. The published rule sets were read for a rewrite that must take an
address at which a directory answers. One rewrite with groups stands under `!-f` alone, Magento's
`/static/` rule, and no use of it was found that needs a directory to reach the script. The
other rules under `!-f` alone are front controllers (Symfony, Shopware, TYPO3's `^typo3/`), which
`try_files = ["$uri", "/index.php"]` is today. The rules under `!-f` with `!-d` are rewrites
(WordPress multisite, TYPO3's versioned file names, OpenCart's `_route_`, DokuWiki's `id=`).

It is needed, not a convenience: WordPress multisite's rule `^/[^/]+/(.*\.php)$` to `/$1` would
take `/wp-admin/index.php` itself to `/index.php` if it applied to files that exist.

A `no_file` rule can leave a path as well. Missing images then go to their own location's
fallback and not to the reader:

```toml
[[site.rewrite]]
match = "regex"
when  = "no_file"
from  = '^/images/.*$'
to    = "unchanged"

[[site.rewrite]]
match = "regex"
when  = "no_file"
from  = '^/(.*)$'
to    = "/reader.php?page=$1"
```

An exception does not promise a 404: if that location falls back to `/index.php`, the front
controller still runs.

### 5.5 Which rule decides

Among the rules of one `when`:

1. an exact rule for the path;
2. else the first pattern that matches, **in the order written**;
3. else the longest prefix.

Exact and prefix rules go by what they name, never by their place in the file, as in the redirect
table. Patterns cannot be ranked by what they name, so their order is the file's, as in every
server that has them. A pattern goes before a prefix because it describes the whole path and a
prefix only its beginning: beside `from = "/static"`, the rule `^/static/v\d+/(.*)$` is the more
specific one. It is close to nginx's order for locations (exact, patterns in order, longest
prefix), which administrators know; nginx's own modifiers (`^~`) have no counterpart here.

The two kinds never compete: a `no_file` rule is not asked beside an `always` rule. Which kind is
asked is decided by where the request is (6.1), and then the order above holds inside that kind.

A rule with `to = "unchanged"` is ranked as any other: an exception is an ordinary rule whose
result is the path it took, and has no rank of its own. So a prefix rule, `"unchanged"` or not,
does not hold against a pattern that takes the same path: patterns are asked first. An exception
that must hold against a pattern is an exact rule, or a pattern written before it. A prefix rule
is noted at load when a pattern of its kind takes its `from` or any path below it (decision 12;
section 7).

Two rules of one `match` with the same `from` and `when` are an error: the second could never be
asked.

## 6. What a request meets

### 6.1 The order

1. The site, `http` and `canonical`, `refuse`, `[[site.redirect]]`, `[[site.access]]`,
   `[[site.auth]]`: as today, all on **the path the client asked for**.
2. **The `always` rules**, asked once with that path. A rule that matches builds the new path and
   query (6.3). A rule with `to = "unchanged"` changes nothing, and step 3 has nothing new to
   judge.
3. On a rewritten path: `refuse`, the access rules and the password rules again, by the code a
   `try_files` fallback already runs (`serve_static`). Then the location, by the new path.
4. The location looks for its file or its script. Where it comes to its fallback (5.4), **the
   `no_file` rules** are asked once, with the path that was looked up (the client's, or the one
   step 2 built). A match goes through step 3 again and to the new path's location. This comes
   before the location's `try_files` fallback: the rule is the more specific answer, the front
   controller the general one. A path no rule takes, or one an `"unchanged"` rule takes, falls
   back as today.

**Each step works on the path and the query as they are at that step**: at first the normalised
path and the query as sent. A rule that matches replaces both. A `no_file` rule after an `always`
rule therefore sees what that rule built: `/en/chair?page=2`, taken by `^/en/(.*)$` to
`/catalog/$1?lang=en` and then, no file being there, by `^/catalog/(.*)$` to `/index.php?item=$1`,
is answered as `/index.php?item=chair&lang=en&page=2`. Had the first rule said `query = "drop"`,
`page=2` would be gone for good. The target as the client sent it is kept apart, for the log, for
`REQUEST_URI` and for the redirect of 6.5.

So a request is rewritten at most twice, once by each kind, and the two kinds do different jobs.
Nothing else meets the rules: not a rewritten path, not a `try_files` fallback's target, not a
directory's index. That one sentence replaces `last`, `break`, `[L]`, `[END]`, `-once` and
`-repeat`: a loop cannot be written, so there is no loop counter and no flag to stop one.

Only a request that names a path of the site meets the table (RFC 9112 3.2, section 4): not
`OPTIONS *`. Certificate validation paths (`/.well-known/acme-challenge/`,
`/.well-known/pki-validation/`) are never rewritten, as they are never redirected.

### 6.2 Protections hold on both paths

A rule gives a path a second address. It never opens anything:

- the address asked for passed `refuse`, the access rules and the password rules before any rule
  was looked at (step 1), so a protected address stays protected whatever a rule would do with it;
- the path it is answered by passes them again (step 3), and then meets its own location's rules:
  the endings a preset refuses, hidden files, `deny` locations, which scripts may run. A rule into
  `/vendor/tool.php` on a site that runs only `/index.php` is a 404, as the address itself is.

A rule's result is judged by those checks exactly as a request for that path is. It is not a new
request, though: the redirect table, and the kind of rule already asked, are not asked again. So
with `/a` to `/b` and `/b` to `/c`, `/a` is answered by the file `/b` and `/b` by the file `/c`;
with a redirect on `/b`, `/a` is still answered by the file while `/b` itself redirects. That is
what "no second pass" means, and every protection holds on each path either way.

### 6.3 How the result is built

**Where.** The target as the client sent it is the request's and never changes. The worker keeps
five strings, with their capacity: the path asked for (normalised), the effective path and a
spare, the effective query and a spare. A rule's result is written into the spares, which nothing
is reading, and takes the effective place by a swap once it is whole and has passed its checks.
At the first rewrite the normalised path moves to the place of the path asked for and stays
there, so a second rewrite reads the first one's path and query and cannot overwrite the address
the slash redirect of 6.5 is written from.

Everything that reads the result does so in the same turn of the worker's loop: the file lookup,
and the request line for a proxied application, which `ProxyHandler::start` writes at once into
a text the exchange owns. The one reader that comes later is a script's parameters, written
after the request's body has arrived, when the worker's strings belong to another request (the
lesson of alpha.151): the exchange already owns copies of its script and its path, and owns a
copy of the query the same way. So no buffer is kept per request, and nothing is lent.

Which kinds were asked, and the path asked for, belong to one routing of the request. A request
that is routed again from the top (after a password was verified off the worker) builds them
again from its target and comes to the same result.

**From four kinds of text**, each treated one way:

| piece | at load | in the result |
|---|---|---|
| the path of `to` | written percent-encoded; split from the query and from its references as written, then decoded once and held decoded (5.3) | its bytes |
| a group placed in the path | | its bytes as matched, which are decoded bytes of the request's path. A `?`, `#` or `%` in them is data of the path |
| the query of `to` | kept as written; refused if it holds what a query may not | as written |
| a group placed in the query | | percent-encoded but for the unreserved characters and `/` |
| the query so far (`query = "keep"`) | | as it is, after `&` when both are non-empty |

A group in the query can therefore never end a value, add a parameter or be decoded twice: `&`,
`=`, `+`, `#` and `%` from a path arrive as escapes (`/api/a&admin=1` gives `url=a%26admin%3D1`).
`/` stays as it is: a query may hold it (RFC 3986 3.4) and scripts that take a path there read it
raw. What the encoder adds holds only unreserved characters, `/` and whole escapes, and decoding
it once gives the group's bytes back.

**An empty query is no query**, as the redirect writer and a script's `QUERY_STRING` have it
already: a rewritten target carries `?` only before a query that is not empty, so `/article?`
rewritten is sent on without its `?`. A rule that leaves the path leaves the request as one no
rule took, a `?` at its end included.

**Checked again.** Repeated slashes at a join are merged (`^/old(.*)$` to `/new/$1` on `/old/x`
gives `/new/x`). A result that holds a `.` or `..` segment is answered 404 and is not resolved: no
rule means one, and two groups can join into one that neither held. On Windows the path rules
run again.

**A path that spelled a separator as an escape** (`%2F`, `%5C`) is never rewritten: a group would
carry a `/` the client did not write as one. It goes on as today (404 for files, the raw target to
a proxy).

**Length.** `max_header_size` bounds the two texts a rewrite writes. Nothing else is the
rewrite's to bound:

| text | bound |
|---|---|
| the effective path with its `?` and query, at each kind | `max_header_size`, else 414 |
| the target sent to a proxied application: its path escaped (which can triple a path of bytes beyond ASCII), the upstream's own path before it | `max_header_size`, else 414 |
| the slash redirect's `Location` (6.5) | none of the rewrite's: the writer every redirect uses, at most three times the target, as a prefix redirect that keeps its remainder is today; HTTP/2 sends a long one in continuation frames |
| the file's path | the kernel's: a path it refuses is not found |
| a script's parameters | FastCGI's own lengths, as today |

The writer checks before it adds each piece. Past the bound the answer is 414 and nothing of the
result is used.

**A path longer than the engine's one-pass bound** (decision 15). Which rule takes a path is
decided by the table at any length. A match's groups are found in one pass for a path of at most
16,384 bytes; beyond that the engine has slower matchers that nothing has measured. A path can be
that long only where an administrator raised `max_header_size` above its default of 16 KB. Such a
path, when the pattern rule that takes it places a group in its `to`, is answered 414. Nothing
else is touched: a rule that places no group, a rule that leaves the path, an exact or prefix
rule, and a path no pattern takes go on at any length, and the rule is never skipped silently.
The same holds for the path an `always` rule built. Step 1 measures the slower matchers at the
bound; they are let in then, with a figure, or the 414 stays. No key.

### 6.4 What each handler is told after a rewrite

| | value |
|---|---|
| static files | the file of the new path; the cache entry is the one a direct request for that path uses |
| PHP and CGI: `SCRIPT_FILENAME`, `SCRIPT_NAME`, `DOCUMENT_URI`, `PATH_INFO` | from the new path, by the split that exists (the script, then the path info) |
| `QUERY_STRING` | the new query |
| `REQUEST_URI` | **the target as the client sent it**, unchanged |
| a proxied application | the new path, escaped as a `Location`'s path is (`redirect::append_path`: what a path may hold as it is, anything else as an escape), then the new query; an `upstream` with a path replaces its location's prefix on that |
| the access log, `access_log_exclude_paths`, the fail2ban jails | the request line as sent |
| `[[site.response_headers]]` | the node of the path asked for; endings by the file served |
| `response_compression.exclude_paths` (0.1.0-alpha.170) | the path asked for and the new path: one of the two is enough, for either names the page |

**`REQUEST_URI` as sent beside the new `QUERY_STRING`** is what nginx's `fastcgi_params` and
Apache give, and what the applications of section 1 are written for: WordPress finds the sub-site
in `REQUEST_URI`, PrestaShop's dispatcher reads `$_GET['url']`. An application that builds an
address from both sees a mix, here as under those servers: after `/chair?page=2` is answered as
`/index.php?item=chair`, Symfony's `getUri()` gives `/chair?item=chair&page=2`. The documentation
shows both views. No key chooses between them until an application needs one.

**What a proxied application is sent is a new spelling.** A rewritten target is written from the
effective path's decoded bytes; it does not keep the client's spelling of the path. A reserved
character the client sent as an escape (`%3B`, `%40`, `%2C`) therefore arrives unescaped wherever
a path may hold it, and RFC 3986 2.2 says the two spellings are not equivalent. An application
whose routing depends on that spelling must know it. nginx does the same after a rewrite: it
writes its internal path through an escaper that leaves `; @ , : $ & = + ! * ' ( )` as they are
(read in its source, section 16). No rule is stepped around by it: the rules judge the decoded
path whichever spelling came. Never unescaped: a `?`, a `#`, a `%`, a space, a control character,
a byte beyond ASCII. A rule that leaves the path leaves the request as one no rule took: the
application is sent the target as the client sent it.

### 6.5 What agensio itself never shows

- **The redirect to the slash form.** A directory reached without its slash is redirected only
  when the address asked for has no final slash: to that address with one `/` added and the query
  as sent, never to the inner path, which would send the visitor to an address the site never
  published. `/shop2/wp-admin` answered by the directory `/wp-admin` goes to `/shop2/wp-admin/`.
  It is written as a directory asked for directly is redirected today: from the normalised path
  asked for (6.3), escaped again by the writer every redirect uses, and from the query of the
  target as sent. When the address asked for already ends in `/` (a rule from `/docs/` to the
  directory `/manual`), nothing is redirected: the directory is answered as if the inner path
  had its slash (its index, or what a directory without one gets).
- **The redirected request is a new request**, and the rule must take it. A prefix rule does
  (`/guide` and `/guide/`), and so does a pattern that covers the slash form. An exact rule does
  not, and is not widened silently: a directory is mapped with a prefix rule, or with a rule that
  names the index. `path_check` follows that redirect one step and says what answers it (section
  8).
- **Error pages name no path.** The error log names both.
- **An application answers for its own addresses.** It is told the inner path (6.4), and what it
  writes into a `Location`, a link, a form or a cookie's path is passed on as it is. Nothing maps
  those back: many addresses can share one inner path.

## 7. What is checked at load

**Refused**, each with the reason and what to write instead:

- a pattern `linre` does not take (back-references, look-around: the byte offset and its
  sentence), or one over a limit (section 9);
- a pattern that can match in the middle of a path, and one that no text beginning with `/` can
  match (5.2);
- a pattern `linre` could match only without its table (decision 11), and a pattern rule that
  places a group in its `to` when the engine cannot find that pattern's groups in one pass
  (decision 15);
- `to`: not starting with `/` and not `"unchanged"` (`false` and `true` among the refused), a
  scheme or host, `//` at the start, a fragment, a byte a URL cannot carry as it is, a bare `$`,
  `\1`, `$0`, `$1` directly before a digit, a group the pattern lacks, more than 32 references,
  a `?` at its end; in its path, judged decoded: a `.` or `..` segment, `%2F`, `%5C`, the escape
  of a control character; no `to` at all;
- a group reference in a rule that has no pattern; `remainder` on a rule that is not a prefix
  rule; `query` or `remainder` beside `to = "unchanged"`; query parameters in `from`;
- `status`, `cache` or a flag word as a key: named, with `[[site.redirect]]` for the first two;
- two rules of one `match` with the same `from` and `when`;
- an exact or prefix rule no request can reach: `refuse` covers its whole `from` (either kind: a
  refused path is refused where it is asked for and where a rule leads to it); or, for an `always`
  rule, a redirect rule takes every path it names (the redirect answers first). The last for a
  pattern too since 0.1.0-alpha.160 (the test VPS's F4 on alpha.159): asked of the compiled
  pattern, `linre::Regex::lead`, the bytes every path it takes begins with, whether one is those
  bytes alone and the bytes the others go on with; a prefix redirect from `/old` takes them all
  when they begin `/old/`, or are `/old` and go on only with `/`; an exact one when the pattern
  takes that one path alone. Exact, so a pattern that also takes `/oldies` or `/OLD/x` loads.

**Noted** (`-t`, the error log, health, and the answer of the `site_update` that made it, as
`redirect_notes` are):

- a `no_file` rule whose `from` a redirect rule covers, or every path of whose pattern one does
  (as above): it is reached only through an `always` rule's result, which the redirect table is
  not asked about;
- a rule whose whole result is fixed (no group, and no remainder kept) and which the site's own
  rules answer 404 (a refused path, a `deny` location): the same walk `path_check` does. It
  judges the rules, never what is on the disk;
- a prefix rule when a pattern of its kind takes its `from` or any path below it: "pattern
  `^/api/(.*)$` takes paths below `/api`; where it does, it answers before this rule" (5.5).
  Asked of the compiled pattern, as the leading-slash check is: whether some text that begins
  with the prefix can match. Whether the pattern takes all of them is not asked, and it is
  never a refusal;
- a pattern that takes every path, in the words that fit its result:

  | the rule | the note |
  |---|---|
  | `always`, a fixed result | every path of the site is answered by that one path |
  | `always`, a result with groups | this rule takes every path of the site: no pattern after it and no prefix rule of its kind is asked |
  | `always`, `"unchanged"` | this rule leaves every path as it is: no pattern after it and no prefix rule of its kind is asked |
  | `no_file` | nothing for the rule itself (it is the usual form); a rule of its kind that can no longer be asked is named |

- a `no_file` rule on a site where no location looks for files (`app = "proxy"`): never asked;
- a pattern rule that places a group, on a server whose `max_header_size` is above 16 KB: a path
  longer than 16,384 bytes that the rule takes is answered 414 (6.3);
- a rule whose `from` covers a certificate validation path (skipped there, 6.1);
- a pattern of the kind `Regex::repeats_empty()` reports (`(a*)*`): it matches as written, but
  which turn a group records differs between engines.

A reload that brings a rule that does not load sets that site's file aside, as for any other key
(site isolation, `docs/configuration.md` 12c).

## 8. The agent's side

- **`path_check`** names each rule that took the path as it names a redirect rule today, by its
  `from`, with its kind, its `match` and where it is from (the site's file, `preset:NAME`), and
  gives the path and query after it, in the worker's order:
  `/2-home_default/shirt.jpg: no refuse pattern matches; rewrite rule from
  "^/((\d)(?:-[\w-]*)?)/.+\.(jpe?g|png|webp|avif)$" (always, regex, preset:prestashop) →
  /img/p/2/2-home_default.jpg; /img/p/2/2-home_default.jpg: location /img/ ...; file served`.
  No number that an index or a sort could change: the number in a load error is the rule's place
  in its own source, as written. It tells three outcomes apart: no rule, a rule that left the
  path (`"unchanged"`), a rule that changed it. For a `no_file` rule it says which lookup came to
  its fallback. It shows the query the handler is given. Where the answer is the redirect to the
  slash form, it follows that one step: "301 to `/guide/`; no rewrite rule takes `/guide/`: 404".
  It takes proposed `rewrites` as a preview, as it takes `redirects`, and names them the same
  way. This is the answer to "which rule took the request?".
- **Managed sites**: the field `rewrites` on `site_update` and `site_create` (a list of objects
  with the keys of 5.1, every value a text, judged by the loader's own parse and checks on a copy
  of the site, rendered as `[[site.rewrite]]` tables), shown by `site_show`. `agensio ctl
  site-update NAME --rewrite "FROM TO"`, `--rewrite-exact`, `--rewrite-regex` (an exception is
  `--rewrite-regex 'PATTERN unchanged'`), `--rewrites-file F` (a JSON list, for `when` and the
  other keys), `--no-rewrites`; with `path-check` the same flags are a preview.
- **Approval.** A change to a site's rewrite rules waits for a person's code (decision 5): it
  changes which file or script answers an address, as a changed front controller or entry point
  does, and unlike a redirect the visitor sees no sign of it.
- **The MCP texts** say, in `site_update`'s description (the instructions are at their length
  limit): a rewrite when the visitor must keep the address, a redirect when they must learn the new
  one; a pattern describes the whole path, from its first `/` (a rule from `.htaccess` gets its
  directory and the slash put back); the first matching pattern decides; the result is not
  matched again, so rules copied from nginx or `.htaccess` that rely on a second pass are written
  as one rule each; a rule under `if (!-e)`, or under `RewriteCond ... !-f` with `!-d`, is
  `when = "no_file"`, the nearest thing and not the same for a directory without an index or a
  file the server cannot read; a front controller under `!-f` alone is `try_files`, not a
  rewrite; an Apache rule whose target holds a query and has no `QSA`, and an nginx replacement
  that ends in `?`, is `query = "drop"`; a rule that only stops others (`- [L]`) is
  `to = "unchanged"`; `$10` is written `${10}` or `${1}0`; check with `path_check` before and
  after.
- **Presets** carry rewrite rules as rows of ordinary rules: `agensio -t --explain` prints them as
  `[[site.rewrite]]` tables, and a site's own rules stand beside them under the order of 5.5, its
  patterns before the preset's; a site's rule with a preset rule's `match`, `from` and `when`
  takes its place. No preset rule exists that the configuration cannot write.
- Every key is a row of the reference table, `docs/keys.md` is regenerated, `docs/configuration.md`
  gets its section, and the cookbook the recipes of section 10.

## 9. What it costs

Measured twice (one core of a Ryzen 9 9900X, the server's hardened build). First on the prototype
(`bench/results/regex-20261213.md`), whose rule list is not the recipe of section 10: it is eleven
shop rules in the older form (eight image rules, two category rules and the webservice rule, each
for `.jpg` alone), and what it timed is the engine's match alone. Then at step 1
(`bench/results/rewrite-20261217.md`): the ten rules of section 10 through `rewrite::apply`, the
function a request calls, with the result written. Neither had the rules in the server: a share
of a request in the table below is arithmetic against a plain 1 KB request (2.0 us). Step 2 put
them on the request path and measured them there: "Step 2, as measured", below the table.

| | the prototype | step 1, the rules of section 10 |
|---|---|---|
| a site without rewrite rules | one test of an empty set (2.0 ns measured for the same test in `redirect::match`) | 1.5 ns, the test the caller makes |
| a path no pattern takes | 3.6 ns as one `linre::Set`: 0.2 % of that request | 8.0 to 9.3 ns where the first bytes decide (the set's 2.8 to 4.4 and the call around it): 0.4 to 0.5 %. 27.7 to 45.1 ns for a path that differs from a rule's only at its ending: 1.4 to 2.3 % |
| a path one takes, with its groups | 50 to 112 ns: 2.5 to 5.6 %, on the requests that are rewritten | an image, 96.9 to 201.0 ns: the set's 76.9 to 137.1 and 20 to 64 for writing four to twenty pieces; 4.8 to 10 %. The webservice, 31.8 to 69.8 ns |
| an exact or a prefix rule | | 13 to 16 ns a hit. A path no prefix rule can take: 3.6 ns |
| a `no_file` rule | nothing for a path that is answered: a site with `no_file` rules alone runs no matcher on a file that is found. Asked at exits the lookup reaches already (5.4), so no filesystem call is added. A script is stat-ed on every request today | step 3's |
| building the result | no allocation for a file or a proxied application once the worker's strings have grown. A rewritten request to a script copies its query into the exchange, a string made per request: it allocates when the query is longer than a string's own space, as the copies of the script and the path do today | `rewrite::apply` allocates nothing once the two strings it writes have grown: counted |
| compiling a rule at load | 5 to 25 us a typical pattern; 76 us to join the eleven | 0.59 ms for the ten, checked and joined (8,616 allocations); 17 us Magento's two, 38 us DokuWiki's six |
| memory | 1.1 to 3.1 KB a typical pattern; the eleven hold 23.5 KB and their joint table 3.2 KB | the ten hold 49.0 KB by the engine's count (the figure the 256 KB bound is held to) and 56.8 KB of the allocator's with the rules themselves; a worker's scratch for them is 88 KB |

Step 1's patterns are larger than the prototype's (four endings a rule, an optional suffix), which
is why they compile slower, hold twice the memory and match in 77 to 137 ns where the prototype's
took 50 to 112.

A site's `always` patterns are one set and its `no_file` patterns another; exact rules are found
by hash and prefix rules behind a first-byte test, as redirects are (and with the redirect
table's cost where many prefix rules share a first byte: each is tried, longest first, 1.4 ns a
rule, so 0.65 to 0.71 us with five hundred of them; measured for redirects on 2026-12-13, seen
again here, and an index by segment would serve both tables: not built). Each worker has one
`linre::Scratch`, sized on the worker's own loop when it takes a new generation (`Set::prepare`),
after which a match allocates nothing, and the five strings of 6.3. Compiled rules never change
after load. A site holds them through one shared pointer, not by value as it holds its redirect
rules: the configuration is held twice today (the boot copy and the generation), and by step 1's
figure 2,000 sites of section 10's ten rules hold 114 MB through the pointer, where by value they
would hold 227. Since step 2 the pointer is also what lets sites that write the same rules hold
one set, and a reload keep a set that did not change ("Reloads", below).

**Time is linear in the path**, and what is measured is this: about a nanosecond a byte for each
pass through a table; a set that does not fit one table is cut into parts and is a pass a part; a
match with groups reads the path once more. A path is at most `max_header_size` long. Only what
is matched through its tables is let in (decisions 11 and 15): `linre` can match a pattern whose
table does not fit, and find groups past its one-pass bound, with slower matchers, linear as
well. So the server refuses such a pattern at load, and answers 414 where a path past the bound
would need them (6.3). Step 1 measured those matchers on the first image rule, beside the one the
server uses (the table and one more pass for the groups: 81 ns for a path of 47 bytes, 23.6 us for
16,383). The backtracker takes two to three and a half times that (168 to 278 ns; 3.0 us for
1,024 bytes) and applies only while the path times the pattern fits its bounded memory: at 4,096
bytes it does not. The simulation applies at every length and takes eleven to twelve times that:
930 ns for 47 bytes, 281 us for 16,384, 552 us for 32,768, about 17 ns a byte. Past the bound the simulation is the only
matcher there is, so letting it in would give a path of 32 KB under a group rule half a
millisecond of a worker. Step 1's recommendation is that both stay out: the refusal at load and
the 414 are what the code does, and the figure is here for the owner to decide otherwise.

**Limits, per site** (decisions 6, 11 and 15): 1,000 exact and prefix rules as for redirects; 64
patterns; 256 KB of compiled patterns, counted as what they hold (the owner, 2026-12-17: a pattern
that comes to hold less is not charged its old figure), refused past it with the figure reached; 32
references in one `to`; `linre`'s default limits for one pattern (1,024 bytes, 32 groups, nesting
32, repeats to 1,000), fixed and not keys; 16,384 bytes for a path whose rule places a group. Which
of the two bounds on patterns a site meets first depends on their size (step 1): 256 KB holds forty
patterns of the PrestaShop list's kind, four such lists (212 KB), and sixty-four small ones
(`^/section-7/(.*)$`) hold 88 KB. The refusal for the second says the figure reached, and names
the rule that passes it where one rule does (where the joint tables do, it says so).

**Reloads.** As first built at step 2, a reload compiled every site's patterns again, as it parses
every site's file again, and the figures said what this section had held back for them
(`bench/results/rewrite-reload-20261217-045420.md`, 2,000 sites, two workers): 1.84 to 1.87 s
from the signal to the new generation where the same sites without rules take 0.50 to 0.53, a
request on the first worker waiting as long (a reload is prepared there), 170 MB resident at the
start and 324 to 436 at a reload's peak where the sites without rules hold 49 and 70. So both of
the two things named here are built (`Config::rewrite_sets`): a list of rules is compiled once
for all the sites that write it the same (the key is the rules as written, every field of every
rule), which 2,000 shops of one application are, and a reload takes the running configuration's
sets with it and compiles only a list it does not hold, then drops the sets no site uses any
more. A set never changes once built and every worker matches with a scratch of its own, so
sharing one needs nothing else. Measured again (`rewrite-reload-20261217-060720.md`):

| 2,000 sites | SIGHUP to the new generation | the longest wait of a request | resident: before / peak / after | start to the first answer |
|---|---|---|---|---|
| no rules | 0.46 to 0.52 s | 458 to 521 ms | 49 to 56 / 69 to 70 / 49 to 56 MB | 0.11 s |
| the ten patterns, the same in every site | 0.56 to 0.57 s | 553 to 572 ms | 57 to 68 / 99 to 100 / 68 MB | 0.17 s |
| the ten patterns, every site's list its own | 0.56 to 0.63 s | 561 to 629 ms | 178 to 202 / 220 to 222 / 191 to 202 MB | 1.51 s |
| before, every list compiled at every reload | 1.84 to 1.87 s | 1,840 to 1,886 ms | 170 to 294 / 324 to 436 / 294 to 418 MB | 1.46 s |

No request failed in any of them. What is left is the reload itself: half a second for 2,000
sites whatever they hold, during which the first worker's connections wait, because a reload is
prepared on that worker's loop. That is not the rules' and is not changed here. A reload that
brings 2,000 new lists compiles them all, as the start does (1.5 s); the common reload, one
site's file changed, compiles one. With every site's list its own, the longest wait on a quiet
server was 3 ms where it is 0.1 to 0.2 without (seen in both runs, cause not looked for; the
idle `malloc_trim` over a heap of 180 MB is the likely one).

**Patterns shared between lists** (2026-12-17, the memory review's A, `rewrite-share-20261217.md`).
Sites whose lists differ, a list a rule apart from another's, still write most of the same
patterns, and each list compiled each of them again. A load now holds the compiled patterns by
their text (`Config::path_patterns`, `rewrite::Patterns`): a pattern several lists write is
compiled once and every list holds that one, while each list's joint table stays its own. The
index is filled from the running configuration's lists when a load begins, so a list a reload
changes keeps the patterns it still writes, and is emptied when the load ends: nothing but the
lists keeps a compiled pattern. Every pattern is compiled with linre's default options, so its
text is the whole key, and the checks of a rule (5.2) are asked of a pattern found there as of one
compiled. A site is charged for all its patterns hold, shared or not, so whether a list loads never
depends on another. With 2,000 sites whose last rule names a path of their own: the start 1.58 to
0.60 s, resident after it 157 to 91 MB and at a reload's peak 200 to 135 MB; a site of 1,000 such
58.0 to 24.7 KB. A reload of the same configuration took as long as before, 0.55 to 0.6 s: it
compiled nothing before either.

**Step 2, as measured** (2026-12-17, one worker, the hardened release build, base the commit
before the rules; an editor's indexer held one of the machine's 24 threads throughout):

| | figure | file |
|---|---|---|
| a site without rules, the cached 1 KB page | 4,577 user instructions a request before, 4,572 after; the A/B's static, access and password rows 0.97 to 1.03 | `rewrite-instructions-20261217-055620.md`, `ab-20261217-054002.md` |
| the ten patterns, a cached file none takes | +317 instructions and +100 cycles a request (about 18 ns: 4 % of the server's own cycles, 0.7 % of the request with the kernel's); the A/B row 1.020; beside the same site without rules +0.04 us, 1.4 % | the same two; `rewrite-servers-20261217-060340.md` |
| the ten patterns, an image the first rewrites | +2,402 instructions and +842 cycles (about 150 ns); the A/B row 1.064; +0.16 us, 5.7 % | the same |
| a proxied request, no rules | 17,879 instructions before and after, the kernel's the same. The A/B's five proxy rows read 1.011 to 1.043, which is those rows' swing and not work | `rewrite-instructions-20261217-055620.md` |
| system calls and allocations | the same calls with rules and without, on a cached file, a missing file and a script, and as the commit before; no allocation for a file, rewritten or not; a script 12 allocations before and after, and one more when a rule built a query longer than a string's own 15 bytes (the exchange's copy, 6.3) | `rewrite-calls-20261217-060815.md` |
| memory, 1,000 sites of the ten patterns | 8.6 KB a site where the sites write the same rules, 69 KB where every site's list is its own | `rewrite-servers-20261217-060340.md` |

The miss costs twice step 1's figure for `rewrite::apply` alone (8 to 9 ns): the rest is the
dispatcher's step around it and tables that are not in the nearest cache between two requests,
as they were in the loop that measured the function. Profiled on that row, nothing else stands
there: no allocation, no copy.

**Beside other servers** (decision 16; `rewrite-servers-20261217-060340.md`, 191 s, each server's
own form of the same rules, CPU a request and what the rules add to that server's own row):

| server | no rules, us | a path no rule takes | an image a rule rewrites | the rules, KB a site of 1,000 |
|---|---|---|---|---|
| agensio | 2.73 | 2.77 (+0.04) | 2.89 (+0.16) | 8.6 shared, 69 each its own |
| nginx 1.26 | 4.07 | 4.46 (+0.38) | 4.33 (+0.26) | 19 |
| nginx, `pcre_jit on` | 4.04 | 4.33 (+0.29) | 4.18 (+0.14) | |
| Apache httpd 2.4 | 55.6 | 59.0 (+3.4) | 65.3 (+9.7) | 21 |
| lighttpd 1.4 | 2.73 | 3.09 (+0.36) | 2.92 (+0.19) | 38 |
| Caddy 2.11 | 29.4 | 32.7 (+3.3) | 36.3 (+6.9) | 166 |

What it says: the others try their rules one after another, so a path none takes is their
dearest request (every rule tried) and costs them seven to nine times what it costs agensio,
which asks all ten as one table; an image the first rule takes is level with nginx and lighttpd
within such rows' noise (about 0.1 us), since their first rule ends the search. In memory agensio
is the dearest of the four servers written in C once sites stop writing the same rules: 69 KB a
site against 19 to 38, the price of tables that make the match linear, bounded by 256 KB a site.

**What a pattern holds, reviewed** (2026-12-17, `linre-memory-bc-20261217.md`,
`linre-back-width-20261217.md`): of the ten patterns' bytes, three parts held what nothing used, and
all three were taken out. A pattern kept an empty name for each group without one (55, 1,760 bytes a
list); a match table, grown a row at a time, kept room for up to twice its rows (2,640 bytes); and the
walk's second table held each row as wide as the next power of two of the pattern's byte classes
(6,626 bytes), where a row is now its classes wide and the row an offset names is found by one
multiply where the walk reads `live`. The ten hold 40.1 KB by the engine's count (49.0 before) and
45.9 KB allocated (56.8); a site whose list is its own 58.3 KB (69.1); a request the same
instructions. Which patterns have a walk did not change: the bound still counts a back row at the
power-of-two width, so no rule loads or is refused that did not before. The review's other proposal,
one compiled pattern for the lists that write its text, is under "Reloads" above.

**Step 3, as measured** (2026-12-18, one worker, the hardened release build, base f2e7b3ab, which has
step 2's rules; `rewrite-instructions-20261218-004508.md`, `rewrite-calls-20261218-004932.md` and the
A/B in the last row):

| | figure |
|---|---|
| a site without rules, the cached 1 KB page | 4,572 user instructions a request before, 4,564 after |
| a site with `no_file` rules alone (WordPress multisite's), a cached file | +12 instructions beside the same file on a site without rules: the flag the route sets and the test of it. The same system calls, no allocation |
| Magento's two rules, the file the `always` rule leads to is there | 6,939 instructions with the `always` rule alone, 6,898 with both: a `no_file` rule that is not asked costs nothing. The same calls, no allocation |
| a file that is not there, no rules | +19 instructions (5,813 to 5,832); the ten patterns, `always` rules only, +48 (6,005 to 6,053): the 404 now passes `not_found`. The same calls, one `openat` |
| Magento's file made by its script | the static lookup's `openat`, which finds nothing, beside the same script asked directly; 11 allocations both |
| a WordPress sub-site's address of a script that is there | one `newfstatat` more (the script checked at the address asked for, then at the result) and one allocation more: the HTTP/1 connection's continuation (`done`, a `std::function` holding the connection), made again for the second call of the script handler |
| a proxied request, no rules | 17,662 to 17,703 instructions, user cycles 8,373 to 8,304 |
| the A/B, `bench/ab.sh f2e7b3ab -A -P -2 -r 3` (`ab-20261218-005617.md`) | `nf-alone` 1.000, `nf-found` 0.984, `nf-none` 1.011, `rw-404` 1.027; `nf-made` 1.084 (beside the script asked directly: the lookup that found nothing, about 1 us); the rows of a site without rules 0.97 to 1.033, the h2 rows 0.995 to 1.023, but for the proxy rows (1.014 to 1.066) and the PHP rows (`nf-wp` 1.044 beside `nf-none-php` 1.040, a site without rules on both sides): other programs used the machine during the new side's third round, and the counts above are what changed |
| the HTTP/3 A/B, `bench/ab.sh f2e7b3ab -3 -r 3` (`ab-20261218-011414.md`) | the h3 rows 0.988 to 1.011; its static rows 0.962 to 1.046 both ways, the same busy machine |

The first build of this step put the code `route` ends with into a function of its own,
`Dispatcher::enter`, called by `route` and by the rule's hop. Its A/B (`ab-20261217-233852.md`) read
the HTTP/2 rows at 1.10 to 1.14. Counted, the cached page over HTTP/1 took 15 instructions more and
76 to 88 instruction-cache misses (`rewrite-instructions-20261217-235636.md`), and the one-stream h2c
row 13 instructions more and 7 % more user cycles (`perf stat` of the server under h2load; that run's
files were replaced by the final one's): the call had moved the hot code. `enter` is now inlined
into `route` and into `rule_hop` (`[[gnu::always_inline]]`), and the branches that test `rule_hop`
are `[[unlikely]]`: 10 to 13 instructions fewer than the base on the HTTP/2 rows, user cycles level,
over plain and TLS (`rewrite-h2-instructions-20261218-002524.md`; `ab-20261218-000522.md` is the step
between, inlined and without the hints, its TLS rows still 1.04).


**Gate.**

- Step 1, in `build/agensio_bench_regex` (`--rewrite` for these tables alone; measured,
  `bench/results/rewrite-20261217.md`): a miss decided at the first byte; a miss decided late
  (a long prefix shared with a rule); a hit with groups and the writer; the largest set the
  limits allow; the matchers that need no table. And the one-pass bound, with the same patterns
  on paths of 16,383, 16,384, 16,385 and 32,768 bytes, each apart: no match, a match whose `to`
  places no group, a match with its groups, the writer, memory.
- Step 2, `bench/ab.sh <base> -A`: the rows of today, which must stay flat (a site without rules
  pays the empty test); a site with the ten patterns asked for a path none takes; the same
  asked for an image one takes.
- Step 3, the same gate: Magento's file that exists (one rule, a file found); Magento's file made
  by its script (both kinds); an existing WordPress script on a multisite.
- Step 2, beside other servers (decision 16), `bench/rewrite/run.sh`: the pattern rules of
  section 10's PrestaShop site in agensio, in nginx as it runs by default and with `pcre_jit on`,
  in Apache httpd, lighttpd and Caddy, one worker each. Three requests a server: the same site
  without the rules (the server's own baseline, so that a row says what the rules add), a path no
  rule takes, and an image a rule rewrites to a file. The CPU a request costs the server, and the
  memory each holds with a thousand sites of those rules, read once after its start. **The whole
  run lasts at most five minutes** (the owner's bound): 5 s a row, two rounds alternated, which is
  180 s of load, and the script prints its time. A row added later takes its seconds from the
  others. What the engines alone cost is `bench/results/regex-servers-20261217.md`; a difference
  below the noise of such rows (about 3 %) is reported as that, not as a figure.
- At steps 2 and 3, a kind that is absent must cost nothing, each row its own:

  | the site | the request |
  |---|---|
  | no rewrite rules | a cached file; a missing file; a PHP script |
  | `no_file` rules alone | a cached file |
  | `always` rules alone | a missing file |
  | both kinds | a cached file |

- Each with the CPU a request costs on one worker, and, by `strace -c` and the allocation
  counters of `bench/laravel-compiled/profile.sh`, the filesystem calls and allocations a request.

## 10. The applications of section 1, as rules

Written from each application's published file, read 2026-12-16 and 2026-12-17: PrestaShop 9's
nginx page and the `.htaccess` its `Tools::generateHtaccess` writes (the develop branch), Magento
2.4.8's `nginx.conf.sample`, the multisite `.htaccess` of WordPress's administration handbook and
the generator behind it (`wp-admin/includes/network.php`, trunk), DokuWiki's `.htaccess.dist` and
`index.php` (master). None was a recipe until a test with the real application, at a named
release, held it (the way `tests/kanboard-install.sh` holds Kanboard's rules); step 5 wrote those
tests and the recipes (`docs/examples/php.md`), and what they changed is below each application.

**PrestaShop.** Its nginx file has one image rule for each count of digits, one to eight (the
`.htaccess` it writes: one to seven). The group around the whole stem is the `.htaccess` form; the
nginx file names each digit twice, which is 18 references for eight digits where this form needs
ten.

```toml
[[site.rewrite]]
match = "regex"
from  = '^/((\d)(?:-[\w-]*)?)/.+\.(jpe?g|png|webp|avif)$'
to    = "/img/p/$2/$1.$3"

[[site.rewrite]]
match = "regex"
from  = '^/((\d)(\d)(?:-[\w-]*)?)/.+\.(jpe?g|png|webp|avif)$'
to    = "/img/p/$2/$3/$1.$4"

# ... one rule a digit more, to the eighth:
[[site.rewrite]]
match = "regex"
from  = '^/((\d)(\d)(\d)(\d)(\d)(\d)(\d)(\d)(?:-[\w-]*)?)/.+\.(jpe?g|png|webp|avif)$'
to    = "/img/p/$2/$3/$4/$5/$6/$7/$8/$9/$1.${10}"

[[site.rewrite]]                 # category images (the nginx file's rule)
match = "regex"
from  = '^/c/([\w.-]+)/.+\.(jpe?g|png|webp|avif)$'
to    = "/img/c/$1.$2"

[[site.rewrite]]                 # the webservice (the .htaccess form, which carries QSA)
match = "regex"
from  = '^/api(?:/(.*))?$'
to    = "/webservice/dispatcher.php?url=$1"
```

The nginx file's own webservice rule is `^/api/?(.*)$`, which also takes `/apiculture`; the
`.htaccess` form ends the segment.

Found by the test (`tests/prestashop-install.sh`, PrestaShop 9.2.2 with its demo shop, 19 rows): two
rules more, `no_file` prefix rules for the front controllers, `/` to `/index.php` and the renamed
administration's folder to its own `index.php`, both with `remainder = "drop"`. The `php` preset has
no fallback, and a managed site's `rules.front_controller` must be one of `rules.entry_points`, a list
PrestaShop's modules and administration would make long; the two rules run no script the site would
not. The installer renames the administration's folder and removes `install/` itself, so the rule
names the folder after the install. The release is an archive holding the shop's archive and an
unpacker, `index.php`, which the test runs over HTTP as a browser does (a POST a batch of 500
files).

**Magento** (the version segment is in no file's name; a file not generated yet is made by a
script):

```toml
[[site.rewrite]]
match = "regex"
from  = '^/static/version\d*/(.*)$'
to    = "/static/$1"

[[site.rewrite]]
match = "regex"
when  = "no_file"
from  = '^/static/(.*)$'
to    = "/static.php?resource=$1"
```

`/static/version1702/a.css` is taken by the first rule; if `/static/a.css` is not there, the
second is asked with that path. Magento's nginx file needs `last`, a nested location and an `if`
three times for the same. Its test is `!-f`, so there every directory below `/static/` goes to
the script; here one without an index does as well (5.4) and one with an index answers itself.
No such address is a stylesheet either way. These two rules are the rewriting of that file, not
the whole of it (its cache fields are `[[site.response_headers]]`).

Found by the test (`tests/magento-install.sh`, Magento 2.4.9 in developer mode, 17 rows): a third
rule, the file's `/media/` location with `get.php` as its fallback, written as a `no_file` prefix rule
(`from = "/media/"`, `to = "/get.php"`, `remainder = "drop"`); `get.php` reads the address from
`REQUEST_URI`. The seven scripts the file runs are the managed site's `rules.entry_points`, with
`index.php` the front controller.

**WordPress multisite**: a network in subdirectories, made with WordPress 3.5 or later, installed
at the site's root. Its `.htaccess` says: "if a file or a directory is there, stop; else drop the
first segment before `wp-content`, `wp-admin`, `wp-includes` and before any `.php`".

```toml
[[site.rewrite]]
match = "regex"
when  = "no_file"
from  = '^/[_0-9a-zA-Z-]+/(wp-(?:content|admin|includes).*)$'
to    = "/$1"

[[site.rewrite]]
match = "regex"
when  = "no_file"
from  = '^/[_0-9a-zA-Z-]+/(.*\.php)$'
to    = "/$1"
```

Everything else falls back to `/index.php` through the preset's `try_files`, and WordPress reads
the sub-site from `REQUEST_URI`. It is a translation for that case, not WordPress's file line for
line:

| | WordPress's file | these rules |
|---|---|---|
| the first segment | optional | required: without it the rule would map a path to itself |
| a directory that exists | stops the rules | one with an index answers itself; one without goes to the rules, as to the fallback today (5.4) |
| `/shop2/wp-admin` without its slash | a redirect rule of its own, before the file test | the server's own redirect (6.5), to `/shop2/wp-admin/` |
| `/index.php` | a rule that stops | a script that is there is never asked a `no_file` rule |
| where the network is installed | `RewriteBase`, computed | the site's root; a network below `/network/` gets that prefix in each `from` and each `to` |
| the rules again on a result | yes, and the file test stops them | no second pass |

Each sub-site's login address (`/shop2/wp-login.php`) is what the access log shows, so
`login_paths` names them for the login jail. A network in subdomains needs none of these rules.
A network made before WordPress 3.5 has one rule more, with no file test and no `QSA` in its
file, so the request's own query is dropped as Apache drops it:

```toml
[[site.rewrite]]
match = "regex"
from  = '^/(?:[_0-9a-zA-Z-]+/)?files/(.+)$'
to    = "/wp-includes/ms-files.php?file=$1"
query = "drop"
```

The live test (`tests/wordpress-multisite.sh`, WordPress 7.2 and WP-CLI 3.0.1, 27 rows) asks:
`/wp-admin` and `/wp-admin/`; `/shop2/wp-admin` and `/shop2/wp-admin/` (the redirect keeps the
sub-site); `/shop2/wp-admin/post.php`; `/shop2/wp-login.php` and a login posted to it; an asset below
`/shop2/wp-content/` and one below `/shop2/wp-includes/`; a directory named as a sub-site, without an
index; a page of a sub-site that is no file; the network below `/network/`. Found there: the network
below `/network/` needs, beside the prefixed rules, its own front controller, a location of the site's
root additions (`try_files` ending in `/network/index.php`), since the preset's is `/index.php`. Not
asked there: the legacy `files/` address, whose script is below `wp-includes/`, a directory the
`wordpress` preset shields. A prefix location written below a shield keeps its refusals, but an
exact location naming one file is the site's own decision (`apply_preset`), so the recipe adds one
for `/wp-includes/ms-files.php` with the rule above; checked against the release build on
2026-12-18 with a stand-in script under php-fpm (the root site's and a sub-site's address, the
visitor's query dropped, the script asked directly, another script below `wp-includes/` still 404),
and the location by a unit test.

**DokuWiki** (the first live test: no database, and groups placed in a query). Its template maps
the root and `index.php` to `doku.php` itself; `index.php` would redirect there.

```toml
[[site.rewrite]]
match = "exact"
from  = "/"
to    = "/doku.php"

[[site.rewrite]]
match = "exact"
from  = "/index.php"
to    = "/doku.php"

[[site.rewrite]]
match = "regex"
from  = '^/_media/(.*)$'
to    = "/lib/exe/fetch.php?media=$1"

[[site.rewrite]]
match = "regex"
from  = '^/_detail/(.*)$'
to    = "/lib/exe/detail.php?media=$1"

[[site.rewrite]]
match = "regex"
from  = '^/_export/([^/]+)/(.*)$'
to    = "/doku.php?do=export_$1&id=$2"

[[site.rewrite]]
match = "regex"
when  = "no_file"
from  = '^/(.*)$'
to    = "/doku.php?id=$1"
```

The root can also be given without a rule, by `doku.php` as the site's first index. Its file
marks these rules `[B]`, which escapes every character of a group that is not a letter, a digit
or `_`, and writes a space as `+`; here a group in the query keeps the unreserved characters and
`/`, and a space is `%20`. PHP reads the same value from both (`docs/start`, `a b`, `a+b`), so
the encoding stays and no switch is added. The test sets `$conf['userewrite'] = 1` and compares
what the application reads, not the bytes; it asks for the first answer to `/`, which is the page
and not a redirect.

**Files that moved**, no pattern needed:

```toml
[[site.rewrite]]
from = "/downloads"
to   = "/archive"
```

## 11. What it does not do

- **Conditions** on the method, a cookie, a header, the host or the query; **variables** other
  than a pattern's groups (`$host`, `$args`). The file-based page caches (WP Super Cache, W3 Total
  Cache, OpenCart's page cache: `docs/design-v1.md` A8) need both, a target built from the host
  and the path under cookie and method conditions. They stay out; each also works through PHP. If
  they are wanted, they are a design of their own with its own gate.
- **A second pass**, chains of rules, or a flag that asks for one (6.1).
- **A rule for an address at which a directory answers** (Apache's `!-f` alone as a rewrite):
  the location's `try_files` decides whether a directory counts (5.4).
- **Apache's answer in every corner of a file test.** A directory without an index and a file
  the server cannot read go where the location's fallback goes (5.4).
- **A fallback kept from happening.** `to = "unchanged"` stops the rules of its kind, not the
  location's `try_files`: a tree that must answer its own 404 gets a location without a fallback.
- **Another host or a status** (5.3): `[[site.redirect]]`, or a proxy location.
- **A rewrite of the query alone**, maps from a file (`RewriteMap`), changing case.
- **Mapping an application's own addresses back** (6.5), or keeping the client's spelling of a
  path sent to a proxied application (6.4).
- **Rules per location.** The table is the site's, as the redirect table is.
- **Unicode classes and case folding beyond ASCII**: `linre` matches bytes. A pattern may hold a
  character beyond ASCII (`^/καφές/(\d+)$` matches its bytes).
- **An access-log field naming the rule.** `path_check` answers the question without a cost on
  every request.

## 12. Risks

| risk | what holds it |
|---|---|
| a rule steps around a protection | the checks on both paths (6.2), with a test for each of `refuse`, access and password rules on the asked path and on the result, for both kinds of rule and after a password verified on the pool (the request is routed again from the start and must come to the same result) |
| a path built from pieces escapes the root or names what no piece named | the second check (6.3); `fuzz_rewrite` asserts every result is a normalised path under `/` with no dot segment and no control character |
| the inner path shows | agensio's own redirect is written from the asked path (6.5), tested with the request that follows it; error pages name no path. What an application writes is its own (6.5) |
| the address asked for is lost between two rewrites | its own string (6.3); the test of two rules, a slash redirect and the request that follows it |
| a path's bytes become query syntax | the encoder of 6.3; `fuzz_rewrite` asserts that what a group adds to a query holds only unreserved characters, `/` and whole escapes, and that decoding it once gives the group's bytes |
| a `to` read wrongly at load | split and searched for references as written, then decoded (5.3); the refusals of `$10` and a final `?`; unit rows for each |
| a decoded path sent to an application changes meaning | the escaper of 6.4 and the length check of 6.3. The server had this bug in the one rewrite it has: a proxy location with a path in its `upstream` sent the decoded rest unescaped when the client spelled the prefix another way, so `/%61pp/secret%3Fx` asked the application for `/secret?x`, past an address rule on `/app/secret` (found while this design was reviewed; fixed in alpha.159). The same rows are tests of a rewritten path |
| the engine itself is on the request path for the first time | its record: 0 differences from RE2 over 13.5 million patterns both engines compile and 600 million texts, the fuzzer, no allocation and no recursion in a match; a bug in it can change which rule takes a path of a site that has pattern rules, and nothing of a site that has none |
| a slow pattern or a long path | linear time by construction, bounded sizes at load, and only the matchers that were measured: a refusal at load, 414 past the one-pass bound (section 9) |
| many sites, many rules | the per-site limits, the shared compiled set, the reload measured at step 2; compile time and memory in status once built |
| a rule that takes the whole site by mistake | the note at load, in the words that fit its result, and `path_check`'s preview before it is applied; the approval |
| a rule that silently never matches | the refusal of a pattern no path can match; the notes of section 7; `path_check` |

## 13. Steps

Each its own commit, with tests that fail on the code before it.

0. **Done, 2026-12-17.** `lib/linre` as it stood, committed with its tests, fuzzer and results.
   Then what the server needs of it, read from the compiled pattern: whether it is tied to the
   text's start and to its end (`Regex::anchored_start()`, `anchored_end()`: read off the
   program, a proof when true), and whether some text that begins with given bytes can match
   (`Regex::may_begin_with(prefix)`). That one query serves the leading-slash refusal (the
   bytes are `/`; 5.2) and the note for a prefix rule (section 7: its `from` itself is asked
   with `test()`, the paths below it with `from` and a `/` as the bytes): the match table is a
   whole automaton, so it is a walk over the bytes and one lookup of a bit, kept for each row
   when the pattern is compiled, that says whether any text still leads from there to a match.
   It is exact for a pattern with its table and says "may" for one without, which the server
   refuses before it asks (decision 11). Whether a pattern has its table and whether its groups
   are found in one pass it said already (`table_states()`, `walks()`), and a set says which
   pattern takes a text without finding groups (`Set::first`). Held to RE2's matches, to the
   matcher itself by brute force, and by the fuzzer; measured in
   `bench/results/regex-20261217.md`.
1. **Done, 2026-12-17.** **`src/core/rewrite.hpp`**: compiling `from` and `to` (a path or
   `"unchanged"`), the writer of 6.3, the order of 5.5, both kinds as one function of (rules,
   kind, path, query), unit tests, `fuzz_rewrite` over (rule, path, query) with the assertions of
   section 12. The rule sets of section 10 are unit tests here: each loads, and each of its
   addresses comes out as its application's file says. The measurements of section 9's step 1.
   Nothing on the request path.

   As built: `rewrite::compile` (one rule, every refusal with what to write), `rewrite::build` (a
   site's list, the limits, the rule that passes one named), `rewrite::prepare` (a worker's
   scratch) and `rewrite::apply` (one kind asked once: `none`, `unchanged`, `rewritten`, 414 or
   404), in a library of their own (`agensio_rewrite`) that the unit tests, the fuzzer and the
   benchmark link and the server does not: its binary is the same file, byte for byte, before and
   after. The result's path is counted first and written in place into the caller's string. The
   fuzzer holds every answer to a second, plain reading of the rules (the order of 5.5 as a scan,
   the groups from the engine's simulation, the result built a byte at a time) and to the
   assertions of section 12; fifteen wrong versions of the code, each one rule of this design
   broken, are each stopped by the unit tests, and fourteen by the fuzzer's seeds (the fifteenth
   needs a path that is not normalised, which the fuzzer never asks and a unit row does).

   What the measurements found, for the steps after it (section 9 holds the figures):
   the patterns of section 10 are twice the prototype's in memory and compile time, so the
   reload of step 2 is where a shared or kept set would show; 256 KB is reached by forty such
   patterns before the bound of 64; many prefix rules with one first byte are tried one by one,
   as the redirect table's are; and a kind that mixes rules with groups and rules without asks
   the set which rule and then that pattern for its groups, one pass more than a kind whose
   every rule places a group (about 11 ns of 58 for a short path, 41 us against 24 at the
   bound: the engine could give the groups of a pattern its set has named, which is the second
   half of `Set::match`; not built). The slower matchers were measured and stay out (section 9).
2. **Done, 2026-12-17.** **`[[site.rewrite]]` with `when = "always"`**: the parser and the load
   checks, the reference rows and `docs/keys.md`, the dispatcher's step, the worker's strings of
   6.3, the target handed to PHP, CGI and a proxy (6.4), the slash redirect (6.5), `path_check`,
   `-t --explain`, `docs/configuration.md`, the cookbook's first recipes, the integration rows, the
   worker's scratch at a reload, the A/B, the reload measurement and the comparison with other
   servers of section 9. `lib/linre` is linked into the server from here; `CLAUDE.md` says so.

   As built: `parse_rewrites` and `check_rewrites` in `config.cpp` (section 7's refusals and
   notes); `Dispatcher::rewrite` in `handlers/dispatch.cpp`, one test of a flag for a site
   without rules, the result written into the worker's two spare strings and swapped in whole;
   `Dispatcher::judge`, the three protections on a path a request was led to, which the
   `try_files` fallback's hop runs too; a script's query and a proxied target copied into their
   exchange; each worker's scratch sized when it takes a generation (`prepare_rewrites` in
   `server.cpp`); a 414 page; `path_check` with `rewrite`, `query_string`, `upstream_target`,
   `after_redirect` and the decision `too_long`. `rewrite.cpp` and `linre.cpp` are two of the
   core's sources, and the library `agensio_rewrite` of step 1 is gone. `tests/rewrite.sh`, 58
   rows run by the integration suite, holds this section's table for the `always` kind: what each
   handler is told (a file, CGI, PHP, a proxied origin that echoes its request line), a request
   routed between a POST's head and its body, the protections on both paths, the limits at the
   byte, HTTP/1.1, HTTP/2 with and without TLS and HTTP/3 giving the same values, `path_check`
   against the request itself, a reload under a loop of rewritten requests. On the commit before
   the server refuses the configuration and all but three rows fail. The sanitizer build runs the same
   rows and the unit tests with no report; `fuzz_rewrite` and `fuzz_linre` a minute each, clean.

   Decided while building, each the reading of this design that changes least; the owner may
   decide any of them otherwise:

   - `when = "no_file"` is refused at load ("not in this version") until step 3, so that no
     configuration loads with a rule that is silently never asked (step 3 took the refusal out).
   - A result that fails the Windows path rules is 404 (6.3 says the rules "run again" and not
     what a failure answers).
   - A directory reached behind a rule is redirected to the address asked for with its slash
     whatever led there (the rule's result itself, or a `try_files` fallback after it), and
     `path_check` follows the slash redirect one step only for a rewritten request, as section 8
     says; for other requests it answers as before.
   - A CORS preflight for a rewritten path that a static location answers is not asked for a
     password, as the same preflight for the path itself is not.
   - A proxied exchange keeps the target it sent on, so that the line a failure writes names it
     beside the target the client sent.
   - The notes' codes and levels: `rewrite_result_refused` and `rewrite_one_answer` are warnings;
     `rewrite_takes_every_path`, `rewrite_behind_pattern`, `rewrite_skips_validation`,
     `rewrite_empty_repeat` and `rewrite_long_path` are info. A pattern that repeats something
     that can match nothing is noted when its `to` places no group and refused when it places one
     (the engine cannot find such a pattern's groups in one pass, decision 15).
   - Compiled lists are shared between sites that write the same rules and kept across a reload
     (section 9, "Reloads"): the reload's figures asked for it.

   Left for the steps that own them: `path_check` names a rule by its `from`, `match` and `when`
   and has no `source` yet (every rule is the site's own until presets carry rules, step 5). Its
   preview of proposed rules and the notes in a `site_update` answer came with step 4.

   What the measurements found beyond section 9's figures: a docroot written just before a
   benchmark is served uncached for its first two seconds (`file_settled`), which read as a 6.6 us
   request in the comparison's first trial, so the scripts let it settle; and a reload stalls the
   first worker's connections for its whole length, with rules or without.
3. **Done, 2026-12-18.** **`when = "no_file"`**: the lookup's exits of 5.4 (the static handler's
   and the script check), the once-only rule, the integration rows, its A/B rows.

   As built: `StaticHandler::not_found` in `handlers/static.cpp` is the one place the static
   lookup comes to when it found nothing to answer with (`try_files` before its last step, at the
   end of a list without one, a lookup without `try_files` at its 404); it asks the rules once
   (`ask_no_file`) and goes on to the fallback or the status when none takes the path. The FastCGI
   and CGI handlers ask them where the script is not a file, with the path as routed (the script
   and its path info joined again, the index a directory's path was given taken off).
   `WorkerState::no_file` is set by `Dispatcher::route` for a site that has such rules and cleared
   when they are asked or when a directory's index is routed to another location; a match sets
   `WorkerState::rule_hop`, and `Dispatcher::rule_hop` judges the result (`judge`, as an `always`
   rule's) and enters its location by the code `route` ends with (`Dispatcher::enter`: the encoded
   separator, the method, a location's refused endings, OPTIONS on a static location). The hop is
   counted with the `try_files` hops (eight at most). `take_rewrite` writes a result for both kinds,
   so a `no_file` rule after an `always` rule starts from what that one built and the path asked for
   stays the client's. `path_check` asks at the same exits and answers `rewrite_no_file` with the
   `lookup` that came to it. Tests: `test_rewrite_no_file` (every exit of 5.4 through the handler
   and through `path_check`, the closed window, the hop, a POST, the query join, 414 and 404 at the
   step) and 23 rows of `tests/rewrite.sh`, the table of the tests below for this step; on the
   commit before the server refuses the configuration.

   Decided while building, each the reading of this design that changes least; the owner may
   decide any of them otherwise:

   - A method a static location does not serve (a POST where no fallback is listed) was answered
     `405` before the lookup, and no rule was asked. The owner decided otherwise the same day, after
     DokuWiki's editor posted its form to the page's own address (`/newpage?do=edit`, step 5): on a
     site with `no_file` rules `Dispatcher::check_method` lets POST, PUT, PATCH and DELETE through
     to a static location without a fallback, and the static handler looks at the path
     (`StaticHandler::rules_alone`). A file or a directory there is `405`, nothing there asks the
     rules, and a path no rule takes is `405`: what such a request got before, but where a rule
     takes it. A GET pays nothing, nor a site without `no_file` rules. The function is compiled in
     a file of its own, `handlers/static_methods.cpp`: written in `static.cpp`, inline or as a
     function, it changed what the compiler inlined into `serve_location`, and the h2load rows read
     the same instructions a request with 9 to 13 % more cycles and twice the L1 instruction misses.
   - A rule's result that is past the bound is `414` at a script exit too, and a result with a `.`
     or `..` segment `404`, as at the static exits.
   - The notes: a `no_file` rule a redirect covers is noted, not refused, since an `always` rule
     can lead to its paths (`rewrite_behind_redirect`, info); a rule a catch-all pattern of its
     kind leaves unasked is `rewrite_never_asked` (warning), the catch-all itself says nothing;
     `no_file` rules on a site where every location proxies or denies are `rewrite_no_lookup`
     (warning).
   - `path_check` still opens the file it describes, so a file the server cannot read is shown
     as served where the worker asks the rule (as for every request before this step; not
     changed).
4. **Done, 2026-12-18.** **Managed sites**: the `rewrites` field, the `ctl` flags, the preview, the
   approval, the MCP texts, `site_show`, the security page's row.

   As built: `SiteSpec::rewrites` holds the list as given (JSON objects, every value a text).
   `apply_request` judges it with `load_rewrite_rules` in `config.cpp` (the objects made a TOML
   array and handed to `parse_rewrites`, the loader's own parse, with the server's
   `max_header_size`); the checks that need the whole site (`check_rewrites`: a rule `refuse` or a
   redirect covers, the notes) run in the reload, which refuses and undoes the change as for any
   field. `render_site` writes `[[site.rewrite]]` tables in the order given, the six key names from
   its own list and every value through `toml_string`, which now escapes control characters as
   `\uXXXX` (a pattern may hold one). The approval gate (`approval_reasons`) stores any change to
   the list, compared by its JSON with the managed spec's, a new site's rules included; the same list
   again, or `[]` and `null` on a site without rules, does not wait. Since 0.1.0-alpha.160 (the test
   VPS's F5 on alpha.159) a list whose JSON differs is compared once more by what it means: both
   compiled and written as `site_show` writes them (`control::rewrites_as_shown`), so the list
   `site_show` gave sent back, or the same rules with their defaults written out or their keys in
   another order, does not wait either. The list is stored as given. `path_check` takes `rewrites`
   (the query parameter, MCP's argument, `ctl path-check --rewrite ...`) and loads them on a copy of
   the site with the checks, answering `preview` and the copy's `rewrite_notes`; `site_show` lists
   the rules (each as `path_check` names one) and `rewrite_notes`, the site summary counts them, and
   the answer of a change carries the reloaded site's notes beside `redirect_notes`. ctl:
   `--rewrite`, `--rewrite-exact`, `--rewrite-regex` ("FROM TO", the target the last word, a run of
   spaces before it allowed), `--rewrites-file`, `--no-rewrites`. The MCP guidance of the list above
   is the `rewrites` argument's description, which `site_create` and `site_update` share
   (`rewrite_rules_schema` in `mcp.cpp`: the keys as an object's properties, `match` and `when`,
   `remainder` and `query` as their values); the two tools' descriptions say that rewrite rules wait
   for approval and when a rewrite is the answer rather than a redirect. Tests: `test_control_sites`
   (accepted rules in order, the refusals leaving the list as it was, `null` clearing, a control
   character loaded back from the file), `test_pending_changes` (what waits), four integration rows
   (a raw change answered 202 with the reason and the tables in the preview, approved and served;
   the ctl flags and `path-check`; the preview through ctl and MCP and `site_show`; the notes in an
   answer and `--no-rewrites`). Nothing on the request path changed, so no A/B was run.
5. **Done, 2026-12-18.** **The applications**: a live test for each of section 10, DokuWiki first,
   then PrestaShop, WordPress multisite and Magento, each at a named release; then their recipes.
   `docs/design-v1.md` rows F5, A7 and A8 and its question 3, and `docs/redirects.md` 5.4 and
   12.4, are rewritten to what was built. The tests, as root in a devbox, each starting its own
   server and doing everything through the control plane (the install pinned by its checksum, the
   rules with one approval, `path_check`, health): `tests/dokuwiki-install.sh` (2026-07-14d, in
   `agensio-devbox:php`, 23 rows), `tests/wordpress-multisite.sh` (WordPress 7.2, 27 rows),
   `tests/prestashop-install.sh` (9.2.2, 19 rows) and `tests/magento-install.sh` (2.4.9, 17 rows), the
   last three in `agensio-devbox:apps` (`bench/docker/Dockerfile.devbox-apps`: the PHP image with
   MariaDB 11.8, Composer and the extensions the shops need). The recipes are in
   `docs/examples/php.md`. What the tests found: DokuWiki's editor posts to a page's nice address,
   which a location of files without a fallback answered 405 (the owner's decision of 2026-12-18:
   the `no_file` rules are asked for such a POST, step 3); its save, a POST to a CGI-like script that
   answered without reading the body, showed a bug of the CGI client (a unix socket closed with
   bytes unread resets its peer, which the client took as a failure, a 502: fixed, a reset after a
   CGI script's output is its end); PrestaShop's and Magento's rules of section 10 needed the
   front controllers and `get.php` as `no_file` rules, and WordPress's network below a directory its
   own location (section 10).
6. **`[[site.redirect]]` takes `match = "regex"`** with the same groups in `to` (decision 7).

The ThreadSanitizer run is worth offering with step 2: the compiled sets are shared by every
worker and each worker's scratch changes at a reload. Run at step 2 (2026-12-17):
`scripts/tsan-check.sh`, the unit tests and the integration and reload suites, and
`bench/rewrite/reload.sh -b build-tsan/agensio -n 300 -w 4`, four workers asked while the server
reloads with one list shared by its sites and with a list a site: nothing reported.

**What the tests hold**, beside the risks of section 12 (the reviewer's lists of both rounds,
each a row):

| the case | must give |
|---|---|
| PrestaShop's eight-digit image, a suffix, `.avif` | the right directories, name and ending, in the form with ten references and the form with 18 |
| `/api`, `/api/`, `/api/products`, `/apiculture` | only the first three are the webservice's |
| exact `/a` to `/b`, `/b` to `/c` | `/a` is answered by the file `/b`; with a redirect on `/b`, still |
| an `always` rule adds a query, a `no_file` rule keeps | both and the request's own, in the order of 6.1 |
| an `always` rule drops the query, a `no_file` rule keeps | the dropped query does not come back |
| both kinds, then a directory without its slash (`/en/manual?page=2` by way of `/catalog/manual` to the directory `/documents/manual`) | `Location: /en/manual/?page=2`, and the request that follows it is answered |
| both kinds, then a script whose body arrives after another request was routed; the same to a proxied application | the last path and the query `source=catalog&lang=en&page=2` |
| a file, a directory with an index, one without, nothing; under no `try_files`, `["$uri", ...]` and `["$uri", "$uri/", ...]` | a `no_file` rule asked or not as 5.4 says: twelve rows, the slash redirect told apart from the lookup after it |
| a directory without an index where `"$uri/"` is listed; a file the server cannot open | the rule, as the fallback today |
| `/index.php/articles/42` with `index.php` there | not "no file" |
| a directory behind an exact, a prefix and a pattern rule | the first answer and the request that follows it; an address ending in `/` mapped to a directory without its slash |
| an `"unchanged"` rule before a catch-all, in each kind | the path is left; the other kind and the fallback go on |
| a `no_file` rule a redirect covers, reached through an `always` rule | it loads, and it is the rule that answers |
| a prefix rule with the remainder kept | no note about a fixed result |
| `from = "/api"` beside `^/api/(.*)$`, and beside `^/blog/(.*)$` | the note for the first pair, none for the second |
| a catch-all with a fixed result, with groups, `"unchanged"`, and under `no_file` | each its own note, or none |
| `^[/]a$`, `^\x2Fa$`, `^(?:/a\|/b)$`, `^.*$`, `^.(.*)$`, `^(?:abc)?/a$`, `^(?:a\|/a)$`; `^a/(.*)$`, `^[a-z]+$`, `^$` | the first seven load, the last three are refused |
| `to` with `%241`, an escaped `?` in its path, an escaped `$` in its query, `${1}0` | each literal where it stands; group 1 and a `0` |
| `to` with `$10`, `$0`, a final `?` (`/x?`, `/x?a=1?`), `/a/%2E%2E/b`, `/a%2Fb`, `false` | each refused with what to write |
| `/article` and `/article?` through a rule, with `keep` and `drop`, and through an `"unchanged"` rule | a `?` only before a query that is not empty; the last as a request no rule took |
| `GET http://host HTTP/1.1` under an exact rule on `/` | the same answer as `GET /` |
| an application's own `Location` | passed on as sent |
| `OPTIONS *` | no rule asked |
| rewritten requests around a reload | each keeps its result and its generation |
| a POST to a script through a rule, another request routed between its head and its body | the script is given its own path and query |
| HTTP/1.1, HTTP/2, HTTP/3 | the same decisions and the same values for the handler |
| proposed rules through `path_check`; rules of the site and of a preset | the same kind, rule, path, query and handler as the request itself; each rule named by its `from`, kind and source |
| DokuWiki: `/`; its export address; a media name with punctuation | the page and no redirect; two groups and the literal query; the value the application reads |
| WordPress's legacy `files/` address with a query | `file=` alone |
| the path with its query, and the target sent to an application | each at `max_header_size` and one byte over: whole or 414, never part |
| a slash redirect behind a rule, the address near `max_header_size`, over HTTP/1.1 and HTTP/2 | a whole, valid redirect |
| paths of 16,383, 16,384 and 16,385 bytes under a rule that places a group, and under one with a fixed result | answered, answered, 414; the fixed result answered at every length |
| a site with `no_file` rules alone, a cached file | no matcher run |
| a path with `%3B`, `%3F`, `%23`, `%20`, a byte beyond ASCII, sent on to an application | as 6.4 says: the first unescaped, the others as escapes |

## 14. Decisions (the owner)

Each was put with a recommendation and its alternative; the owner took every recommendation.

On 2026-12-16:

1. **A pattern is written for the whole path** (5.2), and one that can match in the middle of a
   path is refused at load. Not taken: nginx's "matches anywhere", which accepts every copied rule
   and is the source of the mistake the check exists for.
2. **The order of 5.5**: an exact rule, then patterns in the order written, then the longest
   prefix. Not taken: both literal kinds before the patterns, simpler to say, where a prefix rule
   hides a more specific pattern.
3. **`when = "no_file"`**, the key and the word; `when` is the key `[[site.response_headers]]`
   already has (`"always"`, `"success"`). Not taken: `"missing"`, `"not_found"`. Its meaning was
   made exact after the reviews (decisions 9 and 13).
4. **One rewrite of each kind, no second pass** (6.1): it is what removes the flags. Its price: a
   set of rules that relies on passes is written by hand as one rule each.
5. **Every change to rewrite rules waits for approval** (section 8). Not taken: none, on the
   ground that a rule opens nothing (6.2).
6. **The limits** of section 9: 64 patterns and 256 KB of compiled patterns a site, set from what
   the eleven PrestaShop rules of the prototype use (27 KB); easier to raise later than to lower.
   The references in a `to` were raised after the first review (decision 11).
7. **Patterns in `[[site.redirect]]`** come after step 5 (step 6): the machinery is shared, but
   the redirect table's load checks follow a rule's target through the other rules (loops,
   chains), and what they can say about a pattern needs its own look.
8. **A dollar sign that is not a reference is `%24`** (5.3). Not taken: `$$`, a second escape
   syntax for something almost no rule needs.

After the first review (section 15), the same day:

9. **`when` keeps its two values and the word `no_file`**, asked where the location's own lookup
   comes to its not-found answer, so that a directory counts as the location's `try_files` says
   (5.4). Not taken: the reviewer's third value (`"missing"` for "no file and no directory" beside
   `"no_file"` for "no regular file"), which would write in two places what `try_files` already
   says in one.
10. **A rule that leaves a path alone is a value of `to`**, which stays required (5.3). Not
    taken: a rule without `to`, where a forgotten line becomes a rule. Its spelling was
    `to = false` that day and is `to = "unchanged"` since decision 14.
11. **32 references in a `to`**, and **a pattern `linre` could match only without its tables is
    refused at load** until those matchers have been measured (section 9). Not taken: 16
    references, which refuses PrestaShop's published rule; letting an unmeasured matcher onto the
    request path.
12. **Two checks more than the review asked for**: a pattern that cannot match a text beginning
    with `/` is refused (5.2), and a prefix rule a pattern answers first is noted (5.5).

After the second round (section 16), on 2026-12-17:

13. **A `no_file` rule is asked wherever the location would fall back, whatever brought the
    lookup there** (5.4): a directory without an index and a file the server cannot open
    included. It is called the nearest thing to Apache's and nginx's tests, no longer the same.
    Not taken: skipping the rule where a directory without an index exists, which costs a `stat`
    on those requests and still is not Apache's 403, since the front controller runs.
14. **The exception is `to = "unchanged"`** (5.3). Not taken: `to = false`, after the server's
    own `hsts = false`, which had two readings and was removed.
15. **A path longer than 16,384 bytes, taken by a rule that places a group, is 414; a rule whose
    groups the engine cannot find in one pass is refused at load** (6.3, section 7). Measured at
    step 1, and the slower matchers are let in then or the 414 stays. Not taken: a key for the
    length; the slower matcher unmeasured.

On 2026-12-17, after step 0, asked how a rewrite here compares with other servers':

16. **The gate of step 2 holds a comparison with other servers**, and its whole run lasts at most
    five minutes (section 9). Until then only the engines are compared
    (`bench/results/regex-servers-20261217.md`): there is no rewrite here to put beside nginx's.

Earlier, in the same conversation: the engine is agensio's own (`lib/linre`, 2026-12-13), not RE2
and not `std::regex`; the library keeps the name `linre`; and no preset may hold a rule the
configuration cannot write (2026-12-07), which is why the rules are a table of the site and not
code.

## 15. The first review

Asked for by the owner on 2026-12-16, before anything is built. The reviewer was given this note
and no code, and compared it with the applications' published files and the servers' manuals. Its
verdict: keep the architecture, revise the contract. Its claims were checked before they were
judged (the PrestaShop, Magento, WordPress, TYPO3, Symfony, OpenCart and DokuWiki files, the
Apache, nginx and lighttpd manuals, and the server's own handlers), and every one that was checked
held. Thirteen findings were taken as written, three in a changed form, none refused.

| | the finding | the answer | where |
|---|---|---|---|
| F1 | sixteen references refuse PrestaShop's eight-digit rule (18) | taken: 32, and the stem form in the recipe | 5.3, 7, 10, decision 11 |
| F2 | "no regular file" and "nothing there" differ; a third value of `when` | the difference taken, the third value not: the location's `try_files` already says which | 5.4, decision 9 |
| F3 | the query across the two kinds was undefined | taken | 5.3, 6.1 |
| F4 | the slash redirect: an exact rule does not take it; an address ending in `/` would loop | taken; `path_check` follows the redirect, no rule is widened | 6.5, 8 |
| F5 | "nothing of the inner path reaches the client" promises too much | taken | 6.5, 12 |
| F6 | a result is not the same as a request for its path | taken | 6.2 |
| F7 | `keep` joins texts, not parameters | taken | 5.3, 8 |
| F8 | a redirect over a `no_file` rule does not make it unreachable | taken: refused for `always` rules, noted for `no_file` | 7 |
| F9 | no group is not a fixed result | taken | 7 |
| F10 | what "found nothing" means for each handler | taken, from the code | 5.4, 9 |
| F11 | which length the limit bounds | taken: one number on each thing written | 6.3 |
| F12 | where the result lives; a lent buffer with an owner | the question taken, the buffer not: the worker's strings, and the copy an exchange already makes | 6.3, 9 |
| F13 | linear time is not a figure; more rows; the matchers without a table | taken | 9, decision 11 |
| F14 | reloads and two generations | taken as measurements; the shared compiled set decided now | 9 |
| F15 | "the same as in other servers" claims too much | taken, with the refusal of a pattern that cannot begin with `/` | 5.2, decision 12 |
| F16 | an explicit rule that leaves a path alone | taken as a value of `to`, with the note for a prefix rule a pattern answers first | 5.3, 5.5, decisions 10, 12 and 14 |

Its RFC notes are in section 4 (RFC 9110 7.7's exception, the request forms that name no path,
414 as a choice) and in 6.3 and 6.4 (the kinds of text told apart; what a proxied application
loses, said plainly). Its order of steps is section 13's, with the applications' rule sets moved
into step 1.

The three doubts the designer put to it:

- **Paths a rule must leave alone.** Yes, and as a value of `to` rather than a rule without `to`
  (F16).
- **`REQUEST_URI` as sent beside a rewritten `QUERY_STRING`.** Kept: it is what nginx and Apache
  give and what the applications read. An address built from both is a mix (6.4).
- **The rule sets of section 10.** Out of date in three places: the image endings, the
  webservice pattern, the number of references. Rewritten from the files.

Found in the server while its claims were checked, and not part of this design: the proxy
location's unescaped path (section 12).

## 16. The second round

The same reviewer read the revised note on 2026-12-17. Its verdict: ready to build after the
changes it lists, with the architecture, the six keys and the order of rules kept, and no
further round of architecture. It judged its own sixteen findings resolved, and the three that
had been answered in a changed form (F2, F12, F16) sound in principle. Its claims were checked
again before they were judged: WordPress's generator, DokuWiki's `index.php`, Apache's flags
page and `RewriteRule` manual, nginx's proxy writer and its escape table, and the server's
lookups, writers and parser. Every one held, and all thirteen new findings were taken.

| | the finding | the answer | where |
|---|---|---|---|
| R1 | two swapped strings lose the path asked for at a second rewrite | taken: the path asked for has its own string | 6.3, 6.5, 12 |
| R2 | `no_file` is not Apache's test for a directory without an index | the claim of sameness withdrawn; the meaning kept and said without exception | 5.4, 8, 10, decision 13 |
| R3 | a path past the engine's one-pass bound | taken: 414 there, a refusal at load, measured at step 1 | 6.3, 7, 9, decision 15 |
| R4 | WordPress's legacy `files/` rule kept a query Apache drops | taken: `query = "drop"` | 10 |
| R5 | DokuWiki's root rule was missing | taken: two exact rules | 10 |
| R6 | a `to` must be parsed before it is decoded | taken, with a final `?` and escaped separators refused | 5.3, 7 |
| R7 | `$10` has two meanings | taken: refused with both spellings; `$0` refused | 5.3, 7 |
| R8 | the note for a prefix rule tested one address | taken in a stronger form: the prefix and everything below it, asked of the table | 5.5, 7, step 0 |
| R9 | look-around is not impossible in linear time | taken | 5.2 |
| R10 | the slash redirect's length | taken as a table of what bounds what | 6.3, 6.5 |
| R11 | an absolute-form target without a path | nothing to build: the parser gives it `/` already; a test row | 4 |
| R12 | the note for a catch-all did not fit every result | taken | 7 |
| R13 | a kind that is absent must cost nothing, measured | taken | 9 |

Its observations: the reference row for `when` says that an application's 404 never asks a rule
(5.1); a `no_file` exception is shown (5.4); `path_check` names a rule by its `from`, kind and
source, never by a number an index could change (section 8); "nothing is gained by it" is gone
from 6.4, and nginx's behaviour there is read from its source; the cost figures name the
prototype's own rule list (section 9).

Its answers to the seven questions put to it:

1. **The exception's spelling.** `"unchanged"` preferred to `false`: decision 14.
2. **A rewrite at an address where a directory answers.** One published rule stands under such
   a test (Magento's), and nothing was found that needs a third value of `when` (5.4).
3. **WordPress multisite.** Not line for line: the recipe is labelled for its case, with the
   differences beside it and the reviewer's live matrix as its test (section 10).
4. **The leading-slash check.** It cannot refuse a correct pattern when it is asked of the
   compiled pattern; its eleven patterns are unit rows (5.2, section 13).
5. **Other texts a rewrite writes.** The slash redirect, which is the existing writer's (6.3);
   and an empty query is no query (6.3).
6. **DokuWiki's `[B]`.** No value the application reads differs; the encoding stays (section 10).
7. **A very long path.** The slower matcher once measured, 414 until then: decision 15.

Three checks came of following its questions to the end, beyond what it asked: a `to` may not
end in `?` (5.3); a `to`'s path is judged decoded and holds no escaped separator (5.3); a rule
that places a group must be one whose groups the engine finds in one pass (decision 15).
