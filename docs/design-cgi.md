# Design: a CGI script runs as its site's account

Status: proposed 2026-12-31, nothing built. Asked for by the owner after the check of Caddy's
CVE-2026-27589 (`docs/security-findings.md` N2), which left one thing open: CGI scripts run as the
server's own account. Section 9 holds the questions for the owner.

## 1. The problem

A PHP page runs as its site's account. A CGI script does not: it runs as `agensio`, the account of
the web server itself, whatever the site's `user` says. The manual says so
(`docs/configuration.md` 13) and asks for scripts one would trust with the whole server.

A hole in one such script is therefore a hole in every site. Tested on 0.1.0-alpha.175 plus the
commits after it, with a script of the account `tools`:

| what the script tries | today |
|---|---|
| give commands on the control socket | yes, as an administrator |
| write a file in `sites.d` | yes |
| read the files of every other site that the server serves | yes |
| connect to another site's php-fpm socket, which runs PHP as that site | yes, the server has to |
| read another site's `wp-config.php` directly | no: the file is private to its account |
| read another site's password file, `auth/shop.users` | yes |
| write the access log, end the server's process | yes |

Two smaller things showed in the same tests:

- **A timeout ends the script alone.** What the script had started goes on running.
- **Starting a script gets slower as the cache fills.** The worker copies the map of its whole
  memory for each script. A script took 0.5 ms with an empty cache and 12.3 ms with 1.4 GB of files
  in it, and a page asked for meanwhile waited up to 5.9 ms.

## 2. What other servers do

| server | who runs the script |
|---|---|
| Apache, as installed | `www-data`, the web server's account (tested) |
| Apache with suEXEC | the site's account, through a program that has root's rights for every request |
| Apache's mod_cgid | the web server's account; a small process of its own starts the scripts, because copying a large server for each one is expensive |
| lighttpd | `www-data` (tested) |
| nginx, Caddy | no CGI; a separate program such as `fcgiwrap` runs the scripts, as the account it was started with |
| php-fpm, for PHP | the site's account: a root process starts the workers and never reads a request |

`www-data` on Apache and lighttpd owns no configuration and has no control socket. `agensio` has
both, so the same choice costs more here.

## 3. What the RFCs say

- **RFC 3875 9.5** names this case: the usual CGI runs the script "using the same user and group as
  the server process. It should therefore be ensured that the script cannot interfere with the server
  process, its configuration, documents or log files." agensio does not ensure it today.
- **RFC 3875 3.4** lets the server "interrupt or terminate script execution at any time and without
  warning" after an error.
- **RFC 3875 4.1.5 and 4.2** (the path after the script's name, a body the script does not read) are
  kept as they are.

## 4. The proposal

The site's existing `user` decides, for CGI as for PHP. No new configuration key.

```toml
# /etc/agensio/sites.d/tools.example.com.toml
[[site]]
server_name = ["tools.example.com"]
user = "tools"                              # PHP already runs as this account; now CGI does too
root = "/var/www/tools.example.com/web"

[[site.location]]
path = "/cgi-bin/"
alias = "/var/www/tools.example.com/cgi-bin"
cgi = {}
```

For `GET /cgi-bin/report.cgi/2026`:

1. The worker finds the script, its index and the path after it, as today. It connects to
   `/run/agensio-cgi/tools.sock`.
2. A small root process accepts the connection and makes a copy of itself. The copy becomes `tools`,
   for good, before it reads anything.
3. As `tools`, the copy reads the script's name and its variables (1 MB at most), and starts the
   script with the connection as its input and output.
4. The answer comes back over the same connection. The queue, the limits, the timeouts, the buffering
   and the error log are today's code.
5. After a timeout, or when the visitor has gone, the worker closes the connection. The root process
   sees that and ends the script with everything it started.

The folder `/run/agensio-cgi/` is root's, and only root and `agensio` can enter it, so another site's
account cannot ask for a script (tested).

This is how php-fpm's own master process works on the same machine today.

**When it starts.** At a start, while the server is still root, and only when a site has a CGI
location. A reload that adds an account asks the root helper, which already applies the php-fpm pools
at that moment. Without the helper (`provision = false`) the new account waits for a restart, and the
reload says so.

**A CGI site without `user`** is refused when the server drops to `server.user`, with the line to
write. Such a file is set aside and the other sites go on, as for every hosting rule; in the main
file the start is refused.

**A server that is not started as root** cannot become another account. Its scripts go on running as
its own account, and `agensio -t` says so. The manual says already that `-t` warns of this
(`docs/configuration.md` 15); it does not.

**A managed site** has its CGI locations in the root additions file, as today, so no agent can add
one. The managed site's `user` applies.

## 5. What a hacked script reaches then

| | today | proposed |
|---|---|---|
| the control socket | administrator | refused |
| the server's configuration | writes it | cannot |
| the other sites' files, password files and php-fpm sockets | reads them, connects | cannot |
| the server's process and its logs | ends it, writes them | cannot |
| its own site's files | yes | yes, as a hacked PHP page |

**The root process itself.** It accepts connections, makes copies, and waits for scripts to end. It
never reads a byte of a request, so nothing a visitor sends reaches code that is root. A script cannot
end it (tested).

**A taken-over `agensio` process** could ask it to run a program as an account that has CGI. It can do
that today for every account that has PHP, through the php-fpm sockets, so this opens no new way.

## 6. What it costs

No other request passes through changed code: files, PHP and proxied applications go as before. An A/B
will show it.

A prototype outside the repository, about 60 lines, took 0.34 ms to start a small program and read its
answer, over three runs of 3,000. It does not depend on the cache, because the root process is
small. agensio's 0.5 ms and 12.3 ms in section 1 are whole HTTP requests, so the numbers show the size
of the difference and are no exact comparison. The prototype held 0.2 MB of memory of its own.

## 7. Other ways, and why not

| way | why not |
|---|---|
| Take CGI out of agensio | The least code and the safest. Then an old tool needs `fcgiwrap` and a service of its own for each site |
| Refuse CGI and let `fcgiwrap` run the scripts | Tested behind agensio: `/cgi-bin/report.cgi/2026` is 404, a script goes on running after its timeout, and each site needs its own systemd units |
| One long-lived process per account, without root | One more process for each account, and a script of that account can end it |
| A program with root's rights for each request, as suEXEC | Any local account can start such a program; Apache's manual advises against it for most administrators |

## 8. What changes in behaviour, tests and steps

Two changes besides the account:

- **An answer ends when the script ends.** Today a script that leaves a job in the background holds the
  answer until the job ends or the timeout comes: a script that wrote its answer at once got a 504 after
  2 s in the test. In the prototype the answer came after 53 ms and the job went on.
- **A timeout ends what the script started too.**

Tests first, in a new root suite `tests/cgi-user.sh`; the rows on the account fail today:

- the account and its groups; the control socket, `sites.d`, another site's files, password file and
  php-fpm socket refused; another account refused at the CGI socket;
- the path after the script, a body, the index, `Status`, the error output in the log, a script that
  answers without reading its body;
- a timeout, a visitor who leaves, a stop and a crash of the server: nothing is left running;
- a reload that adds and removes an account while a script runs; a site without `user`; no helper.

Steps, each its own commit:

1. The root process, the connection to it, the rule on `user`, the suite, the row in
   `docs/security-findings.md` and in `docs/security-control-plane.md`. Measured with `bench/ab.sh`.
2. The documents: `docs/configuration.md` 11, 13 and 15, the MCP texts, and the recipe "A legacy CGI
   script", which still says that a CGI location takes the site's `index` (untrue since
   0.1.0-alpha.70).

Not known yet: whether macOS reports the closed connection in the same way. It is tried before step 1
is called done, or the note says that it was not.

## 9. Questions for the owner

1. **Keep CGI and build this, or take CGI out?** Recommended: build it. Old tools (cgit, AWStats,
   Nagios) still come as CGI, and hosting customers expect a `/cgi-bin/`. If no site of yours needs one,
   taking it out is a fair answer and leaves less to maintain.
2. **Refuse a CGI site without `user`?** Recommended: yes. Without it the hole stays open on exactly the
   sites where nobody thought about it.
3. **End the answer when the script ends?** Recommended: yes. It is what visitors expect, and jobs left
   in the background go on.
