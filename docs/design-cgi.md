# Design: a CGI script runs as its site's account

Status: built 2026-12-31 for 0.1.0-alpha.176. Asked for by the owner after the check of Caddy's
CVE-2026-27589 (`docs/security-findings.md` N2), which left one thing open: CGI scripts ran as the
server's own account. Section 9 holds the owner's decisions, section 10 what is not covered.

## 1. The problem

A PHP page runs as its site's account. A CGI script did not: it ran as `agensio`, the account of
the web server itself, whatever the site's `user` said. The manual said so and asked for scripts one
would trust with the whole server.

A hole in one such script was therefore a hole in every site. Tested before the change, with a script
of the account `tools`:

| what the script tries | before | now |
|---|---|---|
| give commands on the control socket | yes, as an administrator | refused |
| write a file in `sites.d` | yes | no |
| read the files of every other site that the server serves | yes | no |
| read another site's password file, `auth/shop.users` | yes | no |
| connect to another site's php-fpm socket, which runs PHP as that site | yes | no |
| write the access log, end the server's process | yes | no |
| read another site's `wp-config.php` directly | no: private to its account | no |
| read and write its own site's files | yes | yes, as a hacked PHP page |

Two smaller things showed in the same tests:

- **A timeout ended the script alone.** What the script had started went on running.
- **Starting a script got slower as the cache filled.** The worker copied the map of its whole
  memory for each script. Section 6 has the numbers.

## 2. What the RFCs say

- **RFC 3875 9.5** names this case: "The most common implementation of CGI invokes the script as a
  child process using the same user and group as the server process. It should therefore be ensured
  that the script cannot interfere with the server process, its configuration, documents or log
  files."
- **RFC 3875 3.4** lets the server "interrupt or terminate script execution at any time and without
  warning" after an error.
- **RFC 3875 4.1.5 and 4.2** (the path after the script's name, a body the script does not read) are
  kept as they were.

## 3. How others do it

| | who starts the script | what root reads | what went wrong there |
|---|---|---|---|
| Apache and lighttpd, as installed | the web server's account runs it | nothing | a script has all the server has; `www-data` owns no configuration and has no control socket, `agensio` has both |
| Apache's `mod_cgid` | the web server's account, through a small process of its own, because copying a large server for each script is expensive | nothing | as above |
| Apache with suEXEC | a program that is root at every start, one for each request | the script's name and the environment, and it checks the files as root | a race between check and use, CVE-2007-1741; Apache's manual advises most administrators against it |
| OpenLiteSpeed's `lscgid` | a root process, a copy of it for each script | **the whole request head**, and a key it checks, before it becomes the account | nothing known to us; the same design as ours but for this |
| php-fpm | a root process starts the workers | not the request, but memory it shares with the workers | CVE-2021-21703: a worker wrote that memory, and root followed it |
| OpenSSH since 9.8 | a small listener that starts another program for each visitor | nothing | made so that little code is there while it waits for visitors |
| nginx, Caddy | no CGI: `fcgiwrap` and a service for each site | nothing | tested behind agensio: `/cgi-bin/report.cgi/2026` is 404, and a script goes on running after its timeout |

Two lessons decide the design. What broke elsewhere was root **trusting** something that a less trusted
side could write: a path, shared memory. And OpenSSH made its waiting part small by starting a program
afresh instead of copying a large one.

## 4. What was built

**One small process, `agensio cgi-starter`, starts the scripts.** It is agensio's own program started
afresh, so it holds nothing of the server's memory: no key, no configuration, no connection. It runs
only while a site has a CGI location (`src/services/cgi_starter.*`).

The site's existing `user` decides, for CGI as for PHP. No new configuration key.

```toml
# /etc/agensio/sites.d/tools.example.com.toml
[[site]]
server_name = ["tools.example.com"]
user = "tools"                              # PHP already ran as this account; now CGI does too
root = "/var/www/tools.example.com/web"

[[site.location]]
path = "/cgi-bin/"
alias = "/var/www/tools.example.com/cgi-bin"
cgi = {}
```

For `GET /cgi-bin/report.cgi/2026`:

1. The worker finds the script, its index and the path after it, as before. It connects to
   `<state_dir>/.server/cgi/tools.sock` and passes along two open descriptors: the script's input and
   output, and its error output.
2. The process accepts the connection and makes a copy of itself. The copy becomes `tools`, with that
   account's groups, for good (it tries to become root again and gives up if that works).
3. Only then does it read: the two descriptors, then the script's folder, name and variables, from the
   script's own input. It starts the script, whose input goes on with the request's body.
4. The answer comes back over the script's output. The queue, the limits, the timeouts, the buffering
   and the error log are the same code as before.
5. The connection of step 1 stays open while the script runs. When the worker closes it (a timeout, a
   visitor who left), or the server ends in whatever way, the process ends the script with everything
   it started. When the script ends first, the process closes it, and that ends the answer.

**The rule: as root it reads nothing that comes over these sockets.** What root does for a request is to
wait, to accept, to copy itself, and when the script has ended to note it and close. Its accounts are on its
command line, given once. Another list of accounts is another process, which takes the sockets over; the
one before ends with its last script.

**Who starts it.** The root helper, which looks after the php-fpm pools at the same moments: at a start,
and at a reload that adds or removes an account. Without the helper (`[control] provision = false`) the
server starts it before it gives up root; a new account then waits for a restart, and the reload says so.

**The sockets.** One for each account, `root:agensio` `0660`, in a folder of root's (`0750`) below
`<state_dir>/.server/`, which only the server's account can enter. Another site's account cannot ask for a
script.

**A server that is not started as root** cannot become another account. It uses the same process
without the change of account, so there is one way to start a script and not two. The sockets are then in
a private folder of its own below `$TMPDIR` or `/tmp`, removed when the server ends. `agensio -t` and the
error log say whose account the scripts have.

**What is refused** where the server is started as root (a hosting rule, `docs/configuration.md` 11: such a
site file is set aside and the other sites go on; in the main file the start is refused):

- a site with a CGI location and no `user`, with the line to write;
- a `user` or `group` that is root's;
- a folder of scripts that another account owns or may write in;
- in a site file that the server's own account can change (the control plane's are such files,
  `docs/configuration.md` 8c): a `user` that was not made for sites, which has a nologin shell and
  `<state_dir>/NAME` as its home, and a `group` that is not that account's. A file that root alone can change, its
  folder too, names any account but root's.

## 5. What can be promised, and what not

**Nothing that a visitor or a site's program sends is read by code that is root**, so there is nothing in it
for them to break. This is a rule with tests. `tests/cgi-user.sh` connects as the server's account and looks
at the process that waits for the first byte: it is the site's account already, with no capability. Then
it sends eleven requests that are none, and the root process goes on. The kernel's record of the calls
(`strace`, by hand) shows the same: the first read comes after the change of account.

**No program is free of mistakes.** What is left to go wrong as root is about 200 lines that open the
sockets, accept, copy and wait, and the kernel's own calls.

**A taken-over `agensio` process** can have a program run as the account of a site, as it can through a site's PHP
pool, which has the same rule about accounts since the same version: the server is what asks for the scripts. It cannot have one run as root, nor as a person's account or with
the group of the disks, which would be as good as root: it can write a site file, and that is what the last rule of
section 4 is for. An independent reading of the code found that rule missing, before release.

**The files are judged as they are read.** Whose file it is and what it says are asked of one open file, so
another one put in its place meanwhile changes neither.

## 6. What it costs

No other request passes through changed code. Counted all the same: a cached file, a PHP page and a proxied answer take
the instructions they took, 0 to 37 apart in 6,000 to 21,000 (`bench/results/proxy-count-20261231-055006.md`).

| file cache | | a script's answer after | a page asked for meanwhile, 99 of 100 within |
|---|---|---|---|
| empty | before | 421 µs | 142 µs |
| empty | now | 352 µs | 31 µs |
| 1.4 GB | before | 16,288 µs | 6,461 µs |
| 1.4 GB | now | 357 µs | 31 µs |

`bench/cgi.sh`, `bench/results/cgi-start-20261231-054921.md`: whole requests, one at a time, one worker. The process
that copies itself is small, so a full cache costs nothing any more. It holds 1 MB of memory of its own,
and runs only while a site has a CGI location.

## 7. Other ways, and why not

| way | why not |
|---|---|
| Take CGI out of agensio | The least code and the safest. Then an old tool needs `fcgiwrap` and a service of its own for each site |
| Refuse CGI and let `fcgiwrap` run the scripts | Section 3: the path after the script is lost, a timeout does not end the script, and each site needs its own units |
| Let the root helper start the scripts itself | It does one thing at a time and holds the approvals' state; a visitor's request never reached it, and does not now |
| One long-lived process per account, without root | One more process for each account, and a script of that account can end it |
| A program that is root at every start, as suEXEC | Any local account can start such a program |

## 8. What else changed

- **An answer ends when the script ends.** A script that left a job in the background held the answer until the
  job ended or the timeout came: a script that wrote its answer at once got a 504 after 2 s in the test. Now it
  is answered at once and the job goes on. A script that closes its output and works on has ten seconds for it,
  as before.
- **A timeout, a visitor who leaves and a stop of the server end what the script started too.**
- **A script that cannot be started says why**: `connect_error (Permission denied)` in the error log. A file without
  its execute bit was "the script exited without printing a header block".
- **A script's last words are in the error log.** What it wrote to its error output just before it ended was mostly
  lost: of 1,500 small scripts that write one line there, 154 and 165 lines were logged. Now all are.

Tests: `tests/cgi-user.sh` (as root, 56 rows; 31 of the first 40 failed before the change), unit
`test_cgi_scripts`, and as before `tests/cgi-start-fails.py` and the CGI rows of `tests/integration.sh`.

## 9. The owner's decisions (2026-12-31)

1. Keep CGI and build this. Old tools (cgit, AWStats, Nagios) still come as CGI.
2. A CGI site without `user` is refused.
3. The answer ends when the script ends.
4. RFC 3875 9.5's sentence is kept as a rule in `CLAUDE.md`.

## 10. Not covered

- **macOS**: written for it, not tried. An answer ends there when the last job of the script does, as before: only
  Linux keeps what a script wrote when the reading side is closed.
- **A site's account that the administrator put into the server's own group** reads what that group may, the other sites'
  pages and password files, and connects to their php-fpm sockets, with PHP as with CGI. It cannot ask for a script (the
  folder's parent is the server's account's alone). No rule refuses such a site.
- **When the process itself is killed** (by hand, or by the kernel for want of memory), scripts are a `502` whose
  error-log line says to reload, which starts it again. It is not started again by itself: no way that it ends was
  found.
- **A script that leaves its process group on purpose** (`setsid`) is not ended with it.
