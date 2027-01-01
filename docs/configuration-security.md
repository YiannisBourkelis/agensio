# Who may decide what: agensio's configuration files

agensio starts as root and then works as an ordinary account. Its configuration is written partly by root, partly by
agensio itself on behalf of an administrator or an AI agent. This page says whose each file is, what each may decide,
what root does with it, and how to see whether a server is as it should be. The rules themselves, with every detail, stay
in the sections it links to.

One sentence holds all of it: **what a file may decide depends on who can change that file, not on who wrote it.**

## 1. The files and whose they are

As the packages install them. `agensio` is the account the server works as (`[server] user`).

| file | who can change it | what it decides |
|---|---|---|
| `/etc/agensio/agensio.toml`, the **main file** | root | everything: accounts, ports, logs, limits, which other files are read |
| `/etc/agensio/sites.d/*.toml`, the **site files** | agensio's account, and so the control plane (`agensio ctl`, an AI agent through MCP) | the sites, within section 2 |
| `/etc/agensio/sites.d/<domain>.root.toml`, a **root additions file** | written by root; its folder is agensio's | locations no field of the control plane covers ([configuration.md](configuration.md) 15) |
| `/etc/agensio/root.d/*.toml`, optional, **your own site files** | root | sites that need more than section 2 allows ([configuration.md](configuration.md) 11) |
| `/etc/agensio/env/<domain>.env`, a site's secrets | root; the root helper writes it | variables for the site's application and its tasks |
| `/etc/agensio/auth/<domain>.users` | root; the root helper writes it, agensio reads it | who may log in on a password rule ([auth.md](auth.md)) |
| `/etc/agensio/approvers/NAME.totp` | root; only the root helper reads it | who may approve a change ([approvals.md](approvals.md)) |
| `/var/lib/agensio/` | agensio's account; each `<account>/` below it is that site's | certificates it fetched, uploads, PHP's temporary files |
| `/var/log/agensio/` | root; its `sites/` is agensio's | the server's logs; one log for each site |
| `/var/www/<domain>/` | the site's account | the site's own files |

The current folder is never one of them (since 0.1.0-alpha.176): without `-c`, agensio looks in the system's places only.
Root may be standing in a site's folder, and that site's account could have put an `agensio.toml` there.

## 2. What a site file in `sites.d` may not do

Whoever takes over agensio's account can write there. So such a file decides about its site and never about the host.
"Another file" below means the main file, or a file in a folder that root alone can change.

| it may not | what happens | where |
|---|---|---|
| hold another table than `[[site]]`: no `[server]`, `[log]`, `[control]`, `include` | set aside | [configuration.md](configuration.md) 12c |
| name a person's account or a system account as `user`, or a `group` that is not that account's; only an account made for sites | set aside, where root would run something as that account | 11 |
| name an access log outside `/var/log/agensio/sites/` | set aside | 8c |
| name a certificate or key that agensio's account cannot read | set aside | [tls.md](tls.md) 3.2 |
| have a name that is no host name (a port, a `/`, a space, a last dot) | set aside | [configuration.md](configuration.md) 1b |
| put a line break or another control character in a value | set aside | the start of [configuration.md](configuration.md) |
| have its folder inside one of agensio's own (`.trash`, `.history`) | refused by the commands and by the root helper | 15 |
| be a link to itself or into a closed folder, larger than 16 MB, or have more than 128 tables inside one another (a pipe, a folder or a link to nothing counts as no file) | set aside | 12c |

**Set aside** means: this site is not served, or goes on in the version that ran, and every other site is served. The
error log, `agensio -t` and `health` name the file and the reason.

What it may do is a lot: choose the site's folder, its application, its rules. It can switch a site's protections off. That is
why these changes wait for a person's code when they come through the control plane (section 5).

## 3. What root does with these files

| when | as root | what keeps it safe |
|---|---|---|
| the start | binds the ports, opens the logs, reads the certificates and keys that a file of root's names, prepares `/var/lib/agensio`, then gives root up for good | below a folder that is not root's no link is followed; what a file in `sites.d` names is read as agensio's account |
| while it runs, the **root helper** | makes a site's account and folders, writes PHP's pools, writes the secrets and password files, runs a task as the site's account | a short list of requests, each checked again there; it reads the configuration from disk itself; it opens no port and no socket others can reach |
| for each CGI script, **`agensio cgi-starter`** | starts it as the site's account | it reads nothing a visitor sends before it has given root up |
| a command you type: `agensio -t`, `agensio pools`, `agensio ctl site-unit --out` | reads the configuration, writes the file you named | what is written is made from the files on disk, never from what the running server answers |
| a line agensio prints and you paste | what the line says | every name in it is one word of the shell; it follows no link that a site's account could have placed on the way |

A PHP page, a CGI script, a task and an application's unit run as their site's `user`, never as root and never as
agensio's account.

## 4. How a file is judged

1. The main file is read first. An error there stops the start, or refuses the reload and changes nothing.
2. Each site file is read alone. One with an error is set aside.
3. Two files that claim one name: the one that is served keeps it. The main file never yields.
4. The rules of section 2, the certificates and the logs are checked, each for its own site.
5. On a reload the PHP pools are tested by php-fpm. A site whose pool is refused is set aside alone, with php-fpm's message.
6. Only then do the workers change over, all at once. A request that has begun ends with the configuration it began with.

`agensio -t` does the same without changing anything, and the packaged unit runs it before every start. Run it as root: another account
cannot read every key, and it says so then.

## 5. Changes through `agensio ctl` and an AI agent

- **Who may ask.** The kernel tells agensio which account is at the other end of the control socket. `root`, agensio's account
  and the groups in `[control]` have a role, everybody else is refused, and so is agensio's own process.
- **What waits for a person.** agensio works out the site as the change would leave it and compares it with the site as it is.
  Where other files would be served or run, another program or account would answer, a protection would cover less, or
  visitors would be sent elsewhere, nothing happens until a person types a code from their phone. The list is in
  [approvals.md](approvals.md) 1.
- **What is written.** A site's file is written whole and put in place in one step, or not at all. A file somebody edited by
  hand is noticed, and an update that would lose the edit waits for a code.
- **What is not in the interface.** An account, a log's path, a file of root's, a unit's text, a command line. Where only
  root can do it, the answer holds `run_as_root` lines. They are the server's words: read them as you would any
  command before you paste it.

For an AI agent: never edit a file in `sites.d` that starts with `# agensio:managed`. What no field covers is a root additions file,
which the user writes. An answer with `run_as_root` means that agensio waits for the user, and that nothing was changed for you to
report as done.

## 6. Is my server as it should be?

As root:

```sh
agensio -t --strict                                    # exit 0: no site file is set aside; read its warnings too
ls -ld /etc/agensio /etc/agensio/agensio.toml /etc/agensio/sites.d
find /etc/agensio ! -user root ! -path '/etc/agensio/sites.d*' # prints nothing: only sites.d is agensio's
find /var/lib/agensio -maxdepth 3 -type l              # prints nothing: no link there
agensio ctl health                                     # the findings below
```

| finding in `health` | what it says |
|---|---|
| `root_file_writable` | somebody other than root can change the main file, its folder, or another file that root loads |
| `site_file_held_back` | a site file was set aside, with the reason |
| `hosting_rule` | a site breaks a rule of [configuration.md](configuration.md) 11, with the path, its owner and the fix |
| `site_account_in_server_group` | a site's account is in agensio's group, and so reads every site's files |
| `tls_key_unreadable` | agensio's account cannot read a key; a site in `sites.d` will not start with it |
| `log_path_link`, `log_path_refused` | something stands in place of a log |
| `credential_exposed` | other accounts can read a site's password file |
| `site_env_unsafe`, `approver_file_unsafe` | the same, for the files root keeps |

The packages' layout again, after a `chown -R` that went too far:

```sh
chown -R root /etc/agensio && chown agensio /etc/agensio/sites.d && chmod -R go-w /etc/agensio
```

## 7. What is left to you

**Somebody who has taken over a site's account** has that site: its files, its database password, its PHP. The rules above keep
them from the other sites, from agensio and from root. Two things weaken that: the account in agensio's group (`health` says
so), and an application on a unix socket that relies on nothing but agensio's rules
([configuration.md](configuration.md) 11, "What a unix socket keeps apart").

**Somebody who has taken over agensio's account** has every site: agensio reads their files, holds their keys, sees their
visitors' passwords and can change what each serves. Approvals do not hold then, since it is the server that asks for the
code. What the rules keep from them is root, the accounts of people, the main file, the server's own logs and the
approvers' secrets. With nginx, Apache httpd, lighttpd and Caddy a taken-over server account reaches every site too, since one
process serves them all. One thing is more here: their site files are usually root's, while agensio's account can write in
`sites.d`, which is what lets `agensio ctl` and an agent manage sites. A change made there stays after a restart, so after such
an event read the files in `sites.d` as well.

**What no program can judge for you:**

- a file you move from `sites.d` to a folder of root's: read it first, its lines may be somebody else's;
- a `run_as_root` line, and a change you approve: read it, then type;
- an address in `upstream`: agensio takes what answers there, whoever that is;
- the approvals of a server that was started without the root helper (`provision = false`): it checks the codes itself.

## 8. What the RFCs say

Very little: how a server is configured is outside the protocols. Three passages touch it.

- **RFC 3875 9.5** (CGI): a script often runs as the server's own account, and "It should therefore be ensured that the script
  cannot interfere with the server process, its configuration, documents or log files." Hence a CGI script runs as its site's
  account.
- **RFC 9110 17.3**: an origin server "needs to avoid accessing names that have a special significance to the system", and
  names as one of the aims of such attacks the "disclosure of configuration and source files that are not meant to be
  served".
- **RFC 3986 3.2.2**: what a host may look like. A site's name is one, because a request's `Host` is compared with it, and
  because it becomes the name of a file.

The other rules are common practice of programs that start as root: `sshd`'s check of the folders above
`authorized_keys`, Apache httpd's advice that its logs' folder be root's, suEXEC's rule that a program and its folder
belong to the account it runs as.

## 9. For developers

A new key, field or file goes through these questions. Each has its function: use it, never a second copy of the check.

| question | the rule | what to use |
|---|---|---|
| Whose word is this? | A value from a site file decides about root's work only when `SiteConfig::server_file` is empty, that is, when root alone can change the file | `rootpath::safe_path`, `named_by_server`, `account_refusal` for whatever runs as a site's account, `server_lacks` for a file only root can read |
| Does root touch a path an account can change? | Walk it by descriptor, follow no link, set owner and mode on the descriptor | `services/root_paths.hpp` (`open_dir`, `prepare_dir`, `open_file`, `read_text`) |
| Is the value written into another program's file? | One line, and in that program's own form | `check_one_line` at the load, `ini_text`, `php_size`, `appenv`'s and the unit's own quoting |
| Is it a name that becomes a file's? | A host name in the form the router compares | `check_site_name`, `control::site_file` |
| Is it a site's folder? | Never one of agensio's own, never one that holds more than the site | `provision::site_dir_problem`, `kept_folder`, `holds_more` |
| Does it print a line for root? | Every name is one word, no link is followed | `services/root_commands.hpp` (`shell_word`, `change_command`, `layout_command`) |
| Does root load what is written? | The text is made from the configuration on disk | `write_root_file` in `main.cpp` |
| Is it a field of the control plane? | A row that says which kinds of value it takes and whether it waits for a code; `test_every_field_has_its_approval` fails without one | `control::request_fields`, `site_approval_reasons` |
| Does it change a site's file? | One writer, whole or not at all, undone when the reload refuses it | `control::SiteFileChange`, then `reload_async` |
| What if this one file is odd? | It stops its own site and nothing else | `read_site_file`, `HeldBack`, `rootpath::read_text` (a pipe is refused, a size is bounded) |

Tests that keep it so: `test_no_key_takes_a_line_break` (every key of the reference table), `test_every_field_has_its_approval`,
`test_root_commands` (each printed line is run in a shell, with odd names and with links in the way), and as root
`tests/provision.sh`, `tests/start-links.sh`, `tests/cgi-user.sh`, `tests/pools.sh`, `tests/isolation.sh`.

What was found and fixed here is in `docs/security-findings.md` (the source repository), kinds K, L, M, N and P; the control
plane's rules, row by row, are in [security-control-plane.md](security-control-plane.md).
