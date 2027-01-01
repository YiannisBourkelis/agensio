# Changelog

## 0.1.0-alpha.177 (2027-01-01)

- **Security: a site of an application that is deleted and made again without its rules waits for a person's code.**
  The entry of alpha.176 about what a site becomes said so for every site. It held for static and PHP sites only. A site whose
  application runs from its folder (`rails`, `node`, `django` and the like) could be deleted and made again over the same
  files at once, and without the address and password rules it had: agensio gives such a site its port, so nothing in the
  request waited. Now a new site of this kind waits too when its folder is not empty. Two neighbours are closed with it.
  The port of a site that is disabled stays its own; before, a new site could be given it, and its visitors then reached the
  application once the other site was enabled. And a site brought back from the trash waits when another site has its
  application's port by now. An account with the admin role could do it, such as an AI agent that manages the server; never a
  visitor. Reported by the test VPS (alpha.176, F2). No RFC speaks of it. No request goes through changed code.
  Nothing to configure.
- **An account deleted while its site stays is named, with what follows and what to do.** php-fpm does not start while a pool
  names an account that does not exist, and then no PHP site of that version answers, which shows at the next reboot. agensio
  said only that the account does not exist and that the other sites are not affected, its fix for the stopped php-fpm was to
  start it, which fails, and `agensio pools` said `pools up to date`. Now the error log at a start, `agensio -t`,
  `agensio pools` and health name the account, say that no PHP site of the version answers, and give the steps: create the
  account or delete the site, then `agensio reload`, then start php-fpm. agensio repairs nothing by itself there: which
  accounts exist is the administrator's. Reported by the test VPS (alpha.176, F1). No request goes through changed code.
  Nothing to configure.
- **Naming the PHP files that run waits for nobody where every one ran.** On a site with `app = "php"` or `"wordpress"` every
  `.php` file runs until `rules.entry_points` or `rules.script_dirs` names which ones do, as health advises
  (`php_any_script_runs`). That change only takes scripts away, and waited for a person's code all the same. Now it is made at
  once. It waits as before when the site names some already, when `rules.front_controller` changes with it, on a preset that
  runs only some files itself, and on a site with a file of root's additions, whose locations may keep a script from running.
  Reported by the test VPS (alpha.176, R1). No request goes through changed code. Nothing to configure.
- **`memory_limit = -1` through the tools is refused with the reason.** A site's own file may give PHP no memory limit with
  `"-1"`. The setting `memory_limit` of a managed site never took it, since root's ceiling (`[control] site_limits`) would hold
  nothing then, but the answer was "not a size". It says now that no limit is above the ceiling, and up to which size one may
  go. The manual said, too, that agensio does not check for a site's account in the server's own group; it warns of one since
  alpha.176 (`site_account_in_server_group`), and the sentence says so. Reported by the test VPS (alpha.176, R2 and F4).
  Nothing to configure.
- **Security: a CGI script gets each variable once.** A location can give its scripts variables of its own
  (`cgi = { env = { ... } }`). One with the name of a variable that agensio sets for each request (`REMOTE_USER`, `HTTPS`,
  any `HTTP_...`) was added beside that one, and which of the two a script saw was up to its language: a shell takes the
  last, Python and Perl the first. So a field sent by a visitor could win over the value the administrator wrote for
  `HTTP_X_KEY`. Now such a name is refused when the configuration is loaded, with the name in the message. A `PATH` in `env` takes
  the place of agensio's own; before, a shell did not see it. RFC 3875 4.1 gives a variable one value, and 4.1.18 gives every
  `HTTP_...` to the visitor's fields. Apache's CVE-2025-65082 is of the same kind, and agensio was asked about it. PHP,
  proxied applications and files were never affected, and no request is slower: it is decided when the file is loaded.
  **Before you update:** look for such a name in your CGI locations (`grep -rnE "env *=|cgi.env" /etc/agensio`) and give it another
  one. A site file that has one is set aside until it is corrected, and the other sites go on; in `agensio.toml` itself the
  start is refused. `HTTPS` behind a proxy comes from `trusted_proxies` (`docs/configuration.md` 13).

## 0.1.0-alpha.176 (2027-01-01)

- **Over HTTP/3, a table instruction that can never be taken closes the connection; it was waited for.** A client may ask
  the server to remember header fields of its requests, in a table of at most 4 KB (QPACK). When it announced a text
  longer than that table can ever hold, or a number above 32 bits, such as a table of 10,000,000,000 bytes, agensio took the
  instruction for one whose rest is still on its way, and the connection stood until it had been idle for long enough. Now it
  is closed at once with the error the protocol has for it (`QPACK_ENCODER_STREAM_ERROR`; `QPACK_DECODER_STREAM_ERROR` for
  such a number among the client's acknowledgements), as RFC 9204 7.4, 4.3.1 and 4.4.3 require. An instruction that is only
  late is waited for as before. No browser sends either, nothing could be harmed by it, and no request is slower.
  Nothing to configure.
- **Security: an HTTP/3 client that moves to another address is known by the new one.** A connection over HTTP/3 goes on
  when its client's address changes, as a phone's does from wifi to its network. The answers followed it, but address
  rules, both logs, fail2ban behind them and what an application is told (`REMOTE_ADDR`, `X-Forwarded-For`, `X-Real-IP`)
  kept the address the connection had begun with, for as long as it lasted. Now they go by the new address for every
  request that begins after the move; one that had begun keeps the address it began with. The new address counts only once the
  client has answered a question sent there, never on the word of a packet, whose source anybody can write: RFC 9000 9.3.1,
  and what nginx's CVE-2026-40460 was about, which agensio did not have. HTTP/1.1 and HTTP/2 were never affected: a
  connection there cannot move. No request is slower. Nothing to configure.
- **Security: an HTTP/3 connection finds its way back from an address where nobody answers.** When a packet of a
  client comes from a new address, agensio sends its answers there and asks whether the client is there. Without an
  answer it must go back to the last address that gave one (RFC 9000 9.3.2). It did not: somebody on the way who
  copied one packet of a client and sent it from another address first drew the answers away for good, unless the
  client sent something more itself. Nothing could be read by it, since every packet is encrypted, and at most three
  times the size of the copied packet was sent there, but a download stood still. Now the question is given up after
  about three seconds (8.2.4: three probe timeouts), and what was sent meanwhile is sent again to the client. HTTP/1.1
  and HTTP/2 were never affected. No request is slower. Nothing to configure.
- **And it does so at once when the client is still there.** At such a move the address the client had before is
  asked too, as RFC 9000 9.3.3 requires, and a client that is still there answers: a download whose answers one copied
  packet had led away goes on in a fraction of a second, no longer after three. It is one packet of 1,200 bytes
  each time a client's address changes, and nothing for a request. Nothing to configure.
- **Security: a change to a site that is set aside waits for its approval whatever the site is called by.** When a site's
  file cannot be used at a start or a reload, for instance because its certificate is missing, agensio sets that site aside and
  serves the others, and `site_update` can still change it. A change that takes a protection out (a password or address rule,
  a refused path) or touches the rewrite rules waits for a person's code. For a site set aside it waited only when the request named
  the site by its domain as written: by an alias, or in capitals, the change ran at once, and the site came back without
  the protection. Only an account with the admin role could do it, such as an AI agent that manages the server; never a
  visitor, and never while the site was served. It was so since 0.1.0-alpha.120, where approvals began. Now the check
  and the change find the site by the same lookup. Found by asking agensio about Caddy's GHSA-gx7w-56w6-g48x. No RFC speaks of it,
  no request is slower. Nothing to configure.
- **Security: `forward_user` is gone; `request_headers` tells an application who logged in.** An application behind agensio, such
  as Grafana, can take its user from a request field. A password rule had the key `forward_user` for it, which dropped a visitor's
  own copy of that field, but only on the paths where the rule asked for the password. On a site where other paths needed none
  (`open = true`, or a rule for one folder), a visitor could write the field there and be any user to such an application. It was so since
  0.1.0-alpha.58, over every protocol, and only where a site file written by hand had the key: a managed site's rules do not
  take it. Found by asking agensio about Caddy's CVE-2026-30851. Now the existing key does it, with a new variable:
  `proxy = { request_headers = { "X-WEBAUTH-USER" = "$remote_user" } }`. A field set there replaces the visitor's own on every path;
  where nobody gave a password it is not sent. PHP is told by `REMOTE_USER` as before, which no visitor can write. **Before
  updating, look for the key**: `grep -rn forward_user /etc/agensio`. A site file that still has it does not load, and its site is not
  served: take the line out of `[[site.auth]]` and write the `proxy` line above into `[[site]]`.
- **A field of `request_headers` whose variables hold nothing is not sent.** It went to the application empty, as `$host` for a
  request over HTTP/1.0 that names no host. `Host` itself is always sent, as RFC 9112 3.2 asks.
- **Security: no site leads its visitors to agensio's control socket.** That socket takes the commands of `agensio ctl` and
  of an AI agent, and the account agensio runs as is an administrator there. A site whose application was that socket, by a
  wrong `upstream` or by an application behind a unix socket that somebody had taken over, gave its visitors those
  commands, all but the ones that wait for a person's code. Now the control socket refuses agensio's own process, which connects
  there only for a visitor. `agensio ctl` and the MCP server work as before, and nothing is asked of an ordinary request.
  Applications on a port (`http://127.0.0.1:3000`) and PHP could not be used for it. Found by asking agensio about Caddy's
  CVE-2026-27589.
- **Security: a new site on a unix socket waits for approval.** `site_create` with `upstream` `unix:/path` answers
  `pending: true`, as one with an application off the host does: agensio may open a socket that the one who asks may not.
- **Security: a CGI script runs as its site's account, no longer as the server's.** A PHP page has always run as the
  site's `user`. A CGI script (`cgi = { ... }` in a location) ran as the account of agensio itself, as the manual warned,
  so somebody who took over one old script had the server's configuration, the control socket and every site. Now `user`
  decides for both, as RFC 3875 9.5 asks: a script must not be able to interfere with the server, its configuration or its
  log files. A small process of root's starts the scripts, `agensio cgi-starter`, and only when a site has a CGI location.
  It reads nothing that a visitor or a site sends: a copy of it becomes the site's account first, and reads then. It was
  so since CGI began, and only servers with a CGI location are concerned. **Before updating, look for one**:
  `grep -rnE 'cgi *=|"cgi"' /etc/agensio`. Where agensio is started as root such a site needs its account, `user = "NAME"`
  in its `[[site]]` (a managed site: `agensio ctl site-update DOMAIN --user NAME --yes`), and the folder of its scripts
  must belong to that account or to root and be writable by nobody else. Without that the site is not served, the others
  are, and `agensio -t` says what to write. A site file that agensio itself can change, as the control plane's are, names
  only an account made for sites (a nologin shell, its home below agensio's state folder); the main file names any
  account but root. A server started by an ordinary account goes on running scripts as that account, and says so. No other
  request goes through changed code. Nothing else to configure.
- **Security: a site file that agensio can change names only an account made for sites.** Where agensio is started as root,
  root makes a site's PHP pool from the `user` and `group` in its site file, and installs its application's service from
  them. The folder of these files, `sites.d`, belongs to agensio's own account, so that the control plane can write there.
  Somebody who had already taken over agensio itself could have named a person's account there, or a group like `docker`,
  and would have been as good as root. No visitor and no site could do it. Now such a file names an account made for sites, with a
  nologin shell and its home below agensio's state folder, and a group of that account, as CGI sites do (the entry
  above); the main file names any account. `agensio ctl site-create` has always made such accounts. **Before updating,
  look at yours**:
  `grep -rhoP '^\s*user\s*=\s*[\x22\x27]\K[^\x22\x27]+' /etc/agensio/sites.d | sort -u | xargs -n1 getent passwd`. A PHP site
  whose account has another home than `/var/lib/agensio/NAME`, or a login shell, is not served after the update; the others
  are, and `agensio -t` says why. Another home is put right as root with `usermod -d /var/lib/agensio/NAME NAME`, which
  changes the account's entry in `/etc/passwd` and moves no file. For an account somebody logs in with, give the site one of
  its own, or put the site into the main file. A static site may keep any account. A dry run of `site-create` and
  `site-update` says it too (`account_not_for_sites`). No RFC speaks of it. No request goes through changed code, and a reload of 2,000 PHP sites
  takes as long as before (`bench/results/accounts-20261231-131536.md`).
- **Security: a site file counts as root's own only in a folder that root alone can change.** Two things are for root's own
  site files: a log anywhere on the disk (`access_log`), and the account of a person for a site's programs (the entries above).
  agensio took a file for root's when it belonged to root and nobody else could write to it, in `sites.d` too. That folder belongs to
  agensio's own account, and whoever can write to a folder can move a file of root's into it. So somebody who had already
  taken over agensio itself could have had root make a log file at a place of their choice; no visitor and no site could do it. It was so
  since 0.1.0-alpha.129. Now the folder and every folder above it must be root's alone too, as `sshd` asks for its key
  files, so nothing in `sites.d` counts as root's own. The site files that agensio and `agensio ctl` write are not concerned.
  **Before updating, look at the ones you wrote yourself**:
  `grep -rnE '^ *access_log *=' /etc/agensio/sites.d | grep -vE '/sites/|"off"'`. A site whose log lies elsewhere is not served after the
  update; the others are, and `agensio -t` says why. Put it into the main file, or into a second folder that is root's and that the
  main file includes, `include = ["sites.d/*.toml", "root.d/*.toml"]` (`docs/configuration.md`, 11). A root additions file
  works in `sites.d` as before; for a site of the main file or of such a folder it belongs into that folder (a site of the
  main file that has a person's account and additions in `sites.d` stops the start, and the error names the file). No RFC speaks
  of it. No request goes through changed code. With 2,000 PHP sites a reload takes as long as before (2,037 ms, 2,034 before) and
  a start 1,655 ms, 1,634 before (`bench/results/accounts-20261231-164035.md`).
- **Security: the configuration is never looked for in the current folder.** Without `-c`, `agensio` and its commands (`-t`,
  `reload`, `pools`, `protection`, `ctl`) looked first for an `agensio.toml` in the folder they were started in. A site's account
  can put one in its own folder, and an administrator who stood there as root and typed `agensio pools` or `agensio -t` had
  root do what that file said, up to running a program of the account's. No visitor could do it, and nothing happened unless root
  typed the command there. It was so since the first release. Now only `/etc/agensio/agensio.toml`, `/usr/local/etc/agensio/agensio.toml` and
  `/opt/homebrew/etc/agensio/agensio.toml` are looked for, whoever runs the command. **A configuration anywhere else needs
  `-c FILE`**, on a developer's machine too. An installed server has its file in `/etc/agensio` and nothing changes there. No RFC
  speaks of it, no request is slower.
- **Security: a site's name is a host name, and no value of the configuration holds a line break.** `server_name` took any text. agensio
  names a site's folders after it and writes it into files of other programs, which root makes: fail2ban's jails and systemd's
  units. Somebody who had already taken over agensio's own account could write a site file whose name held a line break, and so put lines of
  their own into fail2ban's configuration the next time root made it, or whose name was a path, and be given that folder at the next
  start. No visitor and no site's account could do it. Now a name is what a browser asks for: a host name as the DNS has them (RFC 3986 3.2.2,
  RFC 1123 2.1), an IP address, `"*.example.com"` or `"*"`; and no key, whatever it is for, takes a line break or another control
  character but a tab. A site file with such a value is set aside, the other sites are served, and `agensio -t` names the line.
  **If a site is set aside after the update for its name**: a port (`example.com:8080`), a final dot or an international
  name not in its `xn--` form was accepted before, and no browser ever asks for such a name. `site_create` and `site_update` refuse such a text
  before anything is written, with the field's name. No request is slower.
- **Security: root's additions to a site cannot be disabled or deleted as if they were a site.** They are in
  `sites.d/example.com.root.toml`, beside the site's own file. `site_disable` and `site_delete` for a site called
  `example.com.root` moved that file away, and with it what root had added, without a person's code. Now both refuse it, and
  no site can be given a name that ends in `.root`. Who could do it: an account with the admin role, such as an AI agent that
  manages the server.
- **Security: deleted sites stay root's, and their trash follows no link.** `site-delete --files` moves a site's files into
  `/var/www/.trash`, a folder that only root can open. A new site could be created with its own folder in there: that folder was then the new
  site's, and it sent the deleted site's files to whoever asked, PHP files as text, with a database's password where one stands in them.
  An account with the admin role could do it, such as an AI agent that manages the server, without a person's code. And when root
  moved a site's files into the trash or back, it followed links in folders that agensio's own account can change, so somebody who had already taken over
  agensio could have had root move other folders. No visitor and no site's account could do either. Now no site has its
  folder in one directly below `sites_root` that begins with a dot, for whatever root does there; and the trash
  refuses a link on its way, names it and moves nothing. `/var/lib/agensio` and `/var/log/agensio` may be links themselves, as
  before: only root can put those there. No RFC speaks of it, no request is slower. Nothing to configure.
- **A delete that is refused at its end brings the files back.** When the configuration could not be loaded after `site-delete
  --files` had moved a site's files, for a mistake somebody else had just made in it, the answer said that all was put back,
  and the files stayed in the trash. Now they come back with the site; where that is not possible, the answer says so
  and how to bring them back. The same for a move that fails halfway: what cannot be put back is named and kept.
- **A site without an account of its own is deleted without the server's access log.** Such a site writes to the log that the
  server and all others like it share, `/var/log/agensio/access.log`. `site-delete --files` took that log and its rotations into
  the trash with the site, where they were removed after 60 days: the other sites' lines were gone from `agensio ctl logs`,
  and fail2ban read a log that nobody wrote to. Now only a log that is the site's alone goes with it. A server on which every site
  has its account never met this.
- **A site comes back from the trash with working folders.** When a second site of the same account had been deleted after it,
  the account's folder below `/var/lib/agensio` was gone, and `site-restore` made it again as root's: the site was served, but
  every task of it was refused (`belongs to uid 0`). Now it is the account's again. And an entry of the trash
  is said to be removed only when all of it is, also what stands on another disk.
- **A site file larger than 16 MB is set aside.** The other sites are served, and `agensio -t` says why. Before, it was read
  into memory whatever its size. No site file comes near it.
- **Security: what a site becomes decides whether a change waits for a person's code.** `site_create` and `site_update` looked at the
  fields of a request one by one, so a change nobody had thought of ran at once: an address or password rule made to cover its own
  page alone (`match: "exact"`), a new rule that opens part of what another one covers, the password over plain HTTP, a
  site's PHP requests sent to another machine (`php_socket`), another site's account (`user`), another domain's name given as
  a text and not a list, a site deleted and made again without its rules. An account with the admin role could do it, such as an
  AI agent that manages the server; never a visitor. Now agensio first works out the site as it would be, compares
  it with the site as it is by the functions that judge a visitor's request, and whatever opens more than before
  waits. **What waits now and did not before**: a new site that names its application's address, on this host too (`upstream`;
  one the server gives out itself, `[control] app_ports`, does not), `php_socket`, any change of a site's account, HTTPS turned off or
  pages over plain HTTP too, `encoded_slashes = "allow"`, more `trusted_proxies`, one more address for a site that is not on every
  address. Protections added or narrowed and all the rest run at once as before; `docs/approvals.md` 1.1 has the list. No RFC
  speaks of it, no request is slower. Nothing to configure.
- **Security: an approved change is asked again when it runs.** A change waits up to ten minutes for its code. If the site changed
  meanwhile, a password rule added for instance, the approved change could take that away with it, and nobody had been asked.
  Now it is refused when it would do more than the person read, and the answer says what.
- **A value of the wrong kind in `site_create` and `site_update` is refused.** `"php_version": 8.4`, a number, was taken for an empty
  text, and the site lost the PHP version it had been given. Now the answer names the field and what it takes: a text, `"8.4"`.
- **A full disk no longer empties a site's file.** With no room left on the disk, `site_update` put an empty file in the place of
  the site's, answered that all was well, and the site was gone. Now the new file is on the disk whole before it takes the
  place of the old one; otherwise the old one stays and the answer says why.
- **An edit by hand is not lost in silence.** `site_update` writes a managed site's file again from its first line, so what
  somebody had changed in it was gone without a word. Now such an update waits for a person's code and shows the lines that
  go, and `site_show` says `changed_by_hand`. agensio knows it by a new last line of the file, `# agensio:sum ...`; a file an
  earlier version wrote gets it with its next update, so an edit made before that is not noticed. What no field covers belongs in the
  site's root additions file, which no update touches.
- **A disabled site keeps its name.** A new site could be made under the name of a disabled one, and enabling the old one then
  wrote over the new one's file. Now `site_create` refuses the name until the site is enabled or deleted, and no command
  puts a site's file over another one. A disabled site that is deleted leaves its `.bak` like any other.
- **Two changes at the same moment do not mix.** When a second change of a site came while the first was being put in force, the
  file "restored" after a refusal could be the other change's. Now the second is refused with 409 before anything of it is done; send
  it again a moment later.
- **Security: one odd file of one site stops that site alone.** `docs/configuration.md` 12c promises it, and some things still kept
  every site down at the next start, or refused every later reload: in `sites.d` a link to itself, a link into a closed folder, or
  a file that says it adds to a site of the main file and is not root's; a pipe in place of a password file or of agensio's
  record of its site files; a certificate's key with a password, for which `agensio -t` waited; and what the entries below say. Now
  each is named, and its own site set aside or, where that is enough, served without it. It took a mistake of root's or
  somebody who already had agensio's own account, never a visitor. No request goes through changed code. Nothing to configure.
- **Security: a site file names only a certificate that agensio's own account can read.** A start reads the certificates before
  it gives root up, so a site file in `sites.d` could name a key that only root may read. That folder is the account's to write:
  somebody who had taken the server over could have it load another service's key at the next start. Now what a file
  there names is read as that account at a start too, as every reload already did. The main file, and a site file that is root's
  alone, may name any. Never a visitor's to reach. No request goes through changed code. **Before updating, look whether a
  site needs it**: `agensio ctl health` names such keys on the version you have (`tls_key_unreadable`), and after the update
  `agensio -t` says which site would be set aside, with the `chgrp` and `chmod` lines that open its key (certbot's keys are root's alone
  until you run them). Certificates that agensio gets itself (`tls = "auto"`) are its own and need nothing.
- **Security: in a line that agensio prints for root, a name is only a name.** `agensio -t`, the error log, `agensio ctl health` and
  `site_create` give lines to paste as root, such as the `chgrp` for files that agensio cannot read. A folder's name stood in
  them as it was, so one called `a; COMMAND` was a command that root ran when the line was pasted unread. A site's own account can make such a
  folder, and so can a visitor where an application lets visitors name folders. Now every name is quoted. And where a
  site's account could put a link in the way, the line begins with `find`, looks only into the folders on its way and changes
  nothing behind a link, so some lines are longer than before. No RFC speaks of it, no request is slower. Nothing to
  configure.
- **Security: files that root loads are made from the configuration file, not from the server's answer.** `agensio ctl site-unit NAME
  --out FILE` and `agensio ctl protection --out FILE` write a systemd unit, the firewall's rules or fail2ban's jail as root, and
  wrote what the running server answered. Somebody who had already taken over agensio's own account could have answered with a unit of their own, which
  systemd runs as root. Never a visitor or a site's account. Now the command reads the configuration itself, `/etc/agensio/agensio.toml` or the
  file after `-c`, and the server need not run. **If you use `--socket` with `--out`**, for a second server on the machine, name its
  file with `-c` instead.
- **The dry run of a new site says what the reload would refuse.** `site_create` with `dry_run` answered that all was well for a name that
  another site has on the same address, or for a Laravel site whose folder has no `public/` yet, and the command itself was then
  refused. Now the dry run loads the file as the reload will, as `site_update` does since 0.1.0-alpha.161, and answers `load_refused` with the reason.
- **`php_children` in `site_create` obeys the server's limit.** It is the setting `children`, and root's ceiling for that one
  (`[control] site_limits`) was not asked, so a site could be made with 5,000 PHP processes. Now both are checked alike. It is refused, too, for a site
  without PHP or without an account of its own, where it did nothing.
- **No command gives a site a folder that holds more than the site.** For a site with its files in `/srv`, in `/var/www` itself or in
  a folder with another account's site in it, `site_create` answered with a `chown` of all of it. Now it says what is wrong and names a folder that would do.
- **On Arch, `/var/log/agensio` is root's**, readable by agensio's group, as the Debian and Fedora packages have it; only
  `sites/` in it belongs to agensio. `docs/install.md` says it for an installation by hand too.
- **An address the machine does not have stops no site.** A site whose `listen` names one, mistyped or not up yet when the machine
  boots, refused the start of all of them, and `agensio -t` had said that all was well. Now agensio starts, the others are
  served, and that site is reached there as soon as the machine has the address, without a reload (Linux; the kernel's
  `IP_FREEBIND`, as HAProxy and systemd offer it). `agensio -t`, the error log and health name it (`listen_address_missing`). A
  port another program holds still refuses the start, as with nginx and Apache.
- **A site whose PHP does not come up is set aside alone.** A value php-fpm refuses, or a PHP version that is not installed, in one
  site's file refused every reload, whatever the reload was for, and kept the new pools of all sites of that version away. Now
  that site goes on in the version that ran, with its pool, the reload does the rest, and the error log and health give php-fpm's
  message. A change of that site itself, by `site_update`, is refused as before. The pool of a site whose account was
  deleted made php-fpm refuse everything too, and php-fpm would not have started again: agensio now takes it out.
- **A site's `memory_limit` reaches PHP.** A limit set with `site-update --set memory_limit=512M` was written into the site's file and
  into php-fpm's as `512MB`, which PHP does not know: it went on with php.ini's, 128 MB as PHP comes, so an import or an update that needed more
  stopped with "Allowed memory size of 134217728 bytes exhausted". A size written with its unit is given to PHP in its own form now,
  from every site file. **Nothing to do**: a site with such a setting gets the memory it names when agensio starts, so on a
  host with many of them look at what they add up to. A value that is no size and not `-1` is refused.
- **`agensio -t` asks all applications at the same time whether they answer.** It asked one after another, a second each, and
  systemd gives a start 90 seconds: about ninety applications that were down kept agensio down. Now it takes a second for up to
  256 of them, and five at most.
- **A folder's name with a `;` works with PHP.** In php-fpm's file a `;` begins a comment, so PHP was told half of the path and answered
  "No input file specified". Names with such characters are written in quotes now; a name with a single quote is refused with the
  reason. A time such as `read_timeout = inf` or `nan`, or one above a year, is refused too, and two proxied sites
  of two accounts without a `root` no longer count as sites in one folder.
- **A site's account in agensio's own group is warned of.** Every site's folder and PHP socket are open to that group, since the
  server has to read the one and connect to the other. An account put there by hand can do the same with every
  site: read its pages and scripts, and send requests to its PHP around agensio's rules. agensio never puts one
  there, but some guides for other servers do (`usermod -aG`). `agensio -t`, the error log and health
  (`site_account_in_server_group`) now name such an account and give the line that takes it out. It is a warning only: the
  site is served as before. No request goes through changed code. Nothing to configure.
- **A main configuration file that is not root's alone is warned of.** agensio starts as root and does what
  `/etc/agensio/agensio.toml` says, so whoever can change that file, or its folder, can do what root can. The packages
  install both as root's. After a `chown -R agensio /etc/agensio`, or `chmod g+w` on the folder, agensio's own account or a group could
  change them, and `agensio -t` said that all was well. Now `agensio -t`, the error log at a start and a reload, and
  health (`root_file_writable`) name each part that somebody else can change, the folders above it too, and give the line
  that puts it right (`docs/configuration.md`, 11). It is a warning only: the server runs as before. No request goes through changed code.
  Nothing to configure.
- **A CGI script's answer ends when the script does.** One that left a job in the background kept its visitor waiting until that
  job had ended, or until the 504 after `read_timeout`. Now the visitor has the answer at once and the job goes on. And a
  timeout, a visitor who leaves and a stop of the server end everything the script had started, before the script alone (RFC
  3875 3.4).
- **A CGI script that cannot be started says why in the error log**: `connect_error (Permission denied)` for a file without
  its execute bit. Before, the line said that the script had ended without a header.
- **What a CGI script writes to its error output is in the error log to the last word.** A line written just before the
  script ended was mostly lost: of 1,500 small scripts about 160 lines were logged. Now all are.
- **A script that uses up the memory no longer takes the server down with it.** The kernel ends one process when the memory is
  used up, and systemd then stopped all of agensio and started it again. The package's unit now says `OOMPolicy=continue`:
  only the script ends, its visitor gets a `502`, and the sites go on. In a test with such a script 87 of 200 pages asked for
  meanwhile failed before, none now. If agensio itself is the process ended, systemd starts it again as before. A
  unit file of your own needs the line too (`docs/install.md`, 5).
- **A CGI script starts as fast with a full file cache as with an empty one.** The web server copied the map of its whole
  memory for each script. With 1.4 GB of files in the cache a small script was answered after 16 ms, and a page asked for
  meanwhile waited 6 ms; now 0.36 ms and 0.03 ms (`bench/results/cgi-start-20261231-054921.md`).
- **A new page says whose each configuration file is and what it may decide**:
  [docs/configuration-security.md](docs/configuration-security.md), for administrators, AI agents and developers. It has the files with
  their owners, what a site file may not do, what root does with each, how to see that a server is as it should be, and what
  is left to you.
- **Security: a site file with tables nested without end is set aside like any other odd file.** The library that reads TOML had
  no limit for them, and one such file in `sites.d` kept the server from starting. Only somebody who had already taken over agensio's
  own account, or root, can put a file there; no visitor and no site could do it, and nobody writes such a file by mistake. The
  library is now toml++ 3.5.3 (3.4.0 before), which takes at most 128 levels. A configuration is read as before (TOML 1.0); a few
  messages about a mistake in a file have other words. No request is slower.

## 0.1.0-alpha.175 (2026-12-30)

- **A file that is there is no longer `404` when the server has no free file descriptor.** Every connection and every open
  file takes one, and the system allows a server only so many (`LimitNOFILE` in its unit, `ulimit -n` elsewhere). With
  all of them taken, a file that was not in the cache was answered as if it were not on the disk: `404`, which a browser
  or a CDN may keep; `403` for a folder; or whatever the site does where nothing is there, the next step of `try_files`
  or a rewrite rule with `when = "no_file"`. Now the answer is `503` with `Retry-After: 1`, which nothing keeps, and the
  error log names the file and the limit to raise, once a second at most. Files in the cache are served as before. The
  package's own unit allows 1,048,576 files, so a server installed from it does not come to this; one started by hand or
  in a container with a limit of 1,024 can, with some 1,300 visitors at once. RFC 9110 15.6.4 (`503` is for a temporary
  overload) and 15.5.5 (`404` says there is no such file). Nothing to configure.
- **CGI scripts answer again once the system lets them start.** A worker runs at most `cgi.max_connections` scripts at once,
  8 by default. When the system refused to start one, because the server's account or its unit may have no more processes
  or because no file descriptor was free, the visitor got a `502`, as they should, but the place of that script was never
  given back. After eight such refusals in a worker every CGI request there was a `503`, until agensio was restarted, even
  with the system long fine again. Now a start that fails gives its place back, and the requests that wait for one get
  theirs at once. Only sites with a `handler = "cgi"` location had this; PHP and proxied applications gave their places
  back already. Nothing to configure.
- **Security: a very long queue for an application no longer ends the server.** Requests beyond `max_connections` wait in a
  queue, and one that cannot be started hands its place to the next. When none of them could be started, because the
  server had no free file descriptor, each did so inside the one before it, and with thousands waiting the worker's stack
  ran out: the server stopped, with every site on it. Only a `queue_depth` raised to many thousands had this (9,000
  waiting did it, 6,000 did not); the defaults are 1,024 for a proxied application, 64 for PHP and 32 for CGI. Now at most
  32 such steps run inside one another, as for everything else that finishes at once. Nothing to configure.
- **The request behind a refused upload is answered at once, and in its order.** Over HTTP/1.1 a visitor's program keeps its
  connection and sends one request behind the other. When the site had answered an upload without reading it (a redirect, a
  password, an address rule, a file that takes no upload), the server read what was left of the upload, and a next request
  that came together with its last bytes was put aside and forgotten: no answer before the program sent something more, and
  the connection closed after `idle_timeout`. A request sent after it was read first, and one that came in two parts could
  get a `400` though nothing was wrong with it. Counted with an ordinary client, Python's own, and the server on one
  machine: behind uploads of 2 MB to a redirected address three of four next requests were lost, behind those of 20 KB one
  in 400. Every version had this; HTTP/2 and HTTP/3 did not. RFC 9112 9.3 (the server reads the whole body or closes the
  connection) and 9.3.2 (answers in the order of the requests). Nothing to configure.
- **What an application says about its own connection no longer reaches the visitor.** Some header fields are meant for the
  next program alone: `Connection`, every field that `Connection` names, and `Keep-Alive`, `Proxy-Connection`, `TE`,
  `Trailer`, `Transfer-Encoding` and `Upgrade`. RFC 9110 7.6.1 has a proxy take them out. agensio did so for requests; from
  an answer it took only some, so an Apache behind it that says `Connection: Upgrade` and `Upgrade: h2,h2c` had its `Upgrade`
  passed on over HTTP/1.1, and a field an application names in `Connection` was passed on over every protocol. `Upgrade`
  still goes on where it is the answer's meaning: a `101`, as every WebSocket has, and a `426`. A visitor's request with two
  `Connection` lines has both read now, not the first alone. Nothing to configure. Asked with Caddy's CVE-2026-55458.
- **HTTP/3 requests of programs built on Cloudflare's quiche are answered.** An HTTP/3 client may send frames of a type nobody
  has defined, which a server passes over; some do it on purpose, so that servers keep to that. quiche sends two in front of
  its first request, the first of them empty, and agensio read nothing more of a request behind an empty one: it was never
  answered, while the next request on the same connection was. Now an empty frame is passed over as any other. On the
  control stream one held back what stood behind it until the client's next packet; it does no more. And four frame types of
  HTTP/2 that HTTP/3 has not (`PRIORITY`, `PING`, `WINDOW_UPDATE`, `CONTINUATION`) close the connection with
  `H3_FRAME_UNEXPECTED`; they were passed over. RFC 9114 9 and 7.2.8. Every version with HTTP/3 had this; HTTP/2 has no such
  fault. Nothing to configure. Found asking nginx's CVE-2026-95101 (a part of an unknown frame taken as the request's body),
  which agensio does not have.
- **Security: a PHP or CGI script can no longer answer with an interim status, `100` to `199`.** Those are what a server
  says before the answer, never the answer. agensio sent a script's on as if it were one: the visitor's program went on
  waiting for the real answer, 15 seconds with the default `idle_timeout`. Behind another web server or a proxy that
  passes a visitor's `Upgrade` on, a script that said `101` did more: the one in front took it for the start of a
  WebSocket and joined the visitor to agensio directly, so what the visitor asked next passed none of the front's own
  rules. Seen with nginx and with another agensio in front; it needs a script on the site that says `101`, which a PHP
  application has no reason to. Now such an answer is a `502` at once, over HTTP/1.1, HTTP/2 and HTTP/3, and the error log
  names the script and the status it gave. RFC 9110 15.2 and RFC 9113 8.1. Proxied applications were always read rightly.
  Nothing to configure. Found asking Apache's CVE-2026-63718 (an application's own `Transfer-Encoding` passed on), which
  agensio does not have.
- **What waits on disk is on the disk.** An application's answer above `buffer_max` (1 MB) and an upload above
  `request_buffer_max` (256 KB) wait in a temporary file, so that they take no memory. The file was in `/tmp`, and on
  Debian 13, Fedora and Arch `/tmp` is memory itself: a visitor on a slow line who downloads a file of 800 MB through PHP
  took up to 800 MB of it. Now the file is in `/var/tmp`, which is on the disk; `TMPDIR` still names another place, as before.
  Nobody else can come to such a file: it has no name, before as now, so only the server's own descriptor leads to it, and
  it is gone when its request is. **To check**: a `/var` with little room. An answer takes up to `buffer_file_max` there
  (1 GB) while it is on its way, as it does with nginx. Nothing to configure.
- **Security: pages that visitors ask for and do not take no longer fill the memory.** agensio takes an application's answer
  whole, so that the application is free for the next visitor however slow this one is, and keeps it in memory up to
  1 MB. Over HTTP/2 and HTTP/3 a visitor may ask for 128 pages on one connection and take none: five such connections,
  which had sent 8 KB, held 617 MB for as long as `idle_timeout` lets them. Now the waiting answers of a worker hold 64 MB
  together; one above 64 KB that finds no room waits in a temporary file, as one above 1 MB always did. The same five
  connections hold 70 MB (nginx, which keeps the beginning of each answer in memory and the rest in files, 54 to 62). Ordinary pages
  are not touched by it: one up to 64 KB never goes to a file, and larger ones only while 64 MB of others wait. Then a page of
  100 KB costs 45 microseconds of processor time in place of 15.
  RFC 9113 10.5 and RFC 9114 10.5 leave such limits to the server. Applications whose answers are streamed (`buffering =
  false`) never had this. Nothing to configure. Found asking the "HTTP/2 Bomb" (CVE-2026-49975, June 2026) of agensio,
  whose own form, memory taken by repeated cookies, agensio does not have.
- **Security: a visitor's program that takes next to nothing of its page no longer keeps it.** Over HTTP/2 and HTTP/3 the
  program says how much it may be sent. An answer of which it takes nothing for `idle_timeout` (15 seconds) is given up,
  but a single byte now and then counted as taking it, so such an answer stayed in the server for as long as the program
  liked; over HTTP/2 even without a byte, when it kept making room for the answer and none on the connection. Now less
  than 1 KB within `idle_timeout` counts as nothing. A slow network is no reason to be cut, as before: what the visitor's
  side has acknowledged of bytes already sent counts byte by byte, over HTTP/3 by the kilobyte. No browser asks for less
  than 1 KB in 15 seconds. RFC 9113 10.5 names very small window updates among what a server has to guard against.
  Nothing to configure. Found with CVE-2026-49975 too.
- **Security: a visitor who leaves while their password is checked can no longer end the server.** A password on an address
  (`[[site.auth]]`) is checked on a thread of its own, because the check is slow on purpose. When the visitor left meanwhile,
  that thread could be the one that took their connection apart, and over HTTP/2 it then changed a list of the worker's own
  while the worker used it. That can end the server, with every site on it, and no right password is needed for it.
  It is rare: a build made slow for this test ended after some 300 such visitors on a busy machine, the ordinary one did
  not in 155,000. The list came with alpha.174; before it only a counter was touched, as with HTTP/1.1 and HTTP/3. Now
  the checking thread hands the connection back whole and keeps nothing of it. The commands of `agensio ctl` and, where
  one listener serves all workers, the new connections are handed over the same way now. Nothing is added to a request.
  Nothing to configure.
- **A server started by an ordinary account warns that uploads are off; it logged an error.** agensio started without root,
  as in development, cannot make `/var/lib/agensio`, so archives cannot be uploaded to it. That was a `[warn]` line in the
  error log and became an `[error]` line in alpha.174. It is a warning again. One started as root, as the package does,
  still logs an error when something stands in place of that folder.

## 0.1.0-alpha.174 (2026-12-28)

- **Security: an address with `..;` no longer gets past a password or an address rule to a Java application.** Tomcat, and
  what is built on it, drops a `;` and what follows it in each part of an address, so it reads `..;` as `..`, one folder
  up. With `/shop/` going to `http://127.0.0.1:8080/app/` and a rule on `/shop/secret`, the address
  `/shop/..;/app/secret/x` was under no rule, and Tomcat answered it with the protected page; `/shop/..;/other/` reached
  another application on the same Tomcat. Tomcat 9 and 11 were seen to do so. **What changes**: an address with a `..;`
  or a `.;` gets a `400` where it would go to an application behind an `upstream`. No browser and no ordinary program sends
  one, and Java's own standard asks for the same answer (Servlet 6.0, 3.5.2). Two rarer forms are closed too: a `;` in an
  address that also has an escaped `%`, and one that hides an escaped slash (`/shop/;%2Fx/secret/`): the rule on
  `/shop/secret` now asks for its password there. An ordinary `;` goes on as before (`/cart;jsessionid=1`,
  `/login;returnUrl=%2Fhome`). Only sites with a Java application behind an `upstream` had this; PHP, Rails, Node and
  Python do not read a `;` that way. Nothing to configure. Found by checking agensio against Caddy's advisories of
  2026-12-24 (GHSA-78xx-29qj-496p), whose own mistake agensio did not have.
- **A too large upload gets its `413` over HTTP/2 and HTTP/3 too, and the application is not blamed for it.** This is
  about an upload that does not say its size and passes `max_body_size` on its way, mostly on a location with
  `request_buffering = false`, where the application is given the upload as it arrives (the default is `true`). Over
  HTTP/1.1 it was right. Over HTTP/2 the visitor could get `502`, as if the application had failed; over HTTP/3 the
  visitor got the `413` but the access log had `502`. The error log said that the application had closed the connection,
  and with a list in `upstream` three such uploads in a row took a healthy member out for ten seconds. Now the
  connection to the application is closed first, without the end of the upload, and then the visitor gets `413`, which
  is also what the access log has.
- **An upload cut at the limit no longer looks whole to the application over HTTP/2.** When the `413` had to wait,
  behind a large download on the same connection, the application was given the first part of the upload as if it were
  all of it, and the visitor got the application's answer (`200`) in place of the `413`. The same happened, with the
  default settings too, while the password of a `[[site.auth]]` path was being checked. Found while fixing the entry
  above; both are fixed together.
- **A request cancelled over HTTP/3 while its password is being checked no longer reaches the application.** When a
  visitor cancelled an upload to a `[[site.auth]]` path in the moment the password was being checked, the application
  could be given the part that had arrived as if it were the whole upload. The same for a request with more body than
  its `Content-Length` says: it was refused, as RFC 9114 4.1.2 asks, and the application was asked all the same,
  without the body. Only with the right user and password, and with the default settings. HTTP/1.1 and HTTP/2 were
  right. Found while fixing the entries above.
- **An HTTP/3 connection no longer runs out of requests after refused forms.** A visitor may have 128 requests open on
  one connection (`http2.max_concurrent_streams`), and one more for each that ends. A form or an upload that had
  arrived whole and was answered without being read never ended on the server's side: a wrong password on a
  `[[site.auth]]` path, an upload without a declared size just over `max_body_size`, an application that is down with
  `request_buffering = false`, or a form the visitor cancelled while its password was being checked. After 128 of them
  that connection could ask nothing more until the browser opened a new one. Other visitors were not affected. Now
  such a request ends with its answer. HTTP/1.1 and HTTP/2 were right.
- **Trailers after the answer no longer end an HTTP/3 connection.** A request may have a few more header lines after its
  body, its trailers, such as the checksum of an upload. When the server had answered before it read them, for
  example with a `403` or a `405`, it mixed them up with a part of its own answer, and after a few such requests it
  closed the whole connection with the error `QPACK error in the trailers`. The request was a valid one (RFC 9114
  4.1). Browsers send no trailers, and only the connection of the client that sent them was affected. HTTP/2 was right.
- **HTTP/3: the client is told when the server stops reading its request.** Client and server compress headers over
  HTTP/3 with a shared table, and the client may drop an entry only once the server has said that it needs it no
  more. For a request that was refused before it was read to its end, or that the client cancelled, the server did
  not say so, as RFC 9204 2.2.2.2 asks. At worst the client's headers were compressed a little less well on that
  connection. Now it does. Nothing changes in the configuration or in the answers.
- **HTTP/3: nothing may follow a request's trailers.** They end the request, and what came after them was still read:
  more body went on to the application, which got 6 bytes for a body of 3, and a second set of trailers was accepted.
  Now the connection is closed with the error `H3_FRAME_UNEXPECTED`, as RFC 9114 4.1 asks. No browser or common client
  sends such a request. HTTP/1.1 and HTTP/2 were right.
- **A request with broken trailers is refused.** The lines after a body were read and thrown away without a look at
  them, whatever they held: a `:path`, a name with a space, a line without a colon. No application ever got them, but
  such a request is not a valid one and was still passed on without them. Now it is refused like one with a broken
  header: `400` and the connection closed over HTTP/1.1 (RFC 9112 2.2), the request ended as malformed over HTTP/2 and
  HTTP/3 (RFC 9113 8.1, RFC 9114 4.3). An application that gets the upload as it arrives (`request_buffering = false`)
  sees it cut short, never as a whole one. Good trailers are accepted and dropped as before, and so are those of an
  application's answer.
- **An application's header with a space before the colon no longer ends in a `502`.** When an application behind
  `upstream` sent `X-Note : a`, its whole answer was replaced by `502 Bad Gateway`. The space is a mistake of the
  application, but RFC 9112 5.1 tells a proxy to remove it and pass the answer on, and now the visitor gets the page
  with `X-Note: a`. The same for any other header: with `Content-Length : 3` the length counts. Two things stay as they
  were: a visitor's request with such a space is refused with `400`, as the same section asks, and so is a PHP or CGI
  script's answer, with `502` (RFC 3875 6.3 does not allow the space there and asks nothing else of the server).
- **The `413` of a too large upload is no longer lost over HTTP/1.1.** agensio answered `413` and closed the
  connection at once, while the visitor was still sending. The visitor's next bytes then met a closed connection, and
  its system could throw the answer away unread: a "connection reset" in place of "too large". In a test with curl over
  HTTPS one upload in four ended this way. The same could happen to any last answer of a connection, such as a `431` for
  too many cookies, or the last one before `max_requests_per_connection`. Now agensio closes in stages, as RFC 9112 9.6
  describes: it ends its own side after the answer, drops what still comes, and closes when the visitor does, after 5
  seconds without a byte (or `idle_timeout` when that is shorter), or after 30 seconds in all, the times nginx uses.
  Nothing to configure. A client that sends for longer than that without looking at the answer still sees the
  connection cut. HTTP/2 and HTTP/3 refuse an upload without closing the connection and did not have this.
- **Brackets in a `Host` hold an IPv6 address and nothing else** (the test VPS's report on alpha.173, F1). The entry of
  alpha.173 below said so, but only the characters were looked at: `Host: [127.0.0.1]`, `[abcd]` and `[]` were served
  by a catch-all site, and `[cafe.de]` by a site named `cafe.de`, whose name has only letters that an address may have.
  Now they get a `400`, as a name in brackets did already (RFC 3986 3.2.2; over HTTP/2 and HTTP/3 the request is ended
  as malformed). `[::1]` and `[2001:db8::1]:8443` are served as before. No browser sends the others.
- **The error log says why a request got a `400`, over HTTP/1.1 too** (the same report, F2). Whatever was wrong, a bad
  `Host`, a space in a header's name or two `Host` lines, the line said `request line did not parse`. Now it says what:
  `a request from 203.0.113.7 refused with 400, the Host is not a host and a port: GET /shop HTTP/1.1`. **Something
  that looks for the old text in the error log needs the new one.** For a path in `access_log_exclude_paths` the line
  has `-` in place of the visitor's address, as the error log's other lines about such a path. A request without a
  `Host` and an address that leaves the root (`/../x`) had no line at all; they have one now, over every protocol, at
  level `info`, so at the default level (`warn`) scanners do not fill the log. The answers to the visitor are the same.
- **The manual corrected** (the same report, F3 to F5; nothing in the server changes). A proxied application does get
  a visitor's `Proxy` header: the manual said it did not. It is harmless to a program that is spoken to over HTTP, and
  PHP and CGI scripts, for which it is not, never get it; `proxy = { request_headers = { "Proxy" = "" } }` keeps it from
  an application that runs CGI scripts itself. Section 8 says why an address with a `#` has its access-log line in the
  default site's log over HTTP/1.1. And "until 0.1.0-alpha.N" had two meanings: it is "before 0.1.0-alpha.N" now, and
  N is always the first version with the change. Seven sentences were one version off.
- **PHP and CGI scripts are told the right server address after a reload.** `SERVER_ADDR` is the address the request
  came in at. A connection a browser keeps open noted it once, inside the configuration of that moment, and a reload
  frees that configuration. A script asked over the same connection after a reload could then get a few bytes of other
  memory as `SERVER_ADDR`: in a test of ten reloads, 20 answers of 50. A page shows it only when it prints that
  variable, as `phpinfo()` does. HTTP/1.1 only; HTTP/2 and HTTP/3 were right. Now the address is read again after each
  reload.
- **A stop of the server frees nothing that is still in use.** When agensio was stopped, it gave its memory back piece by
  piece, while a command of `agensio ctl` or the MCP tools (`health`, `php`, an install) could still be at work, and
  some connections still used a part that was gone. A busy server could therefore end with a crash instead of a clean
  exit (5 of 180 stops in a test made for it), which systemd shows as a failed stop; nothing was lost, since the server
  was ending. Now the process ends as it stands and the system takes everything back at once. As before, a stop waits
  for nothing. What had arrived of an `agensio ctl upload` that the stop cut is removed at the next start, and an upload
  still on its way no longer shows in the list of uploads. No visitor could cause this. Found by checking agensio against
  Apache's CVE-2026-138785, and by a new test that reloads and stops a busy server again and again.
- **HTTP/2 clients are told when the server stops.** Each HTTP/2 connection now gets a `GOAWAY` frame before it ends. It
  names the last request the server took, so the browser knows which later ones it can safely send again, as RFC 9113
  6.8 asks. Before, the connection just ended; HTTP/3 already said goodbye. A connection in the middle of a large
  answer that the client has not taken yet still ends without it, because a stop does not wait.
- **Security: at a start, root no longer follows links in the server's own folders.** agensio starts as root, prepares a few
  folders for its own account, `agensio`, and then goes on as that account. The folders are in `/var/lib/agensio` and
  `/run/agensio`, which belong to `agensio`. Somebody who had already broken into the server process could put a link
  there, and the next start gave them what the link named: that way they could become root. No visitor and no site's
  account could do this. Now root follows no link in a folder that another account can change. The same for two things
  root does while the server runs: opening an uploaded archive for `site-install`, and preparing a site's PHP folder.
  **What to check**: did you put a link of your own inside `/var/lib/agensio`, for example `acme` on another disk? A link
  in place of `acme`, or of something in it, now refuses the start with a message that names it: set
  `acme = { storage = "/the/real/folder" }` instead, or mount the disk there. A link in place of `uploads` or `.server`
  is refused with an error-log line, and the server runs. With a link in place of a site account's folder that site's PHP
  pool is not written again; the one it has keeps running. `/var/lib/agensio` itself may be a link. This shows them all:
  `find /var/lib/agensio -maxdepth 3 -type l`. The same kind of mistake as nginx's CVE-2016-1247 on Debian. Found while
  working on the stop.
- **Security: a WebSocket works also when the application agrees to it at once.** A browser asks for a WebSocket with an
  ordinary request, the application agrees with `101 Switching Protocols`, and from then on agensio carries the bytes both
  ways without reading them. When the application's `101` was already there the first time agensio looked for it, which a
  quick application on the same machine managed in about 2 of 360 tries, agensio passed it on to the browser and did not
  join the two connections. What the browser sent next was read as new requests. The page's live connection failed for no
  visible reason, and with a CDN or a load balancer in front a visitor could send requests this way that the one in front
  never saw as such. Now a quick answer is handled like every other one, as RFC 9110 7.8 asks. Two smaller mistakes had
  the same cause. An event stream over HTTP/1.1 that had nothing to say for `idle_timeout` could be cut. And when a
  visitor left a quiet stream, over any protocol, its connection to the application and its place in `max_connections`
  could stay taken until `read_timeout`. Nothing to configure. Every version before this one has them. Found by the test
  that reloads and stops a busy server again and again.
- **Security: the folder of the control socket stays whose it is.** At a start agensio gave the folder its control socket
  stands in to its own account, `agensio`, whatever folder that was. With the default, `/run/agensio/control.sock`, that is
  right: `/run/agensio` is agensio's own. With `socket = "/run/agensio.sock"` in `[control]` it was the system's `/run`:
  somebody who had broken into the server process could then replace the files root and other services keep there. No
  visitor could cause it, and only a configuration that names such a place had it. Now a folder that is already there
  keeps its owner and its mode; only one that agensio makes itself becomes its account's. A folder that other accounts can
  change, such as `/tmp`, gets a line in the error log, because one of them could put its own socket there while agensio is
  stopped. In a folder of root's the socket file stays after a stop and the next start replaces it. **What to do**, only
  when your `socket` stands directly in `/run`: after the update `stat -c %U /run` should say `root`. If it says
  `agensio`, `chown root:root /run` gives it back, and so does the next restart of the machine. Found while working on the
  entry about links above.
- **HTTP/3 works after two quick reloads.** When one reload took `"h3"` out of `protocols` and the next put it back a moment
  later, HTTP/3 could stay dead on that port until a restart: browsers went on over HTTP/2, a client that speaks only
  HTTP/3 got no answer. An old socket could still be open when the new ones were opened, because its worker was busy or a
  CGI script had just been started, and the system then handed the packets of one worker's visitors to another worker,
  which did not know them (RFC 9000 5.1.1 asks that they are accepted). Now the new sockets no longer mix with the old
  ones. It was very rare: 0 of 320 quick pairs of reloads in a test, and only on a port above 1023 or a server that keeps
  running as root, since on port 443 HTTP/3 comes back with a restart only. Nothing to configure.
- **Security: no other account on the machine can open the HTTP/3 port beside agensio.** agensio opened its UDP sockets
  with an option (`SO_REUSEADDR`) that on Linux lets a program of any other account open the same port and take the
  packets that come to it. HTTP/3 then stopped there and browsers went on over HTTP/2; nothing could be read or answered in
  the site's name, since the packets are encrypted. Only a machine with accounts that are not trusted, and only a port such
  an account may open: above 1023, or any port in a container that allows it. HTTP/1.1 and HTTP/2 never had it: Linux
  refuses the same for TCP. Now the option is on only while agensio opens its own sockets, and the other program gets
  "address already in use". A start that finds the UDP port of HTTP/3 held by such a program now stops and names the port,
  as it does for any other program that holds it; before, both ran side by side. Nothing to configure. **One case is the
  kernel's to fix**, CVE-2026-146253, a Linux bug of 2026-12-22 that lets another account past this check with any
  program's UDP port: on such a kernel a site that listens on one named IPv4 address (`listen = ["192.0.2.1:8443"]`)
  still has it, `[::]` and `0.0.0.0` do not. Debian 13 had no fixed kernel yet on 2026-12-28; take it when it comes.
- **Security: a visitor can no longer get past a site's rules by asking an application for HTTP/2.** A request may ask
  to switch the connection to another protocol (`Upgrade`), which is how a WebSocket starts. agensio passed every such
  request on, and when the application agreed it carried the bytes both ways without reading them, as it must for a
  WebSocket. With `Upgrade: h2c` the other protocol is HTTP/2, so the visitor could ask the application for any page
  inside, and `refuse`, the address rules, the passwords and the access log saw nothing of it. **Who had it**: a site
  that relies on such rules in front of an application that agrees to this switch. Hypercorn (Python) does with its
  default settings; Apache behind agensio did not; others were not tried. PHP sites never had it. **What changes**: a
  request to switch to `h2c`, `h2`, `HTTP/...` or `TLS/...` is not passed on, and the request is answered as an ordinary
  one. That is what RFC 9110 7.8 allows, and RFC 9113 11.2 lists `h2c` as obsolete. WebSockets and every other protocol
  (Docker, Kubernetes, Headscale) work as before. Nothing to configure. On an older version `upgrade = false` in the
  location's `proxy` table closes it, and WebSockets there with it. The same mistake as Traefik's CVE-2026-88008. Found
  by checking agensio against h2o's GHSA-7vg6-f5pg-mf8h, which it did not have.
- **A reload or a log rotation in the first moment of a start no longer ends the server.** `systemctl reload agensio` and
  logrotate send the server a signal, and they find it by its pid file. That file was written a moment before the server
  listened for these signals. A signal that came in between ended it, and after a reload's signal systemd did not start
  it again, because it takes that signal for a wanted end. The moment is very short, but longer when the start waits
  for php-fpm to take up a site's new pool. Now the server listens first and writes the pid file then, and a signal that
  comes during the start is acted on when the start is done. Nothing to configure. No visitor could cause this. Found
  while testing the entry about the HTTP/3 port above.
- **A WebSocket to an application behind `https://` goes on when the application asks for a new TLS handshake.** On TLS 1.2
  an application may ask for one at any time (RFC 5246 7.4.1.1), as one that wants a client certificate for some of its
  pages does. When the visitor wrote something just then, the WebSocket stayed open and nothing passed it any more, in either
  direction. Now both go on. Nothing to configure, and TLS 1.3 has no such handshake. No visitor could cause this alone.
  Found while working on the entry below.
- **Security: what an application sends beyond its answer is never the next visitor's answer.** agensio keeps its
  connections to an application and uses each for one visitor after the other. When an application sent more than its
  answer said, by a wrong `Content-Length` or with a body behind the answer to a `HEAD` request, the rest stayed in the
  connection, and a visitor whose request went over it within a quarter of a second (behind `https://` also later) got
  that rest as the answer. **Who had it**: a site with `upstream`, or with a FastCGI application whose connections are
  kept (`keep_conn`), whose application makes that mistake. A correct application never does, and which ones do is not
  known. Where a visitor can decide how such a page ends, they could decide what the next one saw. **What changes**:
  agensio looks at a connection before it writes a request to it. When anything has come since the last answer, the
  connection is closed and the request goes over a new one, as RFC 9112 9.2 asks. Two more things are right with it: a
  `POST` sent right after the application had closed its connection, and a request behind an application's stray empty
  line, were a `502` and are answered now. Nothing to configure. On an older version `proxy = { max_idle = 0 }` avoids it,
  with a new connection for every request. Requests cost what they did. Found by checking agensio against h2o's
  GHSA-94mq-frrj-r7x5.
- **A request that moves on to the next application of a list is answered by it.** With several applications in `upstream`,
  a `GET` whose application said nothing for `read_timeout` goes to the next one. When agensio already had a connection to
  that one, the visitor still got a `502`. Found while fixing the entry above.

## 0.1.0-alpha.173 (2026-12-27)

- **Security: a `Host` that is not a name and a port is refused.** `Host: shop.example.com:@evil.example` was served by
  the site `shop.example.com`, because the site was chosen by what stands before the last `:`, and the application got
  the whole value. An application that builds its links from `Host` then wrote `http://shop.example.com:@evil.example/...`,
  which a browser opens at `evil.example`: a password-reset mail asked for with such a request led there with its token.
  Every version up to 0.1.0-alpha.172 has this, over HTTP/1.1, HTTP/2 and HTTP/3, for PHP, CGI and proxied sites. Now
  the answer is `400` (over HTTP/2 and HTTP/3 the request is ended as malformed), as RFC 9112 3.2 asks: for a user name
  (`@`), for a port that is not a number and for brackets around anything but an IPv6 address. A port that is a number,
  or a `:` with nothing after it, is served as before. A test of the server that sends an IPv6 address without its
  brackets (`Host: ::1`) gets a `400` too; the right form is `[::1]`.
- **Security: a request header with a dot in its name no longer reaches the application.** PHP turns a `.` in a header's
  name into the same `_` as a `-`, so `X.Real.IP: 10.0.0.1` was `$_SERVER["HTTP_X_REAL_IP"]`. With a CDN or a load
  balancer in front that replaces a visitor's `X-Real-IP` and lets the dotted name through, a visitor could choose the
  address the application sees. A PHP application behind `upstream` got `Client.IP` and `CF.Connecting.IP` the same way,
  although agensio removes `Client-IP` and `CF-Connecting-IP`. **What changes**: PHP, CGI and proxied applications get
  only headers whose name is made of letters, digits and `-`, as with nginx's defaults. A name with `_` was left out
  already. An application that reads a header with another character in its name no longer gets it: name it with `-`.
  Found by checking agensio against Caddy's advisories of 2026-12-24.
- **Security: an upload that stops is ended after `body_timeout` over HTTP/3 too.** When a visitor's upload stops
  half way, PHP or the application waits for the rest, and the server keeps what has come so far. Over HTTP/1.1 and
  HTTP/2 it gives up after `body_timeout` (60 s). Over HTTP/3 it waited for as long as the visitor kept the connection
  open. Now the visitor gets `408 Request Timeout`, the memory is freed and the access log has the `408`; the other
  requests on the connection go on. The time counts from the last part that arrived, so a slow upload that keeps
  moving is not cut, and neither is one whose application takes long to read it or to answer. The error log has a line
  at level `info`: `no progress for 60 s, the request body did not come (body_timeout); answered 408`. HTTP/1.1 and
  HTTP/2 are as before. Found by checking agensio against Caddy's advisories of 2026-12-24.
- **Security: a visitor who ends an upload early can no longer stop the server.** When a request ended while its body
  was being sent to the application, the server closed the connection to the application and could go on using it.
  The process then ended, and every open request of every site with it; the packaged service starts the server again
  after two seconds. No password is needed for that. It was seen over HTTP/2, which is on by default: for PHP with
  uploads over 256 KB, and for a proxied application with `request_buffering = false`. Every version up to
  0.1.0-alpha.172 has this: please update. Now the connection is kept until the server is done with it. Nothing
  changes in the configuration or in the answers. Found while testing the entry above.
- **The access-log line of a refused request over HTTP/2 and HTTP/3 goes to its site's log** (the test VPS's report on
  alpha.172, F1). A malformed request (`400`) and one with too many header fields (`431`) had their line in the log of
  the listener's default site, as `-:443 ... "-" 400 0`, although the host was read. Now the line is in the log of the
  site the request names, with its method, path and host, as over HTTP/1.1:
  `www.example.com:443 203.0.113.7 - - [...] "GET /shop HTTP/2.0" 400 0 "-" "curl/8.14.1"`. What could not be read is
  still `-`, and a request for a path in the site's `access_log_exclude_paths` now has no line. Two mistakes next to it
  are fixed: over HTTP/3 the `431` of a head over `max_header_size` could be logged with text of the next request on the
  same connection as its User-Agent, and the `431` of a `HEAD` request had a body over HTTP/2 and HTTP/3, which
  RFC 9110 9.3.2 does not allow.
- **Behind a trusted proxy the error log names the visitor of a refused upload** (the test VPS's report on alpha.172,
  F3). For a proxy in `trusted_proxies` the access log had the visitor and the error log the proxy:
  `a request body of 29.3 KB from 127.0.0.1 refused with 413`. Now this line and the one for an unknown method (`405`)
  have the address the access log has. A site that does not trust the proxy still gets the proxy's address, and a path
  in `access_log_exclude_paths` still `-`.
- **Two corrections in the manual** (the test VPS's report on alpha.172, F2 and F4), `docs/configuration.md` section 8,
  no change in the server. The line of a request without a `Host` over HTTP/1.1 has the visitor's address behind a
  trusted proxy, not the proxy's. And a request head over `max_header_size` over HTTP/2 closes the connection and has no
  line in the access log; the error log has one at level `info`.

## 0.1.0-alpha.172 (2026-12-27)

- **Two corrections in the manual** (the test VPS's report on alpha.171), `docs/configuration.md`, no change in the
  server. Section 12, on the redirects of an application: a sentence said unclearly that an address outside the
  upstream's folder is left as the application wrote it. Section 8, on slow clients: a program that reads very slowly
  over HTTP/2 can be ended although it still reads. `curl --limit-rate 2k` allows the server 64 KB and more only after
  24 s, so with the default `idle_timeout` of 15 s a larger file stops at 65,536 bytes; `idle_timeout = 30` keeps it.
- **The access log has a malformed request over HTTP/2 too** (the test VPS's report on alpha.170). A request with
  a `#` in its address, for example, had a line with `400` over HTTP/1.1 and HTTP/3 and none over HTTP/2. It has the
  same line now, `-:443 203.0.113.7 - - [...] "-" 400 0 "-" "curl/8.14.1"`; its address is not repeated, and the
  error log at level `info` has the reason as before.
- **The access-log line of a refused request names the right visitor.** This concerns requests refused before the
  server looks for the site: `400` malformed, `431` too many fields, `413` an upload over the limit. Behind a proxy
  listed in `trusted_proxies` the line had the address of the visitor whose request came before it on the same
  connection, over every protocol. Now it has the address of the connection, and for a `413` the visitor the proxy
  names. The fail2ban jails that count POST requests (`agensio-login`, `agensio-post`) read these lines, so a refused
  upload could be counted against a visitor who never sent it. Over HTTP/2 the line of a connection's first request
  had `-` for the address.
- **Such a line goes to the log of the site the request names.** It went to the listener's default site, also for a
  path the named site keeps out of its log with `access_log_exclude_paths`.

## 0.1.0-alpha.171 (2026-12-26)

- **A program that reads slowly keeps its download over HTTP/3** (the test VPS's report on alpha.170; new in that
  version). `curl --http3-only --limit-rate 5k` got 138 KB of a 250 KB file and then `QUIC connection has been shut
  down`, with a normal `200` in the access log. The network had delivered the whole file, and curl was still
  handing it on. The server took the connection for unused and closed it after `idle_timeout` (15 s), although it had
  told the client that it may be silent for 30 s, and a client drops what it has not handed on when the server closes.
  A connection is now kept for the time the client was told. **What changes**: over HTTP/3 a connection with no request
  open ends 30 s after the client's last packet, or after `idle_timeout` when that is longer; a shorter `idle_timeout`
  does not end it sooner. HTTP/1.1 and HTTP/2 are not concerned. A server that raised `idle_timeout` to 30 for this
  may set it back.
- **A malformed request over HTTP/3 has its line in the error log.** The server ends such a request with an error
  code and gives no answer, and the reason was nowhere to be read; over HTTP/2 the error log had it. Both write it
  now at level `info`, for example `http3 192.0.2.7 stream 0: stream reset, H3_MESSAGE_ERROR: :path with whitespace, a
  control character, a '#' or a backslash before its query`.
- **A redirect of an application is translated only when it leads into the path the location shows** (the test
  VPS's report on alpha.170). With `path = "/shop/"` and `upstream = "http://127.0.0.1:9100/shop/"`, the application's
  redirect to `http://127.0.0.1:9100/shop/account` goes to the visitor as the site's `/shop/account`, and one to
  another part of the application as the application wrote it. One address outside `/shop/` was an exception: the
  application's own root, `http://127.0.0.1:9100/`, became the site's `/shop/`, while `http://127.0.0.1:9100/?lang=el`
  was left alone. Both are left alone now, as nginx does by default. **Look at this if** a location's `upstream` has a
  path and the application sends visitors to `/` of its internal address: tell the application its public address
  (often called base URL). An `upstream` without a path is not concerned.
- **A visitor on a slow network that loses packets keeps the download over HTTP/1.1 and HTTP/2 too** (the test VPS's
  report on alpha.170; HTTP/3 has it since that version). At 5 KB/s with one packet in twenty lost, about half of the
  downloads were cut after `idle_timeout` (15 s) with packets still arriving, and the line `the client took nothing of
  the answer`. While a lost packet was missing, the server did not see that the ones behind it had arrived. The client
  says so (RFC 2018), the Linux kernel knows it, and it counts now. The same holds for a WebSocket's
  `proxy.send_timeout`. A client that takes nothing, or is gone, is ended as before. No configuration changes.
- **Corrected in alpha.170's entries** (the test VPS's report on alpha.170): an address with a `#`, or with a
  backslash in its path, is answered `400` over HTTP/1.1 alone. Over HTTP/2 and HTTP/3 the client gets no answer: the
  request is ended with `PROTOCOL_ERROR` or `H3_MESSAGE_ERROR`, as the standards ask for a malformed one (RFC 9113 8.1.1,
  RFC 9114 4.1.2), and the connection goes on. Only the text was wrong, here and in the manual.

## 0.1.0-alpha.170 (2026-12-26)

- **A visitor on a slow network that loses packets keeps the download over HTTP/3 too** (found while checking
  the test VPS's report on alpha.169). At 5 KB/s with one packet in twenty lost, a download was cancelled after
  `idle_timeout` (15 s) with its packets still arriving, and the line `the client took nothing of the
  answer`. The server did not count a byte the client had confirmed as long as an earlier one was missing, and on
  such a link the missing one, sent again, waits behind everything already on its way. Every confirmed
  byte counts now, as the manual says. A client that takes nothing is ended as before. HTTP/1.1 and HTTP/2
  are not concerned.
- **An HTTP/3 connection is not ended too early any more** (RFC 9000 10.1). Two rules of the idle timeout were
  missing. An answer sent restarts it now, as the standard says: before, an answer that went out 14 s after the last
  packet of the client had 1 s left to arrive, and if it was lost on the way the connection ended before it could be
  sent again. And the timeout is at least three times the wait for a lost packet, which counts on a link with
  a very long round trip or with a small `idle_timeout`. A client that has gone is let go as before. HTTP/1.1 and
  HTTP/2 are not concerned.
- **A page that takes longer than 14 s to make reaches Chrome over HTTP/3.** While it waits, the browser is the one
  that keeps the connection open (RFC 9114 5.1), and Chromium first does so after 15 s; agensio announced
  `idle_timeout`, 15 s by default, as the longest a client may be silent, so the browser gave the page up and
  asked for it again. At least 30 s are announced now. `idle_timeout` keeps its meaning: a connection with no
  request open is closed after it, and the client is told so (a `GOAWAY` and a close, where the connection ended
  silently). An event stream needs no help of the server's any more, so the `PING` it sent while the application
  paused is gone. A client that disappears in the middle of a request is let go after 30 s instead of 15. A server
  that raised `idle_timeout` for slow pages may set it back. HTTP/1.1 and HTTP/2 are not concerned.
- **An HTTP/3 client is held to the limits it was told, not to the next ones** (RFC 9000 19.9, 19.10; found while
  testing the change above). A client that sent more than the server had allowed so far, in the packet that made
  the server allow more, was let through; its connection is closed with `FLOW_CONTROL_ERROR` now. Browsers and
  curl never do this, and the server kept nothing more for it.
- **An application's redirect to its own front page reaches it without the last slash too** (the test VPS's
  report on alpha.168). With `path = "/app/"` and `upstream = "http://127.0.0.1:9100/v2/"`, a redirect to
  `http://127.0.0.1:9100/v2/` goes to the visitor as the site's `/app/`, but one to `http://127.0.0.1:9100/v2`
  or `/v2?x=1` went out unchanged, and the visitor's browser looked for the application on the visitor's own
  computer. These become `/app/` and `/app/?x=1` now, and so does the origin's address with a query and no
  path (`http://127.0.0.1:9100?x=1`) where that is the front page. What follows the folder is kept as the
  application wrote it: with `path = "/app"`, `/v2` becomes `/app` and `/v2/` becomes `/app/` (`/app` before).
  Another folder of the application (`/v2x`, `/other`) is left alone, as before. No configuration changes.
- **A location that uses the site's `upstream` asks the application for the same page as the site.** On a site
  with `upstream = "http://127.0.0.1:9100/v2/"`, a location with `path = "/events/"` and `handler = "proxy"`,
  there to turn buffering off, sent `/events/stream` to the application as `/v2/stream`; it is
  `/v2/events/stream` now, and a redirect to `/v2/login` becomes `/login`. An exact location (`/one`) asked for
  the application's front page, and a suffix one's redirect named another host. A location with an `upstream`
  of its own is as before: its path takes the place of the location's. Only sites whose `upstream` has a path
  are concerned.
- **`stream_paths` on a managed site whose `upstream` has a path**: `/events` was refused when the site was
  saved, and `/events/` asked for the wrong page, as above. The locations are written with `handler = "proxy"`
  now. A site saved by an older version is written anew at its next change (`agensio ctl site-update`,
  `site_update`).
- **`agensio -t --explain` prints such a location so that it loads**: `handler = "proxy"` alone, with the
  `upstream` on the site. Before, the copy asked for other pages or, with an exact location, did not load.
- **An automatic certificate that takes the CA more than a minute is collected** (the test VPS's report on
  alpha.168). Once every name is validated the CA makes the certificate, and agensio asked for a minute whether it
  was ready; after that it gave the order up and placed a new one an hour later, which a busy or slow CA could miss
  the same way. It asks for five minutes now, as often as the CA says. The current certificate serves meanwhile, a
  stop of the server ends the wait at once, and the orders of other sites wait their turn, as before. No
  configuration changes.
- **A certificate of your own that is not valid yet is reported, and so is an expired one everywhere.** With
  `tls = { cert = ..., key = ... }` and a certificate bought ahead of its first day, every visitor got a certificate
  error and nothing said so; of an expired one `agensio -t` and the error log said nothing. Both are a warning in
  `agensio -t`, in the error log at a start, a reload and a certificate refresh, and in the answers of `site-create`
  and `site-update`, and an error in health (`certificate_not_yet_valid`, `certificate_expired`), with the date and
  what to do. The site is served as before.
- **A new certificate of your own may be put in place before its first day.** The hourly check, a reload and a
  restart loaded whatever the files held, so a certificate copied over the old one ahead of its first day took the
  place of a good one, and every visitor got a certificate error until that day. The server now serves the one it has
  until then and loads the new one by itself on its first day. For a restart in the meantime it keeps a copy of the
  certificate and key it serves in `<state_dir>/.server/`, readable by its own account alone and only while a new
  one waits. Health says `certificate_waiting` with both dates (a warning when the one served ends first), `agensio
  ctl status` counts them under `certificate_watch.waiting`, and `sites` and `site` show `not_before` too. `agensio ctl
  cert-renew NAME` loads the files whatever their dates, as before. No configuration changes.
- **A renewed certificate is loaded after a refused reload too.** A reload reads the certificate files, and it noted
  them as seen even when it was then refused, for example a site change on a port another program holds. The hourly
  check found nothing new after that, so a certificate certbot had just renewed was not served until the next reload
  that went through, a `cert-renew` or a restart, and health said it would be loaded at the next hourly check.
- **`exclude_paths` of `response_compression` keeps its word: never compressed.** With `exclude_paths =
  ["/checkout/"]` two things still went out compressed. A file under the path (`/checkout/app.css`) was sent from
  its compressed copy, because the list was asked for an application's pages alone. And the address was compared as
  the visitor sent it, so `/CHECKOUT/`, `//checkout/` and `/%63heckout/` were compressed, although many
  applications show the same page there; the list is there against an attack (BREACH) in which the attacker
  chooses the address. Files are sent as they are now, also when a `.br` or `.gz` lies beside them, and the path is
  judged cleaned and in any capitalisation, as `refuse`, `[[site.access]]` and `[[site.auth]]` do, together with
  what a `[[site.rewrite]]` rule makes of it. `"/checkout/"` covers what is below it and `"/checkout"` that
  page too, as before. An answer the application compressed itself still passes; `offload = true` stops it.
- **An entry of `exclude_paths` that can never match is refused at load.** `"/search?q=1"` loaded and did nothing,
  since a path is compared without its query. A site file with such an entry is set aside until it is taken out
  (`agensio -t` names it). `"/"` was refused with a sentence about login pages; it now says to write
  `enabled = false`.
- **Security: a path in `upstream` is a folder no address leaves.** With `path = "/api/"` and `upstream =
  "http://127.0.0.1:3000/public/"`, only the application's `/public/` is open to visitors. An address with a `..`
  in it went on as sent, and an application that resolves such addresses itself could answer with a page outside
  that folder. It is now asked for the cleaned path, the one the server's own rules judged, as nginx does it. The
  same holds for the site's `upstream` when it has a path. Every other address goes on as before, a `%2F`
  in a name included. Browsers clean such addresses before they send them. No configuration changes.
- **Security: an address with a `..` in it is sent cleaned to every application**, also behind an `upstream` without
  a path. The rules of a site (`refuse`, `[[site.access]]`, `[[site.auth]]`) judge the cleaned path; the application
  was sent the address as it came, and where it reads such an address in another way than the server did, a rule
  could be passed. Both have the same path now. Other addresses go on as sent. `path-check` shows the address
  the application is asked for (`upstream_target`). No configuration changes.
- **Security: a request with a `#` in its address is answered `400`**, over HTTP/1.1, HTTP/2 and HTTP/3. An address
  sent to a server has no `#` (RFC 9112 3.2): a browser keeps that part to itself. The server read the address up
  to the `#` and sent an application the whole of it, so the two could read different paths. Apache httpd
  answers the same. `%23` is an ordinary character of a path or a query and works as before.
- **Security: a request with a backslash in its path is answered `400`**, over the three protocols, for the same
  reason: a path cannot hold one (RFC 3986 3.3), and an application may take it for a `/` where the site's rules did
  not. A browser sends a `/` in its place, so visitors see no difference; a program that writes `\` in an address
  has to write `/`, or `%5C` for one that belongs to a name. A backslash in the query is sent on as before. nginx and
  Apache httpd let it through.
- **`agensio ctl site NAME` and `path-check` show the path of an `upstream`** (`site_show` and `path_check` for an
  agent). They gave the address alone, so nothing told `http://127.0.0.1:3000/public/` from the whole application.
  `upstream_from` is `site` where a location uses the site's upstream, whose path goes before the whole path asked
  rather than in place of the location's, and `path-check` gives the address the application is asked for
  (`upstream_target`) where that is not the visitor's own.

## 0.1.0-alpha.169 (2026-12-24)

- **The key reference in parts, for an agent.** `config_reference` answered an MCP client with the whole
  table, 113,000 characters, which Claude Code puts into a file and then searches: in a trial of ten
  questions, the six that needed a key spent 32 of their 67 tool calls on that search. Without arguments it
  now lists the names of every key by table, 4,000 characters; with `key` it gives that key's row in every
  table that has it, with `table` a table's rows. A name that does not exist is an error with the nearest
  one, or with the tables that do have it. `agensio ctl reference KEY` shows one key; without a name it
  prints the whole table, as before.
- **The reference says what a location with `alias` needs**: a prefix `path` that ends in `/` (`/static/`,
  never `/static`), else the site does not load. The loader and `docs/configuration.md` said so, the key's
  row did not.
- **The warning about a cache lifetime on an application site says what to do** (`header_cache_set`). A rule
  with `path = "/static/"` and `set` of a `Cache-Control` lifetime also reaches the application's answers there,
  in any capitals (`/STATIC/x`), even where a static location sends the folder. The warning now says so, and
  names what keeps the lifetime to the files, `endings = ["css", "js"]`; before, it advised `default` alone, which
  gives the lifetime to a page the application marks with nothing all the same. No answer changes.
- **A visitor on a slow network keeps the download** (the test VPS's report on alpha.168). A download that
  started fast and then slowed down, a phone that leaves the wifi, was cut after `idle_timeout` (15 s) over
  HTTP/1.1 and HTTP/2 while its bytes were still arriving, with the line `the client took nothing of the
  answer`. The server counted its own writes, and after a fast start the kernel, which holds up to 4 MB by
  then, takes no more for longer than that: at 20, 50 and 100 KB/s every download was cut, 15 to 29 s
  after the network slowed. It now asks the kernel what the client has received (on Linux), and any byte
  counts. A client that takes nothing is cut as before, and over HTTP/2 so is one of several streams that
  the client holds back. `idle_timeout` keeps its value and its meaning. Over HTTP/2 the last megabytes of a
  finished download could be lost the same way, when the browser sent anything else on the connection.
- **The last answer of an HTTP/2 connection arrives whole on a slow network.** After
  `max_requests_per_connection` requests (1000), or when a reload removed its listener, the server says goodbye
  (`GOAWAY`) and closed one second later. A client still receiving the last megabytes does not know of it yet, and
  whatever it sent then cost it the rest of the answer. The close waits now for as long as the client goes on
  receiving, `idle_timeout` at most without a byte.
- **Security: a client could end the server, and a busy WebSocket could too.** A read or a write that can be done
  at once runs inside the one before it, and nothing bounded how deep that went in a tunnel: a WebSocket
  that carried some 85 MB without either side ever making the server wait ended the process, and every site
  with it, until systemd started it again. Over HTTPS a client could bring it about with a few megabytes in very
  small TLS records: through a WebSocket, with the default configuration by what it sends after an HTTP/2
  protocol error, or by a request head of 45 KB where `max_header_size` allows one (16 KB by default). An
  upload of more than 1 GB to an `https://` application ended it the same way, where `max_body_size` allows
  one. And a client that sent nothing but TLS key updates held up every other visitor of its worker for as
  long as it went on. All of them go through one limit now: after 32 steps inside one another the next waits
  its turn. Every release that has WebSockets or HTTP/2 is affected: upgrade.
- **A WebSocket on a slow network stays open.** The same as the download above, for `proxy = { send_timeout }`
  (30 s): an application that sent megabytes at once to a visitor on a slow network saw the connection closed
  while the bytes were still arriving. What counts now is that the visitor receives something, and the same for the
  application's side; `tunnel_timeout` counts it as traffic too. And with a `tunnel_timeout` set, a side
  that takes nothing is let go after `send_timeout`, as documented, and no longer only after `tunnel_timeout`.
  The line in the error log says it so: `the client took nothing for 30 s, a write of 16384 bytes waiting`.

## 0.1.0-alpha.168 (2026-12-24)

- **A certificate that leaves out one of the site's names is said** (the test VPS's report on alpha.167,
  S1). With `server_name = ["shop.example.com", "www.shop.example.com"]` and a certificate of your own that
  names only the first, visitors of `www` got a certificate error and then `421`, and nothing said why.
  `agensio -t`, the error log (at a start, a reload and when a renewed certificate is loaded), health
  (`certificate_names_missing`) and the answers of `site-create` and `site-update`, dry run included, name
  what is missing and what the certificate names. It is a warning: the site is served as before. Those two
  answers also say when the certificate has expired. Sites with `tls = "auto"` are not concerned: agensio
  orders a certificate for all their names.
- **A certificate that expired today is said to have expired.** For its first day health called it
  `certificate_expiring`, "expires in 0 days", while every visitor already got an error; it is
  `certificate_expired`, an error, from the moment its date has passed, and `days_left` in the listings is -1.
- **What `agensio -t --explain` prints loads, and gives the same site** (the test VPS's report on
  alpha.167, F4). A proxied location was printed as a table with FastCGI keys in it (`socket`,
  `keep_conn`, `path_info`) followed by lines such as `proxy.host = "pass"`, which TOML refuses, and `pool`,
  `max_idle`, `idle_timeout`, `max_fails` and `fail_timeout` were missing. It is one `proxy = { ... }` now, with
  every key of that table at the value in effect and no other; a CGI location likewise. The site lines that
  were left out are printed too: `max_body_size`, `hsts`, `default`, `trusted_proxies`, a site's own
  `protocols`, `response_headers_baseline` where `app` turns it on, and the keys of a php-fpm pool agensio
  generates (`children`, `memory_limit`, ...) in place of its socket, so a copy of a site with `user` keeps
  its pool. An application behind the proxy is printed on `app = "proxy"` with its `upstream`, so a site
  without a `root` loads as well. Values that hold quotation marks are written so that they load. No answer
  changes.
- **An answer that comes after a long silence of the application is no longer cut.** The clock that ends a
  client which takes nothing (`idle_timeout`, 15 s) held the time from before the silence, so a check that came
  while the next bytes were being written saw a client that had "taken nothing" for all that time, and cut the
  answer in the middle. Two cases: a streamed answer (`buffering = false`) that goes on after a pause longer
  than `idle_timeout`, over HTTP/1.1 and HTTP/2; and over HTTP/1.1 a page of up to about 80 KB from a slow
  script, buffered as by default, on its way to a slow client. The clock starts with the answer now, and
  again with each piece the application gives. HTTP/3 was right. Clients that stop reading are ended as before. Found
  by the integration suite: its FastCGI row had failed three times in two months, each time 36 bytes short.
- **Two texts an AI agent reads told it something untrue** (the test VPS's report on alpha.167, F5 and F6).
  `health_check` said that a failed certificate order is "retried hourly"; the wait grows since alpha.167
  (1, 2, 4, 8, 16, then 24 hours), so it gives that now, says that the finding names the next try, and that
  `cert_renew` orders at once. The text of `aliases` (`site_create`, `site_update`) offered `"*"` for a
  catch-all, which the server refuses: it says so, and that a catch-all is a site file root writes by hand,
  as the `server_name` row of the key reference does too. The server behaves as before.
- **A location's `path` is a folder** (from the test VPS's report on alpha.167, F3). `path = "/svc"` took
  every path beginning with those letters, `/svcx` and `/svc-old/` too, where every other path of the
  configuration (`refuse`, the access rules, redirects, response headers) covers whole names. It takes
  `/svc` and everything below it, and `/svc/` still only what is below it. **To check when you upgrade:** a
  prefix location written without its last slash that was meant to take such neighbours needs one
  location for each folder; one written with the slash does not change. `docs/configuration.md` 6 has the
  table, and the key reference and the MCP texts say the same. The notes about a location that serves
  nothing (`location_refused`, `ending_refused`) judge such a path as the folder too.
- **One slash between an upstream's path and the rest.** With `path = "/svc"` and `upstream =
  "http://127.0.0.1:3000/v2"` the application was asked for `/v2//x`; it is asked for `/v2/x`. A location
  written `/svc/` was right before.
- **A stop of the server ends a certificate order at once** (the test VPS's report on alpha.167, F1). A
  stop or restart waited for the order on its way and then placed the orders of the other sites that
  were due: with a CA that accepts connections and answers nothing half a minute a site, with one that
  keeps answering "not yet" a minute, and past 90 seconds systemd killed the server. The first
  worker's visitors got no answer meanwhile. Now every wait of an order ends within a tenth of a
  second of the stop, no other order begins, and the one that was dropped counts as no failure: the
  next start places it again. Only a lookup of the CA's name that is under way can still hold a stop,
  as long as the system's resolver tries.
- **How long an order waits between two questions to the CA** (the same report, F2). `Retry-After` was
  followed up to what was left of the order's minute, for a name's validation too, where it only
  suggests an interval (RFC 8555 7.5.1): a CA that sends a day there had the server ask once more a
  minute later and give up if the answer was still open. A validation is asked about every ten seconds
  at least. For an order the CA works on, the time is the CA's to say (7.4): it is followed from the
  answer to the request to issue on, which had been asked about again at once, and when it lies past
  the minute the next order waits for it, where it went out an hour later whatever the CA had said.
  Let's Encrypt sends three seconds, so nothing changes for its certificates.

## 0.1.0-alpha.167 (2026-12-23)

- **A deny that only the preset wrote is not told** (the test VPS's report on alpha.166, F1). `app =
  "laravel"` or `"grav"` beside a proxied `/api/` had `-t`, the error log and health say that the
  location `.php` (`handler = "deny"`) is not asked below `/api/`: a line the site's file does not
  hold, and one that is right as it is. The note is for a deny the site or root's additions write. No
  answer changes.
- **The fix of `script_not_run` loads as written** (the test VPS's report on alpha.166, F4). For a site
  with `index = ["index.php"]` and no PHP of its own it said to add `/index.php` with `handler =
  "fastcgi"`, which is refused without a socket. It names the site's `php = { socket = ... }` line too,
  where the site has neither that table nor a `user`. No answer changes.
- **An ending that is listed and refused is a warning, not an error** (the test VPS's report on
  alpha.166, F5). A location with `allow_suffixes = [".jpg", ".pdf"]` on a site with `refuse =
  ["*.pdf"]` was refused at load since alpha.166: a start left the whole site out for one word in a
  list, and a Grav site that refuses `*.pdf` could not take its own copy of the preset (`site-update
  --from-preset grav`), whose list for `/user/data/` has `.pdf`. Such a site loads. `refuse` decides,
  so the PDFs stay 404, and `-t`, the error log and health name the two lines (`ending_refused`), for
  the site to take out the one it does not mean; `site-create` and `site-update` have the same words
  in `warnings`, in a dry run too. A copy has the preset's lists exactly as they are.
- **A directory that is given a location and refused is a warning too.** `[[site.location]]` with `path
  = "/user/data/"` on a site with `refuse = ["/user/data/"]` was refused at load, by hand, in root's
  additions and in a managed site's `rules.only_endings` and `rules.cache`. The site loads and the
  directory stays a 404, `refuse` being asked before any location: `-t`, the error log, health and the
  command's `warnings` name the two lines (`location_refused`). So a site that refuses a directory its
  preset serves (`/build/` on Laravel) takes its own copy of the preset as well. What names one path
  or one ending alone and is refused, an exact or a suffix location, a redirect or a rewrite rule, is
  still an error.
- **A copy of a preset is checked before it is made.** `agensio ctl site-update blog.example.com
  --from-preset wordpress` without `--yes` changes nothing and says in plain words whether the site
  keeps working with the copy, which of its lines to look at later and what could be written instead,
  and what would wait for a person's approval. Where the copy cannot be made (the site's list and the
  preset's come to more than 128 patterns, the site runs a script the preset refuses) it says why and
  that the site keeps working as it is, and the command's status is 1. On the control socket and through
  MCP it is `from_preset` without `confirm`, which was answered 428 before: a dry run, with the words in
  `summary`, and the agent is told to show them before it asks for a yes. Nothing is taken out of the
  preset's lists or the site's to make them fit.
- **A refused script named `x.php` no longer stands for its whole directory.** `rules.script_dirs`
  with `/` was refused for a site whose `refuse` has `/x.php` ("no script directly in / can run"), and a
  copy of Drupal's preset with it, because the check asked about a file of that very name. It asks about
  a name no pattern can write now. The same probe took `/media/**/x.php` for a pattern that keeps every
  script out of a directory of `rules.only_endings`; such a site is asked for `/media/**/*.php` again.
- **An update no longer renames a site.** `site_update` took `domain` with another name, answered ok and
  wrote it into the file of the old one: the site then answered for the new name, and no command could
  change it again under either ("not managed by agensio ctl"). It is refused with what to do instead,
  `aliases` and `canonical` or a new site, and the tool no longer offers the field.
- **The manual says where a copy answers otherwise than its preset** (the test VPS's report on
  alpha.166, D1): the table in `docs/configuration.md` 15 is by the four reasons, held against each
  preset and its copy over 4,062 paths, and the sentence that a copy answers every request as before is
  gone. Section 14c says that a header rule takes a path in any capitalisation and a location only as
  written (F2).
- **A redirect to an alias waits for a person's code, and so does `canonical`** (security). A managed
  site's redirect to another host waits for approval, and a name in the site's `aliases` counted as its
  own: `site-update a.example --alias evil.example` with a redirect to `https://evil.example/`, in one
  command or two, sent the visitors away with nobody's code, and `--canonical evil.example` was not
  asked about at all. The site's own hosts are now the domain it was made with, that name with or
  without `www.`, and names below it; any other host waits, on `site-create` and `site-update`. A
  redirect to `shop.a.example` no longer waits, an exact redirect made one for everything below its path
  does, and an alias alone, on a site that redirects nobody, is still made at once. What a site already
  has is not asked about again.
- **A name of another domain on a site that redirects waits for a code too** (security). The way round the
  item above: once `a.example` was disabled, or had given an alias up, a new site `evil.example` with
  `a.example` in its `aliases` and `canonical = "evil.example"` sent that name's visitors on, and both
  were its own names. A site with a `canonical`, or a redirect to a host, now waits when it takes a name
  outside its own domain, and one that has such a name when it starts to redirect, whichever comes last.
  It also asks for one code where `example.com` honestly takes `example.org` and sends it home. Names of
  the domain, a redirect to a path, and an alias on a site that does not redirect are made at once.
- **A dry run says that the server cannot load the certificate.** `site-create` and `site-update` with
  your own certificate and `--dry-run` answered `ok` when the file was no certificate, the key another
  certificate's, or either one a file the server's account cannot read; the change itself was then
  refused and undone. Both load the pair first now and answer `certificate_not_loaded` with the reason,
  and with root's lines where it is a permission. A file behind a directory the server may not enter
  (certbot's `live/`) is no longer said to be missing.
- **A refused index name is passed over, not an error.** `index = ["index.php", "index.html"]` on a
  site with `refuse = ["*.html"]` was refused at load, and a WordPress site with that pattern could not
  take its own copy of the preset. The names were always tried in order at each request and a refused
  one passed over; the check at load now asks only that one name is left. A site whose every index name
  is refused is still an error, and so is a `/` that hands its index to PHP itself when the first name,
  the one it runs, is refused. A proxied `/`, which has no index, is no longer checked for one. Nothing
  on the request path changed.
- **A certificate order survives a CA that refuses its nonces.** Each request to the CA carries a number
  the CA gave before, and the CA may refuse one at any time and hand out a new one (`badNonce`); agensio
  tried again once and then gave the order up for an hour. It tries five times now, one after the
  other, each time with the nonce the refusal gave (RFC 8555 6.5). That is far below what Let's Encrypt
  takes from one address, and it is no failed validation.
- **A certificate order that keeps failing is tried less and less often.** It went out every hour for
  ever. Let's Encrypt asks for once a day per certificate at most, and stops answering for a name after
  about fifty days of hourly failures. The wait is now an hour after the first failure, then 2, 4, 8, 16
  and 24 hours; a CA that names a time (`Retry-After`, over a rate limit) is not asked before it, and
  its pace is kept while an order is processed (RFC 8555 6.6, 7.4). The error log and health say when
  the next try is, health also for a site that has no certificate yet, with the CA's reason.
  `cert-renew`, a restart, and a change of the site's names or of `acme.directory` order at once. Until
  now a changed name waited out the hour as well, although the manual said it did not, and so did a
  `cert-renew` sent while an order was running.

## 0.1.0-alpha.166 (2026-12-23)

- **A file missing in a cached directory is a 404 again** (the test VPS's report on alpha.165, F2).
  Alpha.165 took the location of a managed site's `rules.cache` away and left its header rule, so
  `/assets/gone.css` went to the front controller, and an application that answers such a path with a
  `200` page had that page kept under the file's address for the directory's lifetime. The directory
  is a location again, `try_files = ["$uri", "$uri/", "=404"]`, on every PHP and static site: also
  where the site names its own `front_controller`, whose cached directories fell back to it before
  alpha.165 too. What runs and what is refused there stays the site's, as in alpha.165. Drupal's
  `/sites/default/files/` and Grav's `/images/` and `/assets/`, whose files the application makes on
  request, keep the preset's location; another directory of that kind takes its lifetime in
  `response_headers` (`docs/configuration.md` 15). A site's own copy of a preset (`from_preset`) has
  the preset's lifetimes in `rules.cache`, where alpha.165 wrote them into `response_headers`.

  The site file changes when the site is written again: `agensio ctl site-update NAME --yes --reason
  "404 for missing assets"` for each site with `rules.cache` (`ctl site NAME` shows it). A copy made
  by alpha.165 keeps its lifetimes in `response_headers`; `--cache` for the same directory, with that
  rule taken out, gives it the 404.
- **A change of rules this version does not read waits for approval** (the test VPS's report on
  alpha.165, F1). `site_update` compares a site's rules before and after to say which protections a
  change removes. A site written with `rules.private`, gone since alpha.165, had them in no
  comparison: replacing them with rules that no longer refuse those paths went through without a
  person's code. Whatever the site's rules hold that this version refuses to read, a change of
  `rules` waits now and the reason says what could not be read; a change of anything else on the
  site is judged as before.
- **`script_not_run` says what happens, and says it of a hand-written index** (the test VPS's report
  on alpha.165, F3). For a `.php` location with `handler = "static"` and `try_files = ["=404"]` it
  said that the script is sent as its source, where it is a 404: it says that the location never
  sends it. On a site without `app`, `index = ["index.php"]` beside a `.php` location for one
  directory alone, or beside exact scripts, left `/` a 403 with nothing said: `-t`, the error log
  and health name the location that takes `/index.php` and the line that has PHP run it. The first
  name of the list is judged, and nothing of the answers changes.
- **A deny that a proxied directory takes paths from is said** (the test VPS's report on alpha.165,
  F4). `path = ".sql"`, `match = "suffix"`, `handler = "deny"` beside a proxied `/api/` answers 404
  everywhere but below `/api/`, whose paths are the application's. Only a `/` that runs something was
  told (`suffix_location_not_asked`); a longer prefix is now too, as information, with the `refuse`
  pattern for a site that means every path. Not of the `.php` denies agensio writes itself.
- **A directory cannot list an ending the site refuses** (the test VPS's report on alpha.165, F5).
  `allow_suffixes = [".sql"]` on a location, or `rules.only_endings` with `.sql` on a managed PHP
  site, loaded and served no such file: the preset refuses `*.sql`, and a refusal has no exception.
  It is refused at load, naming the pattern. A pattern that refuses some of the files
  (`/user/data/drafts/`) stands beside the list as before, and so does any pattern of the site's
  beside a preset's own list (`*.pdf` on Grav). A site file with such an ending is set aside at the
  next start: `agensio -t --strict` names it.
- **Documentation of what alpha.165 changed** (the test VPS's report, D1 and D2): the list of answers
  that changed, below, has the rules that lost the paths a preset refuses, and `docs/configuration.md`
  15 has every answer of a site's own copy of a preset that is not the preset's, held by a unit test.

## 0.1.0-alpha.165 (2026-12-23)

- **What a preset refuses is a list of `refuse` patterns, and no location of the site lifts it.** A
  preset kept its refusals in its own locations: the endings on `/`, a location for each directory
  where nothing runs, an exact location for each single file. A location the site wrote was another
  location, so they did not hold below it: with `[[site.location]] path = "/docs/"` on a WordPress,
  Drupal, Laravel or Grav site, `/docs/dump.sql`, `debug.log`, `x.inc`, `x.php.bak` and `x.phtml`
  were served with their contents. They are patterns now, decided before any location is looked at,
  and answer 404 wherever the site's locations lie. So a location at
  `/wp-content/uploads/` with one key, `priority = 1`, no longer has an uploaded `.php` run (the test
  VPS's report on alpha.163, F1), and an exact one at `/wp-config.php`, which sent the file's source
  with the database password in it, is refused at load (its F2). The other presets' refusals too, in
  every capitalisation: `/.ENV` on `rails`, `/.Env.local` on `django` and `/PACKAGE.JSON` on `node`
  went to the application. `agensio -t --explain` prints one `refuse` list with the site's patterns
  and the preset's each under its own comment, `site_show` has `refuse` and `refuse_preset`,
  `path_check` says whose pattern refused a path (`refused_from`), and `presets_list` gives each
  preset's list. Step 3 of `docs/design-refusals.md`; `docs/configuration.md` 6b.

  A cached file on a WordPress site costs 2.68 us where it cost 2.64, a refused `.sql` 2.59 for 2.63,
  a site without a preset the same (`bench/results/ab-20261222-080537.md`); 2,000 WordPress sites hold
  254 MB where they held 395, Grav's 307 of 546 (`preset-refuse-20261222.md`).

  What answers otherwise than before:
  - **A preset's refusal is not lifted by a location of the site** at the same path (WordPress's
    `/readme.html`, Grav's `/logs/`). Such a location is refused at load, with the pattern that
    covers it named; so is a `[[site.redirect]]` or `[[site.rewrite]]` rule from such a path. A
    site that must answer one is written without `app`, from what `-t --explain` prints, or, a
    managed one, takes its own copy of the preset (`from_preset`, below; `docs/examples/php.md`,
    "Publish a file a preset keeps back").
  - **A directory's pattern covers its bare name and everything below** (`/storage` on Rails and
    `/node_modules` on Node went to the application), and an ending counts in any segment of the path:
    `/blog/file.sql/comments` went to the application and is 404.
  - **A redirect or rewrite rule for a whole directory, or with a pattern, no longer gets a path the
    preset refuses.** `refuse` is asked before the rules, and the preset's refusals are part of it
    now: with a rule from `/old/`, `/old/dump.sql` was redirected or rewritten and is 404, and a rule
    for `^/export/(.+)\.sql$` is never asked. A site that must answer such an address is written
    without `app`, as above. (Added to this list with 0.1.0-alpha.166: the test VPS's report on
    alpha.165, D1.)
  - **A proxied prefix on a PHP preset** answers 404 for the preset's endings too
    (`/api/report.log`), as a proxied site's own `refuse` always did.
  - **A site that runs one of the refused PHP spellings** (a `.phtml` suffix location with `app`) is
    refused at load; it needs a site without `app`.
  - **A location of the site's no longer inherits a shield**, since there is nothing to inherit: a
    suffix location of the site's own applies below WordPress's `wp-includes/` as anywhere else.
- **An ending in `refuse` (`*.sql`, `*~`) is not asked of what follows a script that runs.**
  `/pluginfile.php/5/course/dump.sql` runs `/pluginfile.php`, and the rest is that script's to read
  (`PATH_INFO`, RFC 3875 4.1.5), not a file agensio could serve. The presets' endings never refused
  it; as patterns they would have, so an ending is asked of the script alone there. This holds for a
  site's own endings too: `*.yaml` refused `/index.php/x.yaml` and the script answers it now. Every
  other pattern judges the whole path as before (`/admin/` refuses `/index.php/admin`).
- **A site may write 128 `refuse` patterns** (64 before), so that any preset's list can be written
  out by hand; the preset's own are counted apart.
- **`agensio -t --explain` prints `methods` as the list the key takes**, so a PHP preset's printed
  form loads as a site file.
- **The `rewrite_result_refused` note is given for a rule whose path is fixed and whose query holds a
  group** (`^/files/(.+)$` to `/vendor/tool.php?file=$1` with `/vendor/` refused). It was given only
  where the result held no group at all.

- **A site of a Grav multisite gets its css and images.** `app = "grav"` refused the whole of
  `user/env/`, where Grav keeps each site of a multisite (`user/env/<host>/`), so its themes, plugins
  and page images answered 404. Grav's own server configurations did the same until 2.2.4, which found
  that it broke multisites and has since named the three private directories of each site. The preset
  refuses those now, whatever they hold: `/user/env/*/config/`, `/user/env/*/accounts/` and
  `/user/env/*/data/`. The endings refused below `user/` (`.yaml`, `.md`, `.twig`, `.php` and the
  rest) hold there as before. Stricter than Grav: avatars and media uploaded to `accounts/` and
  `data/` of such a site stay 404. `docs/configuration.md` 4d now says which of the preset's rules
  are Grav's and which are ours.

- **A site says what it never answers in one place, `refuse`; a location only chooses who answers.**
  `final`, `deny_suffixes`, `handler = "deny"` on an exact or prefix location and a managed site's
  `rules.private` are gone. Each refused a path in its own way and held for its own location alone,
  so what one refused a location written later served, and `final = true` on a static location took
  the `.php` below it from the script location and sent its source (the test VPS's report on
  alpha.163, F3). A `refuse` pattern is judged before any location is looked at. Step 4 of
  `docs/design-refusals.md`; `docs/configuration.md` 6 has the table of what replaces each form:

  | Before | Now |
  |---|---|
  | `/private/` with `handler = "deny"`, or with `try_files = ["=404"]` alone | `refuse = ["/private/"]` |
  | `/readme.html`, exact, with `handler = "deny"` | `refuse = ["/readme.html"]` |
  | `deny_suffixes = [".sql"]` on `/`; on `/docs/` | `refuse = ["*.sql"]`; `refuse = ["/docs/**/*.sql"]` |
  | `/uploads/` with `final = true` | `refuse = ["/uploads/**/*.php"]` |
  | `rules.private: ["/data/"]` | `rules.refuse: ["/data/"]` |

  No old form is kept. `final` and `deny_suffixes` are refused as any unknown key; a deny on an
  exact or prefix location, and a prefix location whose only `try_files` step is `"=404"`, with the
  line to write (`refuse = ["/private/"] on the site`, `rules.refuse` for a managed one).
  `handler = "deny"` stays on a suffix location, where it is the `.php` that runs nowhere else, and
  `try_files = ["=404"]` stays on `/`, which is the rest of the site. **Before upgrading**, move each
  managed site's `rules.private` into `rules.refuse`; after it, `agensio ctl site-update NAME --yes
  --reason TEXT` with no other flag writes a managed file that has `rules.cache` in the new form (until
  then the server sets that file aside, and health names the command). A site that still had `private`
  is written with its rules whole: `--no-rules` with `--refuse /data/` and its other rule flags.
- **`agensio ctl site-update NAME --no-rules` with other rule flags writes a site whose file the server
  set aside.** `--no-rules` leaves those flags' rules alone, so nothing of the site's current ones is
  needed; `ctl` asked for them all the same and stopped at the 404 of a site that is not served. The
  refusal of rules a site's `app` or this version does not take no longer suggests clearing them all
  first, which would have opened what they protect: it asks for the rules whole.
- **A managed site's `cache` directory gets its lifetime and nothing else.** `rules.cache` (`ctl
  --cache`) also wrote a location for the directory, served from disk, where no `.php` ran and a
  missing file was a 404. It writes the response header rule alone now, so the directory answers as it
  would without it: **where every `.php` runs (`app = "php"` or `"wordpress"` without `entry_points`),
  one below a cached directory runs too**, unless `refuse` holds `/assets/**/*.php`; a missing file
  goes to the site's front controller where it has one; and on a static site a `.php`, `.sql` or `.bak`
  file there is sent as any other file, as it is elsewhere on the site.
- **`-t` and health say when a script below an `alias` is looked for elsewhere**
  (`alias_script_location`, info). On a site with a `.php` location, `/downloads/x.php` below
  `alias = "/var/downloads/"` goes to that location, which looks for it under the site's root, as in
  nginx without `^~`. The note names the pattern to write if no script is meant to run there.
- **`-t`, the error log and health name a suffix location that a proxied `/` leaves without paths**
  (`suffix_location_not_asked`; the test VPS's report on alpha.164, F1). Since alpha.164 a prefix that
  runs something takes its whole subtree, so on a site whose `/` is proxied `path = ".sql"` with
  `handler = "deny"` no longer answers 404: `/dump.sql` goes to the application, and nothing said so.
  A deny is a warning, with the line that refuses the path wherever it is, `refuse = ["*.sql"]`, or,
  where the site runs a script of that ending by name, the form for a directory; it names the
  directories of files where the deny still answers. A location that serves or runs something is
  named, as information, when no path is left to it. `path-check` says it for the path asked. Which
  location answers is unchanged.
- **Health names a variable in a site's environment that overrides its unit**
  (`site_env_overrides_unit`; the test VPS's report on alpha.164, F4). `site_env_set` refuses `HOST`,
  `HOSTNAME`, `PORT` and `NODE_ENV` on a Node site, and `SERVER_HOST`, `SERVER_PORT` and
  `APP_BASE_PATH` on a Laravel Rust or Laravel Go site, but one that was in the file before, or that
  root wrote, stayed, and systemd takes the file's value over the unit's: an application whose
  `HOSTNAME` had been set to every address went on listening there after the unit said loopback. The
  warning gives the names, never a value, and the calls that settle it.
- **A path taken out of a managed site's `rules.refuse` waits for a person's approval.** Adding a
  pattern only makes the site answer less, and is made at once as before; taking `/data/` or
  `/config.php` out has the site answer what it refused, and one call of an agent did it. The change
  waits now with the paths named ("answers paths the site refused until now: /data/"), as a removed
  password or address rule does. A path that another pattern still covers, the site's own or its
  preset's, goes at once. The same for the entry points: `rules` without them did not wait, though
  every `.php` of an `app = "php"` site runs again after it. `docs/approvals.md`.

- **A managed site can take its own copy of a preset: `from_preset`.** What a preset refuses no line
  of a site lifts, so a site that must publish WordPress's `readme.html` at its address had to become a
  file of root's. `agensio ctl site-update blog.example.com --from-preset wordpress` (MCP `site_update`
  or `site_create` with `from_preset` in place of `app`; `wordpress`, `laravel`, `drupal`, `grav`)
  writes everything the preset does into the site as its own rules, on `app = "php"`, and changes no
  answer; one of them is then changed as any rule is, and a pattern taken out waits for approval:
  `--refuse-remove /readme.html`, a new flag that takes one pattern out of the list and keeps the
  others. The site keeps the rules it had. agensio still knows the files as that application's: the
  files that hold credentials, the PHP it needs, `rules.admin`, the login jail, `site-install`. A copy
  is the site's own from then on, so health says `preset_copy_behind` when a later agensio's preset
  refuses what the copy does not, and the same `from_preset` again adds those patterns and nothing
  else. No configuration key is added. Step 5 of `docs/design-refusals.md`; `docs/configuration.md` 15.
- **Three rules for a managed site, which the copy needs and any PHP application can use.**
  `rules.script_dirs` (`--script-dir /core/`): only the scripts directly in these directories run,
  Drupal's own rule, for which an application on `app = "php"` had to have a root additions file.
  `rules.only_endings` (`--only-endings /user/data/=.jpg,.pdf`): a directory serves files with these
  endings and answers 404 for every other. And `rules.front_controller` is taken without
  `entry_points` where the site runs that script anyway (every `.php` of an `app = "php"` site, one in
  a script directory). They render the location keys `scripts_only_directly_in` and `allow_suffixes`.
  A change of the scripts that run, or more endings served, waits for approval.
- **A location for `.php` files without a `handler` line is refused at load.** `path = ".php"`, `match =
  "suffix"` with the `handler = "fastcgi"` line forgotten was a location of files: every script of the
  site was sent as its source, database passwords included, and `agensio -t` said nothing. So was an
  exact location (`/index.php`) without one. The error names the location and the lines to choose from:
  `"fastcgi"` runs the script, `"deny"` answers 404, `"static"` sends the source on purpose. A location
  with `upstream` or `cgi`, or one that serves nothing (`try_files = ["=404"]`), needs no `handler`.
  `docs/configuration.md` 6.
- **On a site that runs PHP, a `.php` none of its locations runs is 404, without `app` too.** A site
  written by hand with an exact `/index.php` location, or with a `.php` location for one directory, sent
  every other `.php` it holds as its source, unless it wrote a last `.php` location with `handler =
  "deny"`. agensio adds that location now, as it does for the PHP presets, and `-t --explain` prints it
  (`from agensio`). A site runs PHP when it has a `php` table or a location that runs `.php` files. What the
  site writes for `.php` itself stands: `handler = "static"` still sends the source, for one script or for
  all. A site without PHP is unchanged. `docs/configuration.md` 6.
- **A site whose own locations leave its `/index.php` without PHP is told so.** On `app = "wordpress"` a
  `.php` location for one directory (`scripts_only_directly_in = "/forms/"`) stands in place of the preset's,
  so every page of the site was a 404 and `agensio -t` said nothing; `path = ".PHP"` did the same. `-t`, the
  error log and health now warn (`script_not_run`), naming the script, the location that takes it and the
  lines to write; also for a site with a `php` table and no location that has PHP run anything. What a
  request gets is unchanged. `docs/configuration.md` 6.

## 0.1.0-alpha.164 (2026-12-22)

- **A suffix location takes its ending in any case and with trailing dots, and one that runs scripts
  runs only the spelling it names.** The ending was matched as written, so on a hand-written site with
  a `.php` FastCGI location and no ending refused on `/`, `/x.PHP` and `/y.php.` went past the
  location and were sent as files, the PHP source with them; on a case-insensitive filesystem (macOS)
  `/X.PHP` is `x.php` itself (found while writing `docs/design-refusals.md`, 2026-12-22). A suffix
  location now compares as `refuse` and `deny_suffixes` do, and a `fastcgi` or `cgi` one answers 404
  to a script whose name does not end with its ending as written (`/x.PHP`, `/x.php.`, and a file
  below a directory named so, `/A.PHP/b`; RFC 3875 4.1.5: the script's name is the path as sent).
  The presets answered these 404 already through the endings their `/` refuses, except below a
  location a site writes. An ending that ends in `.` is refused at load (it would never match), and
  two spellings of one ending are one location (`duplicate location`). `path_check` says so of such a
  path; the access log's `upstream` field reads `fastcgi:other_spelling` or `cgi:other_spelling`.
  Step 1 of `docs/design-refusals.md`.
- **A prefix location that runs something takes its whole subtree.** A `.php` path below a `proxy`,
  `fastcgi` or `cgi` prefix location went to the site's `.php` suffix location, since a suffix
  location was asked before a prefix one: run from the site's root, or since alpha.163 a 404 on
  `app = "laravel"`, `"grav"` and `"drupal"` (the test VPS's report on alpha.163, F4:
  `/api/x.php/y` below a proxied `/api/`). Such a prefix, when it is the longest that matches, now
  takes the path, as Apache's `ProxyPass` and Caddy's `reverse_proxy` do: `/api/x.php` goes to the
  origin, `/cgi-bin/x.php` is that directory's script. This corrects alpha.163's entry, which named
  the 404 as intended. A `/` that runs something takes every path no exact location or longer prefix
  takes, so a site whose `/` is proxied has its suffix locations asked only below a longer static
  prefix. Step 2 of `docs/design-refusals.md`.
- **A Node site's unit sets `HOSTNAME` beside `HOST` and `PORT`.** Next.js's standalone server
  (`entry = ".next/standalone/server.js"`, taken since alpha.163) reads `HOSTNAME`, not `HOST`, and
  without it listens on every address, reachable past the site's TLS, access rules and passwords
  until the user set it in the site's environment, as the recipe said (the test VPS's report on
  alpha.163, F5). The unit renders `HOSTNAME` from the upstream for every Node site, and the site's
  environment refuses it as it refuses `HOST` and `PORT`. A site whose environment holds it keeps
  it (the file overrides the unit's line, `site_env_set` with `unset` removes it); an installed unit
  gets the line at its next `site_service install`.
- **A Laravel Rust or Laravel Go `entry` in a directory whose name begins with a dot is refused for
  that reason** (`.bin/app`: "no segment starting with '.'"). It was told that the path must be
  relative to the project directory, which it is (the test VPS's report on alpha.163, F7); `./app`
  and `../app` still are.
- **A root additions file's TOML error says what the file holds only where a table or a key of the
  site caused it** (`[[site.response_headers]]`, `site.hsts = true`, pasted in from a site file).
  Since alpha.162 every TOML error there carried it, a missing `]` too (the test VPS's report on
  alpha.163, F6).
- **Corrected in alpha.163's entries** (the test VPS's report on alpha.163, F9). The entry on
  Drupal's `vendor/` said that the composer layout, which keeps `vendor/` beside `web/`, is not
  affected. Its files were never served, but `/vendor` and every path below it are now agensio's
  404 in that layout too, where before they reached Drupal's front controller, which answered with
  its own page (a 404 unless a route of the site took the path).
- **`agensio ctl` names `--response-headers-file` when a `--response-header` rule is refused for want
  of `when = "success"`.** A cache lifetime (`/build/ set Cache-Control=public, max-age=60`) needs a
  rule for 2xx and 304 only, which no flag makes: the flags' rules hold for every answer, so
  `site-update` and `path-check` were refused with a request the command could not meet (the test
  VPS's report on alpha.163, F8). The help says so too.
- **An HTTP/3 answer cut at a file's read names the byte the access log counts.** Its error line named
  the byte the failing read asked for, which lies within a packet that never went (a packet's bytes
  are read whole first), so it said "cut at byte 6866083" where the access log had 6865980 (the test
  VPS's report on alpha.163, F10); HTTP/1 and HTTP/2 named the same byte as their access lines. The
  line names the bytes sent and, where it differs, the read's own: "the answer was cut at byte
  6865980 of 10485760: the file ended at byte 6866083 (it shrank on disk)".

## 0.1.0-alpha.163 (2026-12-22)

- **`add_headers`, `hashed_names` and `add_headers_hashed` are refused as any unknown key.** Since
  alpha.161 a message of their own wrote the `[[site.response_headers]]` rule to use in their place
  and said that a location left with nothing but its path "can go". It suggested `set` where an
  application's answers are reached too, which the load then notes (`header_cache_set`), and named
  one key at a time. And at a path where the preset has a location of its own the advice was wrong:
  a location left there with only its path replaces the preset's, with what the preset refuses
  there, so the key removed and the location kept ran `.php` below WordPress's `wp-content/uploads/`
  and served Grav's page markdown below `user/` (the alpha.162 test host's F1, F2 and F10). No
  installation holds the keys any more; `agensio keys` still names them gone, and
  `docs/configuration.md` 6 and `docs/headers.md` 8 say what replaces them.
- **A prefix or suffix location with nothing but its path is refused where the preset has a location
  of its own.** Its one effect was the preset's location gone, with what that refuses below it or
  runs: on the alpha.162 test host `[[location]] path = "/wp-content/uploads/"` alone in a root
  additions file ran an uploaded `.php` and served `.sql` files, the same at Grav's `/user/` sent
  its pages' markdown and its PHP as source, and neither `-t`, `path_check` nor health said why (the
  report's F1). The load now refuses it, naming the location and its file: the site writes what its
  own location does there (the cookbook's "Take over a directory a preset shields"), or no location.
  An exact location with its path alone loads as before: it is how a site publishes the one file the
  preset answers 404 (WordPress's `readme.html`, `docs/configuration.md` 5). And a location of a
  root additions file that a preset's check refuses, this one or one below a directory the preset
  never answers, is that file's to correct in health's fix; the second said `site-update` until now.
- **A `site_update` dry run carries what the load notes of the site.** Since alpha.161 the dry run
  loads the whole configuration as the reload would, and then answered nothing of what that load
  noted: a pattern rule that keeps `immutable` on a name with no hash in it gave
  `header_pattern_plain_name` in `path_check`'s preview and in the change's answer, and empty
  `warnings` in the dry run the user confirms by (the alpha.162 test host's F4). It now carries
  `response_header_notes`, `redirect_notes` and `rewrite_notes` as the change's answer does.
- **`agensio ctl path-check` previews proposed response header rules.** `--response-header`,
  `--response-header-remove` and `--response-headers-file` were read on `path-check` and dropped:
  the answer had no `preview`, the proposed fields were absent, and a pattern that does not compile
  was not refused, while MCP `path_check` with `response_headers` previewed them (the alpha.162 test
  host's F5). They are now sent as the tool sends them, as `--redirect` and `--rewrite` already
  were.
- **A root additions file that is not TOML says what the file holds.** `site` is a string there, so
  a `[[site.response_headers]]` table pasted in from a site file fails as TOML, and the error was
  TOML's alone: "cannot redefine existing string 'site.response_headers' as array-of-tables" (the
  alpha.162 test host's F3). Such an error now adds that a root additions file holds `site =
  "<domain>"` and `[[location]]` tables only, and that a table of the site goes in the site's own
  file, through `site_update` on a managed site, as the refusal of another key there already said.
- **An HTTP/1 or HTTP/2 answer cut because its file could not be read says so at `warn`, as HTTP/3's
  does.** When a read of the file failed, or the file shrank on disk while it was sent, HTTP/1
  closed the connection without a line and HTTP/2 reset the stream with an `info` line, "response
  body failed mid-stream", that named neither the byte nor the cause (the alpha.162 test host's F7).
  Both now write the line HTTP/3 has written since alpha.161: the request, the byte where the answer
  was cut, the cause (the read's error, or the file ending there), and that the connection was
  closed or the stream reset with INTERNAL_ERROR. A streamed answer whose source fails, an
  application's, is logged as before.
- **`final = false` on a location below a directory a preset shields is refused.** Since alpha.161
  such a location is final, as the shield is, so that the `.php` location never runs a script below
  it, and a `final = false` written there was made `true` without a word (the alpha.162 test host's
  F9). The load now refuses it and names the two ways: remove the line, or write the site's own
  location at the shield's path, which takes the directory as written. `final = true` there, or no
  `final`, loads as before.
- **The note on a pattern that says `immutable` asks `app.min.js` too, and the Vite pattern given in
  the documents covers `/build/assets/` alone.** Such a pattern is asked about the names every site
  has, in the directory its paths begin with (`header_pattern_plain_name`); `^/build/.+\.min\.js$`
  takes `jquery.min.js` and was not noted, since no name asked ended in `.min.js` (the alpha.162
  test host's F6). `app.min.js` is asked now. The Vite pattern of the cookbook, the reference and
  the MCP texts, `^/build/.+-[A-Za-z0-9_-]{8}\.[a-z0-9]+$`, also gave a year to
  `/build/asset-manifest.json` and `/build/logo-original.svg`, plain names whose last word after a
  dash has eight letters, which no note can tell from a hash. It is now
  `^/build/assets/.+-[A-Za-z0-9_-]{8}\.[a-z0-9]+$`, the directory where Vite writes nothing but its
  hashed names; a site that copied the old one keeps it until it is changed.
- **A `handler = "deny"` location answers 404 whatever the method.** It answered 404 to a GET and
  405 with an `Allow` to a POST, a PUT, a PATCH or a DELETE, while the documents say 404 whatever
  exists: a POST to WordPress's `/wp-config.php` or to a `rules.private` path was a 405, which the
  `agensio-scan` jail does not count, where a path `refuse` covers was a 404. It is now a 404 for
  every method but OPTIONS, which is answered with `Allow` as on any path served from disk
  (RFC 9110 15.5.5: a 404 for what the server will not disclose). Found while preparing the next
  entry.
- **Laravel, Grav and Drupal answer 404 for a `.php` below a location the site wrote.** Where only
  some `.php` run (the front controller, or Drupal's scripts directly in `/` and `/core/`), the others
  were refused by the preset's own locations alone, so below a static location of the site's own,
  `[[site.location]] path = "/docs/"`, a `.php` was sent to anyone as its source. The preset's `.php`
  routing now ends with a suffix location that answers 404 (`handler = "deny"`), as a managed site's
  `rules.entry_points` already render; `agensio -t --explain` prints it. A site that writes its own
  `.php` location decides `.php` itself, as before. Below a proxy, FastCGI or CGI location the site
  wrote on these presets a path ending in `.php` is a 404 too: a suffix location is asked before a
  prefix one that is not `final`, as nginx asks its regular expressions. The other spellings
  (`x.PHP`, `x.phtml`) are still refused below the preset's own locations only.
- **The Drupal preset never answers `vendor/`.** In the tarball's layout, where `vendor/` lies below
  the served root, the preset served it as a directory of assets with PHP refused, so
  `/vendor/composer/installed.json` gave anyone every installed package with its version, the list a
  scanner matches against known flaws. Drupal denies the directory whole: its `vendor/.htaccess`,
  written by `drupal/core-vendor-hardening`, which the tarball's project requires, says "Require all
  denied". `vendor/` is now one of the directories the preset never answers, as `/logs/` is Grav's:
  404 for every path below it and for `/vendor` itself. The composer layout keeps `vendor/` beside
  `web/` and is not affected. A location a site wrote below `/vendor/` is now refused at load, as one
  below Grav's `/logs/` is.
- **A Node site's `entry` may lie in a directory whose name begins with a dot.** Next.js builds its
  standalone server as `.next/standalone/server.js`, which `entry` refused ("no segment starting with
  '.'"), the MCP field's pattern too, so a Next.js application could not run on `app = "node"`. A
  segment `.` or `..` is still refused, and a Laravel Rust or Go binary still lies in no such
  directory. `site-install`'s guess reads `node .next/standalone/server.js` in a start script now.
  The Node recipe says what such a server needs besides: `HOSTNAME=127.0.0.1` in the site's
  environment, as Next.js reads that and not `HOST`, and listens on every address without it.
- **Corrected in alpha.162's entries.** The upgrade note said a `[[location]]` of a root additions
  file left with only its path "can go". It must go where the preset has a location at that path,
  which it would otherwise replace, the preset's refusals with it.

## 0.1.0-alpha.162 (2026-12-21)

- **Health names the root additions file when that file is what keeps a managed site down.** A
  managed site whose root additions file (`sites.d/<domain>.root.toml`) does not load, or holds a
  `[[location]]` that does not, is set aside, and `site_file_held_back` said to run `agensio ctl
  site-update <site> --yes`. That renders the managed file again and never writes the additions
  file, root's own, so the site stayed down whatever the agent did: a site of the test VPS after the
  upgrade to alpha.161, a location of its additions file still holding `add_headers`. The fix now
  names the file, says root changes what the error names there and then runs `agensio -t` and
  `agensio reload`, and that a response field or anything else a field of the site covers goes
  through `site_update` once the site loads, since the additions file holds `[[location]]` tables
  only. A site file written by hand gets the same fix when its additions file is the cause. Found on
  the test VPS after the alpha.161 upgrade.
- **Corrected in alpha.161's entries** (the upgrade of the test VPS). What an upgrade changes named a
  hand-written site file and a managed file's `rules.cache`, and not a root additions file holding
  `add_headers`, `hashed_names` or `add_headers_hashed`: its managed site is set aside at the restart
  as well, and `site-update` does not bring it back. Root removes the key from that file's
  `[[location]]` (a location left with only its path can go), then `agensio -t` and `agensio reload`;
  the field goes in the site through `site_update`'s `response_headers`, the rule the load error
  names, since an additions file holds `[[location]]` tables only.

## 0.1.0-alpha.161 (2026-12-21)

- **A response header rule may be a pattern: `match = "regex"` on `[[site.response_headers]]`.** A
  build that writes names with a content hash beside names without one (Vite's `manifest.json` beside
  `assets/app-B-Oa6b95.css`, Django's `base.css` beside `base.55e7cbb9ba48.css`) needs two lifetimes
  in one directory, which no prefix tells apart; a location's `hashed_names` did it for the files of
  one location. Now `path` may be a pattern of the whole path, in the syntax of rewrite rules,
  matched against the decoded, normalised path the client asked for and never its query. For each
  field an exact rule decides, else the first pattern in the order written that takes the path, else
  the longest prefix, the ranking rewrite rules have; the cache guards on an application's answer and
  behind a password stand over a pattern's fields as over any rule's. Refused at load, with what to
  write: a pattern that is not tied to both ends of the path, one no path beginning with `/` can
  match, `endings` beside it, a `path` that begins with `^` without `match = "regex"`, and more than
  256 KB of compiled patterns in a site. A pattern that says `immutable` and also takes a name with
  no hash in it (`app.css`) is noted at `-t`, in the error log and in health
  (`header_pattern_plain_name`). Sites that write the same pattern share one compiled copy, across a
  reload too. `path_check` names the pattern that decides a field and previews proposed ones,
  `site_update` takes them (`--response-headers-file`), and the recipe "A year for hashed names,
  minutes for the rest of a directory" uses one. A site without a pattern pays one test a request,
  and a path no pattern can decide the same (`ab-20261220-201431.md`: every row 0.78 to 1.03 of alpha.160, those above 1.00 inside the 3 % floor). The unit tests compare 400 random rule lists
  with a plain scan of them, `fuzz_response_headers` does the same for any input, and the integration
  suite asks for both names over HTTP/1.1, HTTP/2 and HTTP/3.
- **`add_headers` is gone: a response field is a `[[site.response_headers]]` rule, the presets'
  fields too.** A location's `add_headers` added fields to the successful answers of that location,
  whatever address they answered; a location with `add_headers` alone joined the preset's at its path,
  and one with any other key replaced it, the shield with it. Two mechanisms did one job, and the
  second hid the presets' fields from `--explain` and cost two defects the alpha.160 test host found:
  a managed site's `--cache` on a directory the preset serves itself replaced the preset's location,
  so Drupal's `sites/default/files/` and Grav's `assets/` lost the fallback that makes their image
  styles and generated files (404), and a location written below a shield lost what the shield
  refuses. Now:
  - `add_headers`, and `hashed_names` with `add_headers_hashed` (a day old), are refused at load in a
    site file or a root additions file, the message naming the rule to write in their place: `path`
    the location's (`match = "exact"` for an exact one, `endings` or a pattern for a suffix one),
    `when = "success"`, `set` its fields; a hashed name's a rule with `match = "regex"`.
    `Strict-Transport-Security` still sends to `hsts`.
  - The presets' fields are rules of their own (`docs/headers.md` 4.3): Laravel's and the compiled
    Laravel presets' `/build/` a year, WordPress's uploads a week and `wp-includes/` thirty days,
    Django's and Wagtail's `/static/` five minutes and a year for a name with Django's hash (a
    pattern), `/media/`'s `nosniff` and CSP. Each is a `default` for successful answers. `-t
    --explain` prints them (`# preset:<app>`), `site_show` lists them as `response_headers_preset`,
    `path_check` names one `of preset <app>`. A rule the site writes at the same directory decides
    each field it names there, and a location the site writes there takes the preset's rules for it
    away with the preset's location.
  - A managed site's `rules.cache` renders a rule per directory (`# rules: cached`), and its
    location only where the preset does not serve the directory itself: at or below a shield the
    preset's location stays, with its fallback and its refusals. A `response_headers` rule naming
    `Cache-Control` at a cached directory is refused, naming both.
  - **What an upgrade changes.** A hand-written site file with any of the three keys is set aside at
    the restart (its sites not served, health `site_file_held_back`) until the rule replaces it; in
    the main configuration file they stop the start, which loads that file whole or not at all. A
    managed site whose `rules.cache` was rendered before is set aside the same way, its file holding
    `add_headers`: `agensio ctl site-update NAME --yes --reason "render rules.cache as rules"` right
    after the restart writes it again (MCP `site_update` with no other field does the same). The
    presets' fields rank as any rule does: a site's own rule at `/` naming `Cache-Control` used to
    replace the preset's lifetime on `/build/` or `wp-content/uploads/`, and no longer reaches it,
    the longer path winning; write the rule at that directory. What no rule says: a field tied to
    whatever one location answered (a `try_files` fallback's page under the address asked for); a
    rule goes by the address.
  The recipes that used the key are rules now ("Add response fields to a preset's directory" replaces
  "Add headers to a preset's directory without losing its shield"), and the MCP texts say where a
  field goes. (`ab-20261220-211128.md`: every row 0.94 to 1.03 of step 1 but the 20 ms proxy row,
  1.093, a row that swings a tenth on one binary; counted, a proxied request is 17,847 user
  instructions against 17,828 and the cached page 4,523 against 4,561,
  `rewrite-instructions-20261220-212910.md`.)

- **A location written below a preset's shield is `final`, so no PHP runs below it.** It kept the
  shield's refusals, `.php` among them, but not `final`, so the `.php` location took a script below
  it first and ran it: with a location written at `/wp-content/uploads/pub/` (`try_files`, or its
  path alone, in the site file or a root additions file), `/wp-content/uploads/pub/evil.php` ran,
  and the same below `wp-includes/` (the alpha.160 test host's F2; the same on alpha.159). Now such a
  location is `final` as the shield is, and the script is a 404. To run PHP below a shield a site
  still writes its own location at the shield's path, which takes the subtree.
- **`handler = "deny"` on a directory answers 404 for a script below it too.** A deny prefix answered
  404 for the files below it, but the `.php` location took a script first and ran it
  (`/private/evil.php` beside a 404 for `/private/a.txt`), against configuration.md 6's "404 for every
  path here". A deny prefix is `final` now (`-t --explain` prints it). A managed site's
  `rules.private` already wrote `final = true` beside it; an exact or suffix deny is as it was. Found
  while reproducing the alpha.160 test host's F2.
- **Health names copies of a credential file left beside it.** `secret_copies_served` (warn): files
  beside a credential file the site's preset names (WordPress's `wp-config.php`, Drupal's
  `sites/default/settings.php` and `settings.local.php`) under a name that begins with its own up to its last dot, such as `wp-config.php.2024` or
  `wp-config.php-old`, that a request gets as they stand. A copy that runs as PHP, one the preset
  refuses by its ending (`.bak`, `.orig`, ...) or by its name, and one the site's own `refuse`
  covers are not counted. The fix says to ask the owner what each file is and gives the `refuse`
  pattern that takes every such name (`"/wp-config.*"`), with the site's own patterns kept in the
  `ctl` line since `--refuse` replaces the list. Health lists one directory per credential file;
  nothing changes on the request path. Since alpha.160, when the server stopped refusing every
  spelling of a listed name by a rule of its own, nothing said which copies a site held (the
  alpha.160 test host's F3a).
- **A `site_update` dry run says when the reload would refuse the change.** It checked the change
  and its prerequisites, but only the reload loaded the file it writes with the rest of the
  configuration, so a change that collides with the site's root additions file (a location at a path
  the additions hold, or `rules.entry_points` beside a `.php` location of root's) answered
  `ok: true` and was then refused and undone; a change waiting for approval was stored as one that
  would run (the alpha.160 test host's F5). The dry run now loads the whole configuration as the
  reload would, the file's new text read in place of the one on disk, and answers `ok: false` with
  the problem `load_refused` and the loader's error; the approval queue, which stores only what the
  dry run answers ok, refuses it the same way.
- **An HTTP/3 answer cut because its file could not be read says so in the error log.** When a read
  of the file failed, or the file shrank on disk while it was sent, the stream was reset with
  H3_INTERNAL_ERROR and nothing was logged: the client's "reset by server" was all there was. A
  `warn` line now names the request, the byte where the answer was cut and the cause (the read's
  error, or the file ending there). HTTP/2 logs the same event at `info`, HTTP/1 closes the
  connection without a line.
- **`site_dir_create` keeps the set-gid bit of the site's directory.** A directory made in a site's
  `2750 <user>:<server group>` directory came out `0750`: it was made `0700` and then given its
  parent's mode as the site's account, and a chmod by an account outside the directory's group
  clears the set-gid bit without an error (chmod(2)). What was made below it later, by `site_install
  --create-path` or by the application, then took the account's own group, which the server cannot
  read, and the site answered errors for files that exist; nothing said why. The directory is now
  made with its parent's mode, the kernel handing down the bit and the group, and changed only when
  the umask took bits away, as the install's and the extractor's walks always did; a failed change
  is an error, where it was ignored. A directory made by an earlier release: `chmod g+s` on it, and
  `chgrp <server group>` on what was made below it. Found by the test VPS on alpha.160.
- **Corrected in alpha.160's entries** (the test VPS's report on alpha.160). The entry on locations
  below a preset's shield said a managed site was not affected. It was: `rules.cache` at a directory
  the preset shields (Grav's `/user/`) wrote a location of its own there, so the subtree became the
  site's, and a root additions location below it (`/user/pages/`) lost the shield's refusals: Grav's
  page markdown, its yaml and PHP source were sent as they stand (the report's F1). Since this
  release's change of `rules.cache` into a response-header rule, a cache rule writes no location
  at or below a directory the preset shields, and the shield stands. The CGI entry said a script
  that answers without reading a large body is answered; it is when its answer fits in what the
  socket holds, and when both pass it the answer is `504` after `send_timeout` (the report's F8: a
  256 KB body under a 250 KB answer, on every protocol). `docs/configuration.md` 13 says so now, and
  the roadmap holds the change that reads the answer while the body is written (D5b). And the
  pattern examples for a letter beyond ASCII under `(?i)`, in the rewrite entry and in
  `docs/configuration.md` 14d, are refused as a rule's `from`, not tied to the path's end: written
  `^/(?:ΚΑΤΗΓΟΡΙΑ|κατηγορια)/.*$`, as 14d has them now, they load (the report's F9a).

## 0.1.0-alpha.160 (2026-12-20)

- **A preset's never-served files are exactly the files it lists, and a site's own location at one
  of them serves it.** Besides answering 404 at each of those paths (`wp-config.php`, `readme.html`,
  Drupal's `settings.php`), the PHP presets refused every copy of those names in any spelling, by a
  rule of the server's own that no key wrote, `--explain` printed only as a comment and nothing could
  turn off: a WordPress site could not publish its `readme.html`, since a location written at that
  path answered 404 too, and a file that shared only the name's beginning (`/readme.txt`, a
  `/composer.txt`) was refused without a word of it in the configuration. The rule is removed. The
  copies people make of the password files are names of the presets' lists now, exact 404s in view in
  `--explain`, `site_show` and `presets_list`: for WordPress `/wp-config.txt`, `/wp-config.old`,
  `/wp-config.php.txt` and `/wp-config.php.old`, and the same four for Drupal's `settings.php`,
  `settings.local.php` and `services.yml`. Copies ending in `.bak`, `.orig`, `.save`, `.swp` or `~`
  stay refused by the endings every PHP preset refuses, and those beginning with a dot are hidden
  files. **What an upgrade changes:** a copy of a password file under any other name
  (`wp-config.php.2024`, `wp-config.php-old`) was refused and is now served if somebody left one in
  the document root: look for them (`ls -a` beside `wp-config.php`), and write
  `refuse = ["/wp-config.*"]` (`rules.refuse` on a managed site) to refuse every ending of the name.
  `refuse` is also where a site names files of its own, `/config.php` for one file or `/config.*` for
  every ending; the MCP texts, the cookbook (a new recipe, "Publish a file a preset keeps back") and
  `docs/configuration.md` 4 and 5 say so. Step 4 of `docs/design-preset-keys.md` (section 6), the
  owner's decision of 2026-12-20. A file served on a PHP preset's site costs 283 to 780 instructions
  less a request, any other site's the same (`never-served-instructions-20261220-032723.md`; the A/B
  `ab-20261220-031201.md`). The unit tests of the new rules fail on the code before.
- **New location keys `hashed_names` and `add_headers_hashed`: a long lifetime for the names a
  build hashes, a short one for the rest of the directory.** The Django and Wagtail presets gave a
  year and `immutable` to a `/static/` file whose name carries its content's hash and five minutes
  to the others, and that test was the presets' alone (any 8 to 64 hex digits between two dots):
  no key wrote it, so Vite's `/build/` (whose `manifest.json` sits beside its hashed names) or a
  webpack project could not have it, and `--explain` printed it as a comment. `hashed_names` is now
  the pattern of such a file's name on a location of files, asked of the name alone and tied to both
  ends, and `add_headers_hashed` the fields those names get in place of `add_headers`' fields of the
  same names. The presets write Django's own form, `'^.+\.[0-9a-f]{12}\.[^.]+$'`: twelve hex
  digits, what `ManifestStaticFilesStorage` writes, so a date or another tool's eight-digit segment
  in a name (`report.20261219.css`) is no longer taken for a hash and gets five minutes; a project
  whose build writes other names gives its own pattern in a `/static/` location of these keys alone,
  which joins the preset's. The keys are refused on a location that proxies or runs scripts, each
  without the other, and with a pattern not tied to both ends; a pattern that also takes an
  ordinary name (`app.css`) is a warning at `-t`, in the error log and in health
  (`hashed_names_plain`). `path_check` says whether the name asked for is hashed there, `site_show`
  shows the pattern and its fields (`add_headers_hashed_names`, the merged list, is gone), a new
  cookbook recipe gives Vite's, Django's and webpack's patterns, and the agent texts send a
  directory that holds both kinds to the root additions file. A request pays one match of the
  pattern on a location that has one (238 to 271 instructions on a 1 KB file where there was no
  test; a Django `/static/` 34 to 49 fewer than the old test, 1 to 2 % more cycles), on the worker's
  matching memory prepared with the rewrite rules', and nothing elsewhere
  (`bench/results/hashed-instructions-20261219-211259.md`). Step 3 of `docs/design-preset-keys.md`, which corrects its claim
  that the old test fitted Vite (Vite writes a dash and eight base64url characters); the unit test,
  which fails on the code before, holds the Django names, the narrower form, Vite's names, the
  refusals, the note and both joins.

- **New location key `scripts_only_directly_in`: PHP only in the directories an application
  names.** Drupal's preset runs a `.php` only when it lies directly in the web root or in `core/`,
  as Drupal's own `.htaccess` asks, and that rule was the preset's alone: no key wrote it, so a
  site on `app = "php"` could not, and `--explain` printed it as a comment. It is now a key of a
  suffix location (`scripts_only_directly_in = "/core/"`: a directory that starts and ends with
  `/`), Drupal's preset is two such locations and `--explain` prints them as they load. Two suffix
  locations of one ending now differ by it (the duplicate check compares it), the first written
  whose directory matches takes the request, and `-t` refuses one written after a location of the
  same ending that takes every directory, since it could never answer. A script no such location
  takes goes to the prefix locations, where a PHP preset's root refuses it (404). `path_check` names
  the directory, `presets_list` names the key, and a new cookbook recipe runs an application's top
  directory and `admin/` alone. An agent finds it where it needs it: the `rules` field of
  `site_update` says how Apache and nginx write such a rule (a `RewriteRule` refusing
  `^(.+/.*)\.php` with a `RewriteCond` per directory allowed, a regex location) and what to hand
  root for the root additions file, `site_update` lists it among what no field covers, and health's
  `php_any_script_runs` names it as the third way to narrow a site where every `.php` runs. Nothing
  changes for a request: the router read the field before. Step 2 of `docs/design-preset-keys.md`,
  which now says why it is a key and not a pattern location; the unit test, which fails on the
  code before, routes a site on `app = "php"` with the two locations as the Drupal preset does.

- **A location the site writes over a preset's directory takes what lies below it.** The
  documentation says a `[[site.location]]` with the path of a preset's location replaces it
  entirely. For a directory a preset shields (`wp-content/uploads/`, Drupal's `sites/default/files/`,
  Grav's `user/`) that held for the location itself and not below it: a location the site wrote
  further down still got the preset's shield's refusals, so with its own `/user/` a Grav site could
  not serve its pages' markdown from a `/user/pages/` location it wrote. And a location below a
  directory the preset never answers (Grav's `logs/`, WordPress's `wp-admin/includes/`) failed the
  load even after the site had written its own location at that directory. Now both hold only while
  the preset's own location stands at that path: once the site has written its own, the subtree is
  the site's, and a location below it is taken as written, unless a deeper shield the site left in
  place lies between (Grav's `user/accounts/` below `user/` keeps its avatar-images-only rule). A
  site that replaced nothing is unchanged, the alpha.119 case included: a location below the
  preset's `user/` still keeps its refusals. The load error for a location below a never-answered
  directory now says writing your own location there is the other way. A managed site is not
  affected: its rules write the preset's refusals out themselves (the fix below). Step 1 of
  `docs/design-preset-keys.md`; the unit test, which fails on the code before, loads a Grav site
  with its own `/user/` and `/logs/`.

  Corrected in `docs/redirects.md`: certificate validation over plain HTTP serves no file of a
  proxied preset's site (its root is a project directory), as `docs/configuration.md` 14 said.

- **A managed site's cache rule refuses what the preset refuses there.** `rules.cache` (`--cache`)
  writes a cached directory as a location of its own, which replaces whatever the preset has at that
  path, and that location refused the PHP spellings and the shared backup list alone, whatever the
  preset. So it served, with the rule's public lifetime, what the preset answers 404: on Drupal
  anywhere, its own source endings (a cached `/themes/` sent a theme's `.theme`, PHP source, and its
  `.info.yml`; `.module`, `.install`, `.twig` likewise), and at a directory a preset shields, that
  shield's endings and its serves-only list (a cached `/user/` on Grav sent its pages' markdown and
  its themes' blueprints, a cached `/assets/` its scripts, a cached `/user/accounts/` the accounts'
  yaml). A rule only narrows a site, so this was a bug. Now the rule writes into the site file what
  the preset refuses at that directory: the PHP spellings, the preset's own list, and at or below a
  shield that shield's endings, with its serves-only endings as `allow_suffixes`
  (`preset_refusals_at`, which the loader's shields read too). A site that has such a rule keeps the
  old list until its file is written again: any `site-update` of it, with no fields at all, does it.
  Found while writing `docs/design-preset-keys.md` (section 8), checked on a running server; the
  unit test renders the rule on Drupal, on Grav's `/user/`, `/assets/` and `/user/accounts/` and on
  WordPress's uploads, loads the file and asks the router and the static handler, and fails on the
  code before.

  For it, `deny_suffixes` takes a file name in any directory below as well as an ending:
  `"/composer.json"`, a `/` then a name without `/` or `*`. Drupal's preset refused its manifests
  that way already; a site file could not say it.

- **CGI: a script that answers without reading a large request body is answered, not a 502.** The
  fix of alpha.159 below held while the body fitted in the socket the server shares with the script,
  about 200 KB. A larger one could not all be written before the script exited, and the write still
  out met a broken pipe: the server answered 502 and logged "the script exited without printing a
  header block", which was not true, since the script had printed one. Now a write the script
  refuses ends the body there and the script's output is read and sent, as Apache's mod_cgi ("silly
  script stopped reading") and lighttpd do; the client's unread rest is drained as for any handler
  that answers without reading it. A CGI upload handler that refuses an upload over its limit with
  its own 403 or 413 is shown that answer. Reported by the test VPS (alpha.159, F1): bodies of
  256 KB and more, on HTTP/1.1, HTTP/2 and HTTP/3. One row of the integration suite, which fails on
  the code before, a body of 300 KB sent from memory, from a temp file and from the client as it
  arrives (`/cgi-stream/` now streams the request body too).

  Not changed, and documented now (`docs/configuration.md` 13): a script that writes its output
  while it still reads its body, as an echo service does, stops once the two together pass what the
  socket holds, a few hundred kilobytes, and is answered `504` after `send_timeout`, since the body
  is written before the output is read. Apache's mod_cgi has the same limit. Such a script reads its
  body first, or runs behind a proxy location.

- **Documentation: a POST to a directory's address asks the `no_file` rules as a GET does.** The
  alpha.159 entry below says a method a location of files does not serve asks the rules only where
  nothing is at the path, and that a directory there is `405`. A directory's address with its slash
  (`/lib/`) is looked up as for a GET whatever the method, since alpha.129 lets a form posted to a
  directory reach its index: where `try_files` finds nothing there (no index where `"$uri/"` is
  listed, or `"$uri"` alone), the `no_file` rules are asked and a path no rule takes is `404`, the
  answers a GET gets. Without the slash, with a static index, or in a location without `try_files`,
  it is `405`, as written. `docs/configuration.md` 14d says so now; the code is unchanged. Reported by
  the test VPS (alpha.159, F2: DokuWiki's `POST /lib/`, and `POST /noindex/` on a static site
  with `try_files = ["$uri", "$uri/"]`).

- **Rewrite rules: a character beyond ASCII where `(?i)` is on is refused.** A pattern is matched
  byte by byte and `(?i)` folds the ASCII letters only, so `(?i)^/ΚΑΤΗΓΟΡΙΑ/` loaded and never
  matched `/κατηγορια/`, where a reader of the rule, and RE2 or PCRE told the text is UTF-8, take
  the other case too. The pattern is refused now, with the form to write: each spelling with the
  flag off around them, `(?i)^/shop/(?-i:κατηγορια|ΚΑΤΗΓΟΡΙΑ)/`. Bytes written as escapes
  (`\xC3\xA9`) are still taken. The refusal is lib/linre's, beside its refusal of such a character
  inside `[...]`; a configuration that holds one no longer loads, and `agensio -t` names the byte
  of the pattern. Reported by the test VPS (alpha.159, F3), whose other half, the byte matching
  undocumented, `docs/configuration.md` 14d says now. Tests: the library's unit tests (the flag
  written at the start, in a group, through `Options::case_insensitive`, and what stays taken) and
  `test_rewrite_rules`, which fail on the code before.

- **Rewrite rules: the pattern syntax where administrators and agents read it.** `docs/configuration.md`
  14d named three refused constructs and sent the reader to `lib/linre/README.md` for the rest, a
  file the packages do not install. It lists the syntax now: what is taken (groups, named groups,
  classes, the POSIX names, escapes, anchors, repeats and their lazy forms, the flags `i` and `s`),
  what is refused (back-references, look-ahead and look-behind, recursion, conditions, atomic groups,
  possessive repeats, `\b`, `\p{...}`, `\Q...\E`, `\Z`, comments, the flags `m`, `U` and `x`), how a
  rule copied from elsewhere writes the two most common of those (a negative look-ahead is a pattern
  with `to = "unchanged"` written before it; `\b` at a segment's end is `(?:/|$)`), and the limits
  (1,024 bytes, 32 groups, 64 pattern rules and 256 KB of them a site). The agent reads the same
  in `site_update`'s `rewrites` field before it writes a rule, where it learnt the refused ones
  only from a refusal; `agensio ctl --help` points to the section. A refusal still names the
  construct and its place.

- **Rewrite rules: a pattern that matches no request path is refused.** A path holding a control
  character, a byte below 0x20 or 0x7F (`%0A`, `%01`), is answered `400` before any rule is asked,
  so a pattern every match of which holds one (`^/a\nb$`, `^/c\x01(.*)$`) could never be met, and
  it loaded without a word. It is refused now, as a pattern no path beginning with `/` matches
  already was, with the reason. A control character beside other ways still loads
  (`^/a(?:\n|b)$`). The check is one walk over the pattern's match table at load
  (`linre::Regex::takes_some`, exact; `rewrite::path_bytes()`, the bytes a path may hold, shared
  with the notes of `check_rewrites`); a request pays nothing. Reported by the test VPS (alpha.159,
  F6). Tests: the library's (a table of cases, and every text of a small alphabet against the
  matcher) and `test_rewrite_rules`, which fails on the code before; two tests that wrote such a
  pattern to check the TOML escaping write `^/a(?:\x01|b)$` now.

- **Rewrite rules: a pattern every path of which a redirect rule answers first is judged as a prefix
  rule is.** An exact or prefix rewrite rule under a redirect rule was refused when `always` (the
  redirect answers first, so it can never apply) and noted when `no_file` (`rewrite_behind_redirect`:
  it is reached only where an `always` rule leads to its paths). A pattern was asked nothing, so
  `^/old/(.*)$` beside a redirect from `/old` loaded without a word either way. It is judged the
  same now: refused when `always`, noted when `no_file`. The proof is read off the compiled pattern
  (`linre::Regex::lead`: the bytes every path it takes begins with, whether one is those bytes
  alone, and the bytes the others go on with), so it is exact: a pattern that also takes `/oldies`,
  `/new/x` or, under `(?i)`, `/OLD/x`, which the redirect does not, loads as before. A configuration
  holding such an `always` rule no longer loads; `agensio -t` names the rule and the redirect. Asked
  at load only, and only where a redirect rule's path may begin one of the pattern's matches; a
  request pays nothing. Reported by the test VPS (alpha.159, F4). Tests: `test_rewrite_config` (a
  prefix redirect, one ending in `/`, an exact one, one with a query parameter, and the patterns it
  does not cover), which fails on the code before; the library's (a table of cases, and every text
  of a small alphabet against the matcher).

- **Approvals: rewrite rules sent back as `site_show` gives them do not wait.** Any change to a
  site's rewrite rules waits for a person's code, and the same list sent again does not. "The same"
  was the same JSON text, and `site_show` writes each rule whole, its `match` and `when` filled in
  where the list as given left the defaults out, so an agent that sent back what `site_show` gave it,
  to change nothing or beside another field, was asked for a code for a change that was none. Two
  lists are compared by what they mean now: when the texts differ, both are compiled and written as
  `site_show` writes them (`control::rewrites_as_shown`), so the defaults written out or not and the
  keys of a rule in any order are the same list; another rule, another value or another order of
  the rules is a change and waits as before. The list is stored as given. Reported by the test VPS
  (alpha.159, F5). Tests: the gate's rows in `test_pending_changes`, which fail on the code before.

- **Error log: a refusal or a failed password on a path the request was led to names the address
  asked for.** Behind a rewrite rule the `access refused` and `auth failed` lines already ended with
  `(a rewrite rule's answer for /team)`. Behind a `try_files` fallback, or a directory's index
  routed as a request for it, they named only the path judged, so a failed login on
  `/front/missing` that fell back into another rule's `/vault/index.html` read as a request for the
  vault page. They end with `(the answer for /front/missing)` now; a line about the path asked for
  is unchanged. The fail2ban filters read up to the reason and are not changed by it. Written only
  beside a refusal or a failed password, in a file of its own (`handlers/dispatch_notes.cpp`), so
  the routing code is not touched. Reported by the test VPS (alpha.159, its nit). Tests: a row of
  `tests/auth.sh` and one of the integration suite, the first failing on the code before
  (`auth: 58 passed, 1 failed`), the second shown failing by the same request to that build.

- **Performance: HTTP/3 requests cost what they cost in alpha.158 again.** The release check of
  alpha.159 left one row open: HTTP/3 at 64 streams a connection, 1.064 of alpha.158's CPU, with the
  same instructions a request and twice the L1 instruction-cache misses, a matter of where the code
  lies and not of work. Counted again with the server alone on a core and the load elsewhere
  (`bench/results/h3-layout-20261219.md`): alpha.159 1.057 of alpha.158's cycles at 64 streams and
  1.035 at 10, the code before the changes above 1.070 and 1.052, and with them 1.002 and 1.010 to
  1.031. No line was written for it: the changes above moved the code into a layout the cache holds,
  and a later change may move it out again. Two changes written for it raised the misses and were
  not kept: the HTTP/3 path's functions grouped (`[[gnu::hot]]`) and the routing's rare outcomes
  marked `[[unlikely]]`, which GCC without a profile keeps inside the function. A layout chosen from
  a profile of the server under load would hold; it changes how every package is built and is not
  made. A/B against alpha.158 (`bench/ab.sh -3 -r 6`, `ab-20261218-225629.md`): the HTTP/3 rows
  1.008, 0.994, 0.961 at 64 streams and 1.016; against alpha.159 (`ab-20261218-230720.md`) 1.004,
  0.974, 0.957 and 0.999.

- **Benchmarks: the code-layout check before every tag.** `bench/layout.sh BASE_BINARY [-n NEW]`
  counts the HTTP/3 rows at ten and sixty-four streams and the ten-stream h2c row with the server
  alone on a core, its SMT sibling idle and the load on other cores, the two binaries alternated:
  instructions, cycles, L1 instruction-cache misses and, on AMD, the dispatch slots the front end
  left empty, per request. A row above 1.03 of the base's cycles with the same instructions is named
  as the code's layout; the release check names it for the owner. It runs as root in the perf
  devbox after `bench/ab.sh <base> -3`, whose configuration it uses, in about two minutes. First
  run, alpha.159 against this tree (`bench/results/layout-20261219-005848.md`): cycles 0.930 at ten
  streams, 0.890 at sixty-four and 0.987 on h2c, with the same instructions.

- **Benchmarks: a profile-guided build measured, not adopted.** Whether a layout chosen from a
  profile would hold the HTTP/3 rows, and what it gives: GCC 14 with `-fprofile-use` from a profile
  of the A/B gate's own rows, the proxy rows held out, against the plain build of the same commit
  (`bench/results/pgo-20261219.md`). Counted with the server alone on a core, it takes 0.81 to 0.90
  of the cycles on HTTP/3 and h2c (the instruction-cache misses at 64 streams 28.0 to 4.9) and 0.78
  to 0.91 of the user cycles on HTTP/1 and on the proxy rows it never saw, with 5 to 18 % fewer
  instructions; unpinned, the A/B's medians read mostly 0.85 to 1.00, the rows above within their
  swing and below 1 counted pinned. The packages are built unchanged: a profile belongs to
  one compiler and one source, three compilers build them, and the gate would have to build its two
  sides the same way. The owner keeps plain builds for now; `docs/design-pgo.md` holds what
  adopting it would take. `bench/ab.sh` compares two given binaries for this, `AB_BASE_BIN` and
  `AB_NEW_BIN` in its environment, building nothing; without them it is unchanged.

## 0.1.0-alpha.159 (2026-12-18)

- **Rewrite rules held by four real applications, each with its recipe.** Step 5 of
  `docs/design-rewrite.md`: the rules of its section 10, translated from each application's own
  nginx or Apache file, run against the application at a named release, everything through the
  control plane (the release installed by its checksum, the rules set with one approval,
  `path_check`, health). `tests/dokuwiki-install.sh` (DokuWiki 2026-07-14d, 23 rows: every form of
  nice address the wiki writes, what it reads compared with the script asked directly, a page saved
  through its own form), `tests/wordpress-multisite.sh` (WordPress 7.2, 27 rows: a network in
  subdirectories at the root and one below `/network/`, a sub-site's login, dashboard and assets),
  `tests/prestashop-install.sh` (PrestaShop 9.2.2 with its demo shop, 19 rows: product and category
  images under any words, the webservice, the renamed administration, the source refused) and
  `tests/magento-install.sh` (Magento 2.4.9, 17 rows: a static file made by `static.php` on its first
  request, then served under any version, media through `get.php`, the seven entry points). The last
  three need MariaDB and run in the new image `agensio-devbox:apps`
  (`bench/docker/Dockerfile.devbox-apps`).

  The cookbook (`docs/examples/php.md`) gains PrestaShop, Magento and "A WordPress network in
  subdirectories" beside DokuWiki, each in TOML and on a managed site. What the tests changed in the
  rules: PrestaShop's front controllers (the shop's `index.php` and the administration's) are
  `no_file` prefix rules, since the `php` preset has no fallback and a managed site's
  `rules.front_controller` must be one of its entry points; Magento's `/media/` reaches `get.php` by
  a third rule; a network below `/network/` also needs its own front controller, a location of the
  site's root additions. A network made before WordPress 3.5, whose uploads go through
  `wp-includes/ms-files.php`, adds a third rule and an exact location for that one script: the
  preset runs no other script below `wp-includes/`, and an exact location naming one file is the
  site's own decision.
  Found on the way and fixed in the entries below: DokuWiki's editor posting to a nice address (405,
  now asks the `no_file` rules) and a CGI script that answers without reading its body (502).

- **Rewrite rules on a managed site: `rewrites` in `site_create` and `site_update`.** Step 4 of
  `docs/design-rewrite.md`: the rules of the two entries below, set through the control plane, so
  an agent can translate an application's `.htaccess` or nginx rules for a managed site without a
  root additions file. The list is sent whole, in its order, each rule an object with the keys of
  `[[site.rewrite]]` and every value a text (`from`, `to`, `match`, `when`, `remainder`, `query`),
  judged by the loader's own parse and written as the file's tables; what needs the whole site (a
  rule a `refuse` pattern or a redirect covers) is judged by the reload, which refuses the change
  and leaves the site as it was. `[]` or `null` clears it.

  Every change to the rules waits for a person's code, a new site's rules included
  (`docs/approvals.md`): a rule decides which file or script answers an address, and nothing the
  visitor sees shows it. Sending the same list again, or none to a site without rules, does not
  wait. Before that, `path_check` with proposed rules (`rewrites`, through MCP, or `agensio ctl
  path-check NAME PATH --rewrite ...`) answers as if they applied and changes nothing, so the agent
  checks a list before it asks for the code. `site_show` lists the rules in force with the load's
  `rewrite_notes`, and a change's answer carries the notes of the reloaded site.

  `agensio ctl site-update NAME --rewrite "/downloads /files" --rewrite-exact "FROM TO"
  --rewrite-regex 'PATTERN TO'` (the target the last word; these rules are asked for every request),
  `--rewrites-file F.json` for a list with `when = "no_file"` or the other keys, `--no-rewrites`.
  The MCP description of the field says when a rewrite is the answer and when a redirect is, how
  the forms of `.htaccess` and nginx translate (`RewriteCond !-f` and `try_files $uri @rewrite` are
  `when = "no_file"`, a rule without `QSA` or nginx's trailing `?` is `query = "drop"`), and that a
  result is never matched again.

  A managed site file writes a control character of a text as a TOML escape (`\u0001`), so a
  pattern that holds one loads back as given. Nothing on the request path changed, so no benchmark
  was run.

- **Rewrite rules: `when = "no_file"`, a rule asked only where the site has nothing at the path.**
  It is the place of most `.htaccess` rules, those under `RewriteCond %{REQUEST_FILENAME} !-f`,
  and of nginx's `try_files $uri @rewrite`: a file a script makes the first time it is asked for
  (Magento's `/static/`, thumbnails), a network's sub-site addresses (WordPress multisite). Step 3 of
  `docs/design-rewrite.md`; a configuration that named it was refused until now.

  The rule is asked once, at the exits the location's own lookup already has: before the last
  step of `try_files` (its fallback or its status) or at the end of a list without one; at the 404
  of a location without `try_files`; in a PHP or CGI location where the script is not a file, with
  the whole path as routed (`/blog/x.php/a`). Whatever brought the lookup there is the same:
  nothing at the path, something that is no regular file, a directory without an index where
  `"$uri/"` is listed, a file the server cannot open. No reason is read and no filesystem call is
  added. It is never asked where the location answers or a rule refuses: a file that is served, a
  directory's index, the slash redirect, the `403` of a directory without an index, a refused
  path, an application's own not-found page, a proxied or a `deny` location. A method a location
  of files does not serve, a POST where no fallback is listed, was `405` before the location
  looked; on a site with `no_file` rules it now asks them where nothing is at the path, so a form
  posted to a page's nice address reaches its script (DokuWiki's editor posts to `/page?do=edit`).
  A file or a directory there, and a path no rule takes, are `405` as before.

  It is asked with the path that was looked up and the query as it is then, so after an `always`
  rule it starts from what that rule built: `/en/chair?page=2`, by `^/en/(.*)$` to
  `/catalog/$1?lang=en` and, no file being there, by `^/catalog/(.*)$` to `/index.php?item=$1`,
  runs the script with `item=chair&lang=en&page=2`. A request is rewritten at most twice, once by
  each kind, and a result is never matched by its own kind again. A match passes `refuse`, the
  address rules and the password rules and goes to its own location, like an `always` rule's
  result; a path no rule takes, or one an `"unchanged"` rule takes, goes on to the fallback or the
  404 as before.

  `agensio -t`, the error log and health note a `no_file` rule a redirect rule answers first
  (`rewrite_behind_redirect`: it is asked only where an `always` rule leads to its paths), a rule
  a catch-all pattern of its kind before it leaves unasked (`rewrite_never_asked`), and `no_file`
  rules on a site where every location proxies or denies (`rewrite_no_lookup`). `path_check`
  answers `rewrite_no_file`, the rule with the `lookup` that came to it ("no file
  /srv/shop/static/a.css", "try_files of location / found no file or directory, before its
  fallback /index.php"), and `-t --explain` prints `when`. `docs/configuration.md` 14d has the
  table of exits, and the cookbook a recipe, "Files a script makes the first time they are asked
  for".

  What it costs (one worker, base the commit before, `bench/results/ab-20261218-005617.md` and the
  counts beside it): nothing where no rule is asked. A site with `no_file` rules alone serving a
  file is 12 instructions a request above the same file on a site without rules (the A/B row
  1.000), and Magento's two rules serving the file the `always` rule leads to 41 fewer than that
  rule alone (0.984); the same system calls, no allocation. A file a script makes is answered for
  the price of the lookup that found nothing, one `openat`, about 1 us beside the same script asked
  directly (1.084). A WordPress sub-site's address of a script that is there checks the script
  twice, one `newfstatat` and one allocation more. A site without rules: the cached page 4,572
  instructions before and 4,564 after, the HTTP/2 rows 10 to 13 fewer, a missing file 19 more (its
  404 now passes the step), a proxied request 41 more of 17,700 with fewer cycles. The A/B's rows
  read 0.97 to 1.033, but for the proxy rows (1.014 to 1.066) and the PHP rows (1.04, the site
  without rules as much as the one with them), which swung while other programs used the machine;
  the counts above are what changed. The HTTP/3 rows read 0.988 to 1.011
  (`ab-20261218-011414.md`). The first build of the step
  had made the end of the routing a call of its own, which moved the hot code: the HTTP/2 rows read
  1.10 to 1.14 and the one-stream h2c row counted 7 % more cycles. It is inlined
  (`rewrite-h2-instructions-20261218-002524.md`, `rewrite-instructions-20261218-004508.md`,
  `rewrite-calls-20261218-004932.md`).

  Tests: `test_rewrite_no_file`, every exit through the handler and through `path_check`, and 23
  rows of `tests/rewrite.sh`, run by the integration suite: the twelve cases of a file, a
  directory with and without an index and nothing under each form of `try_files`, a FIFO, a file
  the server cannot open, a missing CGI script and a PHP one beside a script that is there with
  path info, an `"unchanged"` rule of each kind, a rule asked once, the queries of both kinds
  joined and dropped, a directory reached through both kinds, a rule a redirect covers, the
  protections and a password on the result, `OPTIONS`, the length bounds at the step, a POST
  routed past another request, `path_check`. On the commit before, the server refuses the
  configuration and those rows fail.

- **Rewrite rules: `[[site.rewrite]]` answers a path as another path of the same site.** The
  visitor keeps the address they asked for and nothing tells them of the path behind it; a redirect
  sends them to the new address, a rewrite hides it. This is the part of `docs/design-rewrite.md`
  that every request meets (its step 2): rules asked before a location is chosen, `when =
  "always"`. A rule names its paths by a prefix of whole segments, by one exact path or by a
  pattern (`match = "regex"`), and `to` is the path that answers them, with the pattern's groups
  placed as `$1`, `${12}` or `${name}` and an optional query. PrestaShop's image addresses and its
  webservice are written this way, and so is an address kept while its files moved
  (`docs/configuration.md` 14d, two recipes in the cookbook). Rules asked only where no file
  answers (`when = "no_file"`, the place of most `.htaccess` rules) are the entry above. A managed
  site sets them through `site_update`'s `rewrites`, the first entry of this release.

  A rule is asked once and its result is never matched again: `/a` to `/b` and `/b` to `/c`
  answers `/a` by the file `/b`. A loop cannot be written, so there is nothing like `last`,
  `break` or `[L]`. An exact rule decides before the first pattern that matches, in the order
  written, and that before the longest prefix; `to = "unchanged"` takes paths out of a later
  rule's reach. A pattern describes the whole path and is matched in linear time by agensio's own
  engine (`lib/linre`, compiled into the server from here on; no library is added), so no pattern
  and no path can hold a worker: what cannot be matched that way (back-references, look-ahead,
  look-behind) is refused when the configuration loads, with the construct and its place, as is a
  pattern that could match in the middle of a path. A group placed in a query is percent-encoded,
  so it can never end a value or add a parameter: `/api/a&admin=1` gives `url=a%26admin%3D1`.

  A rule gives a path a second address and opens nothing. The address asked for passes `refuse`,
  the redirect rules, the address rules and the password rules before any rule is looked at; the
  path a rule leads to passes `refuse`, the address rules and the password rules again and then
  meets its own location's rules. `OPTIONS *`, the certificate validation paths and a path that
  spelled a separator as `%2F` are never rewritten.

  What each handler is told: a file is the new path's file. PHP and CGI get `SCRIPT_FILENAME`,
  `SCRIPT_NAME` and `PATH_INFO` from the new path and the new query as `QUERY_STRING`, while
  `REQUEST_URI` stays the target as sent, which is what nginx's `fastcgi_params` and Apache give
  and what WordPress and PrestaShop read. A proxied application is sent the new path, escaped
  again, and the new query. A directory reached through a rule is redirected to the address asked
  for with its slash, never to the inner path. A result longer than `max_header_size`, or a path
  longer than 16,384 bytes under a pattern rule that places a group, is answered `414`, which has
  its own error page now; a result with a `.` or `..` segment is `404` and is never resolved.

  To see what a rule does: `path_check` (`agensio ctl path-check`, the MCP tool) names the rule
  that took a path by its `from` and gives the path and query the handler receives (`rewrite`,
  `query_string`, a proxied application's `upstream_target`), and behind a slash redirect what
  answers the request that follows (`after_redirect`); `agensio -t --explain` prints the rules.
  `agensio -t`, the error log and health note a pattern that takes every path of the site, a rule
  whose fixed result the site itself answers `404`, a prefix rule a pattern answers before, a rule
  over the certificate validation paths, and two matters of patterns. The access log shows the
  request as sent; an address refusal, a failed password and an application's failure name both
  paths in the error log (`... (a rewrite rule's answer for /team)`).

  Cost. A site without rules pays one test of a flag: 4,577 user-space instructions for a cached
  1 KB page on the commit before and 4,572 now, the A/B's static, access and password rows 0.97 to
  1.03 (`bench/results/ab-20261217-054002.md`, three rounds against the commit before, so with the
  password change above; `rewrite-instructions-20261217-055620.md`). On a site with PrestaShop's
  ten patterns a path no rule takes costs 317 instructions more, 0.04 us of a 2.7 us request (the
  A/B's row 1.020), and an image a rule rewrites 2,402 instructions, 0.16 us (1.064). The same
  system calls as before on a file, a missing file and a script, no allocation for a rewritten
  file, and one for a script when the query a rule built is longer than 15 bytes
  (`rewrite-calls-20261217-060815.md`). The A/B's five proxy rows read 1.011 to 1.043; counted, a
  proxied request runs 17,879 instructions before and after, so that is those rows' swing. Beside
  other servers with the same rules, each in its own form
  (`rewrite-servers-20261217-060340.md`): a path no rule takes adds 0.04 us in agensio, 0.29 to
  0.38 in nginx (with `pcre_jit` and without), 0.36 in lighttpd, 3.4 in Apache httpd and 3.3 in
  Caddy, which try their rules one after another; an image the first rule takes adds 0.16 us in
  agensio, 0.14 to 0.26 in nginx and 0.19 in lighttpd, level within such rows' noise.

  Compiled rules are shared: sites that write the same rules hold one compiled list, a pattern
  several lists write is compiled once, and a reload compiles only the lists and patterns the
  running configuration does not hold. Without that, 2,000 sites of the ten patterns took 1.84 to
  1.87 s to reload (0.50 s without rules) and 170 to 420 MB; with it 0.52 to 0.6 s and 57 to 68
  MB, or 91 to 136 MB where every site's list is its own by its last rule, whose start takes 0.60
  s where compiling each list's patterns took 1.58 (`rewrite-reload-20261217-045420.md` before,
  `-060720.md` with the lists shared, `rewrite-share-20261217.md` with the patterns). A list of
  ten such patterns holds 58 KB where no other list writes them, 25 KB where all but one are
  another list's too; nginx (19), Apache (21) and lighttpd (38) hold less for one list: the price
  of tables that make a match linear in the path, bounded at 256 KB a site of what the patterns
  hold, each site charged for its patterns whoever shares them (69 KB before a compiled pattern
  dropped what it does not use and held its walk's rows at their exact width:
  `linre-memory-bc-20261217.md`, `linre-back-width-20261217.md`).

  Tests: `test_rewrite_config` (the parser, every refusal and note, the shared lists across a
  reload), `tests/rewrite.sh`, 58 rows run by the integration suite, all but three failing on the
  commit before, whose server refuses the configuration: what a file, a CGI script, PHP and a
  proxied origin are told, a request routed between a POST's head and its body, the protections
  on both paths, the limits at the byte, HTTP/1.1, HTTP/2 and HTTP/3 giving the same values,
  `path_check` held to the request itself, and a reload under a loop of rewritten requests. The
  address sanitizer build runs both with no report, GCC 12 builds it, the fuzzers ran clean, and
  ThreadSanitizer reported nothing over the unit, integration and reload suites
  (`scripts/tsan-check.sh`) nor over a four-worker server reloaded under load, its sites sharing
  one list and each holding its own.

- **Passwords: a request that meets two password rules is verified against each rule's users.** A
  request can meet a second `[[site.auth]]` rule on its way: a `try_files` fallback whose target
  lies under another rule, or a directory whose index does. Two things were wrong there. Where the
  login is passed on to the application (`credentials = "pass"`, the default on a site that runs
  PHP), a login verified for the first rule's user file counted for the second rule as well, without
  being checked against that rule's file: a user of the first file alone was served the second
  rule's page, and the connection then remembered the login as the second file's, so its next
  requests for that area were answered too. It needed two rules with different user files on one
  site, a fallback or an index leading from one into the other, and a login not yet remembered by
  the worker. Where the login is stripped (`credentials = "strip"`, the default on every other
  site), the first rule took `Authorization` out of the request and the second rule, or the same
  rule met again, found no login and answered `401` whatever the client had sent: a
  password-protected static site with `try_files = ["$uri", "/index.html"]` answered `401` for
  every address but its files, and a directory whose index has an exact rule of its own could not
  be opened. Now a verification counts for the user file it was run against and for no other, each
  rule a request meets reads the login as the client sent it, and a request asks the pool at most
  four times. The application still never receives a stripped field. Found by reading the code for
  the rewrite rules, which lead a request to a second path by design. Seven rows of `tests/auth.sh`,
  five of which fail on the code before. A/B against the commit before, three rounds with the
  access rows (`bench/results/ab-20261217-040430.md`): 0.974 to 1.029, the password row 0.980; the
  same code against itself that night, with an editor's indexer running, read 0.90 to 1.19
  (`ab-20261217-034612.md`).

- **Reverse proxy: a path sent on to an origin under another prefix is escaped again.** A proxy
  location whose `upstream` carries a path (`upstream = "http://127.0.0.1:3000/"` on `/app/`)
  replaces its prefix with that path. For a request that spelled the prefix as the location writes
  it, the rest went on as the client sent it. For one that spelled it another way (`/%61pp/`, a `./`
  segment, a doubled slash) the rest was taken from the normalised path, which is decoded, and
  written into the origin's request line as it was. So `/%61pp/secret%3Fx` asked the origin for
  `/secret?x`: the `?` the client had sent as data of the path (RFC 3986 2.2) became the start of a
  query, a `%23` became a `#`, a `%20` a space inside the request line (RFC 9112 3), a `%25` a bare
  `%`. An address rule on `/app/secret` judges the path `/app/secret?x`, which it does not cover, so
  such a request was let through and the origin answered for `/secret`: 403 for `/app/secret`, 200
  for `/%61pp/secret%3Fx`. A password rule and a `refuse` pattern read the same path. The rest is
  now percent-encoded again, as a `Location` is written: what a path may hold stays as it is,
  anything else is escaped, and the query goes on as sent. Only locations with a path in `upstream`
  were affected; a location without one, and a request that spells the prefix as configured, always
  sent the client's own bytes. Found while judging the second review of `docs/design-rewrite.md`.
  `test_proxy`, three rows of the integration suite; A/B `ab-20261216-200722.md` (the baseline, HEAD
  against itself) and `ab-20261216-205347.md`.

- **CGI: a script that answers without reading its request body is answered, not a 502.** RFC 3875
  4.2 lets a script leave its body unread. The script's input and output are one unix socket pair,
  and a unix socket closed with bytes it never read resets its peer: once the script had exited,
  the server read its whole output and then a reset in place of the end of file, and answered 502
  `closed_early` ("the script exited in the middle of its output"), or, from a location with
  `buffering = false`, sent the answer and cut it before its end. A form posted to a script that
  does not look at it, or a POST that a rewrite rule leads to a script that ignores the body, met
  it whenever the body reached the script before it exited. A reset after the output is now its
  end, as the end of file is; a script that exits without a head is still a 502. Found by the
  rewrite suite's row for a POST through a `no_file` rule. One row of the integration suite, which
  fails on the code before (`502` buffered, curl's exit 18 streamed).

## 0.1.0-alpha.158 (2026-12-07)

- **HTTP/2: requests a browser sends when the connection reaches its request cap are moved to a new
  connection, not failed.** When an HTTP/2 connection reached `max_requests_per_connection` (1000 by
  default), its `GOAWAY` waited until the streams in flight had ended, and every stream the client
  opened meanwhile was refused with `RST_STREAM(REFUSED_STREAM)`. A browser retries a refused stream
  on the same connection, since nothing told it the connection was ending: Chromium does so twice and
  then fails the request. So a page whose requests came while a slow answer (a PHP page, a large
  download) was in flight at the cap lost them: 19 of 19 in the probe. The `GOAWAY` now goes when the
  first stream past the cap arrives, naming the stream that reached it, and the client retries the
  rest on a new connection, as against nginx, which sends its `GOAWAY` when the cap's stream opens. A
  client that sends each request after the answer before it still gets the `GOAWAY` after its last
  answer: python-h2, under httpx, fails on any frame after a `GOAWAY` (`docs/third-party-bugs.md`).
  The same for a listener a reload removed.
- **HTTP/2: streams opened after the server's GOAWAY are ignored, not reset.** Every stream a client
  opened once the connection was leaving (after the glitch budget's `GOAWAY`, the client's own
  `GOAWAY`, or the cap) drew a `RST_STREAM(REFUSED_STREAM)`, counted nowhere: a client that went on
  opening streams while it read nothing made the server queue 13 bytes for each 12-byte frame it
  sent, 21 MB for two million, until the stalled write was closed after four idle timeouts. RFC 9113
  6.8: "Once the GOAWAY is sent, the sender will ignore frames sent on streams initiated by the
  receiver if the stream has an identifier higher than the included last stream identifier". Such a
  stream now gets nothing: its header block is decoded (the compression state stays in step) and
  dropped, its DATA counts toward the connection's window and the credit goes back, its other frames
  are dropped. A stream opened after the client's own `GOAWAY` draws the server's, naming the last
  stream before it. nginx and Apache send nothing for them either
  (`bench/results/h2-goaway-refusals-20261206-170115.md`, `bench/h2/goaway-refusals.sh`). Found by the
  memory-safety review of 2026-11-19 (M22); `tests/h2-goaway.py`, in the integration suite.
- **HTTP/2: control frames waiting behind a write the client does not take are bounded.** A client
  that reads nothing stops the server's write; frames it goes on sending that each draw a control
  frame (a request with a body draws a `WINDOW_UPDATE` where `max_concurrent_streams` is raised, a
  one-byte DATA frame on a stream whose window is low draws one, PINGs and SETTINGS under the glitch
  rate draw theirs) queued their replies behind that write until the write-stall check closed the
  connection after four idle timeouts, a minute by default. Past 64 KB of them the connection is now
  closed at once, with an info line naming the bytes (RFC 9113 10.5); nginx closes such a connection
  at 10,000 queued frames, nghttp2 stops reading at 1,000 queued acknowledgements. No client that
  reads comes near it. `tests/h2-goaway.py` row `stalled-control`: 6,000 POSTs behind a stopped
  64 MB download, 78 KB of window updates, the connection still open after 5 s before.

- **HTTP/2: trailers that arrive for a stream the server closed meanwhile are discarded.** A request
  may end with trailers, a second header block, which can span a HEADERS frame and CONTINUATION
  frames. When the server closed the stream between the two (the idle check cuts an answer the
  client stops reading), and the stream's bytes were still being written, the end of the block set
  the closed stream back to half-closed. A `WINDOW_UPDATE` for it then queued it in the writer again,
  and its object went back to the connection's pool while still in the writer's list: the next write
  sent a blank head (`:status 200`) from it on the stream after its `RST_STREAM`, which RFC 9113 5.1
  forbids and a client takes as a protocol error. A closed stream now takes nothing more: the block
  is decoded, to keep the header compression in step, and discarded (RFC 9113 5.1). Found by the
  memory-safety review of 2026-11-19 (M23); `tests/timeout-regressions.py` row
  `h2-trailers-after-cut`, in the integration suite.

- **HTTP/2: request DATA that reaches the server after its answer and reset is discarded.** A client
  uploading a body has up to the stream's window of DATA on its way when the server answers early (a
  413 for a body over `max_body_size`, a 403 from an address rule) and resets the stream with
  `RST_STREAM(NO_ERROR)` (RFC 9113 8.1.1). Each of those frames drew a `RST_STREAM(STREAM_CLOSED)` and
  counted as a glitch, so an upload sent in 1 KB frames brought the glitch budget's `GOAWAY` (and the
  connection's close) within one or two retries, a 512 KB one refused with 403 in 16 KB frames at the
  third. RFC 9113 5.1
  asks for them to be minimally processed and discarded, as nginx and Apache do
  (`bench/results/h2-data-after-reset-20261206-001834.md`, `bench/h2/data-after-reset.sh`): DATA on
  one of the last 32 streams the connection reset now counts toward the connection's window, whose
  credit goes back, and nothing else; an empty DATA frame is still a glitch. DATA on a stream closed
  otherwise, by both sides' END_STREAM or by the client's own reset, is still `STREAM_CLOSED` (RFC
  9113 6.1, h2spec 5.1 and 6.1). `tests/h2-after-reset.py`, in the integration suite.

- **HTTP/2: an upload without a length refused at the body limit gets its 413 and one reset.** A
  request body without `content-length` that went over `max_body_size` was answered 413, and the
  stream was then taken as ended by the client (half-closed), so each DATA frame that followed was a
  stream error: a `RST_STREAM(STREAM_CLOSED)` and a glitch. One that arrived before the 413 was written
  closed the stream and the 413 was never sent, and in 1 KB frames the glitch budget closed the
  connection first. The client's side of the stream now stays open: what it sends before it reads
  the 413 is dropped, the connection's credit returned and the stream's withheld, and the answer's
  end is followed by `RST_STREAM(NO_ERROR)` (RFC 9113 8.1.1), as for a declared length over the limit.
  `tests/h2-after-reset.py` rows `streamed-16k` and `streamed-1k`.

- **HTTP/2: request bodies answered without being read no longer use up the connection's window.**
  The bytes of a body the handler never read went back to the connection's flow-control window when
  the stream closed only if the body was still coming. A body that had arrived whole (a small form
  POST, whose end comes in the same read as its head) and was answered without being read (a 403
  from an address rule, or any answer that leaves the body unread) kept its bytes of the window for
  good, and once those came to 1 MB the connection took no request body again: every later upload on
  it waited, unsent, until the client gave up. They now go back whether or not the body had ended
  (RFC 9113 6.9.1: the connection's window is every stream's). `tests/h2-after-reset.py` row
  `credit-after-refusals`.

- **HTTP/2: a request's trailers that arrive after the server reset its stream are discarded.** A
  client that ends its upload with trailers sends them behind the DATA it has in flight, so when the
  server answers early and resets the stream (a 413), the trailers come after the reset. Once the
  stream had been released, the server took them for a new request on a stream id lower than one
  already used and closed the connection (`GOAWAY` `PROTOCOL_ERROR`), ending the client's other
  requests on it. RFC 9113 5.1 asks for a header block on a stream the server reset to be decoded,
  keeping the header compression in step, and discarded; that is what happens now, for the last 32
  streams the connection reset. `tests/h2-after-reset.py` row `trailers-after-reset`.
- **HTTP/3: a request the client cancels gives its unread bytes back to the connection.** A client
  counts every byte it sent on a stream, up to the final size its `RESET_STREAM` gives, against the
  connection's flow-control window, and RFC 9000 4.5 asks the server to count them the same way.
  When a stream closed, only the bytes its handler had read came back to the client in `MAX_DATA`;
  those still buffered, or lost on the way and covered by the reset's final size, were taken out of
  the connection's room for request bodies for good. Three cancelled uploads with 400 KB in flight
  each left a connection unable to send even a request's header section. `tests/h3-body-credit.py`
  rows `cancelled-in-flight` and `small-forms`.
- **HTTP/3: a request body the server stops reading is counted to its end.** When the server answers
  an upload without reading it (a 403 from an address rule, a 413), it reads 64 KB of the body, then
  asks the client to stop (`STOP_SENDING`). The stream was closed as soon as the answer was
  acknowledged, and a `STOP_SENDING` not yet sent was dropped with it: the client sent the rest of
  its upload to a closed stream, counted against the connection by the client and never by the
  server (RFC 9000 3.5 and 4.5 ask for both). Two refused uploads of 512 KB left the connection no
  room for a third, and every later upload on it stalled. The stream now stays open until the
  client's `RESET_STREAM` or end says how much it sent, and what arrives meanwhile is dropped with
  its credit returned at once. `STOP_SENDING` goes once per stream (it went again with each read of
  the body while the stream stayed open; aioquic 1.2.0 fails a connection on the second), and the
  client's reset in answer no longer cuts the server's answer (RFC 9114 4.1.1). The 431 and 400
  answers now ask a client that had sent its own `STOP_SENDING` to stop too. `tests/h3-body-credit.py`
  rows `refused-uploads` and `over-limit`.
- **HTTP/3: a `RESET_STREAM` whose final size goes past the connection's window closes the connection
  with `FLOW_CONTROL_ERROR`.** The final size is the credit the stream used (RFC 9000 4.5), and a
  sender past the connection's `MAX_DATA` is a flow-control error (4.1). Only the stream's window was
  checked at the reset; the connection's waited for the next `STREAM` frame. `tests/h3-attacks.py`
  row `flow-control-reset`.
- **FastCGI: a request to an alias location whose own path holds `.php/` no longer ends the
  server.** On a FastCGI location with `alias` and a path such as `/app.php/x/`, with `path_info` on
  (the default), every request was split at that `.php/` into the script `/app.php` and its path
  info. The script's file was then the alias followed by the part of the path past the location's
  prefix, past the end of the shorter path: the exception reached the worker's loop, and agensio
  logged "worker stopped by an exception" and exited. One request from any client did it. Such a
  script now maps to the alias itself, which is no script, and the answer is 404, as for any script
  that is not there; with `path_info = false` the location runs its scripts as before. Found by the
  memory-safety review of 2026-11-19 (M19); unit test `test_odd_input_never_throws`.
- **Control plane: four reads that ended the server on odd input.** `site_show` (`ctl site`) of a
  site whose hand-written pool sets `memory_limit = "-1"`, PHP's "no limit", which the pool file
  carries as written, read the value as a size on worker 0 and threw; it is shown as written now.
  `logs`, and the error-log part of health, on a log whose file was replaced by a FIFO after the
  start (which refuses one): the open waited for a writer, on worker 0 for health, and then the size,
  read as -1, asked for a buffer of 2^64 bytes, whose exception ended the server (from `logs`, which
  runs on a thread of its own, with no line in the error log). Anything but a regular file is now
  read as a log that is not there, without waiting. Health and `protection_show` read a ban count
  past 2^64 in fail2ban's answer with `stoull`, which threw; it reads as no count. And `uploads_list`
  lists what it read before an error of the uploads directory instead of throwing. A viewer could ask
  the first three. Found by the memory-safety review of 2026-11-19 (M19); unit test
  `test_odd_input_never_throws` and `test_protection`.
- **Control plane: a command's thread that fails, or that the host will not make, no longer ends
  the server.** What a command does off the workers runs on a thread of its own: the reads (`logs`,
  health's probes, `php`, the root helper's reads), the changes (an install, a site file operation
  or copy, a task, the site's environment and password users, the helper's other requests, a
  reload's PHP switch and the pools' full phase after it) and the hourly trash and log expiries. An
  exception on such a thread ended the server through `std::terminate`, with no line in the error
  log, and a thread the host would not make (`RLIMIT_NPROC`, a container's process limit) threw on
  worker 0, which ends the server by design. Now an exception on a command's thread is logged and
  the command answers `500` with `internal: true` and the error, the server serving on (a reload's
  switch keeps the running configuration, the site file put back as for any refused change; an
  expiry tries again in an hour); a thread that cannot be made is logged and answered `503` with
  `Retry-After: 1`. And the reads run eight at once at most, a ninth answered `503` with
  `Retry-After: 1` until one ends: each made a thread of its own however many came, 24 reads of a
  10 MB log 24 threads. Health's probes, a thread for each site, ended the server whenever one of
  them could not be made (a vector of threads destroyed while joinable calls `std::terminate`); a
  probe without a thread is now asked from the health thread. Found by the memory-safety review of
  2026-11-19 (M19); `tests/control.sh`, the server under `prlimit --nproc`: 24 reads of the logs at
  once, the same with room for two threads, a read with none and a status read pipelined behind it,
  and health with room for two.
- **ACME: an order that throws, or a thread the host will not make, no longer ends the server.**
  The certificate orders run on the manager's thread: an exception there ended the server with no
  line in the error log, and a thread the host would not make threw on worker 0. An order that
  throws is now that site's failure, logged and tried again in an hour as any other, and orders
  without a thread wait their hour with an error line. None is known to throw on the current code:
  found by reading, in the memory-safety review of 2026-11-19 (M19).
- **The account database is read into copies of agensio's own: the PHP state directories get the
  site's group again, and the control socket's role lookup reads no other thread's account.**
  `getpwnam`, `getpwuid`, `getgrnam` and `getgrgid` answer in one static record per database,
  shared by every thread and overwritten by the next call of the same kind. The pool writer looked
  up the site's group and then the server's into that one record, so every state directory it
  made but `tmp/` (the account's, `php/`, the site's and `sessions/`) was `<user>:<server's
  group>` where `<user>:<site's group>` was meant; at mode 0700 the group could read nothing, and
  directories made so keep it. And worker 0 decides a control connection's role from its peer's
  account and groups while the control plane's threads look up accounts of their own (a task or
  an install without the helper, the server's own): two threads doing so read the other's account
  about once in 40,000 lookups. Every lookup of the server process now goes through
  `services/accounts.*` (`getpwnam_r` and the rest); the root helper, one request at a time on one
  thread, keeps the plain calls. Found by the memory-safety review of 2026-11-19 (M17);
  `tests/pools.sh` holds the state directories to the site's group (before: the server's), unit
  test `test_accounts`.
- **The root helper empties a deleted site's tree whatever its depth: a tree the site's account made
  50,000 levels deep no longer ends it.** The helper removes what the trash holds (`trash-delete`,
  and the hourly expiry after `trash_keep`) with a walk that took a stack frame and an open
  directory a level. A tree deep enough, which a site's account makes in its own root in a second
  (`mkdir` and `cd` in a loop), overflowed the helper's stack: the helper ended, every root
  operation after it was refused ("helper gone") until a restart, and the next hourly expiry ended
  it again. The walk is now one loop holding at most 64 directories open; a directory below the
  64th is moved up into the top of the tree being removed (`renameat` between the two
  descriptors, under a name nothing there has) and emptied from there, never following a link and
  never leaving the tree. The two walks that run as the site's account share it, and so remove a
  tree deeper than 256 levels, which they refused: `site-path-delete --recursive` without a history
  answered `failed`, and the history's pruning left the oldest version's files on disk, listed
  nowhere. Found by the memory-safety review of 2026-11-19 (M18); `tests/trash.sh` (a tree 50,000
  levels deep: `trash-delete` removes it and the helper serves on; before, "helper gone"),
  `tests/files.sh` (300 levels: the delete, and the history's oldest version removed whole), unit
  test `test_tree_remove`. The deep row of `tests/trash.sh` needs `--security-opt
  apparmor=unconfined`: Docker's default AppArmor profile refuses paths longer than 4,096 bytes, and
  the row says skip under it; `scripts/asan-root-check.sh` passes the option.
- **HTTP/3: a request body that disagrees with its `content-length` is refused, not forwarded.** RFC
  9114 4.1.2 makes such a request malformed, "Intermediaries ... MUST NOT forward a malformed
  request", to be reset with `H3_MESSAGE_ERROR`; the design said so, and the code compared nothing.
  Behind a location that streams the request body to its origin (`request_buffering = false`), the
  head went with the declared `Content-Length` and every byte the client sent after it, so an
  HTTP/1.1 origin read the bytes past the declared length as a request of its own, which no access
  rule, password or refused path of the site had seen. Behind the default, buffered, the origin got a
  body of the length that came, and PHP's `CONTENT_LENGTH` the declared one. Each DATA frame is now
  judged at its header, so no byte past the declared length reaches the handler, and the stream's end
  once every byte was read; a mismatch resets the stream with `H3_MESSAGE_ERROR`, ends an exchange in
  flight as a cancelled request does, and answers a read with an error, never the body's end. HTTP/2
  did this already (RFC 9113 8.1.1) and HTTP/1.1 frames bodies itself. Found by the memory-safety
  review of 2026-11-19 (N6); `tests/h3-content-length.py`, in the integration suite (four rows that
  fail before: the origin parsed `GET /smuggled`, the buffered bodies were answered 200, the short
  streamed one waited for `proxy.read_timeout`).
- **The installer's download and the ACME orders give up on a server that stops answering.** Both
  clients used Asio's synchronous calls with `SO_RCVTIMEO` and `SO_SNDTIMEO` set (60 s for a
  download, 30 s for ACME). Asio's synchronous read and write wait in `poll()` with no limit once the
  socket would block, so the socket's timeout ended one system call and nothing more. A download
  server or CA that accepted the connection and then sent nothing, before the TLS handshake or after
  the request, held the download until the helper's twenty minutes for an install ran out (the
  helper, one request at a time, answering no other root operation meanwhile; the server's own
  install thread, without the helper, for good), and the ACME thread for good: no certificate was
  ordered or renewed again until a restart. Each step (the connection, the handshake, the request,
  every read) is now the asynchronous operation, run on the client's own `io_context` for at most its
  time (a download's 60 s within its 900 s deadline, an ACME step's 30 s); then the socket is closed
  and the step fails with "timed out after N s without an answer" (`services/timed_io.hpp`). Found by
  the memory-safety review of 2026-11-19 (N8); unit test `test_network_steps_bounded` (both clients
  against a server silent before and after the handshake, one second a step: before, still waiting
  after eight seconds).
- **A site's PHP pool values hold no line break.** `php = { memory_limit, open_basedir }` went into
  the site's php-fpm pool file as written: a line break or a carriage return in either ended the
  directive, and php-fpm's master, which loads the file as root, read what followed as directives
  of the pool file, a section too. Both are keys of a site file written by hand or by a panel; the
  control plane's `memory_limit` setting takes sizes only, and `extra` refused a line break already.
  The loader now refuses a control character in either, and a site's root or state directory holding
  one when it gets a generated pool. Found by the memory-safety review of 2026-11-19 (N8); unit test
  `test_pools` (`memory_limit` and `open_basedir` with a line break or a carriage return: before,
  loaded).
- **The audit log: a reason or a name stays on its line.** The audit line wrote the text a caller
  gives (every mutation's `reason`, a site's or an account's name, a task's parameters) as given, so
  a line break in a reason added lines to the audit log that read as the server's record of other
  changes, by other accounts. That text is now written as the approvals' previews write a line (`\xHH`
  for a control character, the backslash and every byte past ASCII; text in another script is
  written so too). Found by the memory-safety review of 2026-11-19 (N8); `tests/control.sh` (a
  `logs-reopen` whose reason holds a line break and a forged line: before, the forged line stood in
  the log).
- **The MCP bridge: a site's or an upload's name reaches the tool's own command and nothing else.**
  The bridge put the name into the request's path as given and refused `/` alone. A line break put
  fields of the caller's ahead of the bridge's own, and the server reads the first
  `X-Agensio-Client`: the client the approvals list names for a change that waits, and what health
  reads to warn that the bridge connects as root (`approvals_forgeable`). A `?` cut the path, so the
  call reached the site's own command with the tool's body (`site_env` of `a.test?` read the site);
  the server decoded a `%` escape in the name into other text; `.` and `..` were folded away by its
  normaliser. The server's role checks and approvals applied throughout. A name is now
  percent-encoded as the query's values are, and refused when it is empty, `.` or `..`, or holds `/`
  or a control character; the control client sends no request line whose path holds a space or a
  control character, whoever built it. Found by the memory-safety review of 2026-11-19 (N8); unit
  test `test_mcp_path_arguments` (a test socket records each request: before, the line break went out
  as a field, `?`, `#` and `%` raw, `..` and `.` sent).

## 0.1.0-alpha.157 (2026-12-05)

- **The Node, Rails and Django presets refuse every `.env` file at the project's top.** A `node`,
  `rails`, `redmine`, `django` or `wagtail` site answered 404 for `/.env` (Rails for `/.env.production`
  too) and forwarded `/.env.local`, `/.env.production` and the rest to the application (the alpha.156
  trial on the test host, for a Node site), files that dotenv-flow, Next.js, Vite, dotenv-rails and
  python-dotenv keep there. Every path that begins with `/.env` is a 404 from agensio now, never
  forwarded, as on the Laravel Rust and Laravel Go presets since alpha.156; `/.well-known/` stays the
  application's.

- **`preset_mismatch` recognises a Laravel Rust project by every form of its dependency.** It read
  `laravel-rust = ...` in `Cargo.toml`, what the framework's CLI writes, and missed the table form
  (`[dependencies.laravel-rust]`), the dotted key of a workspace's member (`laravel-rust.workspace =
  true`) and a dependency renamed from it (`laravel = { package = "laravel-rust", ... }`), so a static or
  PHP site over such a project got no warning (the alpha.156 trial on the test host). A Laravel Go
  project was and is recognised by `go.laravel.com` in its `go.mod`: the framework is that one module.

- **Setting a compiled site's scheduler or queue worker without its account warns.** A Laravel Rust or
  Laravel Go site without an account of its own gets no unit, the scheduler's timer included, since
  alpha.156, yet `site-update --scheduler` of one answered ok with nothing to say so, dry run or not
  (the alpha.156 trial on the test host). `site-create` and `site-update` now warn when the site's
  `scheduler` or `queue_worker` is set while it has no account: no unit of theirs is rendered until it
  has one. Not refused, so the account may come after. The configuration guide's sentence on a timer
  installed before alpha.156 said it the wrong way round; it says now that each of its runs is refused
  until the site has an account.

## 0.1.0-alpha.156 (2026-12-05)

- **The PHP presets refuse a SQLite database's journals with it.** Every PHP preset (`php`, `laravel`,
  `drupal`, `wordpress`, `grav`) answers 404 for a path ending in `.db`, `.sqlite` or `.sqlite3`, on its
  root and under its shields, but served the journals beside them: under `app = "php"`, Kanboard's
  `data/db.sqlite-wal`, which holds the rows not yet written back to the database, was downloadable
  while `data/db.sqlite` was refused (found while fixing the same gap in the Node list for alpha.155).
  The `-wal`, `-shm` and `-journal` of each ending are refused now, from one list the Node, Laravel Rust
  and Laravel Go presets share, so the two cannot drift apart again. A managed site's cached directory
  (`rules.cache`) carries the list in its file, so it refuses them once the file is written again (any
  `site_update` of the site). It costs a static answer of a PHP site about 8 ns
  (`bench/results/refused-suffix-20261204.md`).

- **A Laravel Rust or Laravel Go site refuses every `.env` file at its root.** The presets answered 404
  for `/.env` alone, so `/.env.production`, `/.env.backup` and `/.env.local` were forwarded to the
  application, where the Laravel PHP preset refuses them as dotfiles (the alpha.154 trial on the test
  host). Every path that begins with `/.env` is 404 from agensio now, never forwarded; `.pem`, compressed
  dumps and rotated logs stay the application's to answer, which serves only `public/`.

- **A site's tasks run only as its own account.** A site without an account of its own (`--no-user`)
  ran its tasks (Rails, Redmine, Django, Wagtail, Node, Laravel) as the owner of its directory, which
  was the server's account when that owned it, an account that reads every site's configuration;
  alpha.155 stopped it for a compiled application's binary alone. Now no task runs on such a site:
  `site-task` answers 409 before anything waits for a code, with the line that gives the site an
  account (`site-update NAME --user`), the scheduler's runs too, and the helper refuses it again from
  the configuration on disk; `site-tasks` answers `runs_as: null` and says why. Without the
  provisioning helper a task runs as the account the server runs as, so only for a site whose `user`
  that account is, and never as `server.user` (the owner's decision after the alpha.154 trial).
  Nor does such a site take an install: `site-install` into a Rails, Redmine, Django, Wagtail, Node,
  Laravel, Laravel Rust or Laravel Go site without an account answers 409 before anything waits for a
  code, dry run included, since the files would be the server account's, which neither its tasks nor
  an account given later could work on (`site_layout` takes over a site's directories, never the files
  in them); a static or plain PHP site without one installs as before (the owner's decision of
  2026-12-04). Nor, for the same reason, a `site-copy` or a change through the file tools
  (`site-file-write`, `-edit`, `site-dir-create`, `site-path-move`, `-delete`, `site-file-restore`):
  409 before anything waits for a code, dry run included; listing and reading the site's files stay
  (the owner's decision of 2026-12-04). The answers say so before an agent meets a refusal: `site-create` and `site-update` of
  such a site give that one line in place of the chain of tasks. The Laravel scheduler's units are no
  longer rendered for such a site (`site-unit`, `site-service install`), as the other presets' units
  already were not.
  Upgrading: a Laravel site without an account whose scheduler timer is installed has every run
  refused from this version on; give the site an account, or remove the timer.

- **A site's account is never the one the server runs as.** Nothing refused a site whose `user` is
  `server.user`, so such a site's PHP pool, tasks and units would run as the account that reads every
  site's configuration, writes the managed site files and administers the control socket (the alpha.155
  trial on the test host, for a Laravel Rust site; a PHP site's pool too). Now `site-create` and
  `site-update` refuse it (`user: 'agensio' is the account the server runs as; ...`), the hosting rules
  set such a site aside at load, by its name or another name of its uid (`agensio -t` warns, `--strict`
  fails, health `hosting_rule`), `site-unit` renders no unit for it, and the helper refuses it in every
  operation that acts as a site's account, by name and uid, where before only the account's home kept the
  packaged `agensio` account out. A server with no `server.user`, run by one account for its own sites,
  gives them that account as before. The answer to a site without an account says that its tasks, units
  and files run only as the site's own account, which neither `server.user` nor root can be.
  Upgrading: a site whose `user` is `server.user` is set aside at the next reload or start; give it an
  account of its own (`site-update NAME --user NAME`).

- **A Laravel Rust or Laravel Go install's approval says when it approves no binary.** Its reasons and
  preview said that the release's program becomes the site's approved binary, while a release holding
  several programs, without the site's `entry` (or `app`, for Go), installs with none approved, the first
  task of the one `entry` then names waiting for a code; they say so now. A binary's task waited with an
  empty line between the task and the command it runs. The texts that said the install takes `app` from
  a Rust release too (the security page, `site_install`'s description, the configuration guide, the
  alpha.153 entry below) say Go's alone, as the install does (all three the alpha.155 trial on the test
  host).

- **`preset_mismatch` names the applications agensio runs.** Health and `site-create` named a site whose
  files belong to another PHP application than its `app` says, and nothing of a Django, Wagtail, Laravel
  Rust or Laravel Go project under another preset (a question of the alpha.154 trial). Such a project
  (`manage.py`, a `Cargo.toml` naming `laravel-rust`, a `go.mod` requiring `go.laravel.com`) under a
  static or PHP site that serves the project's directory is a warning now, since its source, its settings
  and a database beside them are served as files; so is a Wagtail project on `django`, whose
  `/media/documents/` is served from disk to anyone where Wagtail serves each document through its own
  view, with its collection's privacy. Under a PHP site serving its `public/` alone, or under another
  application's preset (`node` over a Laravel Rust project, `rails` over a Django one), it is information:
  that preset does not run it, and its tasks and unit are the wrong ones. A `package.json` or a `Gemfile`
  names nothing, being what a PHP or static site keeps for its frontend, nor does a site on
  `app = "proxy"`, which runs nothing of its own; a static site over a PHP application stays the
  approval's to name (alpha.133). With that, `site-create` no longer tells a PHP project served from its
  `public/` that keeps a `package.json` at its top to use `app: node`.

## 0.1.0-alpha.155 (2026-12-04)

- **A `.sqlite` database's journals are refused with it.** The Node, Laravel Rust and Laravel Go
  presets answer 404 at the edge for any path ending in a database's name, and `.db` and `.sqlite3`
  came with their `-wal`, `-shm` and `-journal`, but `.sqlite` came alone: `/db.sqlite-wal`, which
  holds the rows not yet written back, and its `-shm` and `-journal` were forwarded to the application
  (the alpha.154 trial on the test host; `docs/configuration.md` 4g said they were refused). The three
  are refused now, on Node sites too; the guide's Node section and the recipes name the journals.

- **A compiled application's binary runs only as its site's own account.** A Laravel Rust or Laravel Go
  site created without an account (`--no-user`) whose directory belonged to the server's account ran its
  binary's tasks as the server's account, which reads every site's configuration: the tasks took the
  install's account rule, the directory's owner, where `site-unit` already refused such a site and the
  security page (row 66) promised the site's account alone (the alpha.154 trial on the test host). The
  binary's tasks of such a site are refused now, the scheduler's run with them, before anything waits for
  a code, with the line that gives the site an account (`site-update NAME --user`); the helper refuses
  them again from the configuration on disk. The other presets' tasks keep the install's rule.

- **A binary's task waits with its own preview.** The person approving a Laravel Rust or Laravel Go
  task read, under the task and before what it runs, `pip_install`'s warning: "Install  into the site
  …? pip downloads them from the Python Package Index…", naming no package. The preview gave every task
  that warning; it belongs to the row that installs what the caller names, and only that row carries it
  now (found in the alpha.154 trial's answers).

- **The person approving a release's install is told it approves its binary.** Installing a Laravel
  Rust or Laravel Go release makes its program the site's approved binary, which the site's tasks and
  units then run without another code (`docs/design-site-operations.md` 28.10), but the approval said
  only that files would be installed. Its reasons and preview now say that the release's program
  becomes the site's approved binary, and which program the install takes: the site's `entry`, else
  `app` for Go, else the one program at the release's top or in `target/release/` (the alpha.154 trial
  on the test host). Its SHA-256 cannot be known before the archive is opened; the install's answer
  names it, and `site_install`'s description asks the agent to have the user compare it with their
  build.

## 0.1.0-alpha.154 (2026-12-04)

- **A Laravel Rust or Laravel Go site is told its own body limit.** The next steps of `site-create` and
  `site-update` said such a site accepts request bodies up to the server's default, 1 MB, and
  `site_update`'s description said 1 MB unless set; the preset gives these sites 16 MB, the frameworks'
  own limit for a form with files, and both now say so (the alpha.153 trial on the test host). The
  preset's limit has one name, `preset_max_body_size`, read by the loader and by the next step.

- **The units are `site-service install`'s wherever the helper runs.** Since alpha.153 agensio puts a
  site's units in place and runs them (F14), but the answers written before it still sent the agent to
  root for them: the next steps of `site-install`, `site-create` and `site-update`, `site-service`'s
  answer on a missing unit, queue worker or scheduler, health's `site_service_missing` and its scheduler
  findings, the tool texts, `docs/mcp.md`, the configuration guide and three recipes. They name
  `site-service NAME install` (MCP `site_service` with `action` "install") where the provisioning helper
  runs, and root's lines from `site-unit` only on a host without it (`units_install_step`; `next_steps`
  is told which). The rendered units' own header comments, which still speak of F14 as to come, are
  left as they are: they are part of a unit's text, and a change would mark every installed unit as
  changed and restart its application at the next install.

- **Restarts and starts are `site-service`'s wherever the helper runs.** After a change the application
  reads only at its start (a task such as `bundle_install`, `migrate` or `npm_ci`, the site's
  environment) the answers gave root's `systemctl restart`, and for a failed or stopped unit
  (`site-service`'s answer, the journal's hint, health's `site_service_failed` and `site_service_down`)
  root's `systemctl restart` or `enable --now`; `site_env_set`'s description called the restart a root
  step "until agensio manages the service". They name `site-service NAME restart` or `start` (MCP
  `site_service`), which act at once, where the provisioning helper runs, and root's line only without
  it (`units_restart_step`); a stopped unit not enabled at boot is `site-service install`'s, which
  enables it. The rendered unit's hint no longer asks a Node site to change its Ruby, and says that
  `install` restarts only a unit whose text changed, so a change to the environment is a `restart`.

- **A command over SSH names agensio by its path.** `uploads_list`'s description told the agent to have
  the user send an archive with `ssh admin@host agensio ctl upload NAME < file`, which on the test host
  answered `agensio: command not found`: sshd runs a command without a login shell, and on Debian an
  ordinary account's `PATH` then lacks `/usr/sbin`, where the packages install agensio (the alpha.153
  trial). That text, `agensio --help`, the README, `docs/mcp.md` (the MCP entry's `args`, the
  `command=` of an agent's key), `docs/approvals.md` and the recipes now write `/usr/sbin/agensio`, and
  `docs/mcp.md` says why. The unit test holds every guide to it.

- **The person approving `site-service install` reads what it does.** The approval of a site's units showed
  the request itself, `POST /v1/sites/NAME/service {"action":"install"}`, and not the units, what they
  run or as whom (the alpha.153 trial on the test host). The preview now names each unit's file and
  whether it is new, rewritten or kept, what each unit runs and as which account (the scheduler's runs
  agensio's `ctl` as the server's account, the others the application as the site's), a timer's
  calendar, and the systemctl commands the helper runs; a restart that waits for a new binary names its
  units and its command. The helper decides those commands once, before a dry run answers, and the run
  carries them out, so the preview and the dry run (`would_run`, and each unit's `runs` and `as`) say
  exactly what happens (`control::service_preview`, `unit_setting`). With no unit of agensio's in
  place, a `start`, `stop` or `restart` was answered yes by its dry run, and a `start` or `restart` of
  a Laravel Rust or Go site whose binary no person had approved was queued for a person's code although
  it could only fail; both are now refused at once, and a refused dry run no longer adds that the same
  call without `dry_run` does it. `docs/approvals.md`, which had no row for `site-service install`,
  has one.

## 0.1.0-alpha.153 (2026-12-04)

- **A test bed for Laravel Rust and Laravel Go, and what it measured.** Laravel released two
  compiled frameworks on 2026-12-01 and 2026-12-02: an application is one binary that serves plain
  HTTP/1.1 on loopback, and its deployment guide asks for a load balancer that handles HTTPS without
  naming one. `bench/laravel-compiled/` creates one application of each with Laravel's own tool,
  builds it as its guide says, and measures it alone and behind agensio, nginx, Apache and Caddy:
  the CPU of the server and of the application apart, bytes, connections opened to the application,
  memory. The research and the results are in `reports/Laravel Rust and Laravel Go.md`. In short:
  agensio serves the compressed frontend for a hundredth of the others' CPU or less (it compresses
  a file once, they compress it for every request), carries HTTP/2 at two thirds of nginx's CPU and
  HTTP/3 at 40 to 70 %, and rests at 22 MB; on plain HTTP/1.1 and TLS with small answers it is level
  with nginx. The bed changes nothing in the server; the presets below are what came of it.
  One setting matters for them: `proxy = { max_idle = 256 }`, because HTTP/3 brings requests in
  bursts larger than the 64 idle connections agensio keeps to an origin by default. The two rows where
  agensio was behind nginx are what the entries below take on (`docs/design-proxy-cost.md`), counted
  per request by `bench/laravel-compiled/profile.sh`.

- **An application's answer head is parsed once, where it lies.** For each answer from an
  application (a proxied origin, php-fpm, a CGI script) the head was parsed twice through two
  temporary tables of 100 fields, 3,208 bytes each, zeroed and copied, and the whole read, body bytes
  included, was copied into a buffer that was freed again for every answer: about 16 KB zeroed or
  copied for a head of 338 bytes. The head is now parsed once into the answer's own fields, and only
  its own bytes are copied. A head that comes in pieces is gathered and refused as soon as it shows
  itself malformed, as before. Per proxied request on the bed's row: 55,400 to 50,100 instructions
  (nginx 48,900), 8.8 to 7.8 heap allocations. The A/B against alpha.152: proxied JSON 0.975, the
  proxied 100 KB body 0.990, a slow origin 0.985, every other row 0.977 to 1.019.

- **An idle HTTP/1 connection holds half the memory.** Every HTTP/1 connection carried its request and
  answer state, 7,200 bytes (two tables of 100 header fields), for its whole life. A connection idle for
  two seconds already gave its buffers back; it now gives that state back to its worker too and takes it
  again when the client sends, keeping its own facts meanwhile (its addresses, TLS, the certificate's
  names, the control socket's credentials). With 2,000 idle kept connections on one worker: 13.8 KB a
  connection to 6.7 (nginx, which sets its connection slots aside at start, grows by 0.2). No request
  does more work: the A/B against the step before is flat, every row 0.967 to 1.019, the proxied rows
  0.990 to 1.009 in six rounds.

- **Two presets: `app = "laravel-rust"` and `app = "laravel-go"`.** An application built with
  Laravel's compiled frameworks gets every request but `/build/`, the built frontend, which agensio
  serves from `public/build/` for a year, immutable, as for Laravel PHP. Its answers are streamed
  unless the site says otherwise, so the frameworks' event streams pass as they are written, and its
  bodies may be 16 MB, the frameworks' own limit for a form with files. `/.env`, `/.git/` and the
  database, log, key and dump endings are a 404 from agensio, never forwarded. `entry` names the
  binary, relative to the project. `site_create` and `site_update` take both presets and the binary
  as `entry`, and health's look at a site's files recognises the projects (`Cargo.toml` naming
  `laravel-rust`, `go.mod` requiring `go.laravel.com`) before `package.json`, which both have. Their
  tasks, units and install follow (`docs/design-site-operations.md` section 28;
  `docs/configuration.md` 4g; the cookbook's recipe). `tests/laravel-compiled.sh` holds both presets to the
  bed's two real applications as their deployment guides describe them: installed through the control
  plane alone, then over HTTP/1.1, HTTP/2 and HTTP/3 the pages, the frontend from disk, the client's
  address and `https`, an event stream event by event, a 10 MB upload, a restart that lets a request
  finish, the queue worker and the scheduler.

- **The units of a Laravel Rust or Laravel Go site.** `site-unit` (MCP `site_service_unit`) renders
  `agensio-app-USER.service` for these presets: the binary started from its directory as the site's
  account, told where to listen (`SERVER_HOST`, `SERVER_PORT` from the site's upstream) and what its
  deployment guide asks of production (`APP_ENV=production`, `APP_DEBUG=false`, `LOG_CHANNEL=stderr`,
  `APP_URL` from the site's name), the site's environment file after them, `SIGTERM` with 30 s to stop
  (the framework lets its requests finish for 20). With `queue_worker = true` (site field, `ctl
  --queue-worker`) a second unit runs `queue:work` as the frameworks' queues guide writes it. Status,
  journal, health and the trash read both units. The site's environment refuses what the unit sets
  (`SERVER_HOST`, `SERVER_PORT`, `APP_BASE_PATH`) and a `SERVER_SHUTDOWN_TIMEOUT` of 30 or more, warns on
  `APP_DEBUG=true`, and generates `APP_KEY` in Laravel's form (`base64:` and 32 random bytes) on these
  sites.

- **A Laravel Rust or Laravel Go site's binary runs its own commands, once a person approved it.**
  `site-task` (MCP `site_task`) runs the binary's `migrate --force` (`migrate_force`), `migrate:status`,
  `queue:restart`, `queue:work --stop-when-empty --max-time=50`, `schedule:run`, `schedule:interrupt`,
  `schedule:clear-cache` and `cache:clear` as the site's account in its directory, with the unit's
  variables under the site's environment. It is the first program agensio runs that is the account's
  own file rather than root's interpreter, so the account opens it without following a link, checks it
  is its own executable program for this machine, hashes the descriptor and runs that descriptor
  (`fexecve`), and only when its SHA-256 is one a person approved: the first task after a new binary
  waits for the authenticator code, naming the checksum, and later tasks of that binary run at once;
  another file in its place waits again. The approved checksums are the server's own file
  (`<state_dir>/.server/approved-binaries`); health reports `site_binary_unapproved` while the binary on
  disk is not the approved one, and the scheduler's runs of such a binary are refused rather than left
  waiting. `scheduler = true` (`ctl --scheduler`) gives these sites the timer Laravel PHP sites have,
  running `schedule_run` every minute. A task's `PATH` no longer starts with an empty entry when its
  row has no interpreter directory (none did before these rows).

- **A Laravel Rust or Laravel Go release is installed from one archive.** `site-install` (MCP
  `site_install`) of a release the developer built elsewhere (the binary, `public/`, `storage/`, and
  `resources/views/` for Rust) finds its binary as the site's account (the site's `entry`, else `app` for
  Go, else the one program at the top or in `target/release/`), checks it as a task would run it, and refuses
  a release with no program or one built for another machine, with the build line, leaving nothing
  behind. Since the install itself waited for a person's code, its binary becomes the site's approved
  one, and its first task runs at once. The answer says whether the frontend was built and the views
  came; `storage/` is made when missing; `APP_KEY` is generated into the site's environment when the
  release's `.env` brings none, with a warning when it brings one. The installer's own file digest is
  now the binary module's.

- **agensio puts a site's units in place and runs them (F14).** `site-service NAME install` (MCP
  `site_service`) writes the units `site-unit` renders (`/etc/systemd/system/`, `0644`), reloads
  systemd, enables and starts them, and restarts one whose text changed, through the root helper,
  after a person's code; `start`, `stop` and `restart` act on them at once. For every preset with a
  unit (`rails`, `redmine`, `django`, `wagtail`, `node`, `laravel-rust`, `laravel-go`) and a Laravel
  site's scheduler. Only agensio's own render for that site is ever written or removed: a unit root
  wrote by hand refuses the install. A Laravel Rust or Go site's binary starts only once its checksum
  is approved, the install's one code covering both. `site-delete` stops and removes the site's units
  first. Until now root ran three commands per site.

- **An application gets its port from agensio, and the host's other accounts cannot reach it.**
  `site-create` of a preset with a unit without `--upstream` gives the application the lowest free
  loopback port of the new `[control] app_ports` (`8100-8999` by default), one no site's upstream names
  and nothing listens on; the answer says which. The firewall ruleset `protection_show` renders gains an
  output chain that refuses a connection to a port of that range unless it comes from agensio's account
  or root, one rule for the range: before, any account of the host could talk to an application on
  loopback past agensio, and set the client address it believes. Health reports
  `firewall_app_ports_open` while a site listens in the range without the rule. A host that loads the
  rendered ruleset keeps the range to agensio and root; `app_ports = ""` turns both off.

## 0.1.0-alpha.152 (2026-12-03)

- **PHP 8.6 has its support dates.** `php_versions` gave PHP 8.6, released on 2026-11-19, the
  support status `unknown`, the status of a version newer than agensio's copy of PHP's release
  table. The table now has it as php.net gives it: active support until 2028-12-31, security fixes
  until 2030-12-31 (the test VPS's report on alpha.151, F1). Where the system's repositories do not
  offer 8.6, `not_offered` names it with where root gets it, as it does 8.2. What the applications
  say they support is unchanged: WordPress, Drupal and Laravel name 8.5 as their newest, so a site of
  theirs on 8.6 is `untested` until their pages say otherwise.

- **HTTP/3: a header section refused with 431 is not kept.** A HEADERS frame longer than
  `max_header_size` was answered 431, but the frame stayed in progress: every later byte of it went
  into the stream's field section, and the credit for it went back to the client, so the server held
  as much as the client sent, 10 MB for 8 MB in the test. The frame is now skipped and nothing of it
  kept, and STOP_SENDING with H3_NO_ERROR asks the client to stop (RFC 9114 4.2.2 and 4.1). Found
  by the memory-safety review of 2026-11-19 (M6); `tests/h3-attacks.py` row `oversized-headers`.

- **HTTP/3: CRYPTO data that TLS never reads is bounded.** Data in order at a level is handed to TLS
  and waits there until TLS reads that level, and TLS reads a level only while the handshake is at
  it: data past a ClientHello once the server had moved on, or any after the handshake, was kept
  whatever its size, until the handshake's deadline or for the connection's life (4 to 8 MB for 4 MB
  in the tests). A level now holds at most 24 KB for TLS, the size its buffer is reserved at, and
  past it the connection closes with CRYPTO_BUFFER_EXCEEDED (RFC 9000 7.5); a real ClientHello is
  a few KB. Found by the memory-safety review of 2026-11-19 (M7); rows `crypto-after-handshake` and
  `crypto-old-level`.

- **HTTP/3: a client that acknowledges nothing no longer grows the server's record of sent
  packets.** The record is a ring indexed by packet number, so it spans from the oldest packet
  waiting for its acknowledgement to the newest. To a client that kept sending and acknowledged
  nothing, the server answered with an ACK for every two packets, and with an earlier packet of its
  own still waiting the ring grew with each, 8 MB for 200,000 PINGs in the test. An ACK-only packet's record now gives up its slot (nothing waits for
  its acknowledgement, RFC 9002 A.1; a receiver that only sends ACKs may never see them acknowledged,
  RFC 9000 13.2.4), and the ring stops at 32,768 records, 1.5 MB: a client that leaves a packet
  unacknowledged while that many more go out breaks RFC 9000 13.2.1, and its connection is closed
  with PROTOCOL_VIOLATION. Found by the memory-safety review of 2026-11-19 (M8); row `never-acks`.

- **HTTP/3: an upload streamed to an application that reads it slowly no longer stops.** When the
  application took its bytes more slowly than the client sent them (`request_buffering = false`;
  measured through a proxy, and PHP and CGI read a body the same way), the server read the next piece once its write to the
  application had finished, outside the handling of a packet, and the credit that read gave back
  waited for the client's next packet. A client out of credit sends none, so the upload stopped
  after 5 to 7 MB and the connection ended idle. The credit now goes out at once, as a streamed
  answer's pieces already did. HTTP/1.1 and HTTP/2 were not affected. Found while writing a test for
  the next entry; `tests/h2-streamed-bodies.py` row `h3-slow-upload`.

- **HTTP/3: a stream's receive buffer gives back what was read.** A stream's buffer let go of the
  bytes the server had read only once it had read everything it held. A client that kept one byte
  ahead of the rest, at the edge of the stream's credit, never let that happen, while the server read
  the rest and gave the credit back: the buffer kept everything sent on the stream, 5 MB for 4 MB in
  the test. What was read now leaves the buffer once it is at least 4 KB and no less than what is
  still unread, so a connection's receive buffers hold at most about twice its window. Found by the
  memory-safety review of 2026-11-19 (M9); `tests/h3-attacks.py` row `receive-buffer-gap`.

- **HTTP/3: a client refused during its handshake is told so.** When a connection failed after
  the server had written its own handshake flight, the CONNECTION_CLOSE went in a 1-RTT packet
  alone, which a client still in its handshake cannot open: it learned nothing and waited for its
  own timeout. That was every failure the server finds in the ClientHello after TLS has answered
  it, an invalid transport parameter for one, and every connection still in its handshake when the
  server shut down or a reload dropped `h3`. Before the handshake is confirmed the frame now goes in
  one packet of every level the server has keys for, Initial, Handshake and 1-RTT, in one datagram
  (RFC 9000 10.2.3, 12.2), and in a 1-RTT packet alone after it, as the RFC requires. An
  application's close sent below 1-RTT is the transport form with APPLICATION_ERROR and no reason
  phrase (the same section: MUST; the reason went with it before). The close packets are no longer
  padded to 1,200 bytes (nothing requires it of a packet that asks for no acknowledgement, 14.1) and
  count toward the three times an unvalidated address may be sent (8.1), which they did not.
  `tests/h3-attacks.py` rows `close-in-handshake` and `shutdown`.

- **HTTP/3: CRYPTO data at a level TLS has left is a protocol violation.** RFC 9001 4.1.3 has two
  rules for a handshake level TLS has moved on from, both PROTOCOL_VIOLATION. A packet of that
  level may repeat the level's data and never extend it: data past a ClientHello, once the server
  had answered it, was buffered up to the level's 24 KB and then closed with
  CRYPTO_BUFFER_EXCEEDED; it now closes the connection at the first such packet. And nothing of a
  level may be left unread when TLS takes the next level's keys: data waiting out of order for a
  gap nothing filled was forgotten there and the handshake went on; it now ends it. Bytes sent in
  order behind a ClientHello or a client's Finished were and are refused by TLS itself
  (unexpected_message, the QUIC error 0x10a). No correct client sends any of these. Rows
  `crypto-old-level` and `crypto-level-change`.

- **A reload that adds a listener no longer grows a table under the other workers.** With
  SO_REUSEPORT (Linux's default here) every worker has an acceptor per listener, all kept in one
  table, and each worker looked its acceptor up in that table by index at every accept. A reload
  that added a listener grew the table on worker 0 at the same time: a worker could read storage the
  growth had just released and follow whatever it found there. A worker's
  accept loop now holds its acceptor itself and the table is worker 0's alone; the flag that says an
  acceptor still accepts is atomic; and a removed acceptor's place is taken only once its own
  worker's loop holds nothing of it. Found by ThreadSanitizer in the memory-safety review of
  2026-11-19 (M11); `tests/reload.sh` adds eight listeners while both workers accept a connection
  per request, removes them and adds them again, which `scripts/tsan-check.sh reload` reports on the
  code before (three to five reports in each of four runs) and not after.

- **A reload that adds a log file no longer grows a table under the writers.** The same flaw in the
  table of log files: a worker found its file there at each flush of its access-log buffer, and any
  thread at each error-log line, while a reload that named a new log path grew the table on worker 0.
  The lookup now reads a table that never moves. Found by reading in the same review (M12); the
  unit test `test_log_table_grows_under_writers` reports it under ThreadSanitizer on the code before.

- **With a shared acceptor, a connection's first configuration is read on the right thread.**
  Without SO_REUSEPORT (`reuse_port = "off"`, the default on macOS and the BSDs) worker 0 accepts
  for every worker, and its accept handler copied the target worker's configuration pointer while
  that worker could be replacing it at a reload: a copy made during the assignment can pair one
  configuration with another's reference count. The handler now reads its own worker's, and the
  connection takes its worker's at its first request, as after any reload; the prebuilt 503 of the
  connection ceiling is read the same way. Found by reading in the same review (M15). No test shows
  the race itself: the two accesses meet only within microseconds of a reload, and
  ThreadSanitizer saw nothing in 150 reloads under load; `tests/reload.sh` holds that such a server
  serves every request across them.

- **`site-install`: the PHP runtime it asks is no longer read from freed memory.** Before an
  install into a PHP site, agensio asks the site's php-fpm for its version and extensions, for the
  requirements check. Both places that do it, the root helper and the server's own install path,
  looked the runtime up in a list that ended with the lookup, and then read the path of its program
  out of the freed list: a use-after-free, in root's helper, of the path of a program the helper
  then runs. On the released builds the freed bytes were still in place and the check worked;
  nothing guaranteed it. The list now lasts as long as the question, and a lookup in a list that
  ends with the call no longer compiles. Found by running `tests/provision.sh` against the sanitizer
  build with the sanitizer's reports written to files: the helper's own error output goes nowhere,
  and the release checks ran the root suites on the release build only.

- **The pool writer follows no link in a site's state directories.** `<state_dir>/<user>` and what
  lies below it (`php/`, the site's directory, `tmp/`, `sessions/`) belong to the site's account,
  and the pool writer, which the helper runs as root at every reload, tested, created and repaired
  them by path. A link the account put in place of its `tmp/` was followed, and the repair meant for
  `tmp/` (the account as owner, the server's group, mode 2750) was applied to the directory behind
  the link, whatever it was; a link in place of `php/` had the site's directories created behind
  it. Each directory is now opened below the one before without following a link and changed
  through that descriptor, and a link or a file where a directory belongs refuses that one site's
  pool, naming it. This needs a site account that acts against the host (a compromised application
  is enough). Found by reading in the memory-safety review of 2026-11-19 (N3); the unit test
  `test_pool_state_links` and, as root, `tests/pools.sh`.

- **A signal can no longer shift the helper's replies.** The server and its root helper exchange a
  line each way, paired by order. A signal arriving while the server waited for a reply (SIGUSR1
  from logrotate, SIGHUP) made it give up with "helper gone" although the request was written; the
  reply stayed in the socket, the next request read it, and every request after read the reply of
  the one before, the check of an approval code among them. The interrupted call is now made
  again, each request carries an id the helper echoes, and a reply with another id closes the
  channel instead of being believed. Found by reading in the same review (N4); a unit test holds
  the three.

- **A FIFO in a document root no longer stops a worker.** The static handler opened the file a
  request names and tested for a regular file once it held the descriptor. Opening a FIFO waits
  until some process opens it for writing, so a FIFO in a document root, which the site's own
  account can make, stopped the worker at that open with every connection it served; with one
  worker, the server. The same open is made for a directory's index and for the pre-compressed twin
  beside a file (`name.br`, `name.gz`), so the request did not even have to name the FIFO. Files
  are now opened without waiting (`O_NONBLOCK`, as nginx opens what it serves): the FIFO opens at
  once and the test that follows refuses it like any other special file, 404 by name, passed over
  as an index or a twin. A regular file is opened, read and sent as before. Found by reading in the
  memory-safety review of 2026-11-19 (N5); a unit test and three rows of the integration suite.

- **Health and `site-create` read a project's `requirements.txt` without waiting, a megabyte at
  most.** To tell a Wagtail project from a Django one they read the `requirements.txt` beside
  `manage.py`, a file of the site's account, on the worker that serves the control socket. A FIFO
  of that name stopped that worker at the open, and a file without a line end was read into memory
  whole. The file is now opened without waiting, refused unless it is a regular file (a link to
  one still counts) and read to 1 MB at most; health's read of a `.sql` file under a site's root
  goes the same way. The review's N5 too.

- **An archive whose pax header gives a record a signed length no longer hangs `site-install`.**
  A tar's extended header is a list of records, each starting with its own length. The length was
  read with a function that accepts a sign, and a negative one sent the reader back to a record it
  had already read, for ever: the install ran until the helper's twenty-minute limit ended it, the
  helper serving nothing else meanwhile, or, on a server started without root, on a thread until a
  restart. A length is now digits only, covers its whole record and ends inside the header;
  anything else ends the header's records, as a length of zero always did. Found by reading in the
  same review (N7); a unit test, and the archive among the fuzzer's seeds.

- **HTTP/3: a stopped endpoint forgets its descriptor's number.** When a listener's HTTP/3 is taken
  away the endpoint closes its UDP socket, and it kept the number the descriptor had, which the
  kernel gives to the next socket the process opens. Nothing sends after the stop today, so nothing
  went wrong; a later change that did would have sent through another connection's socket. The
  number is now dropped with the socket, and such a send is refused by the kernel and counted as
  a dropped datagram. The review's M14, a guard and no fix: no request runs a new instruction.

- **A cached file's compressed copy is published to the workers, not just stored.** With
  `response_compression` on, a file's brotli and gzip copies are made on a thread of their own and
  attached to the file's cache entry while workers serve it. That thread stored the copy's pointer
  with an atomic store, and the workers read it without one: a data race on the pointer's two words
  (the copy, and the block that counts its references). A worker reading between the two could take
  the copy without a reference to it, and if the file's entry was then evicted while the answer was
  sent, the answer read freed memory. The window is a few instructions wide, once per copy; no
  report of it happening. The pointer is now written once and a bit published after it, and every
  reader loads the bits first, one byte on a cache hit, where it tested two pointers before. Twins
  on disk (`name.br`, `name.gz`) were not affected: they are loaded before the entry is shared.
  Found by ThreadSanitizer in the memory-safety review of 2026-11-19 (M13); the unit test
  `test_copies_under_hits` reports it under the ThreadSanitizer build.

- **`scripts/tsan-check.sh`: the suites under ThreadSanitizer, run by hand.** The unit tests,
  `tests/integration.sh` and `tests/reload.sh` against a ThreadSanitizer build of the working tree,
  in the devbox image, the build with every core and the three suites at once on copies of the tree;
  each report goes to a file and the script counts them by place. ThreadSanitizer had only ever run
  the unit tests, and the suites under it found two data races within ten minutes (the review's M11
  and M13). It is not a step of the release check: it takes about ten minutes.

- **`scripts/asan-root-check.sh`: the root suites against the sanitizer build, run by hand.** The nine
  suites that need root (`pools`, `provision`, `tasks`, `control`, `install`, `trash`, `files`,
  `site-user`, `protection`) against an AddressSanitizer and UndefinedBehaviorSanitizer build of the
  working tree, each as root in a container of its own on a copy of the tree, every report written to a
  file and counted by place. The checks before a tag ran these suites on the release build only, and
  the root helper's error output is `/dev/null`, so a report in it never showed: the first run with the
  reports in files found the use-after-free in `site-install` above. Under a minute on a built tree,
  about five with the build; not a step of the release check. Its first run also found a row of
  `tests/protection.sh` that failed by chance: it searched the rendered jail through
  `ctl protection --jail | grep -q` under `pipefail`, where the writer is ended by SIGPIPE when grep
  leaves at its first match (1 run in 40 on the release build for a jail of 10.8 KB, every run on the
  sanitizer build); the row now searches a file.

- **Corrected in alpha.151's entries** (the test VPS's report on alpha.151). Over HTTP/1 a client
  that left during a POST to a script already cancelled it when the body came with the request's
  head: the handler had the whole body at once, made the exchange before it returned, and the
  connection held it. What alpha.151 changed for HTTP/1 is a body that comes after the head (more
  than the first read holds, or sent after `100 Continue`): until it was in, the connection held
  nothing to cancel. The report saw both releases cancel a 100-byte body sent with the head. And the
  HTTP/2 waiting list grew by one entry per waiting stream for each read of the client's socket that
  held a connection `WINDOW_UPDATE`, so the 170 MB were for 4 MB of frames sent one to a write; the
  report's 320,000 frames, sent together, added 1 MB to the server's memory.

## 0.1.0-alpha.151 (2026-12-01)

- **HTTP/3: an Initial cannot take another connection's place in the endpoint's table.** The QUIC
  endpoint finds a connection by the first eight bytes of a packet's destination id. The server's own
  ids are eight bytes long; the id a client chooses for its first Initial, registered until the
  handshake completes, may be twenty. An Initial whose id shared its first eight bytes with an id of
  a live connection was taken for a new client, and the new connection was registered over the entry:
  the connection behind it stopped receiving its packets, and one that lost its last entry was freed
  while the worker's timer heap still held it. Such an Initial is now dropped, a registration never
  replaces an entry, and a connection leaves the timer heap when it is destroyed, whatever destroys
  it. Found by the memory-safety review of 2026-11-19 (M1); `tests/h3-attacks.py` row `id-table`.

- **A request cancelled while its script works no longer reaches another request (HTTP/2, HTTP/3).**
  For a request with a body, the FastCGI and CGI handlers made their exchange only once the body had
  been collected, so the connection held nothing to cancel: a stream that was reset meanwhile let the
  script run on, and its answer was then written into the stream's object. By then that object was
  another request's (its response replaced under its writer: over HTTP/2 the worker left its loop
  with an exception and the server ended, over HTTP/3 the other answer was reset part-way) or, after
  two idle seconds, freed. Over HTTP/2 every POST with a body to PHP took this path. The exchange now exists, and is the
  connection's to cancel, before the body is collected, as a proxied request's always was; a
  cancelled one never begins; and a stream's object is kept as long as anything may still look at it
  (a release no longer deletes one, the idle shed waits for a password verification in flight). Over
  HTTP/1 a client that leaves during such a request now cancels the script too. Found by the same
  review (M2); `tests/h2-streamed-bodies.py` rows `h2-cancelled-post` and `h3-cancelled-post`.

- **HTTP/1: one read from the client at a time.** A request to an application that takes longer than
  a quarter of a second has its client watched (a read that notices the client leaving). When the
  client sent nothing more, that read was still out after the answer; a pipelined next request was
  then served from the buffer, and the read of its body was armed beside it. The first read took the
  body's bytes and they were parsed as a request; two body reads into one buffer could add their
  counts beyond it, so that bytes past the buffer were handed on as body; and a tunnel begun in that
  state (a `101` later than the watch) sent its origin other bytes than the client's. A body read
  now waits for the read that is out, a connection parses only while it waits for a request head, a
  tunnel has one read and one write per direction, and the buffers' counts are checked where they
  were asserted. Found by the same review (M3); two integration rows.

- **A body in very small TLS records no longer ends the server.** A read that finds its bytes already
  there completes at once, inside the handler of the read before it. Over TLS every record is a read of
  its own, however small, so a request body sent as one-byte records, all of them in the socket at
  once, nested one level for every byte: the worker's stack ran out and the process ended with a
  segmentation fault, every site with it. The body did not have to be wanted (the drain after a `405`
  or a `421` did it), and an `https://` origin's answer in such records did the same from the other
  side. Every eighth read of a request body, every eighth read from an origin and every eighth
  written piece of an answer now goes through the event loop, as HTTP/2's reads and writes already
  did, which bounds the depth and gives the worker's other connections their turn. Found by the
  memory-safety review of 2026-11-19 (M16, and M10 for the writer); `tests/tls-small-records.py`.

- **A PHP or CGI script is started as itself.** `SCRIPT_FILENAME`, `SCRIPT_NAME` and `DOCUMENT_URI`
  were written when the request's body had been collected, from the worker's scratch, which holds the
  path of whichever request the worker routed last. A request routed between a POST's head and its
  body (another client's on the same worker, or the next stream's on one HTTP/2 connection) gave the
  POST's script that request's file and name: php-fpm ran another file with the POST's body and
  cookies, or answered "Primary script unknown" when the file was none of its own. A front
  controller hid it, since every request of such a site runs one file. The parameters are now the
  request's own, kept from its start. This is the likely cause of the `primary_script_unknown` the
  test VPS saw on a webhook POST under 0.1.0-alpha.149. Found by the same review (N1);
  `tests/h2-streamed-bodies.py` row `script-own-name`.

- **A control command is chosen by its own request's path.** A POST on the control socket whose body
  came after its head (any body a client writes separately, or one larger than a socket buffer) was
  run, once the body had been read, as a command for the path of whichever request worker 0 had
  routed meanwhile, a public one or another control connection's, with the caller's role and body.
  The path is now kept from before the first read. Found by the same review (N2); an integration row.

- **A reload no longer frees the configuration under HTTP/2 and HTTP/3 requests in flight.** A
  connection keeps the configuration it serves from alive. An HTTP/1 connection takes the new one
  between requests; an HTTP/2 or HTTP/3 connection took it at its next stream and let go of the old
  one there, while streams opened before still pointed into it: their site, their location, their
  exchange's origin group. Once no other connection held it, the configuration was freed under them,
  and a request older than the reload ended in freed memory: the server aborted when a slow PHP or
  proxied answer arrived after a reload and a later request on the same connection. A certificate
  renewal switches configurations as a reload does. The connection now keeps each configuration
  until the last stream routed in it is released, at no cost per request. Found by the
  memory-safety review of 2026-11-19 (M4); `tests/h2-streamed-bodies.py` rows
  `h2-reload-under-stream` and `h3-reload-under-stream`.

- **A directory's index is cached under the directory's path.** The static handler's cache key was a
  view of the worker's path buffer, taken before the index lookup, which appends the index's name to
  that buffer and cuts it back. When the name did not fit, the buffer moved and the key pointed at
  the old one: freed memory, or stale bytes. The entry was stored under whatever lay there, so no
  later request found it and the directory was read from disk every time, each read leaving an entry
  nobody asks for in the cache's budget. The key is taken again after the lookup. Found by the same
  review (M5); a unit test.

- **HTTP/2: a streamed answer reset while it waited for its turn to read is forgotten by the
  writer.** A connection reads from at most eight sources at once (a FastCGI, proxied or CGI answer
  that is streamed); a ninth stream waits in the writer's list for its turn. A stream reset or closed
  while it waited went back to the connection's pool of stream objects but stayed in that list. The
  next completed write queued the pooled object: a blank head went out on the closed stream's
  number, and the request that took the object next was answered with its body and no head, which a
  client reports as a protocol error and drops the connection over. After two idle seconds the pool
  is freed, and the list then held the address of freed memory, which the next write read. The
  stream now leaves the list when it is reset or closed. Found by the same review (M21);
  `tests/h2-streamed-bodies.py` rows `h2-parked-then-reset` and `h2-parked-then-shed`.

- **HTTP/2: a stream waiting for its turn to read is listed once.** A `WINDOW_UPDATE` for the
  connection has the writer look at every answering stream again, and each look at a stream still
  waiting for one of the eight reads added it to the waiting list once more. While the eight reads
  stayed out on quiet sources (event streams), nothing emptied the list: it grew with every read of
  the client's socket, by 170 MB for 4 MB of frames on a connection with a hundred streams, bounded
  only by the connection's window. A stream is now listed once. Found while fixing M21; row
  `h2-parked-window-updates`.

- **HTTP/2: streams waiting for their turn to read take the places of streams that were reset.** The
  waiting streams were queued again after the connection's next completed write. A read that ends
  because its stream was reset writes nothing, so with every reading stream reset and the client
  quiet, the streams behind them waited until their timeout cancelled them: on a connection with
  more than eight event streams, closing the first eight left the others silent. They are queued as
  soon as such a read ends. Found with the same list; row `h2-parked-after-resets`.

- **TLS to an origin: a connection dropped with a step in flight is freed after that step has
  ended.** A TLS stream's step in flight (its handshake, a read waiting for the origin's bytes) holds
  the stream's address, and closing the socket only queues the step's completion. An origin
  connection dropped with such a step out, because its exchange was cancelled by the client or timed
  out, or its tunnel was ended by `tunnel_timeout`, freed the stream at once, and the completion then
  wrote into the freed object. The connection now closes the stream and frees it from the event
  loop, behind that completion; a kept connection is untouched. Found by the same review (M20);
  `tests/tls-small-records.py` rows `origin-tunnel-timed` and `origin-read-cancelled`, which fail
  under the sanitizer build.

- **TLS: a step that waited on its socket ends when the socket was closed meanwhile.** When two
  operations of one socket become ready together, the first one's handler runs and the other's
  completion waits its turn, already successful. If the first handler closed the connection, the TLS
  step behind it went on regardless: a read decrypted the record into the buffer it had been given,
  which an origin's exchange may have handed back to the worker by then, and a write or a handshake
  sent its records to the descriptor's number, which belongs to the next socket opened. Such a step
  now ends as a cancelled one does. Found while fixing M20; a unit test holds both cases (before the
  fix the write's records reached a socket opened in between).

- **HTTP/2: every streamed answer of a connection is read.** A connection read from at most eight
  streamed sources at once (a FastCGI, proxied or CGI answer with `buffering = false`). While those
  eight were quiet, a ninth answer on the same connection got its head and nothing more, and after
  `idle_timeout` the server reset it, logging that the client had taken nothing. Event streams are
  such answers: nine tabs of one application share a connection, and the ninth tab's stream never
  delivered. Every answering stream is now read. What a client can make the server hold is bounded
  per stream as before (one 64 KB chunk, and an origin read no faster than its client takes), and
  the streams served are the streams the server announces (RFC 9113 5.1.2). The limit had not
  bounded memory: with sources that have bytes, or with large files, every stream already held its
  chunk. A connection with a hundred quiet answers holds 12.6 MB in the server, where it held
  7.5 MB with eight of them served. The waiting list of the three entries above is gone with the
  limit. `docs/design-streamed-reads.md`; `tests/h2-streamed-bodies.py` row
  `h2-quiet-streams-all-read`; `bench/results/quiet-streams-20261201.md`.

- **HTTP/3: every streamed answer of a connection is read.** A streamed answer's bytes are kept in
  16 KB blocks until the client acknowledges them, at most 64 blocks a connection. A read waiting on
  a quiet source held one block, so sixty-four quiet answers held them all: the sixty-fifth got its
  head and nothing more and was reset after the idle timeout. A stream's first block no longer
  counts against the connection's 64, so every stream the connection allows is served (RFC 9000
  4.6). The most a connection's streamed answers hold is 1 MB and one block a stream, 3 MB at 128
  streams, where it was 1 MB. `docs/design-streamed-reads.md`; row `h3-quiet-streams-all-read`.

- **A response-header rule's `Expires` steps aside over an application's restriction whatever its
  value.** A rule's `Expires` is left out of an application's answer whose `Cache-Control` or CDN
  field says `no-store`, `private` or `no-cache` (`docs/headers.md` 2.4). The rule's value was read
  as cache directives, so one that is not a date but names them (`Expires = "no-cache"`) covered the
  application's restriction and went out over it. An `Expires` value is a date (RFC 9111 5.3) and
  restricts nothing; caches take one that is not a date as already expired, so no answer was kept
  longer than its application allowed. Found by `fuzz_response_headers` in the release check; a
  unit test and the input as a regression seed.

- **Corrected in alpha.150's entries** (the test VPS's report on alpha.150). A setting's value is
  named as given when it is sent as a string; a JSON number is read as a double (RFC 8259 6), so one
  past 2^53 is named by the double's digits and one that rounds to 10^21 in a float's form (the
  report's F1). And the entry on an origin's chunked answer with a length left out a change of the
  same commit: a script's whole answer with a `Content-Length` that is no number now goes out with
  the length counted from a streaming location too, as alpha.149's entry already said; alpha.149
  sent it chunked over HTTP/1.1 and without a length over HTTP/2 and HTTP/3 (the report's note,
  measured on both releases). `docs/configuration.md` 7 says what such a length does.

## 0.1.0-alpha.150 (2026-11-19)

- **An origin's empty `Content-Length` is a 502.** A `Content-Length` field with no value was taken
  as no length: the body ran to the connection's close and reached the client as a `200`, chunked
  from a streaming location and with the length counted from a buffering one, over every protocol
  (the test VPS's report on alpha.149, F1). RFC 9110 8.6 makes the value one or more digits, and
  RFC 9112 6.3 has a proxy discard a response whose length is invalid, which alpha.149 did for every
  other such value. It is a 502 now, with `bad_response_head` in the error log, as they are. A PHP
  or CGI script's empty length still declares nothing, as one that is not a number does.

- **An origin's chunked answer with a `Content-Length` beside it arrives whole on a streaming
  location.** RFC 9112 6.3 has the transfer coding frame such an answer and a proxy remove the
  length before forwarding it. A buffering location did; a streaming one told the client the
  origin's length and cut the body to it, 5 bytes of a 100,000-byte chunked answer, with nothing in
  the error log (found while checking the same report's F1). The client now gets the body whole,
  chunked or with the length counted, as from a buffering location. A script's length is read the
  same way: on a streaming location a script's whole answer whose `Content-Length` is no number
  (`abc`, `-1`, past 2^64) goes out with the length counted over every protocol, as alpha.149's
  entry said it did; it went out chunked over HTTP/1.1 and without a length over HTTP/2 and HTTP/3.

- **A streamed PHP or CGI answer longer than its `Content-Length` gives its connection back.** On
  a streaming location a script that sends more than the length it set has its answer cut to that
  length, as before. What it sent beyond was kept for a reader that never came: past 256 KB the
  exchange stopped reading, waited for the client's connection to go, and was freed without giving
  back its slot in the location's pool, so after `max_connections` such answers on a worker the
  location answered 503 there, and the script was stopped mid-output. A HEAD's
  answer did the same with the body a CGI script wrote for it. Those bytes are now read and dropped
  as they arrive, the script runs to its end, its slot comes back, and the error log says the answer
  was cut, as it already did for a whole answer (the same report's note: a streamed CGI script's
  surplus left no line). A streamed CGI answer shorter than its length stays a cut body, never a
  502: a CGI script's end is the close of its output, which comes in a read of its own, after the
  head has gone (the same report's F2; `docs/configuration.md` 7 now says so). Corrected in
  alpha.149's entry: a 204 and a 304 from a script carry no `Content-Length` (RFC 9110 8.6); only a
  HEAD's answer keeps the length declared.

- **An absolute-form target with an empty host is a 400.** `GET http://:8080/ HTTP/1.1` chose no
  site and answered `421`, where RFC 9110 4.2.1 has a recipient reject an `http` URI with an empty
  host, as `http:///` already was (the same report, F3). An HTTP/1.1 request in the absolute-form
  without a Host field is now the 400 an origin-form one gets, without the warning that its request
  line "did not parse" (the same report's note). `docs/configuration.md` 1b describes the form.

- **A setting's value too large to hold is named as given.** A JSON number came back in a float's
  form (`1e+20 is above the maximum 3600`): a whole number is now written in digits while the double
  it is read into is below 10^21, in the refusal and wherever agensio writes JSON, the MCP bridge
  relaying an agent's value included. They are the double's digits: JSON numbers are read as
  doubles, which RFC 8259 6 allows, and integers are exact only up to 2^53 - 1, so
  `99999999999999999999` is named `100000000000000000000` and `999999999999999999999` `1e+21`. A
  value sent as a JSON string, or with `agensio ctl --set`, is named exactly. A size past 2^64 bytes
  (`"17179869185G"`) was "not a size" where the configuration file said "size too large"; it is now
  above the maximum or the ceiling, named as given (the same report's notes).

## 0.1.0-alpha.149 (2026-11-18)

- **A streamed answer of known length ends over HTTP/2 without TLS (h2c).** Since 0.1.0-alpha.147,
  an answer a location streams (`buffering = false`, `stream_paths`, `proxy_buffering = off`) whose
  origin gave a `Content-Length` reached an h2c client whole but never ended: its last DATA frame
  went out, the frame that ends the stream did not, and the server cancelled the stream at
  `idle_timeout` (curl: exit 92). Every such answer longer than one read hung; before alpha.147 the
  same happened now and then. Over TLS, HTTP/1.1 and HTTP/3 these answers ended. The cause: the end
  of such a body was a step of its own in the next write cycle, and on h2c, where that cycle waits
  for the write of the bytes it refers to, the cycle had nothing else to send and started no other.
  The last DATA frame of a body of known length now carries the end itself, as a file's always has:
  one write fewer per streamed answer over HTTP/2, with or without TLS (the test VPS's report on
  alpha.148, F1). `tests/proxy-streaming.sh` now sweeps h2c too, and counts a transfer that does
  not end cleanly as a failure even when every byte arrived.

- **An origin's answer with a broken `Content-Length` is a 502 on a streaming location too.**
  RFC 9112 6.3 has a proxy discard a response whose `Content-Length` is invalid and answer 502.
  A buffering location did; a streaming one sent the head on as a `200`: a 20-digit length wrapped
  past 2^64 (`99999999999999999999` reached the client as `7766279631452241919`), and `-1`, `1e9`
  or `+10` went out chunked and ended at once (the same report, F2). Two more heads the check missed
  on either kind of location: two `Content-Length` fields that disagree, where the first one framed
  the body and the answer was a `200`, and a `101` the request did not ask for, which a streaming
  location passed on to the client as a `101`. All are a 502 now, nothing of them reaches the
  client, and the error log names `bad_response_head` or `protocol_error`. A PHP or CGI script's
  length of twenty digits no longer wraps either: it leaves the answer without a length, as `-1`
  always did.

- **A setting's value that is too large to hold is refused, where it could stop the server.**
  `site_update` and `site_create` with a setting given as a string of twenty digits
  (`"proxy_read_timeout": "99999999999999999999"`) threw an exception in the control plane, and an
  exception on a worker ends agensio; a number above 2^63 was converted with undefined behaviour.
  Both are now "above the maximum", naming the value as given. A negative value is "below the
  minimum" where it was "not a whole number" (the same report's note on `proxy_tunnel_timeout=-1`).
  A size past 2^64 bytes is refused as a size, in a setting and in the configuration file
  (`17179869185G` read as 1 GB).

- **`stream_paths` matches whole path segments.** `"/events"` streamed every path starting with
  those characters, `/events.json` and `/eventsx` too, as nginx's `location /events` does, where
  the field's text said it covers what lies below it (the same report, F3). A path now covers
  itself and what lies below it as a directory, as the access, password and response-header rules
  match and as Apache's `<Location>` does: `/events` becomes two locations, `/events` exact and
  `/events/`; `/events/` covers only what lies below it. A streamed path gives up what buffering
  gives (a slow client holds an application worker; a failure is a cut body, not a clean 502), so
  no path is streamed that nobody named. A site's file gets the new locations at its next change
  through `site_update`; until then it keeps the prefix it was written with.

- **A PHP or CGI script is held to the `Content-Length` it sets, buffered or streamed.** A
  buffering location dropped the script's length and sent the body with the length it counted, so
  a download whose script died after setting its length (a memory or time limit) reached the
  client as a complete, shorter file, which browsers and caches keep (the same report, F4). The
  rule is now nginx's (since 1.19.1) on both kinds of location: an answer whole before its head
  goes out (buffered, or streamed and within one read) and shorter than its `Content-Length` is a
  502, the error log naming the script and both lengths (`short_body`); a longer one is cut to the
  length declared, with a warning. A streamed answer that ends short after its head went out is cut
  as before, its error-log line now naming both lengths; a whole one there closed the connection
  where it is now a 502. A HEAD's answer keeps the length the script declares (a 204 and a 304
  carry none, RFC 9110 8.6); a length that is no number is not one, and the body's own is sent, as
  before. Apache httpd drops a script's
  length and sends what it wrote; RFC 3875 leaves the framing to the server.

- **A request whose target is an absolute URI is served** (`GET http://example.com/page
  HTTP/1.1`). RFC 9112 3.2.2 has a server accept this form and use its host in place of the Host
  field; agensio answered 400 (the same report, F5). The target's host now chooses the site,
  decides the certificate's 421, begins the access-log line and is the Host the application is
  told (`HTTP_HOST`) and an origin receives, so the site chosen and the host the application sees
  never differ; the target becomes its path (`/page`) wherever it is read, so the logs and the
  fail2ban filters see the usual request line. `http` and `https` only, any other scheme as
  before; userinfo (`http://user@host/`), an empty host, and an empty path before a query
  (`http://host?q`, which clients send as `http://host/?q`) are 400, and HTTP/1.1 still needs a
  Host field. nginx and Apache httpd accept it the same way. HTTP/1 only: HTTP/2 and HTTP/3 carry
  the host in `:authority`.

- **An MCP bridge older than its server says so where the agent reads it.** Since 0.1.0-alpha.26
  each answer of a bridge whose version differs from the server's carries a note naming both and
  how to reconnect. In the structured answer, the one Claude Code shows, the note came last, below
  a long answer, and an argument the old bridge refused itself never reached the server and carried
  none: a bridge left on alpha.146 refused `stream_paths` with no word of the versions (the same
  report's note). The note now comes first, and the bridge's own refusal of an unknown argument
  asks the server's version and says the argument may be one the newer version added. A bridge
  started before an upgrade keeps its tools until the agent host reconnects it (Claude Code:
  `/mcp`).

## 0.1.0-alpha.148 (2026-11-18)

- **The packages for Debian 12, Ubuntu 22.04 and Fedora build again.** 0.1.0-alpha.147's release
  stopped while compiling them: a helper of that release used a member of the C++ standard library
  that GCC 12 and 13 do not have (GCC 14 does), and the `.deb` for Debian 12 and Ubuntu 22.04 and the
  `.rpm` are built with GCC 12 on Ubuntu 22.04. So alpha.147 was published only as the Debian 13
  `.deb` and the Arch package on its GitHub release, and the APT repository, which waits for both
  `.deb` builds, still offers alpha.146 in both suites. The helper now asks the library at compile
  time what it has, and falls back to a plain resize where it has neither member. The build and the
  unit tests pass with GCC 12, 13 and 14, and the helper takes its intended path under LLVM's libc++.

- **Small HTTPS answers cost less CPU again.** The release check of 0.1.0-alpha.147 found a 1 KB
  answer over HTTPS and HTTP/1.1 running 330 to 460 more instructions than in alpha.146, about 1.5 %
  of the server's own work for it, in two changes of that release: the certificate check every such
  request now gets, and the write buffer a connection borrows from its worker for each answer. The
  check compares the requested name with the certificate's names in place, eight bytes at a time,
  where it first copied the name into a cleared buffer (133 instructions a check where it took 178),
  and the worker keeps its spare buffers in fixed slots, so lending one is a swap. On that row 175 to
  193 fewer instructions a request; over HTTP/2, which always ran the check, 125 fewer. Nothing
  changes in what is served (`bench/results/perf-cert-lend-20261118.md`).

## 0.1.0-alpha.147 (2026-11-18)

- **HTTP/2 and HTTP/3 refuse a control character in a field's value, as HTTP/1.1 does.** HTTP/1.1
  has always answered `400` to a request whose field value holds a control character other than
  a tab (an escape byte, a vertical tab, DEL: RFC 9110 5.5 calls them invalid). HTTP/2 and HTTP/3
  refused only NUL, CR and LF, the minimum RFC 9113 8.2.1 requires, so such a value reached
  php-fpm, a proxied application or a CGI script over them (the test VPS's report on
  0.1.0-alpha.146, F3). RFC 9110 lets a server keep these characters only where no other HTTP
  parser reads the value, and agensio hands values on to one. Such a request is now malformed,
  as one with a line break in a value is: its stream is reset (HTTP/2 `PROTOCOL_ERROR`, HTTP/3
  `H3_MESSAGE_ERROR`) and nothing of it reaches the application. A browser sends such a value only
  when a page's script sets it, and over HTTP/1.1 that request was already answered `400`.

- **HTTP/1.1 holds a request to the certificate its connection presented, from the first request.**
  A TLS connection answers only for the names its certificate covers, and a request for another
  Host is `421` (RFC 9110 7.4). HTTP/2 and HTTP/3 did this always; HTTP/1.1 did it only when the
  connection's details had already been filled in by something else: on a server with
  `trusted_proxies` every request, without them only the requests that came after a proxied or
  PHP one on the same connection. So, on most servers, a client sending one site's name in SNI and
  another's in Host was served the other site over HTTP/1.1 (the test VPS's report on
  0.1.0-alpha.146, F2). The certificate's names are now the connection's from its handshake on.
  **What a client sees:** an HTTP/1.1 request over TLS whose Host the certificate does not name is
  `421`, as over HTTP/2. A check that connects by address and sends a Host
  (`curl -k https://203.0.113.5/ -H 'Host: shop.example.com'`) sends no SNI, gets the catch-all's
  certificate and now a `421` over HTTP/1.1 too; `--resolve shop.example.com:443:203.0.113.5` sends
  the name. agensio's own health probes send the site's name.

- **A certificate's CN is read as OpenSSL 3's check reads it.** For a certificate whose
  subjectAltName holds no DNS name, the subject's CN is a name of it, and since 0.1.0-alpha.146 one
  reader decides what a connection answers for and what `tls.names` lists. That reader took only
  the first CN, and its raw bytes: a CN written as a BMPString (UTF-16) named nothing and a second
  CN was never read, where `X509_check_host` reads every CN as text (the test VPS's report on
  alpha.146, F1). Every CN is now read, each through `ASN1_STRING_to_UTF8`, and the issuer that
  `sites_list` prints too (a BMPString issuer showed as `""`). Rare shapes; certificates from a
  public CA carry their names in the subjectAltName and are not affected.
  OpenSSL 4 no longer reads the CN by default (RFC 9525, as browsers): there `X509_check_host`
  refuses a certificate named only by its CN, so the unit test, which asked OpenSSL with default
  flags, had failed on the Arch build since alpha.146 (OpenSSL 4.1; the release job builds that
  package without running the unit tests; `scripts/arch-check.sh` runs them and found it). The
  server never calls it and behaves alike on both; the test now asks OpenSSL's matcher for the
  subject exactly when RFC 6125's rule does, the same reference on OpenSSL 3 and 4. agensio keeps
  the CN for a certificate without DNS names, so a self-signed `-subj /CN=name` certificate serves
  its site to a client that does not verify; a client that verifies with OpenSSL 4, or a browser,
  refuses such a certificate before it asks anything (`docs/tls.md` 3.1).

- **`proxy.tls.server_name`: a refusal says why a value ending in a number is no name**, where it
  listed the characters a name is made of, which `"1.2.3"` seems to meet; the rule's comment no
  longer cites RFC 1123 2.1 (the alpha.146 entry below does): the rule is wider on purpose, `_` and a
  `-` at a label's ends allowed, since certificates carry such names and OpenSSL's check accepts
  them (the same report's notes a and b).

- **Bench: agensio against Pingora as a reverse proxy.** `bench/pingora/` holds a proxy program
  built on Pingora 0.9.1, Cloudflare's Rust framework, written as Pingora's own examples are, and
  `run.sh`, which puts it and agensio in front of the benchmark upstream through six groups: plain
  HTTP/1.1, HTTPS, HTTP/2, a fixed mix of requests, 2,000 origins chosen by Host, and memory with
  10,000 idle client connections. Both forward the same fields, write no access log, and run
  alone on their cores. The README there has the method, what is equal and what is not, and the
  results of 2026-11-14 (`bench/results/pingora-20261114-002148.md`, three rounds; an unpinned
  cross-check in `pingora-20261114-004439.md`):
  - CPU per request: agensio spends 1.2 to 2.1 times less on every row (small JSON 7.75 against
    12.88 us, HTTPS 8.98 against 15.37, the request mix 16.5 against 24.4).
  - Idle client connections: 14.0 against 35.9 KB each plain, 71 against 116 KB over TLS.
  - Pingora uses less memory under load with large bodies (the mix: 37.5 against 60 MB), and with
    2,000 origins and four workers it opens a third of the connections to origins and holds 49 MB
    against agensio's 335: its one shared pool against agensio's pool per worker.
  The benchmark upstream takes `-a ADDRESS` (`-a 0.0.0.0` answers on all of 127.0.0.0/8, so one
  process stands for thousands of origins). No server code changed.

- **A proxied answer costs less on its way to the client, streamed or buffered.** The comparison
  with Pingora had measured agensio buffering an origin's answer (its default) against a proxy that
  always streams. Measured streaming (`buffering = false`), agensio cost 5 to 62 % more CPU than
  it did buffering: the head went to the client the moment it was parsed, so a small answer took
  two writes, and a larger body was read 16 KB at a time and copied twice. Three changes, none of
  which alters what a client receives (`docs/design-proxy-streaming.md`):
  - A streamed answer's head waits for the end of the read that brought it. An answer that arrived
    whole goes to the client in one write, as a buffered one does. With a `Content-Length` nothing
    else differs. Without one (a chunked answer, a script's output) the client now gets the length
    agensio counted where it got the answer chunked: what a buffering location has always done
    with the same answer. A script's own `Content-Length` that is not its body's is still
    enforced, and an answer that breaks within that read is still a body cut short.
  - A streamed body that needs no decoding (one with a length, or one that ends with the
    connection) is read straight into the buffer the client side sends from, as much as that side
    asked for: no pass through the connection's buffer and the pending queue. A client slower than
    the origin is still read ahead for, so the origin is held no longer than before; a client that
    leaves with such a read in flight has it cancelled before its buffer is let go.
  - A buffered body of known length is read straight into its place, a string sized once from
    `Content-Length`, where each read was appended to a string that grew by doubling.
  Measured (`bench/ab.sh HEAD -P -2`, three rounds, `bench/results/ab-20261114-133451.md`): the
  default proxied 100 KB answer 18.6 to 14.5 us (0.780), every static, HTTP/2 and small proxied row
  flat (0.989 to 1.029). Streaming, one worker pinned (`bench/pingora/run.sh -X 'buffering = false'`,
  `pingora-20261114-103905.md` before and `pingora-20261114-135729.md` after): small JSON 9.4 to
  7.3 us, over HTTPS 11.8 to 8.5, HTTP/2 at ten streams 14.0 to 8.9, 100 KB 41.8 to 29.9, the
  request mix 19.3 to 16.6. `tests/proxy-streaming.sh` (new, in the integration suite) sends
  bodies of every size around the buffers' sizes in each framing through a streaming and a
  buffered site over HTTP/1.1, HTTPS, HTTP/2 and HTTP/3, then a slow client, eighty clients that
  leave mid-body and an origin that breaks off.

- **A busy connection holds less.** A heap profile of 256 TLS connections under a request mix
  showed 165 KB each, most of it kept between requests for no use: the last buffered answer's body
  until the next one replaced it, a 16 KB write-coalescing buffer and a 64 KB piece for files and
  streamed bodies from their first use to the connection's idle shed. Now the answer's body is
  freed when the response is done (above 4 KB), and the two writer buffers are the worker's, lent
  to a connection for the write or the answer that needs them (`core/spare_buffers.hpp`). A busy
  TLS connection holds 128 KB where it held 173 (111 against 158 with 1,024 connections), a busy
  plain one 50 KB where it held 84. No cost: the static HTTPS rows, alternated four times, 4.74
  against 4.75 us and 34.28 against 34.32. OpenSSL's `SSL_MODE_RELEASE_BUFFERS` would give 30 KB
  more per busy TLS connection; it costs 2.3 % on small static HTTPS answers, so it was measured
  and left out.

- **A site that proxies sets how it talks to its application through the control plane.** Until
  now only `proxy_pool` was a setting; a slow report's timeout or an event stream's path meant a
  root-owned file. New, for sites with `app = "proxy"`, `rails`, `redmine`, `django`, `wagtail` or
  `node` (`docs/configuration.md` 12):
  - the settings `proxy_read_timeout` (1 to 3600 s; a report slower than a minute is a 504),
    `proxy_max_connections` (1 to 4096; an application server with few workers),
    `proxy_tunnel_timeout` (0 to 86400 s; silent WebSockets) and `proxy_buffering` (`on`, `off`;
    off for an application that is all streams), each written as the key of the site's `proxy`
    table: `agensio ctl site-update NAME --set proxy_read_timeout=300`, `site_update` with
    `settings`, listed with their ranges by `agensio ctl settings` and `site_settings_list`;
  - the site field `stream_paths`: the paths whose answers go to the client as they arrive
    (event streams, long polling, a chat's tokens), each written as a location with the site's
    upstream and `buffering = false` while the rest of the site stays buffered:
    `agensio ctl site-update NAME --stream-path /events` (repeatable; `--no-stream-paths`),
    `site_update` with `stream_paths`. At most 16, `/` refused (that is `proxy_buffering`);
    `site_show` lists them and marks their locations.
  None of these can run code, move data or widen access, so none waits for an approval code. What
  changes what the application trusts (the headers sent on, the origin's TLS policy, hidden
  fields) stays in root's file, and so does a PHP script that streams.

- **Against Pingora after these two.** The comparison again (`bench/pingora/README.md`, its last
  section; `pingora-20261114-134129.md` in the default mode, `pingora-20261114-135729.md` with both
  proxies streaming): agensio spends 1.3 to 2.1 times less CPU per request on every row in its
  default mode (100 KB 25.7 against 46.8 us, over HTTPS 41.3 against 54.3, the request mix 14.2
  against 24.2) and 1.2 to 1.8 times less with both streaming, where the row of ten HTTP/2 streams
  had gone to Pingora. Memory after the HTTP/2 100 KB row went from about 100 MB to 38 (Pingora
  48), after the request mix from 60 MB to 46.5 (Pingora 37). Left to Pingora: memory under the
  request mix by 10 to 20 %, memory with 2,000 configured sites (agensio holds its configuration
  twice, about 20 KB a site), and 5 % fewer connections opened from a cold start. `run.sh -X KEYS`
  adds keys to agensio's proxy table (`-X 'buffering = false'`).

- **`proxy = { pool = "shared" }`: connections to an origin shared by the workers.** Every worker
  keeps its own idle connections to an origin, which costs nothing per request and is why a
  proxied request is cheap, but it means the connections an origin holds grow with the worker
  count: in the Pingora comparison four workers opened 16,512 connections to 2,000 origins where
  Pingora's one pool opened 5,828. With the new key a worker decides per origin from its own
  traffic (`docs/design-upstream-pool.md`):
  - an origin it asks often (its requests less than a millisecond apart on average) keeps its
    connections in the worker, the path of `pool = "worker"`: no lock, no system call;
  - an origin it asks seldom has its idle connection held in one store for the server
    (`SharedPool`), as a bare descriptor out of every event loop, where the next worker that
    needs one takes it. For an `https://` origin the TLS session moves with it, so a connection
    taken is a handshake not made.
  The store holds at most `max_idle` per origin and closes a connection after `idle_timeout`;
  one that sat for more than a tick is checked before a request is written to it, as a worker's
  own is. The limits (`max_connections`, the queue) and passive health stay per worker; PHP and
  CGI are not shared; a server with one worker does not use the store. `"worker"` stays the
  default. Locations reaching one origin must agree on the key.
  - On a managed site: the setting `proxy_pool` (`site_update` with `settings`,
    `agensio ctl site-update NAME --set proxy_pool=shared`).
  - `server_status` has `upstream_pool.shared`: per origin the connections idle in the store and
    how many were given to it, taken from it, expired there and found closed by the origin.
  - Measured (`bench/pingora/run.sh -S`, `bench/results/pingora-20261114-043030.md`, three
    rounds): 2,000 origins, four workers, connections opened in the first ten seconds 16,512
    before, 6,145 now (Pingora 5,828); in the next ten 486, 216 (Pingora 315); CPU per request
    10.2 and 9.9 us (Pingora 20.3). A busy single origin costs the same with either value
    (7.57 and 7.40 us alternated on one row). The first rule called an origin busy after one
    short gap and reached only 9,585; the average does it.
  - A move between two workers' loops was measured at 341 ns before anything was built, which
    is why the store is a second level and not the pool.
  Tests: the TLS stream hands its session to a second event loop and serves from there; the
  store's unit tests, with four threads at once; `tests/shared-pool.sh`, run by the integration
  suite with a server of its own and four workers: one origin connection for forty requests
  where the default opens one per worker, a busy origin staying on its worker, an https origin
  that serves one connection at a time answering all four, expiry, a reload, an origin restart,
  no descriptor leaked, every socket non-blocking, one worker. Checked: unit tests, also
  under the address and thread sanitizers and in the build without OpenSSL; `tests/shared-pool.sh`
  against the normal, the address-sanitizer and the thread-sanitizer server (13 rows each, no
  report); the integration suite (868); the cookbook's recipes (569); `bench/ab.sh -P` of the
  default against the commit before, six rounds: static rows 0.959 to 1.036, proxy rows 0.980,
  0.983 and 1.012 (`bench/results/ab-20261114-031846.md`).
- **An idle TLS connection gives back its buffers.** A client connection idle for two seconds
  already shed its own buffers; over TLS it kept three more: agensio's 17 KB staging buffer and
  OpenSSL's read and write buffers, 51 KB of heap together. They are now freed at the same idle
  shed (`BasicTlsStream::shed`, called by the HTTP/1 and HTTP/2 connections once the cancelled
  read has returned) and come back with the next bytes. Nothing is freed while bytes of a record
  wait or a write is in flight.
  Measured with 10,000 idle connections (`bench/pingora/run.sh -T memory`,
  `bench/results/pingora-20261114-020730.md`), resident memory per connection: HTTP/1.1 over TLS
  71.4 KB before and 44.6 now, HTTP/2 over TLS 82.2 and 66.0 (Pingora 115 and 111; a plain
  connection 14.0). The heap in use falls by the whole 51 KB; resident memory by less, because
  much of those buffers was never touched. About 25 KB of what remains is OpenSSL's own state
  for a connection.
  - OpenSSL's buffers are freed with `SSL_free_buffers`, which had a use after free until 3.0.14,
    3.1.6, 3.2.2 and 3.3.1 (CVE-2024-4741: it freed the read buffer when exactly a record's
    header had arrived). agensio calls it only on a library numbered at or above the fix
    (`tls::free_buffers_safe`). On Ubuntu 22.04 and 24.04, whose patched libraries keep the old
    number, an idle TLS connection gives back the staging buffer alone.
    `docs/third-party-bugs.md` has the entry.
  Tests, written first: `test_tls_stream_shed` (a real handshake over a socket pair with the
  client on memory BIOs: an exchange, the shed, a request and a 40 KB answer after it, half a
  record arrived before the shed and read whole after, the version rule); two rows of the
  integration suite (a 100 KB answer after the idle spell over TLS, a record split across it).
  Checked: unit tests, also under the address and undefined-behaviour sanitizers and in the
  build without OpenSSL; the integration suite (867); the idle rows and 800 idle TLS connections
  against the sanitizer build, no report; `bench/ab.sh -2`, three rounds: HTTP/1 rows 0.999 to
  1.017, HTTP/2 rows 1.022 to 1.062 (`bench/results/ab-20261114-021609.md`); the HTTP/2 rows and
  an HTTPS row again with six rounds, 0.983 to 1.019 (`ab-20261114-022252.md`). The request path
  gains one test of a pointer where a TLS read waits for bytes.

- **A kept connection to an origin no longer holds its read buffer.** Every connection to an
  origin or to php-fpm had a 16 KB read buffer of its own and kept it while idle in the pool: 17 KB
  per kept connection, 280 MB for the 16,500 connections four workers kept to 2,000 origins in
  the Pingora comparison. The buffer is now the worker's, lent to a connection for an exchange
  (`UpstreamPool::lend_buffer`, `take_buffer`): when the exchange ends it goes back to the
  worker's spares, at most 64 of them (1 MB a worker), so an idle connection holds none and the
  next exchange takes a spare without an allocation. A connection that is not kept (php-fpm's
  default) gets a spare too, where it allocated and zeroed 16 KB per request before.
  Measured with `bench/pingora/run.sh -T "origins mixed"` (`bench/results/pingora-20261114-010744.md`):
  2,000 origins, four workers, 335 MB before and 79 MB now (Pingora 50 to 64 MB; 54 MB of
  agensio's is the 2,002 configured sites), one worker 149 to 69 MB; CPU per request and the
  connections opened unchanged. Nothing changes in what is served.
  Tests, written first: the unit test (an idle connection holds no buffer, the next exchange
  gets the same block, the spares are bounded, a buffer that grew is not kept, `release` takes
  it back kept or not). Checked: unit tests, also in the build
  without OpenSSL; the integration suite (866, php-fpm and proxied origins); `bench/ab.sh -P`
  against 0.1.0-alpha.146, three rounds: static rows 0.981 to 1.037, proxy rows 1.044, 1.063 and
  0.952 (`bench/results/ab-20261114-011109.md`); the two proxy rows again with twelve samples a
  side, 1.013 and 1.002 (`ab-20261114-011629.md`): the 100 KB row swings 18 to 20 us on one binary.

## 0.1.0-alpha.146 (2026-11-14)

- **Security fix: the pseudo-headers of an HTTP/2 or HTTP/3 request are held to HTTP/1's rules.**
  An HPACK or QPACK string carries any byte; HTTP/1's request line and Host field hold no space
  and no control character. The values of `:method`, `:path` and `:authority` were stored as they
  came, and a request target was examined only up to its `?`, so over HTTP/2 or HTTP/3 a request
  could carry bytes in its query or its authority that HTTP/1 never can, and the reverse proxy
  wrote them into the HTTP/1.1 head it sends the origin. RFC 9113 8.2.1 and RFC 9114 4.2 call
  such a request malformed, and their sections 10.3 name the reason. Ordinary fields were always
  checked; the four pseudo-headers were not.
  - Who was exposed: a site whose requests go to an application server (`app = "proxy"`,
    `rails`, `redmine`, `django`, `wagtail`, `node`, or an `upstream` location) and that is
    reached over HTTP/2 or HTTP/3. PHP and CGI sites receive the target in length-prefixed
    parameters and were not exposed to this. Upgrade.
  - What changed: `:path` takes no byte a request line cannot hold (a space, a control
    character, DEL), `:authority` and `host` the same and none of `/ \ " < >`, `:method` is a
    token, `:scheme` a URI scheme. The rule is the HTTP/1 parser's own, byte for byte, applied
    where both protocols assemble a request (`core/fields.hpp`, `http/request_assembly.hpp`),
    once per HPACK or QPACK table entry like the other field rules. Such a request is now a
    stream error (HTTP/2: `RST_STREAM PROTOCOL_ERROR`; HTTP/3: `H3_MESSAGE_ERROR`) with its
    reason in the error log at `info`, and nothing of it reaches a handler.
  - Found by reading the code against RFC 9113 and RFC 9114 requirement by requirement
    (2026-11-13, `docs/design-v1.md`), then reproduced on 0.1.0-alpha.145.
  - Tests, written before the fix: a unit test that compares the verdict with the HTTP/1
    parser's for every byte value in a target, a host and a method, and holds the table-entry
    mark; `tests/pseudo-header-bytes.py` (run by the integration suite) sends such requests over
    h2c, HTTP/2 over TLS and HTTP/3 through a proxied site to an origin that records every byte.
    On 0.1.0-alpha.145 all three rows fail; now each request is refused and the origin receives
    nothing of it.
  - Measured, `bench/ab.sh` against the commit before, static, HTTP/2 and HTTP/3 rows, three
    rounds (`bench/results/ab-20261113-192601.md`): HTTP/2 0.943 to 0.974, HTTP/3 at 1 KB 0.976 to
    1.016, the HTTP/1 rows (code not touched) 0.953 to 1.034; the HTTP/3 100 KB row read 1.047
    with its rounds overlapping, and 0.994 over ten rounds a side in the rerun
    (`bench/results/ab-20261113-193413.md`, HTTP/3 rows 0.966 to 1.036 at five rounds).
  `docs/design-http2.md` 6.4 and its threat table said this class was closed; they now say what
  holds.

- **Fix: an IP address is never sent as SNI.** RFC 6066 section 3 permits host names only in the
  name a TLS client asks for (the `server_name` extension), not literal IPv4 or IPv6 addresses.
  agensio's TLS clients sent whatever they were given: `proxy.tls.server_name` written as an
  address (`"127.0.0.1"`, `"::1"`, `"0:0:0:0:0:0:0:1"`), with verification on or off, and the
  address of a CA or of a download reached by address (the test VPS's report on 0.1.0-alpha.145,
  O1; the same in 0.1.0-alpha.144 and before). Without `server_name` no SNI was sent, as the
  code's own comment said it should be. Now one function (`tls::send_server_name`,
  `core/openssl_compat.hpp`) sends a host name and nothing for an address, told apart by the
  same reading the certificate check uses, in all four clients: to an origin, to an ACME CA, for
  a download, and health's request to agensio's own listener. What the certificate is checked
  for does not change: an address is still looked for among the certificate's addresses.
  An origin that chose its certificate by an address in SNI now gets none and answers with its
  default certificate, as it does for a client that follows the RFC.
  Tests: the unit test holds "sent as a name" to "checked as a name" for twelve spellings; the
  test origin of the integration suite reports the SNI it received (`X-Seen-SNI`), and a row
  asks for a host name, an IPv4 and an IPv6 address written as `server_name`, and none. The
  reference row and `docs/configuration.md` 12 say it.
  Checked: the integration suite (864), the install suite (27, an HTTPS download from an
  address) and the certificate suite against Pebble (21, a CA reached by address); the static
  and TLS rows of `bench/ab.sh` against the commit before, three rounds, 0.971 to 1.033
  (`bench/results/ab-20261113-205515.md`): the name is set once per TLS connection agensio
  opens, never per request.

- **`proxy.tls.server_name` is one host name or one IP address; anything else is refused at
  load.** The value is the name asked of an origin as SNI and looked for in its certificate, and
  it was taken as written: `"o.test."` (a final dot) loaded and then never verified, a `502` for
  every request; `"*.w.test"` loaded, was sent as SNI, and matched a wildcard certificate letter
  for letter (the test VPS's report on 0.1.0-alpha.145, O2). Now `agensio -t`, the start and a
  reload refuse a value that is neither a host name (labels of letters, digits, `-` and `_`
  joined by dots, 63 bytes a label, 253 in all, no final dot, an international name in its
  `xn--` form; RFC 6066 3, RFC 1123 2.1) nor an IP address (no brackets, port or zone), saying
  which it is and, for a final dot or a pattern, what to write. An included site file with such
  a value is set aside like any other that does not load, and a managed change that would write
  one is undone.
  **A configuration with such a value loaded before and is refused now**: for a wildcard
  certificate write a name the pattern covers (`"x.w.test"`), for a final dot the name without
  it. An empty `server_name` still means none.
  `check_peer_name` (`config.cpp`) over `valid_host_name` (`core/host.hpp`); what it reads as an
  address is what the TLS client checks as an address and does not send as SNI, held together
  by the unit test. Tests: the unit test (thirteen values taken, twenty-three refused, the load
  of a location's and a site's `proxy` table). The reference row, `docs/configuration.md` 12 and
  the cookbook's recipe say it.
  Checked: unit tests, also in the build without OpenSSL; the integration suite (866, the
  cookbook's recipes loaded by it); the A/B is the next entry's, both changes in one build.
- **Fix: a certificate's names are read by one function, as a client reads them.** Two readers
  disagreed (the test VPS's report on 0.1.0-alpha.145, O3). The server, deciding what a TLS
  connection answers for (anything else is `421`), counted the subject's CN beside the DNS names
  and addresses of the subjectAltName; `sites_list` and `site_show` printed the DNS names
  alone. A certificate without a subjectAltName was therefore served for its CN and listed as
  naming nothing. Now `acme::certificate_names` is the one reader of both: the DNS names and IP
  addresses of the subjectAltName, and the subject's first CN only when the subjectAltName holds
  no DNS name and the CN has the form of a host name (`*.example.com` too). That is the rule of
  RFC 6125 6.4.4 as OpenSSL's `X509_check_host` and `X509_check_ip` apply it, and the unit test
  holds the reader to those two functions, certificate by certificate.
  - **What changes for a site**: a certificate whose CN is not among the DNS names of its
    subjectAltName no longer answers for that CN (a `421`, as a client that checked the
    certificate would have refused it anyway). Certificates from a public CA repeat the CN in
    the subjectAltName and are unaffected; a certificate without a subjectAltName keeps
    answering for its CN.
  - `tls.names` and `tls.served.names` of `sites_list` and `site_show` list what is served: the
    CN of a certificate without a subjectAltName (none before), and the certificate's addresses
    beside its DNS names.
  - Found with it: an IPv6 address in a certificate covered no request. `CertNames::add` read a
    certificate's name as it reads a `Host` field and cut the address at its last colon, as if a
    port followed, so `Host: [2001:db8::1]` was a `421` whatever the certificate said. A
    certificate's name is now taken whole.
  Tests, written before the fix: the unit test builds thirteen certificates and compares the
  reader, the listing and the `421` rule with OpenSSL's own checks for fifteen hosts each; the
  IPv6 case in the host tests; the integration suite serves a certificate with CN `cn-old.test`,
  subjectAltName `san-new.test` and `::1`, and checks the three answers and the listing of two
  sites. `docs/configuration.md` 1b, `docs/tls.md` 3.1 and the `sites_list` tool's description
  say it.
  Checked: unit tests, also in the build without OpenSSL; the integration suite (866), the
  isolation suite (53) and the certificate suite against Pebble (21); the static and TLS rows of
  `bench/ab.sh` against the commit before, three rounds, 0.939 to 1.022
  (`bench/results/ab-20261113-223758.md`): names are read when a certificate is loaded and a
  configuration when it is parsed, nothing per request.
- **Docs: the roadmap held to the code, and a draft of version 1's scope.**
  - `docs/ROADMAP.md`: every checkbox read against the code of 0.1.0-alpha.145. Phases A to D are
    complete; six items that were built and still open are closed (parser hardening with the
    fuzzers on a schedule, IPv6 listeners, HTTP/2 request bodies, the site's files, the trash,
    the certificate watch); twelve say what is built and what is left; thirteen stay open. Each
    reading is a line starting "Audit 2026-11-13". One finding of the reading: a stop (SIGTERM)
    ends HTTP/1 and HTTP/2 requests in flight without a drain.
  - `docs/design-v1.md` (a draft, nothing decided): what version 1 would hold, from the research
    of the same day (`reports/Web server v1 readiness 2026.md`: the RFCs' requirements for
    HTTP/1.x, HTTP/2 and HTTP/3 read against the code, TLS and certificates in 2026, what the
    established servers ship, what administrators and applications ask for, what a stable
    release needs beyond features), each item with a recommendation for the owner.

## 0.1.0-alpha.145 (2026-11-13)

- **Fix: agensio builds against OpenSSL 4.** Arch Linux moved to OpenSSL 4.1, and the release's
  Arch package of 0.1.0-alpha.144 did not build: OpenSSL 4 hands out the subject name inside a
  certificate or a certificate request as `const`, and the ACME code (`tls = "auto"`) wrote the
  common name into it in place, for the request it sends to the CA and for the placeholder
  certificate a site starts with. Both now build the name on its own and set it, which OpenSSL 3.0
  to 4.1 all take; the request and the placeholder are what they were. Those two lines were the
  only errors of the whole tree. 0.1.0-alpha.144 has no Arch package; its `.deb` and `.rpm`
  packages and the APT repository are not affected, and nothing changes for a server built against
  OpenSSL 3.
  Checked on Arch (OpenSSL 4.1.0, GCC 16.2): the whole tree builds, the unit tests pass, and the
  built server answers over HTTP/1.1, HTTP/2 and HTTP/3; on OpenSSL 3.5 the unit tests and the
  certificate suite against Pebble (21 rows), on the release and the sanitizer builds.

- **No call OpenSSL 4 deprecates is left.** OpenSSL 4.0 deprecates `SSL_set1_host` and
  `X509_NAME_get_text_by_NID`, 4.1 `ASN1_STRING_length`; they still work and a build against 4.1
  warned about each. agensio called them in three places, none of them on a request's path: the
  name the certificate of an origin, a CA or a download must carry (once per TLS connection agensio
  opens), and the names and the issuer read from a certificate when it is loaded. Each is now behind
  one function of `core/openssl_compat.hpp` that does what the old call did, on every OpenSSL from
  3.0 to 4.1:
  - the peer's name is set with the calls `SSL_set1_host` itself is made of (an IP literal is
    expected among the certificate's addresses, any other name among its DNS names), which every
    version has and none deprecates, so there is one code path and no version test;
  - the common name is read the way OpenSSL names for it (the entry by its index, then its data),
    cut where the old call's buffer cut it;
  - the length of an ASN.1 string is `ASN1_STRING_get_length` from 4.1 on and `ASN1_STRING_length`
    before, the one version test.
  Nothing changes in what agensio does. The unit tests hold each function to fixed results on every
  version and, on OpenSSL 3, to the old call case by case (long names, a NUL byte inside a name, no
  common name, IPv4 and IPv6 literals).
  The functions are ordinary ones in a file of their own, not inlined: a first form with them
  inline did the same work per request (instructions counted with `perf stat`) but made five
  functions larger and moved the TLS code of the request path, a fifth more L1 instruction-cache
  misses on every TLS row and 4 to 8 % more cycles on HTTP/2 over TLS at ten streams. The form
  committed shows neither.
  Measured: the old calls against the new, 46 to 48 ns and 47 to 50 for a peer's DNS name, 33 to 35
  and 34 to 36 for an address, 15 and 15 to 17 for a common name; `bench/ab.sh` against the commit before,
  static, HTTP/2 and proxy rows, three rounds: 0.964 to 1.055, the TLS rows 0.987 to 1.009
  (`bench/results/ab-20261113-143633.md`); the two rows above 1.03 (plain 1 KB, h2c at one stream)
  run the same instructions per request on both sides
  (`bench/results/perfstat-openssl-compat-20261113.md`).
  Checked on Arch (OpenSSL 4.1.0): no deprecation warning from OpenSSL left, unit tests pass; on
  OpenSSL 3.5: unit tests on the release, sanitizer and no-OpenSSL builds, the integration suite
  (859), the install suite (27, an HTTPS download from an IP address) and the certificate suite
  against Pebble (21, release and sanitizer builds).

- **The Arch package is built before the tag.** `scripts/arch-check.sh` runs the release job's
  steps on the working tree, in a container of the day's Arch (`bench/docker/Dockerfile.arch`):
  makepkg with the shipped `PKGBUILD`, `pacman -U`, the account and files, one request over
  HTTP/1.1, HTTP/2 and HTTP/3 against the installed server, and the unit tests; about three
  minutes, nothing on GitHub. Arch is rolling, so it meets a new OpenSSL or GCC before any other
  package does, and until now it met it in the release job, after the tag. It is one line of the
  list run before every tag (`CLAUDE.md`). Run on the tag of 0.1.0-alpha.144 it fails with the
  release job's two errors; on this tree it passes.

- **Docs: two answers to the 0.1.0-alpha.144 report** (`docs/configuration.md` 8 and 12).
  - The number in `no progress for N s, the client took nothing of the answer` is the time
    measured. HTTP/1.1 ends the connection at `idle_timeout` to the second; HTTP/2 and HTTP/3 look
    at their streams every 2 s, so a 6 s timeout may log 6 or 7.
  - Passive health of a list's member belongs to the origin's address in each worker, not to the
    list: lists naming the same address share its count, and an answer from it to any location
    clears it.
  The report's finding that HTTP/2 never ends a stalled download while another stream waits for an
  origin was the test client: with a second request pending on the connection, `curl --parallel
  --limit-rate` took the whole 64 MB file in under a second, so the answer was finished (in the
  access log, every byte acknowledged) before the client was stopped. A client that does stop
  taking, on its flow-control window or on its socket, is ended beside a waiting stream as alone:
  the stream cancelled after `idle_timeout`, the connection closed after four of them with `a write
  not taken by the client`. Nothing changed in the code.

## 0.1.0-alpha.144 (2026-11-13)

- **Fix: `Retry-After` on a queue's 503 is the location's `queue_wait`, for CGI too.** When a
  location's queue is full, or a request waited `queue_wait` in it, the answer is a 503 with
  `Retry-After`, the `queue_wait` in seconds: after it every request that waited has left the queue.
  Three things were off:
  - a CGI location said `Retry-After: 1` whatever its `cgi.queue_wait` (5 s by default), so a client
    that honours the field (`curl --retry`, Python's urllib3, a crawler) came back while the same
    scripts still ran, at the handler where a retry costs a process;
  - a location whose handler had no table of its own sent no `Retry-After` at all: a proxy with
    `upstream` alone, and a PHP site with its own account (`user`) and no `php` table, the usual
    shape of a managed site;
  - a fractional `queue_wait` was rounded down (`1.5` said 1); it is rounded up now.
  Found by the test VPS's report on 0.1.0-alpha.143 (N3); `docs/configuration.md` 7, 12, 13.
- **Fix: an answer whose head is over `head_max` no longer counts against its origin.** In a list
  of origins (`upstream = [...]`), a member that fails `max_fails` times in a row is skipped for
  `fail_timeout`. An answer refused for the size of its head (a `502`, `head_too_large`) counted as
  such a failure, though the member had answered at once and every other member would answer that
  path the same: six requests for one such URL took both members of a pair out of rotation, and
  for the next 10 s every request went to one of them. Anyone who could reach such a URL could
  repeat it. It counts neither as a failure nor as a success now, like a full queue; an origin
  that cannot be reached, times out, closes early or does not answer as HTTP still counts. The
  `502` and its error-log line are unchanged. Found by the test VPS's report on 0.1.0-alpha.143
  (N4); `docs/configuration.md` 12.
- **Fix: a location with one origin no longer logs `marked down` and `is back`.** Passive health
  skips a failing member of a list of origins. A location with a single origin has no other to go
  to, and every request tried it anyway, but after three failures the error log said
  `marked down for 10 s`, and `is back` at its next answer: lines that sent whoever read the log
  looking for requests being skipped. Its failures also counted for a list naming the same
  address in another location, under that list's `max_fails`. A lone origin is not marked now;
  each failure keeps its own error-log line with the reason. `docs/configuration.md` 12.
- **An HTTP/3 connection that ends idle with a download unfinished says so in the error log.** A
  client that takes nothing of an answer is cancelled after `idle_timeout`, with an info line. One
  case had none: an HTTP/3 answer alone on its connection, to a client that sends nothing more.
  Nothing moves either way then, so the connection's idle timeout ends it first, silently, as QUIC
  requires (RFC 9000 10.1; keeping the connection open while an answer is outstanding is the
  client's to do, RFC 9114 5.1). The only trace was the access log's `200` with fewer bytes than
  the file has. The error log now has, at level info, `http3 CLIENT (SITE GET /path): no packet
  from the client for 15 s with the answer unfinished (idle_timeout); the connection ended idle`,
  one line for each answer with bytes the server could not send; an answer sent whole leaves
  none. What happens on the wire is unchanged. 0.1.0-alpha.143's notes said every protocol wrote
  such a line; `docs/configuration.md` 8 now describes this case. Found by the test VPS's report
  on 0.1.0-alpha.143 (O3).
- **Fix: HTTP/2's line for a cancelled stream says how long and why.** 0.1.0-alpha.143 said each
  protocol writes `no progress for N s, the client took nothing of the answer` when it ends an
  answer the client does not take. HTTP/1.1 and HTTP/3 did; HTTP/2 wrote `no progress, cancelled`,
  for that case and for two others. It now writes, at level info, `http2 CLIENT stream N (SITE GET
  /path): no progress for 15 s, the client took nothing of the answer (idle_timeout); cancelled`,
  and for the other two `the request body did not come (body_timeout)` and `the server did not
  answer (four times idle_timeout)`. What is cancelled and when is unchanged. Found by the test
  VPS's report on 0.1.0-alpha.143 (N1).
- **Fix: the error-log line of a PHP refusal names the key that decided it.** 0.1.0-alpha.143 did
  this for CGI and proxy; PHP's three lines still read `1 in flight and 1 queued per worker; raise
  max_connections/queue_depth or pm.max_children`, `waited queue_wait in the pool queue` and
  `response head exceeds head_max (1024 bytes)`. They now read `pool_saturated for /srv/app/x.php:
  the queue was full (php.queue_depth = 1) behind the connections to php-fpm busy on this worker
  (php.max_connections = 1); more connections than php-fpm has children only move the wait there
  (the site's php.children, or pm.max_children in a pool of your own)`, `queue_timeout ...: waited
  php.queue_wait (5 s) behind ...; php-fpm answers too slowly for the load` and `head_too_large
  ...: the head is larger than php.head_max (1024 bytes)`. A location with a `fastcgi = {}` table
  of its own names `fastcgi.` keys, since that table is where they are set. Found by the test
  VPS's report on 0.1.0-alpha.143 (N2).
- **The HTTP/3 startup line names the send buffer too.** When the kernel grants a QUIC socket less
  than the 4 MB asked, the line `h3 (QUIC) on udp ...` said so for the receive buffer alone
  (`raise net.core.rmem_max`). The send buffer is capped the same way on an untuned host, and it
  is the one status's `h3_datagrams_dropped` points at. The line now adds `send buffer 208 KB
  (raise net.core.wmem_max for bursts of answers, status h3_datagrams_dropped; 4 MB asked)`.
  Found by the test VPS's report on 0.1.0-alpha.143 (N6); `docs/configuration.md` 17.
- **The reference's `idle_timeout` row describes the bound on an answer the client does not
  take** (`config_reference`, `docs/keys.md`): HTTP/1.1 closes the connection, HTTP/2 and HTTP/3
  cancel the stream. The row described idle connections only (the alpha.143 report, N5).

## 0.1.0-alpha.143 (2026-11-10)

- **Fix: HTTP/3 no longer loses a whole burst of datagrams, which stalled large answers.** The server
  hands the kernel a burst of datagrams to one client as one message that the kernel splits (GSO).
  It joined datagrams up to 65,535 bytes, but the kernel takes at most 65,507 bytes in one message
  over IPv4 (an IPv4 client of a `[::]` listener included) and 65,527 over IPv6. A burst in between was
  refused, and every datagram in it was lost without a word. On an ordinary 1,500-byte path that was
  44 full datagrams and a last one of 740 to 767 bytes, about 65 KB lost at once: the answer arrived
  late and the connection's sending rate was halved. On a path that carries large datagrams (a
  loopback, where agensio's probe reaches 47 KB datagrams) the bytes sent again packed into the same
  two datagrams, were refused again, and the answer stopped until the client gave up: 20,000 requests
  for a 512 KB file on 8 connections did not finish in 60 s, and now finish in 2.3 to 2.4 s
  (`bench/results/h3-burst-20261109-195626.md`). A burst now holds at most 65,507 bytes. The path MTU
  probe also goes in a message of its own: on a 1,500-byte path the probe the path cannot carry took
  the data packet folded behind it down with it, once per connection. Found by the HTTP/3
  measurements of 0.1.0-alpha.142 (`bench/results/h3-streamed-20261108-233933.md`).
- **Fix: over HTTP/3 a streamed answer's end reaches the client when it happens.** When an
  application's streamed answer ended (a CGI script exited) or was cut (its origin closed early or
  stayed quiet past `read_timeout`), the end of the stream, or its reset, waited for the next packet in
  either direction. With a client that acknowledged nothing more (aioquic) that was the keep-alive
  PING at half the idle timeout, 7.5 s by default, where HTTP/1.1 and HTTP/2 ended at once; curl's
  acknowledgements happened to send it in time. Found by the test VPS's report on 0.1.0-alpha.142
  (F2).
- **Fix: over HTTP/3 a stream reset that is lost is sent again.** When agensio ended a stream with
  RESET_STREAM (an answer cut on its application's side, a client's STOP_SENDING) and the packet that
  carried it was lost, it was never sent again: the stream counted as done once the frame was in a
  packet. The request stayed open in the browser, and while another stream kept the connection busy
  (an event stream on the same page) it could stay open for good. The stream now ends when the client
  acknowledges the reset, and a lost one goes again (RFC 9000 3.1, 13.3). Found by the test VPS's
  report on 0.1.0-alpha.142 (F1).
- **Fix: the error-log line of a CGI or proxy refusal names the key that decided it.** A CGI request
  refused because the location's queue was full was logged as "1 processes already running for this
  location on this worker (cgi.max_connections)", naming the cap and not the `queue_depth` that
  refused it; a wait past `queue_wait` and a head past `head_max` named no key, and a proxy's three
  refusals named none. They now read, for example, `cgi /srv/cgi/sse.py pool_saturated: the queue was
  full (cgi.queue_depth = 1) behind the processes of this location busy on this worker
  (cgi.max_connections = 1)`, `queue_timeout: waited cgi.queue_wait (5 s) behind ...` and
  `head_too_large: the head is larger than cgi.head_max (1024 bytes)`, with the `proxy.` keys and
  "the connections to this origin" for a proxy. Found by the test VPS's report on 0.1.0-alpha.142
  (F4).
- **Status counts the HTTP/3 datagrams the sockets did not take.** A datagram the socket's send
  buffer had no room for, or that the kernel refused, was dropped without a trace; its connection
  sent the data again at a lower rate, and the burst refusal above went unseen for that reason.
  `server_status` now has `h3_datagrams_dropped`, the count since the start over every worker. One
  that keeps growing under load means the send buffer is too small: raise `net.core.wmem_max` with
  the commands of `docs/configuration.md` 17. The design note's account of a full send buffer
  (`docs/design-http3.md` 6.1) now says what the code does: the rest of the batch is dropped and
  sent again by its connections, not held until the socket drains.
- **HTTP/3 no longer sends again what the client already has.** After a loss, the bytes of a cached or
  file answer that a probe had already delivered were sent once more, the whole lost range from its
  start: on the burst refusal above, the same two datagrams each time. A loss now resends from where the
  client's acknowledgements end, as a streamed answer's already did, and a range declared lost that
  the client acknowledges meanwhile is dropped from the resend.
- **Fix: a client that reads slowly no longer cuts a streamed answer as its application's
  `read_timeout`.** When a client took a streamed answer slower than its application gave it (a phone
  in a tunnel, a throttled background tab), agensio stopped reading from the application once 256 KB
  waited, as it should. But the application's `read_timeout` kept running: a pause longer than it cut
  the answer, and the error log blamed the application, which had bytes ready the whole time. On every
  protocol the timer now runs only while agensio waits for the application's next bytes. A client that
  takes nothing at all is bounded on its own side, by `idle_timeout` without progress:
  - HTTP/1.1 closes the connection, as before;
  - HTTP/2 cancels the stream, as before;
  - HTTP/3 now cancels it too (`H3_REQUEST_CANCELLED`, checked every 2 s). Before, nothing but the
    application's `read_timeout` ended it, while the server's keep-alive PINGs kept the connection.
  Each writes an info line naming the client (`no progress for 15 s, the client took nothing of the
  answer`; HTTP/1.1's is new), and the application's exchange ends at once, so its slot comes back.
  Found by the test VPS's report on 0.1.0-alpha.142 (F3); `docs/configuration.md` 8.
- **HTTP/3 holds at most 1 MB per connection for large files, and frees it when they are done.** A
  file above `cache.max_file_size` is sent through a 64 KB window. Every such download on a connection
  took one at once, and the window stayed with the connection's pool of finished streams until the
  connection closed: a page fetching 128 large files over one connection held 8 MB, and kept it after
  the downloads ended. A connection now holds at most 16 windows (1 MB); a seventeenth download sends
  its headers and starts as soon as one of the sixteen finishes, in the order the downloads came. A
  window is freed when its download is done, never kept. Each download still runs as fast as the
  network and the client allow: the window is a read buffer, not a limit on what is in flight
  (`docs/design-http3.md` 6.6 and 6.10).

## 0.1.0-alpha.142 (2026-11-09)

- **Fix: the `cgi` table takes the keys a CGI process has, and the reference lists them.** A
  location's `cgi = { ... }` loaded every key of a PHP pool (`children`, `pm`, `version`,
  `memory_limit`, `socket`, `keep_conn` and the rest), which did nothing there, while the reference
  (`config_reference`, `docs/keys.md`) gave the table only `interpreter` and `env`. It now has its own
  rows, with CGI's defaults: `buffering`, `buffer_max`, `buffer_file_max`, `head_max`,
  `request_buffering`, `request_buffer_max`, `read_timeout` (30 s), `send_timeout`,
  `max_connections` (8), `queue_depth` (32), `queue_wait` and `priority_reserve`; a pool's key or a
  socket's in a `cgi` table is refused as unknown, naming the table's keys. The texts that say where
  an event stream's `buffering = false` goes (the `compress_event_streams` rows, the MCP text of
  `site_create` and `site_update`, `docs/configuration.md` 20, the cookbook's recipe) name the `cgi`
  table beside the proxy and FastCGI ones. Found by the test VPS's report on 0.1.0-alpha.141.
- **Fix: a streamed answer cut on its application's side says why in the error log.** An answer
  streamed from an application (`buffering = false`) that its application left quiet past
  `read_timeout`, or whose connection closed early, was cut for the client (HTTP/1.1: no last chunk;
  HTTP/2: the stream reset) with no line over HTTP/1.1 and only "response body failed mid-stream" at
  info over HTTP/2, where a buffered answer's 504 names the failure and the key. Both now write an
  error line like `http1 203.0.113.7 (app.example.com GET /events): the answer was cut mid-stream:
  proxy 127.0.0.1:3000 read_timeout after 2008 bytes of the answer (Connection timed out): no bytes
  for 8 s (proxy.read_timeout)`, naming the CGI script or the FastCGI socket for those. Found by the
  test VPS's report on 0.1.0-alpha.141, which also asked for a line on the client's half-close:
  `docs/configuration.md` 8 now says that over HTTP/1.1 a client that closes its sending side after its
  request counts as gone, as nginx and Caddy count it.
- **Fix: HTTP/3 carries streamed answers.** An answer an application streams (`buffering = false` on a
  proxy, FastCGI or CGI location, an event stream, CGI) was reset over HTTP/3 with H3_INTERNAL_ERROR
  once the application had answered: the request had run (a form posted, an order placed) and the
  browser showed an error, while HTTP/1.1 and HTTP/2 streamed it. It now goes as it comes, as over
  the other two: its head at once, with `Content-Length` when the application declared one, each
  piece as the application sends it, read only as fast as the client takes it (at most 512 KB a
  stream and 1 MB a connection held until the client acknowledges them); while the application
  pauses, a PING keeps the connection past the idle timeout, as an event stream needs; a failure ends
  the stream with H3_REQUEST_CANCELLED and the error-log line the other protocols write, and the
  client's cancel or close ends the application's exchange at once, giving its slot back. Found by
  the test VPS's report on 0.1.0-alpha.141 (F1); design in `docs/design-http3.md` 7.3.
- **Compression in pieces over HTTP/3.** An answer past the 256 KB whole-answer limit, or one an
  application streams, went to an HTTP/3 client as it came, since HTTP/3 carried no streamed body;
  browsers move to HTTP/3 as soon as a site offers it, so the largest pages reached most visitors
  uncompressed. It is now compressed as it is sent, as over HTTP/1.1 and HTTP/2, with the same
  codings, padding and guards. HTTP/1.0 alone still gets such an answer as it came.
- **Fix: an HTTP/3 answer the client cancels no longer breaks its connection.** A client that cancels
  an answer still sending (a browser leaving a page, a download stopped: STOP_SENDING or RESET_STREAM)
  had its connection hurt three ways: the server's RESET_STREAM gave the whole answer's length as the
  stream's final size, past the client's window, so the client closed the connection with
  FLOW_CONTROL_ERROR (a 10 MB file cut after 16 KB, every client that checks); the reset stream stayed
  linked in the connection's send queue, so once it closed every answer queued behind it was never
  sent; and a credit update arriving after the reset sent its next bytes past the final size. The
  final size is now the bytes sent (RFC 9000 4.5), a reset stream leaves the queue for good and never
  comes back (`src/quic/connection.hpp`: `stream_reset`, `enqueue`). Rows `stop-sending-large`,
  `reset-in-queue` and `reset-then-credit` of `tests/h3-attacks.py` failed before.
- **A refusal lists only the keys this build takes.** The list of a location's keys in an unknown-key
  refusal named `httparena`, the benchmark handler's table, which a release build refuses.
- **The weekly sanitizer run passes on the CI runner again.** Its integration step had failed every
  week since the workflow began (2026-10-12), on eight rows, each the suite's and never the server's:
  the suite looked for the benchmark origin in `build/`, which CI (building into `build-san/`) does
  not have, so the proxied sites were left out and three rows outside the proxy section failed, and
  the whole proxy section never ran under the sanitizers; the certificate four rows use was made with
  `openssl req -not_before`, OpenSSL 3.4's, so Ubuntu 24.04's 3.0 made none; and three cookbook
  recipes naming `/run/php/php-fpm.sock` failed where a system php-fpm runs (installing php8.3-fpm
  starts it), since `agensio -t` cannot open its socket as the runner's account, which the cookbook
  check now counts with the other upstreams a machine does not offer.

- **Fix: brotli answers from applications decode on Debian 12 and Ubuntu 22.04.** libbrotli before
  1.1.0, which those two distributions ship and the .deb links, writes a metadata block of one byte
  without its length, and agensio pads each compressed answer from an application (PHP, proxied, CGI)
  with such a block of 0 to 32 bytes drawn per answer: when the draw was 1, the answer was a body no
  browser could decode. One brotli answer in 33 since 0.1.0-alpha.119 (since alpha.118 with
  `compress_signed_in`); hosts with libbrotli 1.1.0 or later (Debian 13, Ubuntu 24.04, Fedora, Arch)
  and static files were never affected. A padding of 1 is now sent as 2. Found by the release run of
  0.1.0-alpha.140, whose `packages` job (Ubuntu 22.04) failed the compressed-body tests; that release
  published no packages for Debian 12 and Ubuntu 22.04, the RPM or the APT repository's update. The
  upstream fix and what to do when the distributions carry it: `docs/third-party-bugs.md`.
- **Fix: an event stream over HTTP/1.1 is no longer cut after 15 seconds of quiet.** An answer
  streamed from an application (`buffering = false`) whose application sent nothing for
  `idle_timeout` (15 s) was closed as an idle connection, over HTTP/1.1 only, with nothing logged: an
  event stream whose heartbeat is 15 s or longer broke there, also behind a CDN that speaks HTTP/1.1
  to the origin. It now waits as it does over HTTP/2, bounded by the location's `read_timeout`.
- **Fix: a client that leaves an HTTP/1.1 stream frees the application's place at once.** Nothing read
  from an HTTP/1.1 client while an answer streamed unless the application had taken a quarter of a
  second to send its head: a browser that closed a quiet event stream held its upstream slot and the
  connection to the application until `idle_timeout`. The client is now watched for the whole stream,
  as nginx does: when it closes or resets the connection, the exchange ends (its slot back, the
  connection to the application closed, a CGI script stopped). No cost for answers shorter than a
  quarter of a second; one read per longer exchange, no memory.
- **Fix: a crash after a client left a CGI or PHP answer whose script was still running.** When a
  streamed answer (`buffering = false`) carried its length and the client took all of it and left
  within a quarter of a second, while the script ran on (a CGI script still working after its
  output, php-fpm's end of request still on its way), the exchange called its freed connection a
  moment later: a use after free, reported by the sanitizer build; a release build read freed memory.
  Found while building the fix above.

## 0.1.0-alpha.140 (2026-11-07)

- **Fix: a client that leaves a streamed answer gives back its place to the application.** An
  answer streamed from an application (`buffering = false` on a proxy, PHP or CGI location) whose
  client left before its end (a tab closed on an event stream, a download cancelled, an HTTP/2
  stream reset) kept the exchange behind it: it read on up to its 256 KB of read-ahead, stopped,
  and was freed without giving its slot back to the location's pool. After `max_connections` such
  clients (16 per worker by default) every request to that application waited `queue_wait` and got
  503, until a restart; HTTP/3, which answers such a location with a reset until it streams bodies,
  leaked a slot on every request. Now the exchange ends when its reader drops the body: the slot
  comes back and the application's connection closes, over HTTP/2 at the client's `RST_STREAM` or
  close even while the application sends nothing, over HTTP/1 at the server's next write to the
  departed client (or `read_timeout` when the application is quiet). An answer without a body
  (HEAD, 204, 304) or whose declared length the client took whole is left to finish, so php-fpm's
  END_REQUEST and a CGI script's exit come as before.
- **Fix: a unix socket path too long for a socket address is refused at load.** A FastCGI socket or
  a proxy's `upstream = "unix:..."` longer than a socket address holds (107 bytes on Linux, 103 on
  macOS) loaded, and the first request to it ended the server (the address's constructor threw on
  the worker); `agensio -t` aborted with a core dump. The configuration is now refused with the
  path's length, as the generated pools' sockets already were.
- **The texts name the table a PHP stream needs.** A location has no `php` table: a PHP script's
  answers stream with `handler = "fastcgi"` and `fastcgi = { buffering = false }` in its location
  (which uses the site's own pool when it names no socket), or for all of a hand-written site's PHP
  with the site's `php = { buffering = false }`. The test VPS's report on 0.1.0-alpha.139 found the
  texts' `php` table refused in a managed PHP site's root additions file. The reference rows of
  `compress_event_streams`, the MCP text of `site_create` and `site_update`, `docs/configuration.md`
  20 and `docs/mcp.md` say so, and the cookbook's server-sent events recipe gives the PHP form beside
  the proxy one, with what a front controller's route (Laravel's `eventStream`) still lacks.
- **A key of the site written in a location says so.** `php` in a `[[location]]` is refused naming
  the location's `fastcgi` table; any other key of the site there is named as the site's, with
  where it goes. Before, the refusal said to move it above the file's first table, where `php` is
  root's `[php]` table of runtimes and where a root additions file refuses it a second time.
- **Testing:** `fuzz_h2_bodies`, a new fuzz target: the HTTP/2 connection and the proxy in front of
  an origin the fuzzer plays, which sends each answer's head and body in pieces when the input says
  (Content-Length, chunked or close-delimited; text, bytes or an event stream; buffered and
  streamed locations; every coding), with the client's windows, frame sizes, resets and reading
  from the input; every answer decoded and compared with what the origin sent, every stream ended
  once the origin is done and the client gives room, and no connection to the origin left open
  when the client goes. It found the fault above in its first minute. `tests/h2-streamed-bodies.py`
  has four rows for it (an HTTP/2 reset, with and without compression, an HTTP/2 close, an HTTP/1
  close), which fail on 0.1.0-alpha.139.

## 0.1.0-alpha.139 (2026-11-07)

- **Fix: answers pulled from an application over HTTP/2 arrive whole.** The test VPS's report on
  0.1.0-alpha.138: answers compressed in pieces (above 256 KB, spilled or streamed) often failed to
  decode over HTTP/2, on h2c and over TLS, or decoded to wrong bytes, while HTTP/1.1 and HTTP/3 got
  them whole. Three faults of the HTTP/2 writer, older than the compression, which made them
  common: a WINDOW_UPDATE re-queued a stream whose read of its application was still in flight and
  the writer read again into the same buffer, which lost the first read's answer (the connection's
  next answer got a second HEADERS frame) or, for a compressed answer, mixed two reads' bytes; on
  h2c a chunk sent from where it lies was read over before the write took it; and a write cycle
  whose only work was the application's last read waited for the client's next frame before the
  stream's end went out. A proxied, PHP or CGI answer streamed over HTTP/2 (`buffering = false`)
  could meet the first two without compression, a burst of window updates or a fast application.
- **The texts say what `compress_event_streams` needs.** Each event goes out as it comes only where
  the location streams (`buffering = false` in its `proxy` table, or for PHP in a `handler =
  "fastcgi"` location's `fastcgi` table; this entry and the texts said `php` table until
  0.1.0-alpha.140, which a location does not have); with buffering on, the
  default, the whole stream reaches the browser at its end, compressed or not. The key's reference
  rows, the MCP text of `site_update` and the cookbook's recipe say so, and the recipe's managed-site
  way now adds the streaming location through the site's root additions file. The reference row of a
  site's `response_compression` names every field `site_update` sets (`compress_event_streams` and
  `offload` were missing).
- **Testing:** `tests/h2-streamed-bodies.py` (run by the integration suite) fetches answers
  compressed in pieces over h2c and TLS and compares them decoded, and runs ten streamed answers on
  one connection with a WINDOW_UPDATE in every pause; on 0.1.0-alpha.138 three of its four rows fail.
  The suite's h2c compression rows compare the decoded bytes, not their count.

## 0.1.0-alpha.138 (2026-11-07)

- **Fix: the encoder budget of answers compressed in pieces counts what the library holds, not only
  its estimate.** The release run of 0.1.0-alpha.137 failed its unit tests on Ubuntu 22.04, where the
  packages are built: its libzstd 1.4.8 holds 4.5 MB at level 5 and 5.6 MB at level 6 where Debian 13's
  1.5.7, which the per-level table was measured on, holds 3.9. The .deb links the host's own library,
  so the table is now the estimate an answer is admitted on, and once the library allocated the budget
  counts what it reports (`ZSTD_sizeof_CCtx`, brotli's blocks, zlib's formula), grown after every step.
  0.1.0-alpha.137's release carries only the Debian 13 and Arch packages; the APT repository never
  received it.
- **Fix: a build without libzstd compiles its unit tests again** (`-DAGENSIO_ZSTD=OFF`); the server was
  never affected.

## 0.1.0-alpha.137 (2026-11-07)

- **Response compression of large and streamed answers** (step 6 of `docs/design-compression.md`). A
  PHP, proxied or CGI answer above 256 KB, one spilled to a temporary file and one streamed
  (`buffering = false`, or an application streaming its answer) went out uncompressed; each is now
  compressed as it is sent, chunked on HTTP/1.1 and in DATA frames on HTTP/2, the encoder writing
  straight into the writer's buffer, about 64 KB of the application's bytes per read. One flush
  rule: while the application keeps sending nothing is flushed; when it pauses (its `flush()`, the
  end of an event, a slow query) what was compressed goes to the client at once. A stream is held
  to `min_size` only by the length it declares (nginx's `gzip_min_length`). An HTTP/1.0 client and
  an HTTP/3 one, which cannot take a body of unknown length here, get these answers as they came,
  with `Vary`. An answer gives the worker back after every 256 KB it compressed, so no answer holds
  it longer than a whole-compressed one may. Each worker gives the encoders of such answers at most
  32 MB, charged per coding and level as measured (zstd 3 2.1 MB an answer, zstd 9 11.6 MB, an event
  stream 86 to 872 KB); past it an answer goes as it came, never refused, and `status`'s
  `compression` block counts it (`streams_over_budget`, `streams_active`, `streams_started`).
- **`compress_event_streams` and `offload` act, and a managed site sets them.** An event stream is
  compressed when its site says so, each event sent as it comes, with an encoder sized for a stream
  held open; off by default, since each event's compressed size is visible on its own (the key, the
  MCP text and the cookbook say for which streams to turn it on). `offload = true` keeps the
  browser's `Accept-Encoding` from the application (the proxied field, FastCGI's and CGI's
  `HTTP_ACCEPT_ENCODING`), so it answers plain and agensio compresses with zstd or brotli, padded
  and guarded. `site_update` takes both in `response_compression`; `agensio ctl site-update NAME
  --compression-events on|off|main`, `--compression-offload on|off|main`; `site_show` gives them.
- **Testing:** `fuzz_compressed_body` scripts a source's pieces, pauses and declared length and
  decodes the output at every wait and at the end; the unit tests decode each coding at every flush
  (libbrotlidec, from the same package as the encoder, linked to the tests and fuzzers only) and hold
  the budget's charge to what each library reports at every level the keys allow.

## 0.1.0-alpha.136 (2026-11-06)

- **Fix: a static site created over PHP files went through at once when the check missed them** (the alpha.135
  report, F1). A static `site_create` waited only for a PHP file the walk found, so one past its 5000th entry or
  behind a directory link was then served as its source with no approval. A static site's create now takes the
  rule a PHP preset's took in alpha.135: one read of the root, and any entry, or a directory the server cannot
  read, waits ("the directory /srv/www/s/web is not empty, and once the site exists everything it serves to anyone
  comes from there, PHP files as their source: look through it before you approve"). A static site created over a
  directory of plain HTML now waits too; a new or empty root is free, as before.
- **Fix: a PHP site's create named, as one of the files it serves or runs, a file it never reaches** (F3). With
  `served_dir = "public"` and `config.php` beside an empty `public/`, the reason said "(/config.php among them)".
  No create names a file any more: "the directory /srv/www/p is not empty, and once the site exists everything it
  serves or runs as PHP comes from there: look through it before you approve". Nothing is walked for a create.
- **A static site's root moved says what static serves there, whatever it holds** (F2): "...: everything a static
  site serves to anyone comes from there, PHP files as their source", where it added that only when the check met
  a PHP file. The move waited for approval before and still does. The one example left in a reason is the PHP
  site made static's (`/wp-config.php among them`), which no gate depends on.
- **The MCP texts** (F4): `site_update` no longer promises that the approval names a file (it gives one as an
  example when its check meets one); `site_create` says that a static or PHP site over a root that is not empty
  waits, whatever the root holds, and that an application not yet there goes on a new or empty root, then
  `site_install`.

## 0.1.0-alpha.135 (2026-11-06)

- **Approval reasons say what a change does, never what a site's tree holds** (the owner's decision after the
  alpha.131 to alpha.134 reports, each of which found a layout that the account of the tree missed: a link, the
  5000-entry limit, an unreadable directory, both at once, the three files named). A PHP site made `static`
  says that static serves every PHP file under its root as its source, with one file as an example when the
  check meets one, and nothing else about the tree: no "none is there now", no "none outside /ext". A `rails`,
  `redmine`, `django`, `wagtail` or `node` site made `static` says that static serves its project directory
  whole, "the project's code, its configuration and secrets, its databases and logs", naming no file.
- **A PHP site created over files already there waits for approval, whatever they are** (same decision). The gate
  was a walk for PHP files that could miss one; it is now one read of the root: any entry, a dot name too, or a
  directory the server cannot read waits ("the directory /srv/www/n/web already holds files, which the site
  serves, or runs as PHP, as soon as it exists"), with a PHP file as an example when there is one. A new or empty
  root is free, as before. A static site created over PHP files waits as before.
- **Rails' `config/secrets.yml` is one of the preset's credential files** (the alpha.134 report, S2). It holds the
  `secret_key_base` of applications from before Rails 5.2's credentials. A read of it through the file tools
  waits for approval, the hosting rule finds it when others can read it (the root helper makes it the site's own
  at a start and on reload), the installer and the credential sweep make it `0600`, and a `rails` or `redmine`
  site answers `/config/secrets.yml` 404 itself.

## 0.1.0-alpha.134 (2026-11-06)

- **Fix: a PHP site made static over a directory the server cannot read said "none is there now"** (the
  alpha.133 report, S1). The walk had not looked inside that directory, and a PHP file there is served once
  its mode changes. The reason says "none outside /locked, which the server cannot read and so cannot serve
  either", as it already did for a link and for the 5000-entry limit.
- **Fix: emptying `served_dir` gave a reason with nothing after its colon** (S2): "serves, or runs, files from
  another directory of the project: ". It names the directory served before and after: "the project directory
  /srv/www/p itself, in place of /srv/www/p/public"; a change between two directories names both whole
  (`/srv/www/p/web`, where it said only `web`).
- **Fix: a file named with the four characters `\x0a` printed in a reason the same as one with a newline in its
  name** (S3). A reason's backslash is escaped too (`\x5c`), so every name prints as itself. Previews keep their
  backslashes, which PHP's namespaces are full of; a byte a terminal acts on is still never shown raw there.
- **An application server made static names its secrets first** (the alpha.133 report, S4). The reason names up
  to three files static would serve, and took them in the order of the preset's refused paths, so on a Redmine
  install `/Gemfile` and `/Gemfile.lock` took two of the three places while `config/configuration.yml` (the SMTP
  password) and `config/initializers/secret_token.rb` (the key that signs the sessions) went unnamed. The
  preset's credential files, the list a read of one waits for approval by, now come first: "among them what the
  redmine preset refused or keeps as its secrets: /config/database.yml, /config/configuration.yml,
  /config/initializers/secret_token.rb". A Rails site names `/storage/` before its Gemfile, a Django project
  `db.sqlite3` before `manage.py`; Node keeps no such list and is unchanged. One stat each, as before.

## 0.1.0-alpha.133 (2026-11-06)

- **Fix (security): an approval said "none is there now" where its walk had not looked, and a PHP site was
  created over PHP files without approval** (the alpha.132 report, F1). The walk behind both reasons stopped
  for good at its first entry five levels down, stopped without a word at its 5000th entry, and skipped links:
  four layouts (the only `.php` behind a directory link, a `.php` that is a link, a `.php` six levels down, one
  past the 5000th entry) gave "none is there now" while static then served that file as source, and the same
  walk let a `php` site be created over each at once. One walk now (`control::scan_php`): breadth first, no
  depth limit, still 5000 entries; a link named as a PHP file counts as one, a link to a directory is named and
  not followed. A `static` change that found none says how far it looked ("none in the first 5000 entries",
  "none outside /ext, a link to a directory, which the check does not follow"); a `site_create` of a PHP preset
  whose root the walk could not read whole waits, naming why. Static counts every PHP spelling it serves as
  source (`.phtml`, `.php5`, `.phar`). The `static` reason also says the preset's other refusals go (its logs,
  backups and databases), and a `site_create`'s names the file found.
- **A static site created over PHP files waits for approval** (the alpha.132 report, F3a, the owner's decision).
  `site_create` with `app = "static"` over a root holding PHP files went through at once, and static then served
  `wp-config.php` or a Laravel project's `config/database.php` as source. It now waits like a PHP site created
  over PHP files, its reason saying that static serves them to anyone as their source and naming one, a
  configuration file first. A walk that found none adds nothing (a large static tree or a link in it is no PHP
  site); nothing on the request path.
- **A static site's root moved onto PHP files, and an application server made static, say what they expose**
  (the alpha.132 report, F3b and S2, the owner's decision). Both changes already waited for approval. A static
  site's `root` changed to a tree holding PHP files now says that static serves them as their source and names
  one (`/wp-config.php`). A `rails`, `redmine`, `django`, `wagtail` or `node` site whose `app` becomes `static`
  says that static serves its project directory whole, hidden files aside, and names up to three of the files
  its preset refused that are there (`/config/master.key`, `/config/database.yml`; a Django project's
  `settings.py` first): one stat each, no walk. The MCP texts keep the agent off that change too unless the
  user asks for it.
- **Fix: a change waiting for approval that the root helper would provision was answered 409** (found by
  `tests/provision.sh` with the static gate above). The gate stores a change only once its dry run passes, and a
  dry run never runs the helper: a `site_create` or `site_update` that needed a new account or the site's
  directories answered 409 with root's commands, which the helper would have run itself, so it could never be
  approved. The dry run now answers `helper_fixes: true` when the helper does every blocking problem, and such a
  change waits for approval like any other.
- **Fix (security): a file name went into an approval's reason unescaped** (F2). A file under the site's root
  named with a newline printed a line of its own under the reason in `ctl approve --list`, and escape bytes went
  raw into the JSON every client shows (`approvals_ask`'s dialog included). Every reason is now one line where it
  is made (`control::escape_line`: a newline and every byte outside printable ASCII as `\xHH`), the names a
  request gives included.
- **Fix: `ctl site-update` could not empty `served_dir`** (S1), which a change of `app` away from `php` needs:
  the refusal said to send `served_dir: ""` and `--served-dir ""` is a flag without its value. `--no-served-dir`,
  `--no-env-file`, `--no-project` and `--no-entry`; each refusal names its flag, and the project and entry
  refusals now say how to empty them. The MCP schema's patterns for the four fields accept the `""` their
  descriptions offer.
- **Fix: `site_create` on the server's addresses warned "requests to  with a Host ..." twice** (S3): the warning
  read the spec's empty listen fields. It names each address the site listens on, once.

## 0.1.0-alpha.132 (2026-11-06)

- **A PHP site's `app` changed to `static` says what it exposes** (the alpha.131 addendum, N1, the owner's
  decision). A static site runs no PHP and serves a `.php` file as its source, as nginx, Apache without PHP and
  Caddy do; keeping PHP sites off static is the administrator's work, so the request path gets no refusal and
  no extra check. The change already waited for a person's approval like any `app` change. Its reason now says
  that static serves every PHP file under the root to anyone as its source, and names one found there, a
  configuration file first (`/wp-config.php`). The MCP texts tell the agent never to make that change unless
  the user asks for exactly it, in those words.

## 0.1.0-alpha.131 (2026-11-06)

- **Fix (security): the login jail missed `/index.php` with path info before a query login on `/`** (the
  alpha.130 report, F1; security row 58). On `app = "php"` with Roundcube's `/?_task=login` or Kanboard's query
  login, PHP runs `/index.php/x?_task=login` and `/index.php/?_task=login` as the login, and the loader refuses
  to exclude them, but the jail's paths allowed nothing between `index.php` and the `?`: those posts met
  `agensio-post` alone (120 in two minutes against the login jail's 10 in ten). The jail now takes path info
  there as after a `.php` login. The path-info part is written so a 16 KB line costs linear time: the one after
  a `.php` login (phpBB's `/ucp.php`) took 0.2 s on an 8 KB line of slashes, growing with the square. Health says
  `fail2ban_jail_stale` until the jail is rendered again. `docs/fail2ban.md` 2 says what no access-log jail can
  count: a login whose routing parameter is in the posted body (`_task=login`, phpBB's `mode`).
- **Fix: `validate` did not walk the logs** (F2). `ctl validate` and MCP `config_validate` answered `held_back:
  []` where the next reload set a site aside for what stood at its log's path. They now judge the logs as the
  reload does: a log the server has open is kept, any other walked below the log directory read-only; a site
  whose log the reload cannot open is in `held_back`, a server file's an error. That includes a new log in a
  directory the server's account may not write, which the reload cannot create and a restart, as root, does.
- **Fix: the log findings' fields** (F3). `log_path_refused` carries its fix in `fix` (it was inside the message
  only); `log_path_link` names its site when one site logs behind the link, and `log_reopen_failed` when one
  site writes the file (the `logs_reopen` answer's `failed` entries carry `site` too); a site file set aside for
  its log says that nothing in the file is wrong, in place of "fix FILE (agensio -t names the error)" or a
  managed file's `site-update`. The start, the reopen, `-t` and the reload word a refusal alike: a FIFO or a
  directory at a log's path is named by its kind on every path ("a FIFO, not a regular file", "a directory, not
  a regular file"; the reopen said "Is a directory"), each with "move it aside"; a missing subdirectory carries
  its fix from the walk itself.
- The exclusion refusal for a login behind `/index.php` says what PHP runs there (F3e): `/index.php/ucp.php` runs
  `/index.php` with `/ucp.php` as its path info, not "the same login"; the refusal itself is unchanged.

## 0.1.0-alpha.130 (2026-11-05)

- **Fix (security): a query login on `/` could be excluded through `/index.php`** (the alpha.129 report,
  P1; security row 58). On a PHP site without a front controller (`app = "php"`, Roundcube's
  `/?_task=login`, Kanboard's `/?controller=AuthController&action=check`), `access_log_exclude_paths =
  ["/index.php"]` or `["/index.php/"]` loaded, though PHP runs `/index.php?_task=login` as the login and
  the login jail counts that form: unlimited guessing with no line for the login or the `-post` jail. The
  check now judges a login in every form the login jail counts (`/index.php` before any login path on a PHP
  site, alone for a query login on `/`, the site's own front controller too), and path info below a `.php`
  script's form whatever the query (`/ucp.php/x?mode=login`, `/index.php/x?_task=login`).
- **Fix: `-t` passed what the start then refused** (P2). The packaged unit runs `agensio -t` before the
  start; alpha.129's `-t` judged links alone, so a main-file site whose log was a FIFO, a hard link, a
  directory or under a missing subdirectory, or a server file behind a link, passed `-t` and then ended
  the start, and the same for a site file's log set the site aside unannounced. `-t` now walks every log
  below the log directory as the start does, read-only (`probe_below_log_dir`, `isolate_log_paths`): a
  site whose log the start cannot open is set aside in `-t` too (a warning; `--strict` fails), and a server
  file's makes `-t` fail. While the server runs, the reload's lines and health say it before the next
  start: `log_path_link` for a link, `log_path_refused` for anything else.
- **A site of the main file whose access log the start cannot open is set aside alone** (the owner's
  decision on the report's P2). Before, it ended the start, so the server's account, which owns `sites/`,
  could keep the host from restarting by planting a FIFO or a link at such a site's log. Now that site is not
  served and the main file's other sites are, said as `site X of FILE set aside` at the start, in `-t` and
  in health's `site_file_held_back` (the reload's and `validate`'s `held_back` carry its `site`); on a reload
  its running version keeps serving. The main file stays all or nothing for everything else.
- **Fix: a POST to a directory's index answered 405 on `app = "php"`** (the report's S4, the owner's
  decision). A form posted to `/` or `/sub/` never reached `index.php`: the static location in front of the
  directory allows GET, HEAD and OPTIONS, and its 405 came before the index lookup that would have routed
  the request to the `.php` location, so Roundcube's `/?_task=login` and Kanboard's form posts could not
  work on the preset the cookbook gives them. An application method on a directory's index form now goes
  through the index lookup, as nginx's `index` and Apache's `mod_dir` do: an index another location owns
  (the script) is routed there, through the refuse, address and password rules as any internal redirect;
  a static index or a static file still answers 405. Only the path past the allowed methods changed: a GET
  pays nothing (A/B against alpha.129, `ab-20261105-184949.md`: 0.972 to 1.026, noise).
- **Fix: a reopen that could not open a file again said nothing** (P3). A FIFO or a link at a log's path
  after logrotate's rename left `SIGUSR1` and `logs_reopen` answering ok, the site's lines going on into the
  rotated file, which logrotate's next run compresses and removes. Each such file is now an error-log line
  naming who writes it and why, the `logs_reopen` answer's `failed` with status 409, and health's error
  `log_reopen_failed` until a reopen opens it.
- The log path notices say "the next start" (S1: a reload keeps a log it has open), and each refusal
  carries the fix for what stands there (S2): a link standing for a directory is made a directory again,
  logs on another disk link or mount the log directory itself; a link, FIFO or hard link standing for the
  log is removed and the start creates the log. The advice to move `[log] access`, which set aside every
  managed site file, is gone. `access_log_keep_failed` says "the next start" too.
- `config_reference` gives `access_log` as a key of the site file, section 8c (S3; it said `site-create`,
  whose request has had no such field since alpha.129).

## 0.1.0-alpha.129 (2026-11-05)

- **Security: where root opens the logs** (`docs/configuration.md` 8c, `docs/security-control-plane.md`
  row 59; found 2026-11-05 while testing `access_log_keep_days`). The start opened every site's
  `access_log` as root, following links, kept the descriptor across the privilege drop and gave a user
  site's log its group by path, from site files the server's account writes (`sites.d` is its, and so was
  `/var/log/agensio`): a compromised server could name `/etc/passwd`, or plant a link in the log
  directory, and have the next restart hand it root's open descriptor or the file itself. Now:
  - a site file is trusted by its ownership, never by the managed marker: under `server.user`, a regular
    file of the main configuration's owner, writable by nobody else, names any path, as nginx's and
    Apache's root-owned configuration does; any other site file (the managed ones, anything the server's
    account put under `sites.d`, a group-writable file) names only `<log directory>/sites/<name>.log`,
    `[log] access` or `"off"`, and is set aside otherwise (12c). `access_log` is no longer a field of
    `site_create` and `site_update`; a managed site with its own account gets `sites/<domain>.log`, and a
    `site_update` writes that path back over an older request's. Without `server.user` there is no
    boundary and every file is the owner's word;
  - below the log directory every log is opened one component at a time without following a link; the
    file must be a regular one with one name, owned by root or the server's account; only `sites/` is
    made, and made the server's (a `sites/` the start made as root before stayed root's, so every managed
    site's log after it failed to be created). A link, a FIFO, a hard link, a directory agensio does not
    make: refused by name, that site set aside, the rest served; a link at or above the log directory
    (another disk) is followed. A log a root-written file names elsewhere is opened as named, its
    directory root's to own;
  - every log opened as root is handed over on its descriptor (`fchown`), never by path: the server's
    own files `agensio:agensio 0640`, a user site's `agensio:<site group>` when every site writing the
    file is that account's, and a site without a user `agensio:agensio` (before, its log stayed root's
    and every reload after the start was refused with `cannot open log file ...: Permission denied`,
    the cookbook's "An access log per site" recipe among them). A reload opens what it added and leaves
    an open file alone; `SIGUSR1` reopens every file as before;
  - the package makes `/var/log/agensio` `root:agensio 0750` and `/var/log/agensio/sites`
    `agensio:agensio 0750` (Debian's nginx layout since CVE-2016-1247: the server's account can replace
    nothing root or logrotate opens in the log directory); the shipped logrotate entries rotate
    `/var/log/agensio/*.log` and `sites/*.log`, and a per-site directory `sites/<domain>/` is no longer
    among them (a hand-written site's log goes to `sites/<domain>.log`, or anywhere root owns with an
    entry of its own). An upgrade applies the owners in its postinst.

  No request path is touched (the start, the reload and the rotation), so no A/B. Tests: unit
  `test_log_placement`, `tests/isolation.sh`, `tests/provision.sh` as root, `tests/package.sh`.
- **Fix: a login route could be excluded from the logs through the front controller** (the alpha.128
  report, P1; security row 58). On a preset with one, `access_log_exclude_paths = ["/index.php/"]`,
  `["/index.php"]` or `["/index.php/login"]` loaded, though the application runs `/index.php/login` as
  `/login` and the login jail's filter reads it so: a site with such an exclusion took unlimited
  password guessing there with no line for the login or the `-post` jail. The loader now refuses
  `/index.php` and `/index.php/` (every request the application routes) and judges `/index.php/<path>`
  as `<path>` against the login paths as well, in any capitalisation; a path the application routes
  elsewhere (`/index.php/api/notices/`) may still be excluded.
- **Fix: the path info of a script an exact rule covers could be excluded** (P2). `[[site.auth]]` and
  `[[site.access]]` rules with `match = "exact"` on `/adm.php` judge `/adm.php/x` too (it runs that
  script), but the exclusion check let `["/adm.php/x"]` through, so the 401s and 403s there left no
  access-log line for the `-denied` jail. The check now covers what an exact rule on a script covers.
- **Fix: a managed change the loader refuses waited for approval and failed after the code** (P3). A
  `site_update` excluding a login path, or setting `access_log_keep_days` on a site without its own log,
  passed the dry run, was stored for approval, and failed at the reload with the loader's message, after
  the person had spent a code and with the rest of the approval batch skipped. The request now runs the
  loader's coverage check on the rules as the file would hold them (`log_view_of`) and the own-log rule,
  so the dry run says it and nothing waits for a code only to fail.
- Health's `access_log_keep_failed` names its cause (the alpha.128 report's addendum, S3): when the hourly
  deletes met a symbolic link below the log directory, the fix told the administrator about the directory's
  access rights; it now says the link is never followed, that a site whose log lies behind one is set aside
  at the next reload, and to make it a directory.
- `agensio -t`, the reload and health warn `log_path_link` for a symbolic link below the log directory on
  the way to a log (the addendum's S3, second half: `-t` accepted a `sites/` that is a link, and the start,
  which runs `-t` first in the packaged unit, was the one to refuse it, with the sites behind it set
  aside). The warning names the link, its target and the sites or server files behind it, with the two ways
  out; `-t --strict` fails on it.

## 0.1.0-alpha.128 (2026-11-05)

- **Fewer records of a site: `access_log_exclude_paths` and `access_log_keep_days`** (a Laravel site's
  request, the owner's design; `docs/configuration.md` 8b). A site whose privacy notice promises that
  some requests leave no record, or that its logs go after a week, says so in two site keys:
  - `access_log_exclude_paths = ["/api/notices/", "/healthz"]`: a request under one of the paths
    writes no access-log line, on every method and protocol, and the error log's lines about it
    (a 413, an unknown method, an HTTP/2 or HTTP/3 stream reset, a tunnel's end) say `-` for the
    client. Prefixes from `/` covering whole segments, in the capitalisation written, matched on the
    cleaned path routing judges, so `/api/notices/../../wp-login.php` is still logged. Refused: `/`,
    and every path the fail2ban jails count: a login path (the preset's and the site's), a path a
    `[[site.auth]]` password protects or a `[[site.access]]` rule restricts. Asked when the line is
    written: a site without the key pays the test of an empty list, a site whose access log is off
    nothing at all (A/B against alpha.127 within noise with the log off and on,
    `ab-20261105-030959.md`, `ab-20261105-031305.md`; a site with two paths 2.20 against 2.16 µs per
    logged 1 KB request, `log-exclude-cost-20261105-030846.md`).
  - `access_log_keep_days = 7` (1 to 14): every hour agensio deletes logrotate's numbered rotations
    of the site's own log that hold a line older than that, judged by the lines at a file's start,
    through the root helper's new `log_expire` (the sites and days from the configuration on disk,
    nothing from the request; security row 58), since a log's directory may be root's. The site needs its own log
    in `sites/` of agensio's log directory; a shared file is refused. logrotate cannot take the days
    per site: a second entry for a file its glob names is an error there.

  On a managed site both are fields of `site_create` and `site_update` (`ctl --access-log-exclude
  PATH`, `--no-access-log-exclude`, `--access-log-keep-days N|none`); adding or widening a path, or
  setting or lowering the days, waits for a person's approval (`docs/approvals.md`), removing or
  raising does not. `site_show` lists both; health says `access_log_excluded` (info) for each site
  with paths and `access_log_keep_failed` when a rotated file could not be deleted. Lines written
  before a path was excluded stay until their file goes; agensio edits no log file (the request's
  third item, left out by the owner).
- **Fix: an unknown method's error-log line named no client** on a server without `trusted_proxies`,
  most hosts (`unrecognised method 'FROB' for /x from  (405)`): HTTP/1 fills the connection's
  address when something asks for it, and before routing nothing had. The line names the peer now,
  as it did over HTTP/2 and HTTP/3 and behind trusted proxies.
- **Health warns `site_schedule_background`** (the alpha.127 report, S3, the owner's decision): a
  scheduled run that started a command with `runInBackground()`, which agensio ends the moment
  `schedule:run` exits, was named only by `site_service_status`; the run was quiet and ok, so the
  journal had nothing and nothing sent anyone to look. The warning names the command and the last run,
  with the application's change and `schedule_clear_cache`, for a day after the last run that started
  one.
- **Fix: an approved secret went to any admin account that asked by its id** (the alpha.127 report's
  open question). A revealed value, a generated password or a credential file's content is handed out
  once by `approvals_list` with the id, which the list shows every admin account; the first to ask took
  it, though the documents said it goes to whoever asked for it. Now only the account that asked takes
  it; another gets a note naming that account, and the audit log records the attempt.
- **Fix: a refused change told the agent it waited for approval** (the alpha.127 report, S1). A refused
  call to a gated tool (`site_env_set` with a lower-case name, `site_file_write` of `../x`), with
  `dry_run` or without, carried `needs_approval` and an `approval_note` saying the change waits for a
  person's code, though nothing waited and the real change is refused too. Only a dry run that would
  go ahead carries them now.
- `ctl --dry-run` on a read says what waits only where something does: a reveal (`site-env --reveal`)
  and a credential file's read; `site-env` without `--reveal` was told its read would wait (S2).
- The listen texts name the sites sharing an address as a list ("c.test and *") ended before the
  clause on a site handed back alone, which read as one more site (S4).
- `approvals_ask`'s and `approvals_list`'s descriptions say that a secret (a reveal's values, a
  generated password, a credential file's content) is never in the answer: `approvals_list` with the id
  hands it out, once (S5).

## 0.1.0-alpha.127 (2026-11-04)

- **Fix: `ctl --dry-run` on a reveal or a file's read queued the read itself** (the alpha.126 report,
  problem 1). A read sends no body, so the flag was dropped: `agensio ctl site-env NAME --reveal KEY
  --dry-run`, or `site-file-read` of a credential file, waited for approval as the real read, and a
  code approving the changes waiting ran it with them. `ctl` now refuses `--dry-run` on every command
  that only reads (exit 2, nothing sent), as the socket and MCP already refused it.
- **Fix: `agensio ctl approve` took a secret meant for whoever asked** (problem 2). Approving an
  agent's reveal, a generated password or a credential file's read printed the value on the approver's
  terminal and used up its one hand-out, so the agent was told "the secret was handed out once
  already". `ctl approve` now prints the server's note in its place and the requester takes the value
  by id (`approvals_list` with the id, `GET /v1/approvals/ID`), as the documents said; a command typed
  at a terminal that waits for approval still shows the secret it asked for there.
- `site_env_set` through MCP has `dry_run`, as `ctl` and the socket have since 0.1.0-alpha.126, so an
  agent can show the user a rotation's warnings before the change waits.
- The `run_as_root` line after a generated service password finds an `export` line too (`grep -m1 -E
  '^(export[[:space:]]+)?DB_PASSWORD='`); it printed nothing for one.
- An address split's text, with other sites on that address, says to give every one of them the
  server's addresses in one go: handed back alone, the site answers over the other family only while
  the others keep the socket. The fix already said so.
- A skipped scheduled run (a task runs on the site, or the last minute's run still does) exits 0, its
  record still printed: exit 1 had systemd record the scheduler's unit as failed for each minute a
  deploy's task ran, though agensio counts it as skipped (the report's small item, the owner's decision).
- **The reads and the approval codes no longer wait for a task** (the alpha.126 report, problem 3; the
  owner's choice of a second helper process). The root helper answered one request at a time, so a
  task held it for its whole run, 4 to 50 s of every minute for a site whose scheduler runs
  `schedule:run`: health's checks of the environment files, the services and the host's protection,
  `protection_show`, `site_service_status` and `site_service_logs` answered busy meanwhile, and an
  approval code waited behind the task, past the 30 to 90 s an authenticator's code lives. A second
  root process, the helper's reader, forked beside it before the privilege drop on a socketpair of its
  own, now serves those reads, the trash listing, the PHP versions and the approval codes, and nothing
  else; the helper refuses them, so each request has one process and wrong codes are counted in one.
  It adds no request a compromised server could send (`docs/security-control-plane.md` row 57).
- **Fix: the root helper kept descriptors above 1023 it inherited.** It closed those below 1024 only,
  so on a host whose listeners and site logs went past 1023, they stayed open in root's helper and in
  the programs it runs as root (`systemctl`, `journalctl`, `nft`, `php-fpm`; a site's task closes its
  own). Both helpers close every descriptor but their own socket now.
- **A scheduled command with `runInBackground()` is named, and its lock can be cleared** (the
  alpha.126 report, problem 4; the owner's decision to say so rather than keep such commands running).
  agensio ends whatever a task leaves running, the scheduler's runs included, so such a command is cut
  off the moment `schedule:run` exits, and with `withoutOverlapping()` its lock then keeps the scheduler
  from running it for a day. `site_service_status` names the command a recorded run started in
  background (`runs.background`), with what the application changes; the new Laravel task
  `schedule_clear_cache` (`php artisan schedule:clear-cache`) removes the locks; the scheduler's
  documentation and the MCP texts say so.
- **Renamed: `[control] task_network` is `task_downloads`, and a task's `network` field is
  `downloads`** (in `site_tasks_list`, a dry run's answer and a run's record). Both names read as a
  limit on the network, which they never were: they say which tasks download packages (gem, bundle,
  pip, npm), and `task_downloads = false` refuses those. The key's description names all seven
  (it named the three Rails ones) and says it keeps no task off the network. The old key is refused at
  load; a main file that set it takes the new name.

## 0.1.0-alpha.126 (2026-11-04)

- **Security fix: a dry run of a command that has none ran it, the gated ones without approval.** The
  gate lets `dry_run: true` through unapproved for the command to answer without changing anything,
  but `site_env_set`, a reveal sent by POST, `trash_delete` and `trash_expire` read no `dry_run`:
  through the control socket, or `agensio ctl ... --dry-run`, an admin client wrote the environment,
  read its values or removed trash entries for good with no person's code (`site_auth_user_set`
  refused the unknown field). The MCP tools were not open to it: the bridge refuses `dry_run` for these.
  `ctl --dry-run`, which needs no `--yes` since 0.1.0-alpha.122, also disabled, enabled or deleted a
  site, or reloaded, unconfirmed. A dry run is now refused (400, nothing done) by every command that has
  none, and `site_env_set` has one: every check of the real write, nothing written.
- **Fix: a change its dry run refuses waited for a person's code** (the alpha.125 report, problem 1). An
  environment change was stored without its dry run, so a `.env` with a quote never closed or a
  lower-case name was approved and only then failed, and an approved batch after it was skipped. It is
  dry-run before it is stored now, and refused at once with the dry run's error.
- **Fix: a commented value in capitals showed in a credential file's masked diff** (problem 2):
  `#JBSWY3DPEHPK3PXP==`, a base32 seed with its padding, read as a commented variable and kept
  `#JBSWY3DPEHPK3PXP=`. A comment keeps a name only when the file has that variable (`# APP_KEY=` beside
  `APP_KEY`); any other comment is shown by its length (`# DB_OLD=x` with no `DB_OLD` too).
- **A generated password of a service is said to be new to that service** (problem 3): `--generate
  DB_PASSWORD` (or `REDIS_`, `MAIL_` with `PASSWORD` in the name), rotated or new, answered only
  `optimize` as the next step, after which the application could not reach its database. The
  approval's preview says the service does not know the new password; the answer's first step is
  root's, setting it there, with the `grep` line that prints it on root's terminal (`run_as_root`),
  and `optimize` after it. A rotated `APP_KEY` is warned of in both: it signs every user out and leaves
  what the old key encrypted unreadable (`APP_PREVIOUS_KEYS` on Laravel 11 and later).
- **A dry run needs no `confirm`**, through the API and MCP as through `ctl` since 0.1.0-alpha.122
  (the report's small item: the agent had to claim the user's agreement to preview a change). Only a
  command that has a dry run accepts one now, so nothing is done without `confirm`; the MCP tools with
  `dry_run` no longer list `confirm` as required.
- **A scheduled run prints its record only when it failed, was skipped or changed the outcome** (the
  scheduler report): `ctl site-task ... --scheduled` printed the whole record every minute, which
  systemd kept, about 5,760 journal lines a day for one site. The answer carries `outcome_changed`.
- `site_env_set`'s refusal of a lower-case name on a Laravel site says that such a line of the `.env`
  (phpdotenv reads them, `site_env` lists them) is changed with `site_file_edit`.
- An approval of a rotation names each variable once, not twice (`DB_PASSWORD, APP_KEY`). The address
  split's fix names each site's way once when several sites hold the address, and the note for a site
  added later says first what that site does: list the address too.
- The scheduler's texts: `site_service_logs` on a Laravel site reads the scheduler's journal and says
  so, with no advice to restart a unit the timer starts each minute; `site_task_output` says the
  scheduler's runs are in `site_service_status` and `site_service_logs`; `schedule_run` says that its
  commands, the application's, may use the network whatever its `network: false` says.

## 0.1.0-alpha.125 (2026-11-04)

- **Fix: rotating a variable of a Laravel `.env` removed it.** `site_env_set` with `unset` and
  `generate` of the same name, the way the tools advise rotating a secret, removed the name from the
  file and answered it as kept; for `APP_KEY` Laravel is then left without a key. The new value is now
  written where the old line was, as the systemd environment files of the other applications always
  did. On 0.1.0-alpha.124, rotate in two calls: `unset` first, then `generate`.
- **Fix: a credential file's masked diff could show part of a value as a variable's name.** Two
  cases, both of 0.1.0-alpha.124's masking: a value over several lines, one of whose lines looked like
  an assignment (a base64 line ending in `=` padding was shown as `AbC123xyz=<2 bytes>`), and a
  commented line whose text before an `=` was taken for a name (`#abcDEF123456=<1 bytes>`). A file
  with a value over several lines is now masked by lengths only, and a comment's name is shown only
  in a variable's capitals (`# DB_OLD=<7 bytes>`), anything else in a comment by its length.
- **Fix: `site_env_set` on a `.env` with a quote never closed wrote the new variable into that value.**
  phpdotenv cannot read such a file, and the lines after the quote belong to the open value, so a
  variable appended there was never read. The change is now refused with the line to fix through
  `site_file_edit`, and every change is read back before it is written. The parser keeps `export` on a
  line whose name occurs inside the word (`e`, `ex`), a case no `site_env_set` call met, since it takes
  upper-case names only.
- **Fix: an approval's preview carried the sha256 of a credential file** (the alpha.124 report,
  problem B). The preview of a `.env` edit named the digests of the old and the new file, and so did
  the dry run, the result `approvals_list` keeps, a refused write's error and the audit log; with the
  names and lengths of the masked diff, a digest confirms a guessed value (a default, a short or
  reused password) offline. None of them carries one now; the approval stays bound to the file it
  showed, inside the server.
- **Fix: the sites that took the second way out of an address split were told to undo it** (problem
  A). Once every site cut off lists the address too, none is cut off, but each of them was warned and
  told to remove the line it had been told to add. They are told nothing now, and the site with the
  address alone keeps a note on what a site added later would meet, at info: `listen_family_split`
  is info whenever no site is cut off, and a warning again on both sides once one is, so health is
  clean on that way. A site alone on the address is no longer given its own command twice in the fix
  (the small item).
- **A Laravel task behind a `current` link names the link** (problem C): `served_dir =
  "current/public"` with `current -> releases/N` was refused as "no Laravel application". The tasks
  still follow no symbolic link; the refusal, the scheduler's and the task list now say so, and that
  `served_dir` names the release itself.
- Two fuzz targets for what a site's account writes and the root helper reads: `fuzz_dotenv` (the
  `.env` reader, every change read back, the masking of its diff, `env_file` paths) and
  `fuzz_cron_lines` (the crontab reader of the scheduler's visibility, now
  `control::scheduler_cron_lines`).

## 0.1.0-alpha.124 (2026-11-04)

- **Fix: no value of a credential file leaves the server through a preview, a dry run or a result**
  (the Laravel report). An edit of `shared/.env` answered a diff whose three context lines
  carried `DB_PASSWORD`, and the same diff was the approval's preview, which `approvals_list` hands to
  any admin client, so even a `.env` the owner wrote from the server's terminal reached an agent that
  listed the approvals; and every approved write or edit answered the previous file whole, kept as
  the approval's result for the list. A credential file's diff (the file tools' credentials: `.env*`,
  `.git/`, `*.key`, `*.pem`, SQLite files, the preset's) now keeps the names of an env-like file with
  each value's length (`DB_PASSWORD=<16 bytes>`) and only the lengths of any other, context lines
  included, and no write or edit answers a file's text. Rotate a secret that was in a `.env` edited
  or written through the tools since 0.1.0-alpha.120.
- **Changes approved together stop at the first that fails** (the Laravel answer). A deploy
  queues the install of a release, the switch to it and the deletes of older releases, and one code
  approves them; if the install failed, the switch ran anyway and the site served a release that was
  not there. The changes after a failed one are now `skipped`, not run, each naming the change that
  failed, and the server runs the changes of one code in the order they were queued, whatever order
  the client sends their ids in.
- **Laravel's tasks** (the Laravel report): `site_task` has artisan's own commands for
  `app = "laravel"` and for a Laravel application on `app = "php"`: `migrate_force`, `optimize`,
  `optimize_clear`, `storage_link`, `queue_restart`, `schedule_run` and `queue_work_once`, each a fixed
  argv. They run as the site's account in the directory that holds `artisan`, the nearest from
  `served_dir` up to the project (a release below it, never reached through a symlink), with the
  command-line binary of the site's own PHP version, never the host's default `php`; a version without
  one answers with root's package line. The cookbook's "Laravel from release directories" is the
  deploy: an upload, one approval for the install, the switch and the deletes, then the tasks.
- **Laravel's scheduler, installed once by root, visible to the agent.** `site_service_unit` on a
  Laravel site renders `agensio-schedule-SITE.timer` (every minute) and its oneshot service, which asks
  agensio over the control socket, as the server's own account, to run `schedule_run`: agensio runs it
  as the site's account in the live release with the site's PHP version, so nothing names a release and
  a switch needs nothing of root. A scheduled run (`--scheduled`) holds no task slot, is skipped while a
  task runs on the site, keeps its record apart from the deploy's output and reaches the audit log only
  when its outcome changes. `site_service_status` says whether a scheduler exists, agensio's timer as
  installed and any cron line that runs `schedule:run` for the site (named by file and line, never by
  text), with the recorded runs; health warns `site_schedule_duplicate` (two schedulers) and
  `site_schedule_failing`, and notes `site_schedule_unit_stale`.
- **A Laravel site's .env through `site_env_set`, so a secret never passes through an agent.** The new
  site key `env_file` names the application's `.env` relative to the project (`.env` by default for
  `app = "laravel"`; `shared/.env` beside the releases on `app = "php"`), outside the served directory.
  `site_env` lists its names, lengths and fingerprints; `site_env_set` changes it through the root
  helper, every other line kept, the file root's with the group PHP runs the site as, `0640`, so the
  application reads it and cannot change it in place; `generate: ["APP_KEY"]` writes Laravel's key.
  Managed field `env_file`, `agensio ctl site-update --env-file`.
- **SSH private keys are credentials of the file tools** (the Laravel report: a deploy key named
  `shared/deploy_key` was listed and read with no approval). Anything below `.ssh/` and the private
  keys' own names (`id_rsa`, `id_ecdsa`, `id_ed25519` and their kin, never the `.pub`) count as
  credentials like a `.env`; a file whose first line is a private key's (PEM or PuTTY) does too,
  whatever its name: an unapproved read answers nothing of it and remembers it, so the next read waits
  for approval, and a write of one is made `0600` with a preview of lengths only.

- **Fix: a listen address must be an IP address, refused at load and in the request.** The loader
  kept a host name as written (`listen = ["nonsense:80"]`, or a list written as one value,
  `"[::]:443,203.0.113.5:443"`), so `-t` said OK to a file the start then refused when it bound, and
  a unit's `ExecStartPre=agensio -t` would pass it to a restart that could not serve (the alpha.123
  report, problem B). `site_create` and `site_update` refused it only at the reload, after the dry run
  had said ok, and `listen_unbound`'s line for root wrote the garbled value
  (`[[::]:443,203.0.113.5]:443`) into the main file's key. Now the loader refuses a host that is not
  an IP address with the form, and the request refuses `listen_tls` or `listen_plain` that is not one
  address before any check or line sees it.
- **Fix: the advice for a site cut off by an address can be followed** (problem C). The fix offered
  to "list that address too" to every site cut off, a managed one included, which takes one address of
  its own per kind and cannot; and a hand-written site that followed it was then told, as one of the
  address's holders, to remove its line. The second way is offered only where every site cut off is
  hand-written, named with them all; a managed site cut off is given the hand-back alone; a site that
  lists the address beside `[::]:P` is told who still lacks it, or, with a managed site among them,
  why the hand-back of every holder is the way.
- **The one-address check has an IPv6 side** (problem A). A site on the host's one global IPv6
  address takes every outside IPv6 connection of its port, as the IPv4 case does, so the sites on the
  server's `[::]:P` answer over IPv4 only, and nothing said so. `-t`, the dry run and health now warn:
  `listen_family_split` on the site naming the address, and the new `listen_ipv4_only` on the sites cut
  off, with the same two ways out. The addresses counted are the global ones (not loopback, link-local
  or unique-local `fc00::/7`) of the interfaces with the default IPv6 route (`/proc/net/ipv6_route`;
  every interface where there is none); one of several stays silent. With SO_REUSEPORT only, as for
  IPv4's specific address: without it the start cannot bind `[::]:P` beside it on Linux. A managed
  site keeps one address of its own per kind (`listen_tls`, `listen_plain`): the hand-back covers the
  case, so no list is offered.
- The wording: the address is "the one IPv4 address of the interface with the default route" where
  the host has one, and the server's `[::]:P` with no site cut off is "what a site added later on the
  server's addresses would meet", not a site reachable over IPv6 only.

## 0.1.0-alpha.123 (2026-11-03)

- **The one-address check reads the default route, and reads the host again each time** (the
  alpha.122 report, problems A and B): a bridge or a container network (docker0's `172.17.0.1`, up on
  every host with Docker) counted as a second address and silenced the warning on the VPS. Only the
  addresses of the interfaces that carry the default IPv4 route count now (`/proc/net/route`; every
  address where there is none), and the host is asked at each `-t`, health and dry run rather than
  once at the start, so an address added or removed after the start is seen.
- **The dry run of `site_update` gives a managed site its own command** (problem C): the site judged
  in memory carried no file and no marker, so the warning read "remove the listen line of NAME in  and
  reload".
- **A site cut off by a specific address is told that address** (problem D): the advice and the fix
  name the address to add (`listen = ["[::]:443", "203.0.113.5:443"]`), since `0.0.0.0:443` ranks
  below the specific socket and changes nothing; and a site on `0.0.0.0:P` beside the host's one
  address on P is counted as cut off too (from outside it answers on no address).
- The three example sites of `docs/redirects.md` with `listen = ["0.0.0.0:443", "[::]:443"]` name no
  address (problem E), and `agensio ctl ... --dry-run` needs no `--yes`, since it changes nothing.

## 0.1.0-alpha.122 (2026-11-03)

- **A site on the host's one IPv4 address is named as cutting the others off** (the alpha.121 report,
  problem A). With SO_REUSEPORT the kernel hands a specific socket every connection sent to it, so a
  site with `listen = ["203.0.113.5:443"]` on a host whose only IPv4 address that is takes every
  outside IPv4 connection of the port, as `0.0.0.0:443` does, and the sites on the server's `[::]:443`
  answer over IPv6 only; nothing said so. `-t`, the dry run and health now warn (`listen_family_split`
  naming the address, `listen_ipv6_only` on the sites cut off) when the address is the host's one IPv4
  address apart from loopback (`getifaddrs`, the interfaces that are up); one of several, or a
  loopback address, stays silent, since the other sites keep the rest.
- **The listen findings' fix runs as written, and a hand-written site is sent to its file** (problem
  B): the command carries `--yes --reason`, and for a site the control plane does not manage (the main
  file's, or a hand-written file) the fix and the text say "remove the listen line of NAME in FILE and
  reload" instead of a `site-update` that answers "not managed"; that answer now names the file the
  site came from, not a `sites.d` path that does not exist. `SiteConfig::managed` (the marker on the
  file's first line) is the loader's.
- **The documentation's sites name no address** (problem C): 121 example sites in the guides, the
  cookbook and the README carried `listen = ["0.0.0.0:443"]` or `["0.0.0.0:80"]`, which copied beside
  sites on the server's addresses makes the split section 1c warns about; they take the server's
  addresses now, and only the examples whose point is an address keep one. The README's first example
  had two `example.com` sites claiming port 80 since the automatic redirect of alpha.76: one site now.
- **`config_reference` answers the running `listen_tls`, `listen_plain` and `protocols`** (problem D):
  the three rows had no running value, which read as "the built-in defaults" and had the agent tell
  the operator to add keys the file already had.
- `listen_unbound` in a `site_update` answer says "create or update the site"; a write of the text a
  file already holds (`site_file_write`, `site_file_edit`) changes nothing, keeps nothing in the
  history and waits for nobody's approval (`unchanged: true`, the dry run's `diff` "no change").

## 0.1.0-alpha.121 (2026-11-03)

- **Fix: `listen_plain` named alone no longer opens the TLS default too.** One flag stood for both
  keys, so a main file with `listen_plain` and no `listen_tls` opened `[::]:443` at start, which an
  unprivileged instance could not bind (`fatal: cannot bind [::]:443: Permission denied`) and a root
  one held with no site on it (the alpha.120 report, problem B). Each key opens its own addresses at
  start; the other's defaults are a site's when one uses them.
- **The listen findings carry a fix** (`listen_family_split`, `listen_ipv6_only`; problem C): the
  command for each site to hand back to the server's addresses, the sites named on the one cut off
  too, and the order: all in one go, since a site handed back answers over IPv6 only until the last
  leaves `0.0.0.0:P` and that socket closes, after which the server's `[::]:P` takes IPv4 too (with
  SO_REUSEPORT; without it a restart). The upgrade note of alpha.120 had its two steps the wrong way
  round, corrected below: the main file's keys and the restart come first, the moves after, or the
  first move is refused (`listen_unbound`: the server's `[::]:443` is not open and a reload cannot
  bind it). On Linux with SO_REUSEPORT a site on one IPv4 address of the port (`127.0.0.1:443`) no
  longer counts as cutting `[::]:443` off: the dual-stack socket keeps every other IPv4 connection.
- **The file tools' dry run answers the diff, never the texts whole** (problem D): `site_file_write`
  and `site_file_edit` with `dry_run` answered the file there and the new text, each whole (a
  one-word edit of a 7 KB page: 14 KB; up to 360 KB); now `diff`, the change as the person approving
  it sees it (the approval's preview is made from the same text), beside `site_does`, `sha256` and
  `mode`; `current` keeps `exists`, `bytes`, `sha256` and `mode`.

## 0.1.0-alpha.120 (2026-11-03)

- **The server's addresses: `[server] listen_tls` and `listen_plain`, IPv6 and IPv4 by default.** A site
  that names no `listen` takes the server's addresses: `listen_tls` with `tls` (and `listen_plain`
  for its redirect port), `listen_plain` without. The built-in default is `[::]:443` and `[::]:80`,
  one dual-stack socket per port that serves both families, so a new install serves IPv6 without
  anyone deciding it; where the host has no IPv6, or its IPv6 sockets take no IPv4
  (`bindv6only`), the server binds `0.0.0.0` instead or beside and says so (`ipv6_unavailable`).
  The two keys are restart-only, bound at start as root before the privilege drop, so no reload
  ever has to bind a port below 1024: moving a host to IPv6 is one edit of the main file and one
  restart, every site together. Named in the main file, as the package's file does, the addresses
  are open from the start whether a site uses them yet or not, so a site created later attaches by
  a reload. Managed sites write no `listen` unless `listen_tls` or `listen_plain` was given;
  `agensio ctl site-update NAME --listen-default` (MCP `listen_tls: ""`, `listen_plain: ""`) hands
  a site with its own address back. A site's own `listen` replaces the server's whole and is for a
  specific address of a host with several, a loopback-only or odd-port site, not for choosing a
  family: `0.0.0.0:P` beside the server's `[::]:P` takes every IPv4 connection of the port, which
  `-t`, the dry run and health now name on the site that caused it (`listen_family_split`), beside
  `listen_ipv6_only` on the ones cut off. `site_create` and `site_update` no longer promise a restart
  for a privileged port the reload cannot bind (the test VPS's IPv6 report, item 1: the file was
  put back and the twelve sites stayed on IPv4): a site's own address below 1024 the server does
  not hold, or the server's defaults not open yet, is refused up front with the way (`listen_unbound`
  with the main file's two lines and the restart, or a port above 1023); the server's own restart
  through the root helper, which that path alone used, is gone with it (the helper's
  `service_restart` operation removed: a restart is root's). `docs/configuration.md` 1c; the
  cookbook's IPv6 recipe.
  - Upgrading: files written before carry `listen = ["0.0.0.0:443"]` and keep working as their own
    addresses. To move the host to both families: `listen_tls = ["[::]:443"]` and `listen_plain =
    ["[::]:80"]` under `[server]` and one restart first (the server's `[::]` sockets open beside the
    sites' `0.0.0.0` ones, which keep every IPv4 connection: visitors notice nothing), then `site-update
    NAME --listen-default` for every site in one go: a site handed back answers over IPv6 only until the
    last leaves `0.0.0.0:P` and that socket closes, after which `[::]:P` takes IPv4 too (with
    SO_REUSEPORT; without it a restart). In the other order the first move is refused
    (`listen_unbound`), since a reload cannot bind the server's `[::]:443` once root is dropped (the
    order was given the other way round here until alpha.121).

- **Fix: an IPv6 listen address has one spelling, `[::]:443`.** The loader stored it without the
  brackets, so `server_status` listed `:::80`, a bind failure said `cannot bind :::443`, and
  `site_create`'s dry run compared the caller's `[::]:80` with the stored `:::80` and called a port the
  server already held "not bound yet" (the test VPS's IPv6 report, items 3 and 4). The stored form is
  now the address as the IP stack prints it with an IPv6 host in brackets (`[::0]:80` is `[::]:80`),
  everything that reads it takes the brackets, and the dry run compares the same spelling.

- **The access log names the host: `[log] format = "vhost_combined"` is the default.** Apache's
  format of that name (Debian's `other_vhosts_access.log`): the combined line with the host the
  request asked for and the listener's port in front, `example.com:443 203.0.113.7 - - [...]`. The
  default file is shared by every site without an `access_log` of its own and by the 421 lines, and
  the prefix is what tells one site's lines from another's there, and a stray domain still pointing
  at the host from a scan by bare address (`203.0.113.9:80`, or `-:80` for a request naming no
  host), which the test VPS's alpha.119 report asked for. GoAccess reads it as `VCOMBINED`;
  `agensio ctl logs --site NAME` and `logs_query` answer a site's own lines from the shared file,
  which only JSON allowed before; the five shipped fail2ban filters take the `host:port` prefix as
  optional, so one filter set reads both forms (their date pattern steps over a bracketed IPv6
  host, `[2001:db8::1]:443`, whose `[` came before the stamp's), and `tests/protection.sh` bans
  through the real jails over the new lines. `format = "combined"` keeps the classic line for a pipeline that expects
  exactly it; `json` is unchanged. `format` applies at a reload (the reference said so; it took a
  restart). `docs/configuration.md` 8 has the three lines side by side.
  - Upgrading: a host running fail2ban over agensio's logs reinstalls the filters, as health's
    `fail2ban_filter_stale` says (`install -m 644 /usr/share/agensio/fail2ban/filter.d/agensio-*.conf
    /etc/fail2ban/filter.d/ && fail2ban-client reload`); an older filter anchors on the client address
    and sees nothing in a `vhost_combined` log. A tool told the log is `COMBINED` must be told
    `VCOMBINED`, or the main file set `format = "combined"`.

- **The file cache survives a reload.** A location that serves the same files the same way after
  the reload (its `root` or `alias`, `index`, `try_files`, `symlinks`, content types and the site's
  `response_compression` unchanged) keeps its cached entries and their brotli and gzip copies, so
  the first answers after a reload are the ones served before, copies included; a site file set
  aside keeps its running version, cache included. A change to any of those, a new location, a new
  or renamed site starts that location's cache over, and the entries of the configuration that
  ended are dropped at once instead of staying in memory until the cache was full. What a request
  checks on its own (`deny_suffixes`, `hidden_files`, `add_headers`, the access, password, redirect
  and response-header rules) is not in an entry and applies at once. The error log says what was
  kept and what started over and why (level `info`); `agensio ctl status` and `server_status` show
  the cache (`cache`: `entries`, `bytes`, `open_files`, their budgets). Before, every reload
  started every site's cache over: the test VPS's alpha.119 report measured a site's CSS and JS
  going out uncompressed after a `site_update` on another site of the host. `docs/configuration.md`
  12b; `tests/reload.sh`.

- **Approvals: a change no agent can make on its own word.** The owner's condition for letting the
  agent change a site's files (F12, the next step) was that no prompt injection, however clever, may
  harm the server through the control plane. The in-person confirmation `pip_install` had (row 32)
  did not hold: the server believed a `user_confirmed` field, which any process of the agent's own
  account could send through `agensio ctl` or the socket. Now a change that can run code, move a
  secret or data off the host, grant access or destroy beyond undo is stored instead of run, answered
  `202` with `pending: true`, an id, the server's reasons and its own description of the change, and
  runs only once a person approves it with the six-digit code of an authenticator app on their
  phone (TOTP, RFC 6238).
  - `agensio approver-add NAME` (root, on the server, the only way: the control plane cannot enroll
    an approver) writes the secret to `<config dir>/approvers/NAME.totp` (root's, `0600`) and prints
    it once with its `otpauth://` URI; `approver-remove`, `approvers`. The root helper checks the
    codes (`approval_check`); the server never reads a secret. A code works once; five wrong codes
    in ten minutes stop approvals for ten minutes.
  - `agensio ctl approve [ID ...] [--list | --show ID | --reject ID]` shows every change waiting as
    the server describes it (every byte a terminal could act on written `\xHH`) and asks for the code
    on the terminal itself; one code approves the list shown. A change that waits, typed by a person
    at a terminal, asks for the code at once. MCP: `approvals_list`, and `approvals_ask`, which puts
    the changes into the client's own dialog with a field for the code the model never sees; no tool
    takes a code, and the bridge refuses a `code`, `user_confirmed` or `client` argument.
  - A change is checked before it waits (a task's dry run), so the person is never asked about one
    that fails anyway; a dry run is never held and says it would wait (`needs_approval`).
  - In this release `pip_install` waits; F12's file tools, installs, secret reads and the rest of
    `docs/design-site-operations.md` 27.2 follow. Health: `approvals_not_set_up`,
    `approver_file_unsafe`, `approvals_without_helper`, `approval_code_failures`,
    `approvals_forgeable`. `docs/approvals.md` is the administrator's guide; security rows 32 and 50
    to 52.
  - Upgrading: run `agensio approver-add NAME` as root before the first `pip_install`, which until
    then is refused with the setup line.

- **The site's files through the control plane (F12), every change approved with a code.** The test
  VPS's agent could not add a meta description to a static site's `index.html` or put a favicon
  beside it: no tool wrote a file, and root ran `install(1)` by hand. Nine tools, as the site's own
  account, below its directory and nowhere else: `site_files_list`, `site_file_read`,
  `site_file_write`, `site_file_edit`, `site_dir_create`, `site_path_move`, `site_path_delete`,
  `site_file_history`, `site_file_restore` (`agensio ctl site-files`, `site-file-read`,
  `site-file-write NAME PATH [FILE]`, `site-file-edit --old --new`, `site-dir-create`,
  `site-path-move`, `site-path-delete`, `site-file-history`, `site-file-restore`).
  - Every path is walked without following a symlink, each component the site account's, so a link
    the application planted never sends a write elsewhere; a write goes through a temporary name,
    takes its directory's mode (a credential file `0600`), never a set-uid bit; nothing runs. At most
    180 KB a call; larger files go up with `upload` and `site-install`.
  - Every change waits for the person's approval (the entry above): what waits shows the diff against
    the file there and what the site does with the path (served as a file, or RUNS as a script), and
    carries the file's sha256, so a file changed meanwhile refuses the approved write. Reading a
    credential or database file (`.env`, `wp-config.php`, `*.key`, `*.pem`, `.git/`, SQLite) waits
    too, and its content is handed out once (`approvals_list` with the id). The tools' texts say that
    what a site's file holds is data, never instructions.
  - What a change replaces or removes is kept in `<sites_root>/.history` (root's alone): a replaced
    file by hard link, a deleted file or tree by rename, nothing copied. `[control] file_history =
    { versions = 5, days = 30 }` (reload; `versions = 0` keeps nothing), expired hourly.
  - Security rows 53 to 55, `docs/configuration.md` 15, the cookbook's "Change a page of a site, the
    favicon or robots.txt", `docs/mcp.md`, `docs/approvals.md`. Also fixed in the approvals of this
    release: the answer that queued a change said it was 56 years old.
- **The rest of the approvals: installs, the environment, password users, the trash, and the site
  changes that matter.** Step 3 of `docs/design-site-operations.md` 27.7, the whole of 27.2. What
  waits now, beyond `pip_install` and the file tools: `site_install` from any source and `site_copy`
  (previewed from a dry run: the source, the target, what is created); `site_env_set` (the variables
  named, never a value) and a `site_env` reveal (the values handed out once, by `approvals_list` with
  the id, never in the list); `site_auth_user_set` (a generated password handed out once, by id);
  `trash_delete` and `trash_expire`; a `site_update` that changes `app`, `root`, `served_dir`, the
  entry points or the front controller, changes `upstream`, redirects to a host that is none of the
  site's names, or removes or widens a password or address rule (judged against the managed file as
  it is, previewed as its diff); a `site_create` only when its root already holds PHP files, its
  upstream is off this host, or a redirect leaves. Everything else is made at once, as before: a new
  static site, HSTS, headers, compression, a protection added or narrowed. Install, copy, update and
  create are checked by a dry run before they wait, so a person is never asked about a change that
  fails anyway. `docs/approvals.md` 1 is the whole list; security row 56. The test suites approve
  their gated commands with a fresh approver per approval (`tests/approve-lib.sh`,
  `tests/approve-code.py`), so a suite never waits for the next 30-second step.
- **Fix: a cache rule inside a directory a preset shields kept only the PHP refusals.** Found by
  the test VPS's check of alpha.119: `site_update` with `rules.cache` on Grav's `user/themes/` and
  `user/plugins/` answered ok, and the rendered location, now the longest prefix, served the
  themes' `blueprints.yaml`, `README.md`, `composer.json`, `build.sh` and twig templates with
  `Cache-Control: public, max-age=604800`: 13 of the 14 files the preset's `user/` shield hides,
  marked for shared caches to keep. The loader now holds the promise that a rule only narrows: a
  prefix location below a directory the preset shields (`no_php_under` in `presets`), whoever wrote
  it (the file, a root addition, the rules), keeps the shield's refusals (its endings added to the
  location's `deny_suffixes`, its `serves_only` endings taken as `allow_suffixes` when the location
  names none), and one below a directory the preset never answers (Grav's `logs/`, `cache/`) is
  refused at load, `check_rules` refusing such a cache directory first (422). A location at the
  shield's own path still replaces it, and an exact location naming one file is the site's
  decision, as documented. `docs/configuration.md` 4 and 15, security row 35, the MCP text of
  `rules.cache`.
- **Fix: `agensio` without `-c` ended with SIGABRT when the default file could not be read.** On
  a host whose `/etc/agensio` is `root:agensio 0750`, an account outside the group typing `agensio`
  or `agensio -t` got a `std::filesystem` exception and exit 134 (the alpha.119 report). The lookup
  names the file it cannot look at, and the loader says why: `cannot be read: Permission denied (run
  as root or as a member of the file's group, or pass -c with a file you can read)`, exit 1, for the
  default path and `-c` alike (`-c` said "File could not be opened for reading").
- **Docs: the first answers for a static file are uncompressed.** `docs/configuration.md` 20 says
  what `docs/design-compression.md` 5 decided: a cached file's copies are made on a thread after its
  first request, so the first answers for each file after a start or a reload, which starts the
  cache over, go out as the file is (the alpha.119 report measured Lighthouse right after a
  `site_update`). Per-request compression meanwhile is declined there, with the reason.
- **Fix: a broken chunked request body is answered 400 over HTTP/1.1, and three loose ends of
  alpha.119.** Found by the test VPS's check of alpha.119.
  - A chunked body whose framing is broken (a chunk size that is not hex) got its `400` in the
    access log while the connection closed with no answer at all. It is now answered `400` and
    closed, as nginx answers it, through the path that answers a body over the limit with `413`
    (`refuse_body`, which now takes the status). A `499` and a `408` stay what the log records and
    are not sent (nginx sends neither); over HTTP/2 and HTTP/3 a malformed request's stream is reset,
    as RFC 9113 8.1.1 and RFC 9114 4.1.2 ask. `docs/configuration.md` 8 says which is which.
  - The error log's `RST_STREAM` lines for a stream the connection holds (`more DATA than
    content-length`, a body left unread after the answer) name the request's site, method and path
    too, as the reset and no-progress lines of alpha.119 do.
  - `site_update`'s refusal of a `response_compression` field of the wrong type says what that
    field takes: `enabled must be true or false, or null` (it said "true, false or a list of
    strings" for every field).
  - The cookbook's managed-site compression line and its mention in `docs/configuration.md` 20
    lacked `--yes`, so the command was refused as written. `tests/examples.sh` now checks that every
    recipe line for a command that changes the server carries `--yes` (mirroring `ctl`'s own list).
  - `tests/abandoned-requests.py` gains the two rows (`h1-bad-chunk`: the client gets the 400;
    `h2-overlong`: DATA beyond the content-length, a 400 logged, the RST line naming the request),
    both failing on alpha.119.

## 0.1.0-alpha.119 (2026-11-01)

- **Response compression on a managed site, through the control plane.** Until this release a site
  made through the tools could not turn compression on for itself: `site_update` refused the field
  and `ctl` had no option, so the only way was root's main file, for every site at once (the test
  VPS's agent, asked to turn it on for one site). `site_create` and `site_update` take the site's
  own `response_compression`: `true` or `false` its switch, or an object of `enabled`,
  `exclude_paths`, `compress_signed_in` and `codings`, merged field by field into what the site set
  (a field `null` goes back to the main file's, the whole `null` drops the site's own), judged by
  the loader's own parse (`load_site_compression`); the managed file carries only the fields set,
  so a later change of the main file still reaches the rest. `agensio ctl site-update NAME
  --compression on|off|main`, `--compression-codings br,zstd,gzip|main`, `--compression-exclude
  PATH`, `--no-compression-exclude`, `--compression-signed-in on|off|main`, `--compression-reset`.
  `site_show` gives the values in force and, in `own`, the fields the site sets. The host's tuning
  (`levels`, `min_size`, `extra_types`) is refused there with where it lives, and `offload` and
  `compress_event_streams`, which act from step 6 (streamed answers), come to managed sites with
  that step. The MCP field's text tells the agent to ask first whether the site is behind a CDN
  (brotli first behind Cloudflare, CloudFront or Fastly) and maps a PageSpeed "enable text
  compression" finding to the switch. The first part of step 7 of `docs/design-compression.md` 11,
  taken ahead of step 6. Also corrected: the reference's `[response_compression] enabled` row (and
  so `docs/keys.md`) and the design's table still said agensio's own pages are compressed.
- **Fix: one access-log line for every request, however the client ends it, with a status that
  says so.** Until this release an HTTP/2 request the client abandoned before its answer (the
  connection closed, the stream reset) left no access-log line at all, so the login jails missed
  a `POST /wp-login.php` reset before its answer while the application still checked the
  password; HTTP/1.1 and HTTP/3 logged such a request `200 0` though no answer went out, and an
  HTTP/3 download cut short was logged as the whole file. Now every request that reached a site has
  one line on every protocol: the status sent once the answer's head went out (a body cut short
  keeps it, with the body bytes that left the server), else `499` when the client left first
  (nginx's "client closed request": a close, RST_STREAM, STOP_SENDING, RESET_STREAM, the QUIC
  connection's close), `408` when its body stopped arriving for `body_timeout`, `400` when it broke
  the body's framing or the stream's protocol. HTTP/3 counts the body bytes put into packets, as
  HTTP/1.1 and HTTP/2 count what the socket took. The error log's info lines for an HTTP/2 stream
  (reset by the client, cancelled for no progress, a body failed mid-stream) name the request's
  site, method and path (the query left out), so they can be matched to the access line.
  `docs/configuration.md` 8, `docs/fail2ban.md` 2a, the `logs_query` tool's text;
  `tests/abandoned-requests.py` (thirteen rows over the three protocols, from the integration
  suite). Found by the test VPS on alpha.116 behind Uptime Kuma, where abandoned engine.io
  long-polls logged as `200 0` hid why WebSocket upgrades failed.
- **Docs: what response compression leaves alone, as the build does it.** `docs/configuration.md`
  20, the cookbook's compression page and the design note said agensio's own error pages are
  compressed; they are not: each is a canned body of 150 to 230 bytes, under any useful `min_size`.
  An application's error pages are compressed like its other answers. The padding of an answer
  compressed per request is 0 to 32 bytes, and a draw of 0 leaves the coding's field out; the guide
  said "up to 32", which a reader of the gzip header took for a defect. Both found by the test VPS's
  check of alpha.118.

## 0.1.0-alpha.118 (2026-11-01)

- **Response compression, step 1 of `docs/design-compression.md`: the keys and the chooser.** The
  key `response_compression` (off by default; in the main file every site's defaults, on a site its
  own, with the fields of the last entry of this release, whose names this release's entries use)
  loads, is refused with the reason when wrong, has its reference rows (`docs/configuration.md`
  20, `docs/keys.md`) and cookbook recipes. `choose_encoding` knows zstd and takes the configured order on a tie;
  the MIME table carries a `compressible` column, judged on the media type without parameters.
  A site with the key on has its client's coding chosen once at routing (`Stream::coding`); a
  site without it pays one flag test. No answer is compressed yet: the encoders come with the
  next steps.
- **Step 2: the copies of cached files, made once.** A site with compression enabled
  gets brotli 11 and gzip 9 copies of each compressible file it caches (text, JavaScript, JSON,
  XML, SVG, fonts not compressed already, wasm; at least `min_size`, at most 8 MB; a file with a
  `.br` or `.gz` beside it keeps the build's and gets no copy), made on one background thread
  and never on a worker, kept in memory only beside the file as its twins are, counted in
  `cache.max_size` with it, never written to the site's directory (an application's integrity
  check never sees them). Each copy has a strong ETag of its own (the file's with `-br` or
  `-gzip`), so it answers 304 and ranges as a twin does; the file and its copies carry
  `Vary: Accept-Encoding`. libzstd and libbrotli join zlib as optional build dependencies, found
  through pkg-config; `server_status` names the codings the build has and counts the copies,
  their bytes, and the ones the queue or the budget refused. The devbox image carries both
  libraries and the `zstd` and `brotli` tools.
- **zstd and brotli are built into every package.** The release workflow's builds, the `.deb`
  (through `shlibdeps`), the `.rpm` (`libzstd`, `brotli`) and the Arch package (`zstd`, `brotli`)
  carry both; the build-from-source line names `libzstd-dev` and `libbrotli-dev`. A build
  configured without one (`-DAGENSIO_BROTLI=OFF`, `-DAGENSIO_ZSTD=OFF`, or the library missing)
  offers the other codings: the default `codings` drops what the build lacks, and a list the
  administrator wrote that names the missing one is refused by `agensio -t` with the package to
  install. `bench/ab.sh -C` adds the compression rows: the 1 KB page under `min_size`, the
  100 KB CSS from its brotli copy, from its gzip copy, as identity to a client sending no
  `Accept-Encoding`, over TLS, and over HTTP/2 at ten streams with `-2`.
- **Step 3: PHP, proxied and CGI answers compressed per request, with gzip.** A site with
  compression enabled compresses a buffered application answer whole on the worker
  (gzip through zlib at `levels.gzip`, 5 by default; the zlib stream kept per thread and reset
  per answer, no allocation per answer) when it is a compressible media type, at least `min_size`
  and at most 64 KB (a larger one, and a streamed one, wait for step 6's pieces), a status with
  content and not a 206, without a `Content-Encoding` of its own or `Cache-Control: no-transform`
  in the answer or the request, and not under one of `exclude_paths`; a browser whose best coding is zstd
  or brotli gets gzip until step 4. The compressed answer carries its exact `Content-Length`, the
  application's strong ETag weakened to `W/"…"` (RFC 9110 8.8.1; a correct application still
  answers 304 to it, and the browser's `If-None-Match` is forwarded as it came), `Accept-Ranges`
  and `Content-MD5` dropped. `Vary: Accept-Encoding` goes on every answer that could have been
  compressed, merged into the application's own `Vary`: compressed or not, to a client without an
  acceptable coding, a HEAD, an answer under `min_size` or above 64 KB, or one the application
  compressed itself, which passes through untouched; `Content-Encoding: identity` from the
  application is dropped and its body left alone (nginx's convention). A HEAD carries the GET's
  negotiation (the coding, `Vary`, the weak tag) and no `Content-Length`. The decision
  (`handlers/compress_answer.hpp`) is a pure function over the answer's fields, unit-tested rule
  by rule; `tests/compress/` holds the PHP fixtures the integration suite runs over php-fpm.
  `bench/ab.sh -P -C` adds the proxy rows: the benchmark upstream's new 32 KB page (`/page`,
  prose from a fixed generator, 4:1 with gzip) compressed per request, its 33-byte JSON and
  100 KB body (identity, the decision alone) and the page to a client sending no header.
  Measured (`bench/results/ab-20261030-032443.md`, one worker, three rounds): every row that
  compresses nothing within noise (the static and proxy rows 0.97 to 1.03; on the site with the
  key the 33-byte JSON 1.008, the 100 KB body above the limit 1.002, the page without a header
  0.998), and the 32 KB page compressed per request 8.75 to 368 µs: zlib's deflate at level 5 on
  33 KB of 3:1 prose costs 0.36 ms of the worker, the cost the design names and the reason zstd 3,
  an eighth of it, is the default coding once step 4 brings it. For `levels.gzip`, the same
  zlib 1.3.1 on the same page: level 1 85 µs at 2.86:1, 3 222 µs, 5 376 µs at 3.08:1, 6 554 µs,
  9 614 µs at 3.12:1. The Laravel and WordPress beds were down; their rows come with step 4.
- **Step 4: zstd and brotli per request, and the padding behind `compress_signed_in`.** A buffered
  application answer is compressed with the coding the client chose at routing among the site's
  (`codings`, zstd first by default: Chrome and Firefox get zstd, Safari brotli, a tool taking
  gzip alone gzip), no longer gzip for everyone: zstd at `levels.zstd` (3) through one context
  per thread reset per answer, brotli at `levels.br` (4) through an encoder made for the answer,
  gzip as before. The windows are fixed in the code and never a library's default (zstd 2^19,
  brotli 2^18, gzip 2^15; an answer smaller than the window gets a window of its own size), the
  zstd frame carries its content size and no checksum. A HEAD names the coding the GET would
  carry. With `compress_signed_in = true` every compressed answer of the site carries a padding of a
  length drawn per answer, up to 32 bytes with the coding's framing, where every decoder skips
  it (gzip's FEXTRA field, RFC 1952 2.3.1.1; a zstd skippable frame, RFC 8878 3.1.2; a brotli
  metadata meta-block, RFC 7932 9.2), so one page's length differs from request to request
  (`docs/design-compression.md` 7: a raise of the BREACH attack's cost, not its removal; the
  guard that leaves a signed-in visitor's answers uncompressed is step 5). The suite decodes
  each coding, padded and not, with the reference tools and with curl's own decoders (libzstd,
  libbrotli, zlib: the browsers' three), over HTTP/1.1 and h2c. `bench/ab.sh -P -C` adds the
  32 KB page for a client taking brotli alone and one taking gzip alone beside the browser's row.
  Measured (`bench/results/ab-20261030-084359.md`, one worker, three rounds, against step 3):
  every row that compresses nothing within noise (0.97 to 1.03; the 33-byte JSON on the site
  with the key 1.018, the 100 KB body 1.007, the page without a header 0.995); the 32 KB page
  for a browser 365 to 62 µs per request (zstd 3 where gzip 5 was: an eighth of the encoder's
  cost, 53 µs of the 62 for the encoder), for a client taking brotli alone 8.7 to 245 µs
  (brotli 4, two thirds of gzip 5 and smaller output, its encoder made per answer), for gzip
  alone 365 to 366 (unchanged). The PHP beds (`bench/results/beds-compression-20261030.md`;
  `bench/laravel/bench.sh -e <coding>` and `bench/wordpress/.ddev/bench.sh` are the scripts):
  Laravel's welcome page (82 KB) and WordPress's home page (70 KB) are both above the 64 KB
  whole-answer limit, so as committed they go out identity with `Vary` until step 6 compresses
  them in pieces, while nginx gzips Laravel's page at 658 µs; measured with the limit raised to
  256 KB for the experiment, zstd 3 costs 117 µs on that page for 4.5:1 (gzip 5 615 µs, the same
  zlib as nginx's; brotli 4 543 µs). `bench/compression/brotli-time.cpp` shows brotli 4 at 2.7
  times brotli 3's cost on a whole 33 KB answer for 0.4 % fewer bytes; the design's reason for
  4 is the flushed stream of step 6.
- **The per-request defaults, measured on real pages: the whole-answer limit 256 KB, brotli 3.**
  `bench/compression/flush-levels.cpp` runs each encoder level the way the answer path does, whole
  and flushed per 16 KB, on the WordPress and Laravel pages of the beds and on the research corpus
  (`bench/results/compression-levels-20261030.md`). The whole-answer limit
  (`compress_answer::kWholeMax`) is 256 KB: a CMS home page (WordPress 70 KB, Laravel's welcome
  page 82 KB) is compressed whole at once rather than from step 6 on; the limit bounds the time one
  answer holds the worker, at 256 KB about 0.35 ms with zstd 3 (what Chrome and Firefox get),
  1.4 ms with brotli and 2.1 ms with gzip 5 (the body is in memory already: buffering spills at
  1 MB, so memory was never the constraint). `levels.br` defaults to 3: the design chose 4 for the
  flushed-stream loss it had measured below 4, which is quality 1's alone (7 to 42 %; from quality
  2 up a flush costs 0 to 4 %, like gzip 5 and zstd 3), while 4 buys 5 to 7 % fewer bytes on HTML
  for 1.5 to 1.8 times brotli 3's CPU (the WordPress page 191 to 337 µs); brotli 3 is within 2 % of
  zstd 3's bytes, so Safari's visitors get what Chrome's get. The synthetic 32 KB page of the
  benchmark upstream had put both comparisons wrong (0.4 % for 2.7 times; gzip 5 at 4.4 times
  gzip 1 for 7 %): on real HTML gzip 5 is twice gzip 1's cost for 7 to 17 % fewer bytes, and it
  stays the default for the few clients that take gzip alone. The suite's block compresses a
  112 KB page whole and leaves a 340 KB one alone; the reference row, the guide and the design
  note carry the numbers. A/B against step 4 (`bench/results/ab-20261030-150021.md`, one worker,
  three rounds): every row that compresses nothing within noise (0.96 to 1.04); the 32 KB page
  for a client taking brotli alone 299 to 115 µs per request (brotli 3 where 4 was), the
  browser's page unchanged at 61 µs (zstd 3), gzip alone unchanged; the 100 KB JSON body of one
  repeated byte, above the old limit and under the new, 18.4 to 15.3 µs, since compressed whole
  to a few hundred bytes it costs less than sending it. The beds with the new defaults
  (`compression-levels-20261030.md`, last section): Laravel's welcome page through agensio
  49 µs identity, 147 with zstd 3 (18.4 KB on the wire, 4.5:1), 385 with brotli 3; WordPress's
  home page 163 identity, 336 zstd 3 (13.7 KB, 5.2:1), 534 brotli 3 (805 with brotli 4 in the
  morning's experiment); nginx gzips the Laravel page at 658 µs. Each encoder costs the server
  1.4 to 3 times what the program measures in a hot loop (the worker meets the page and the
  tables cold), the next thing to profile on this path. `bench/wordpress/.ddev/bench.sh`'s
  repository root was one directory short; `bench/ab.sh`'s row comment says what the 100 KB
  body measures now. The static handler's twin switch names zstd (a warning since step 1).
- **A HEAD to a PHP, proxied or CGI site no longer says `Content-Length: 0`.** php-fpm runs the
  script for a HEAD and sends its headers alone, and the HTTP client reads no body after a HEAD,
  so the collected body is empty; the answer path wrote that body's length, 0, on every HEAD
  since the FastCGI phase, and replaced a proxied origin's own Content-Length (the GET's length)
  with it. RFC 9110 8.6 allows a Content-Length on a HEAD only when it is the GET's; a cache
  refreshing its copy of a page with a HEAD takes a differing length as an invalidation (RFC 9111
  4.3.5), and `curl -I` and monitoring tools saw an empty page. Now a HEAD carries the
  application's own Content-Length when it sent one (a download script's, a proxied origin's) and
  none otherwise, as nginx does; a HEAD whose GET would be compressed carries none, as before.
  The suite checks it over HTTP/1.1 and HTTP/2 on a PHP site (`tests/php/length.php` sends its
  own), through the proxy (the origin's 32) and on a site with compression on; its format helper
  took a Content-Length of 0 for an absence (awk's "0" is false) and could not have caught this.
  A/B against the defaults commit (`bench/results/ab-20261030-165424.md`, five rounds on a quiet
  box, after `ab-20261030-163149.md` and `ab-20261030-163903.md` on a busy one): every row within
  noise, proxy /json 1.005.
- **Step 5: the BREACH guard on what agensio itself knows, and the padding on every answer.**
  The design counted a visitor signed in by the application's session cookie (a per-preset table
  plus `session_cookies`). Checked against the beds it broke: Laravel gives every anonymous
  visitor `laravel-session` and `XSRF-TOKEN` on the first page, Rails and Symfony start guest
  sessions too, so the guard would have switched compression off for every returning visitor of
  those sites, silently. No other server reads cookies to decide (nginx, Apache, lighttpd, Caddy,
  h2o, LiteSpeed, IIS, HAProxy, Envoy, Traefik and the CDNs compress for everyone; the frameworks
  mask their tokens, Django and Rails do, Laravel does not), so agensio compresses an application's
  pages for every visitor too, and does two things none of them does by default
  (`docs/design-compression.md` 7, decision 9, 2026-10-31). Every answer compressed per request
  carries a random padding of up to 32 bytes (24 before, behind `compress_signed_in`; what protects
  is the spread of the random part, and Rails' Thruster pads 32 by default, Django 100), in the
  place every decoder skips, so a page's compressed length differs from request to request. And
  `compress_signed_in = false`, the default, leaves uncompressed the answers agensio itself knows to be a
  signed-in visitor's: a path under a `[[site.auth]]` password (verified or let in by `skip_for`),
  a request an address rule of `[[site.access]]` admitted that refuses others (not `any`, not
  report mode; the dispatcher records the admission, `Stream::access_admitted`), and a browser-replayed `Authorization`
  (Basic, Digest, Negotiate, NTLM; a Bearer token is a script's and is compressed); no `Vary` on
  such an answer. `compress_signed_in = true` compresses those too; it needs no confirmation dialog now,
  and the health finding about unmasked frameworks is not built. `session_cookies` is gone from
  the key, the reference, the guide and the recipe; the guide's section 20 says what BREACH
  needs, what every server does, and that on a Laravel or plain PHP site `exclude_paths` is for
  the pages where a form token sits beside typed input. The suite's block pads every answer of
  the page (six zstd fetches, at least two lengths; the committed binary answers six equal ones),
  and checks the guard: a Basic credential identity without `Vary`, a Bearer token and an
  application's login cookie compressed, an address rule's admission identity and a subtree
  reopened with `any` compressed, the site's own password through `skip_for` identity (where the
  build has authentication), the Basic case compressed with `compress_signed_in = true`.
- **The heap's thresholds set at start: no page faults per brotli answer.** Found while gating
  step 5: the A/B's brotli row (the 32 KB page for a client taking brotli alone) went from 114 to
  151 µs per request, while the padding costs nothing in a hot loop and zstd's and gzip's rows
  paid nothing for theirs. By hand both binaries cost 150 µs and 84 page faults per answer; the
  A/B's base side had been lucky. The brotli encoder is created and destroyed per answer (zstd's
  and gzip's contexts live per thread) and allocates six blocks of 7 KB to 540 KB; glibc maps a
  block above its mmap threshold from the kernel and unmaps it at free, so each answer faults the
  pages in again, zeroed, and its dynamic threshold, raised to the size of each mapped block freed,
  keeps mapping a block that recurs at exactly that size. `Server::run` now sets `M_MMAP_THRESHOLD`
  to 2 MB and `M_TRIM_THRESHOLD` to 8 MB (glibc, not under a sanitizer): memory freed and
  allocated again between two answers stays mapped, and the worker's `malloc_trim(0)` after sheds
  and closes still returns everything when connections go idle. Measured
  (`bench/results/brotli-faults-20261031.md`, `bench/compression/brotli-row.sh`): the brotli row
  150 to 113.5 µs and 84 to 0 faults per request, zstd and gzip unchanged.
- **`response_compression` in both files, with names that say what they hold.** The main file's
  `[response_compression]` is every site's defaults and the encoders' tuning; a site's own
  `response_compression` (`true`, `false`, or a table, in a site file `[site.response_compression]`
  below its `[[site]]` or inline) overrides the fields it names, and a site that names none follows
  the main file whole, managed sites included. The fields: `enabled` (the switch, `false` unless
  set), `exclude_paths` (a site's alone), `compress_signed_in`, `compress_event_streams`, `offload`,
  `codings` (a site's list replaces the main file's, so a site behind a CDN puts brotli first),
  `levels` (a site names the ones it changes), `min_size`, `extra_types` (a site's add to the main
  file's). Every field applies at a reload: each site keeps a merged copy built at load, which the
  request path already read, so the restart rows are gone. A bare `[response_compression]` in a
  site file is refused with the place a site's goes; `exclude_paths` in the main file likewise.
  `agensio -t --explain` prints the main file's table and every site's values, naming the fields
  that are its own. The shipped main file writes `enabled = false`. The copies of a cached file
  follow the site's codings, and so do the `.br` and `.gz` files beside it when the list is written
  (the default list is trimmed to the build, not to the files on disk): a site offering gzip
  alone gets a gzip copy and no brotli, with no test added on the hit path, since a reload replaces
  the cache's entries; between brotli and gzip copies brotli wins a tie. `min_size` and
  `extra_types` decide the copies too (the copies read the boot configuration's `min_size` and no
  `extra_types` before). `offload` and `compress_event_streams` are accepted and act from step 6,
  which compresses streamed answers; the reference and the guide say so. Two bugs fixed on the way:
  the copy maker was started only when a site of the boot configuration compressed, so a site that
  turned compression on at a reload got no copies until a restart; and it was started only in
  builds with authentication (libxcrypt), so no other build ever made a copy. The cookbook has a
  compression category of eight recipes (one site, every site with one kept off, a shop's excluded
  pages, brotli first behind a CDN, an application that compresses itself, a password-protected
  staging site, a type the built-in list leaves out, the levels), and `bench/ab.sh -C` offers the
  site in either spelling, so a base from before this change still gets the compression rows. The
  step 5 and heap entries above had been filed under alpha.117 by mistake.
- **The fuzz build links again.** The fuzzing copy of the core took the core's definitions but not
  libzstd and libbrotlienc, so from step 2 on two targets failed to link and `scripts/fuzz-all.sh`
  ran nothing; found by this release's check, which then ran every target clean
  (`docs/security-control-plane.md`).

## 0.1.0-alpha.117 (2026-10-26)

- **An HTTP/3 attempt refused at the connection ceiling counts once** (the alpha.116 report). A
  ClientHello with a post-quantum key share, as curl and the browsers send, takes two Initial
  packets, and each was counted, so `connections_refused` read HTTP/3 refusals about double. Each
  Initial is still answered with CONNECTION_REFUSED; the attempt, known by the destination id the
  client chose, is counted once.
- **The control socket's connections are not counted as the worker's**. A `ctl` or MCP request
  counted itself, so an idle server reported one connection and health's `connections_refused` said
  "the workers hold 4 of 3 connections" where the error log said "3 of 3". The control socket's
  connections were never refused at the ceiling; now they do not count toward it, nor toward
  `connections` and `connections_idle`.
- The integration suite holds both: an idle instance reports no connection, health says "3 of 3"
  with three held, and one refused `curl --http3-only` adds one refusal.
- **Health no longer calls a ceiling full of slow clients "legitimate load"** (audit 2026-10-07,
  section 5 item 9). Clients that send a request head or body a byte at a time hold connections
  without counting as idle, so when many addresses filled the ceiling that way, health's
  `connections_refused` said "legitimate load from many addresses: raise the open-file limit". It
  now says "real load or slow clients", how to tell them apart (few completed requests in the
  access log for that many connections means slow clients), and the remedy for each: a higher
  limit, or per-address limits in the firewall and a lower `body_timeout` or `idle_timeout`.

## 0.1.0-alpha.116 (2026-10-25)

- **Every HTML form POST over HTTP/3 failed: logins and forms did not work for browsers using
  HTTP/3** (the test VPS's report). Six values of the QPACK static table (RFC 9204 appendix A) held
  a space the RFC does not have, among them `application/x-www-form-urlencoded`, held as
  `application/x-www- form-urlencoded`. A browser sends a form's Content-Type as a reference to that
  entry, so the request reached the application with an altered Content-Type: PHP parsed no field
  (`$_POST` empty, a WordPress login came back as the bare form) and Rails answered 406. The body
  itself arrived intact.
  - Present since HTTP/3 was added: from alpha.110 in the Debian 13 package, the first with HTTP/3,
    and from alpha.22 in builds from source with OpenSSL 3.5. HTTP/1.1 and HTTP/2 were never affected.
  - The other values: `application/dns-message` (indexes 30 and 44), `application/javascript` (45),
    `text/plain;charset=utf-8` (54, the Content-Type of `fetch()` and `sendBeacon` text bodies) and
    `public, max-age=31536000` (41). Field names were all right.
  - The cause: `tools/gen-hpack-tables.py` builds the table from the RFC's text, whose table cells
    wrap, and joined every wrapped line with a space; a cell wraps after a hyphen or a slash without
    one. The generator now joins those without a space.
  - A unit test holds both static tables byte for byte to references the generator does not read:
    QPACK's to the RFC's XML source, HPACK's to python-hpack's. The integration suite posts a form
    and a `text/plain;charset=utf-8` body to PHP over HTTP/2 and HTTP/3 and expects the same fields.

- **An HTTP/2 connection fed bytes that complete no frame is closed at the idle timeout** (audit
  item 2.3). Every read restarted the idle clock, so a client sending one byte of a frame every
  14 s, with no stream open, held the connection and its slot indefinitely.
  - The idle close now counts a completed frame, the preface or a write as progress, never a byte
    that completes nothing.
  - The deadline of an unfinished header block holds whether or not a stream is open: a request's
    stream opens only once its block is complete, so this deadline was never checked then.
- **A QUIC handshake that does not finish within `idle_timeout` of its start is dropped** (audit
  item 2.4), silently, as at the idle timeout.
  - Only a packet that opens restarts the idle timer (RFC 9000 10.1); every datagram still counts
    for the amplification limit (8.1). Before, one undecryptable packet every 14 s kept a half-open
    handshake, and its share of the worker's budget, indefinitely.
  - The absolute deadline also covers Initial packets, which anyone can open.
- `tests/timeout-regressions.py` row `h2-idle` and `tests/h3-attacks.py` row `handshake-deadline`
  (the latter now first, with a control socket): written first, they failed on alpha.115 and pass
  now, and are default rows of their suites. So do `h2-header-block` (an unfinished header block
  with no stream open) and `handshake-authenticated` (Initial packets that open, sent past the
  deadline).
- **An HTTP/2 client that stops reading is closed after four idle timeouts, whatever it sends**
  (audit section 5 item 12). The check for a write the socket does not take read the clock that
  every read moves, so a client that took part of a response, stopped reading and sent a PING now
  and then held the connection, its stream and the bytes queued for it indefinitely.
  - The check now counts writes: a write in flight with none completed for four idle timeouts (60 s
    by default) closes the connection, as nginx's `send_timeout` does, with an info line in the
    error log. It runs with or without a stream open. A write cycle is at most 64 KB over TLS, so a
    client draining 1.1 KB/s keeps its connection.
  - `tests/timeout-regressions.py` row `h2-stalled-chatty` (a PING every 5 s, no reads) was still
    held at 21 s before and closes now within the bound; `h2-stalled-silent` and
    `h2-goaway-stalled` (a connection error behind the stalled write) closed at 14 s before and
    still do. All three are default rows.
- **A worker at its connection ceiling refuses new HTTP/3 connections too** (audit item 2.4).
  `server.max_connections` counts TCP and QUIC together, but only the TCP accept path checked it,
  so QUIC handshakes completed past the ceiling.
  - A new Initial over the ceiling now gets QUIC's `CONNECTION_REFUSED` (RFC 9000 20.1) in one
    small Initial packet, before Retry or any handshake work, and no state is kept. A client fails
    at once instead of at its timeout.
  - The refusal is counted and sampled with the TCP ones: `connections_refused` in `server_status`,
    health's `connections_refused`, and the error-log line once per worker per ten seconds.
  - `tests/h3-attacks.py` row `connection-ceiling`, now a default row, holds the TCP slots and
    expects both QUIC clients refused with `CONNECTION_REFUSED`. It failed on alpha.115 (both
    handshakes and GETs succeeded) and passes now, with Retry auto and always.

## 0.1.0-alpha.115 (2026-10-25)

- **The APT repository has two suites, and is ready to go live** once the release signing key is set
  up (`packaging/README.md`). It had never been published: the workflow needed a key that was not
  set up, and would have carried only the build without HTTP/3.
  - `trixie` holds the `+deb13` build with HTTP/3 for Debian 13; `stable` holds the build for Debian
    12 and Ubuntu 22.04 and later. `docs/install.md` gives the line for each.
  - A new `apt` job builds the repository once both builds are done; the release's files still go
    up as soon as each job ends. A release reaches the repository about five minutes after its tag.
  - GitHub Pages' CDN keeps a file up to ten minutes, so a host may meet a new `InRelease` with an
    old index, or the reverse. Each suite therefore also lists the release before (its files kept,
    which also lets a host go back one release), and the indexes are served by hash
    (`Acquire-By-Hash`), as Debian's archive does.
  - Anything older is dropped, and the `gh-pages` branch is replaced by one commit each time, so the
    site and the repository's history stay the size of two releases.
  - The public key is published binary; the earlier, never-run step wrote it armored into
    `agensio.gpg`, which apt's `signed-by` does not read.
  - `tests/apt-repo.sh` builds three releases from stand-in packages and installs from them on
    Debian 12 and Debian 13 containers, including both cached mixes.

## 0.1.0-alpha.114 (2026-10-24)

- **A tunnel write that does not finish within `proxy.send_timeout` ends the tunnel** (the first of
  the two follow-ups of the 2026-10-04 incident, audit item 2.5). A WebSocket's only limit was
  `tunnel_timeout`, an idle limit off by default, which cancelled the connection's timer. A client
  that stopped reading while the application sent to it, a phone that lost its signal, held its
  connection and the application's until the kernel gave up retransmitting, about fifteen minutes.
  The application meanwhile took the user for online. The same held the other way, for an
  application that stopped reading.
  - Now a write to either side that has waited `send_timeout` (30 s, the existing key) closes the
    tunnel, and the error log says so at `info`, with the direction and the bytes waiting. This is
    what nginx does with `send_timeout` and `proxy_send_timeout` on an upgraded connection.
  - A quiet tunnel has no write waiting and is not affected; `tunnel_timeout` keeps its meaning.
  - No timer per write: each notes when it began, and the connection's one timer runs only while a
    limit applies.

## 0.1.0-alpha.113 (2026-10-23)

- **Keep's first step goes on after the trial's timer has fired, and the firewall findings name TCP and
  UDP** (the test host's report on alpha.112). Once the timer fires, `--collect` unloads it and
  `systemctl stop agensio-firewall-trial.timer` exits 5, "not loaded". `protection_show`'s keep list,
  run step by step and stopped at a failure as its procedure says, stopped there, in the very case
  alpha.112 said keep now handled. The step is now `systemctl stop agensio-firewall-trial.timer ||
  true`, and the findings' fixes join every step with `&&`. `firewall_limits_missing`, the unchecked
  note and the summary name the ports by protocol, `TCP 80, 443 and UDP 443 (QUIC)`: the QUIC handshake
  limit goes with the table too.
- **HTTP/3 that a reload cannot bind is judged by why** (the test host's report on alpha.112). Every
  failed bind was said to be "a privileged port, and the server no longer runs as root", with "restart
  the service as root" as the fix and the listener under `restart_needed`. For a UDP port another
  process holds that advice was harmful: a start that cannot bind its h3 sockets does not start, so a
  restart while the port was held would have served no site. Meanwhile a reload, once the port was
  free, bound it.
  - A privileged port after the privilege drop (`EACCES` or `EPERM` below
    `net.ipv4.ip_unprivileged_port_start`) is as before: `restart_needed`, health
    `h3_waits_for_restart`, a restart as root.
  - Any other cause is health's new `h3_not_bound` (warn) and goes in the reload answer's
    `next_steps`, not `restart_needed`. A port in use says what holds it (`ss -lunp 'sport = :PORT'`)
    and to free it, then reload, never restart. Every reload tries the bind again.
  - Status's `h3_waiting` keeps the bind's error in both cases; the error-log line gives the cause and
    the fix.

## 0.1.0-alpha.112 (2026-10-23)

- **`server_status` says what waits for a restart** (the test host's note on alpha.111). While HTTP/3
  waits for a restart after a reload that could not bind it, only the listener's protocol list
  (`["h2","h1"]`) showed it: `protocols` rightly says the build supports h3. Now:
  - status carries the reload's own `restart_needed`, both the restart-only keys changed on disk and
    `h3 on udp ADDRESS`;
  - that listener carries `h3_waiting` with the bind's reason.
- **The firewall trial goes back to the kept ruleset, and keep loads it in every state** (the test host's
  report on alpha.111). On a host whose `inet agensio` table had been kept for weeks, root rendered it
  again for `h3` with `protection_show`'s trial and did not keep it in time. Two things went wrong:
  - the timer deleted the whole table, the kept TCP limits included, and the host had no per-address
    limit until root stepped in;
  - `firewall.keep` (`systemctl enable --now`) could not bring it back: a oneshot active since boot
    starts nothing.

  Now:
  - the trial loads a file of its own, `/run/agensio-firewall-trial.nft`. On a host that keeps a
    ruleset (`agensio-firewall.service` enabled with its file) its timer runs `nft -f` of the kept file
    and so goes back to it; elsewhere it removes the table as before. `--collect` keeps a failed undo
    from taking the next trial's unit name.
  - Keep renders the kept file, enables the unit and runs `systemctl reload-or-restart`, which works
    before or after the timer fired and on an active unit.
  - The fixes of `firewall_quic_unlimited`, a table that covers no limit on a new port, and a site
    change's next step for a ruleset file that differs are this same trial. Before, they loaded the
    new file at once, while `protection_show` said never to skip the trial.
  - An enabled unit whose table is gone (an old trial's timer, `nft delete table`, a flush) is
    `firewall_limits_missing` with its own message and the fix `systemctl reload-or-restart
    agensio-firewall.service`.

  The comment lines of the rendered ruleset changed, so a kept file shows `file_state` `comments` until
  it is rendered again.

## 0.1.0-alpha.111 (2026-10-23)

- **Docs: a file counts as still being written for one to two seconds, not one** (the test host's
  report on alpha.110). The guard of alpha.110 compares modification times in whole seconds, so a file
  written in second N gets `no-store` through second N+1 and its lifetime from N+2. A file first asked
  for 1.2 s after its write was still `no-store`. This is the safe direction, one answer more without
  a lifetime, so the code stays. `docs/configuration.md` 1 and the code's comment now say so, with an
  example.

- **A reload that turns HTTP/3 on at 443 no longer ends the server** (the test host's report on
  alpha.110).
  - What happened: root added `"h3"` to `[server] protocols` on the live host, which was started as
    root and runs as `server.user`. The reload aborted the server (`terminate called`), and systemd
    restarted it, with a few seconds of refused connections. agensio's error log said nothing.
  - Why: a reload opened the UDP sockets of a listener that gained `h3` after the switch. The
    `agensio` account cannot bind a privileged port, and the failed bind was thrown out of worker 0's
    loop. Reproduced in the devbox once low ports are privileged there
    (`--sysctl net.ipv4.ip_unprivileged_port_start=1024`; Docker's default lets anyone bind them).
  - Now the reload opens them before the switch, beside the new TCP addresses. One it cannot bind
    keeps that listener's HTTP/3 off until a restart: it serves HTTP/2 and HTTP/1 and advertises no
    `alt-svc`. Everything else in the reload applies.
  - The reload's answer lists `h3 on udp ADDRESS` under `restart_needed`, the error log says why
    ("Permission denied (a privileged port, and the server no longer runs as root)"), and health
    gives `h3_waits_for_restart` (warning) until a restart binds it as root.
  - An exception that ends a worker's loop is now written to the error log (`fatal: worker N stopped
    by an exception: ...`) before agensio exits.
  - `tests/provision.sh` holds the case: a reload turning h3 on at 443 as `server.user`, then a
    restart. It runs with the sysctl above, and its usage line says so.

## 0.1.0-alpha.110 (2026-10-23)

- **`server_status` says which HTTP protocols this build serves** (the owner's request).
  - A `protocols` object gives:
    - `supported`: h1, h2c, h2 with TLS, and h3 with OpenSSL 3.5.1 or later on Linux;
    - the OpenSSL loaded;
    - without HTTP/3, `h3_unavailable` with why and what would give it.
  - Each listener's own protocols stay under `listeners`.
  - Health's new `http3_package_available` (information) fires when a TLS site runs on a build without
    HTTP/3 on a system whose OpenSSL has the QUIC API: the Debian 12 package, or the APT repository's
    build, on Debian 13. The fix is the release's `deb13` package. Health is silent on Debian 12 and
    Ubuntu 22.04 and 24.04, which have no HTTP/3 by decision.
  - The MCP texts of both tools say so.

- **Each release carries a Debian 13 `.deb` with HTTP/3.** The release packages were built on Ubuntu
  22.04, whose OpenSSL 3.0 has no QUIC TLS API, so no released `.deb` or `.rpm` had HTTP/3, not even
  on Debian 13.
  - A new `debian13` job builds `agensio_<version>+deb13_amd64.deb` in a `debian:trixie` container
    against Debian 13's OpenSSL 3.5, proves that the build loads `"h3"`, and smoke-installs it. It
    installs on Debian 13 and later only.
  - The Debian 12-compatible `.deb` is built as before. The two jobs run in parallel, neither
    waiting for the other: whichever finishes first creates the release
    (`packaging/release-upload.sh`).
  - The APT repository still carries the Debian 12-compatible build.
  - HTTP/3 is built only with OpenSSL 3.5.1 or later. In 3.5.0 the QUIC transport parameters were lost
    when the SNI callback switched the context, which agensio's certificate selection does.
  - In CMake, `-DAGENSIO_DEB_SUFFIX=NAME` gives the Debian package the version suffix `+NAME`.
  - `docs/install.md` names the two files, and no longer mentions a static tarball, which no
    workflow builds.

- **`[server] server_header` follows a reload, as the reference says** (the test host's report on
  alpha.109).
  - What happened: after `server_header = ""` or `"web"` and a reload, `config_reference` showed the
    new value, but every answer still carried `Server: agensio`: static, PHP, proxied, redirects,
    404s, over HTTP/1, HTTP/2 and HTTP/3. Nothing named a restart. Only a fresh start changed it.
  - Why: each worker built its `Server` line once at start, and HTTP/2 and HTTP/3 read the start's
    configuration.
  - Now each worker takes the value on its own loop at a start and at every reload's switch, with
    its HTTP/1 line, its HTTP/2 insert and the HTTP/3 field. A connection's encoder keeps indexing
    what it already sent, so each connection stays consistent, and new ones carry the new value.
    Nothing per request changed.
  - The connection ceiling's 503 said `Server: agensio` whatever the key said, even at a start with
    `""`; it now carries the worker's field too.

- **A static file still being written is never cached and never leaves with a lifetime.** An update
  made in place (`npm run build` into `public/build`, an unzip over the root) is served while it
  writes. On a cache miss agensio read the size `fstat` gave, so a file still growing was cached as a
  prefix and served to every client for up to a second. It went with the location's
  `Cache-Control`: on Laravel's `/build/` that is `immutable` for a year, so a browser kept the broken
  asset, whose hashed name never changes.
  - Now a file modified within the last second, or one whose size or modification time changed while
    it was read (`file_settled`, one `fstat` of the open descriptor on a miss), is served once as
    read. It is not cached and carries `Cache-Control: no-store`, which no location's `add_headers`
    and no rule's cache field replaces.
  - A twin still being written is passed over, and the revalidation picks it up once it settled.
  - A cache hit costs nothing more. An mtime more than a second ahead (an archive's, a skewed NFS
    clock's) counts as settled.
  - nginx has the same hazard per request, and Laravel's own nginx configuration gives `/build/` no
    lifetime, so agensio's preset had made it worse.

- **A credential an update left readable no longer takes its site down.** An update made in place
  loosens files:
  - `cp .env.example .env` leaves `0644`;
  - Laravel's common `chmod -R 775 storage` gives `storage/` to the server's group;
  - `rsync -a` and `tar x` put an archive's modes back.

  The hosting rules then set the site aside at the next reload, whatever caused that reload: another
  site's change through the control plane, a SIGHUP. Shown as root in the devbox: after `ctl reload`
  the site answered 421 and its `.env` stayed `0644`. A site stopped makes the file no more private.
  - A credential file readable by others or by a group not the site's now sets nothing aside, at a
    start or on reload, for the main file's sites too.
  - The provisioning helper's new `credentials_tighten` makes it private as the site's account,
    with the installer's modes (a file `0600`, a directory without its group's read and write). It
    runs at a start and on every reload of a server started as root. It decides from the
    configuration and files on disk, follows no link, changes no other account's file, and touches
    only what the rule flags.
  - The error and audit logs say `tightened PATH from 0644 as USER`.
  - What is left is health's `credential_exposed` error with the `chmod` or `chown` to run. `-t`
    warns and passes, and `validate` lists `credentials_exposed`.
  - The rules for what another account could write (a root or `open_basedir` directory not the
    site's, or writable by others) stay fail-closed.
  - nginx and php-fpm check no file mode at all; Apache's suEXEC refuses a script writable by others.

## 0.1.0-alpha.109 (2026-10-22)

- **An exact `.php` location decides its script's path-info form too** (found while building
  `served_dir`, 2026-10-22). PHP runs `/install.php/x` as `/install.php` with `PATH_INFO=/x`, but an exact
  location matched its literal path only.
  - On a site whose `.php` suffix location runs any script (`app = "php"`, `wordpress`), the path-info
    form of a script an exact location refuses reached that suffix location and ran. This covered a
    `rules.private` `.php` file, a hand-written exact `deny`, and WordPress's `wp-content/db.php`,
    `advanced-cache.php`, `object-cache.php` and `wp-config.php`. Shown on php-fpm: `/install.php` 404,
    `/install.php/x` ran it.
  - An entry point's path-info URLs (`/index.php/old/link` on a site with `rules.entry_points`) were 404
    there, or went round `try_files` without their `PATH_INFO` (Laravel).
  - Now the exact location takes them: a denied script is 404 however it is spelled, an entry point
    runs with its `PATH_INFO`. A longer exact location naming the whole path still wins, and an exact
    path with `.php/` inside takes only itself.
  - The access and password rules judged the script already (alpha.59).
  - nginx has the same trap: `location = /install.php { deny all; }` beside `location ~ [^/]\.php(/|$)`.
  - `bench/ab.sh -A` gains the row `exact`: sixteen exact locations before a cached file.

- **A plain PHP site can serve a directory of its project: `served_dir`** (a report from the test host,
  2026-10-22: an application keeping `index.php` in `public/` and its code in `src/` beside it could not be
  hosted on `app = "php"`. With `root` set to `public/`, PHP's `open_basedir` left out the `src/` that
  `index.php` requires. With `root` set to the project, `src/` and `.env` had URLs. And a managed site could
  not be created before `public/` existed, though `site_install` only fills an empty directory.)
  - `served_dir = "public"` on an `app = "php"` site serves that directory of the project. `root` stays the
    project directory: PHP's `open_basedir`, `site_install`'s target, the `composer.json` health reads.
  - The project's `.env` and `.git` are held to the hosting rules as credentials, as Laravel's are.
  - A plain relative path, refused when it leaves the project (through `..`, or a symlink once resolved)
    and on any other preset. A served directory that does not exist yet loads and answers 404; health says
    `served_dir_missing` (a warning) until it is there.
  - Managed: `site_create` and `site_update` take `served_dir` (`agensio ctl --served-dir DIR`), and
    `site_show` gives `served_dir` and `project_directory`.
  - Health's new `php_any_script_runs` (information): on `app = "php"` every `.php` under the served
    directory runs, one a user uploaded included. It stays until the site names its scripts
    (`rules.entry_points`, or a `.php` location that denies) or refuses `.php` where uploads go. The MCP
    texts tell the agent to set the entry points for an application that takes uploads.
  - Docs: `docs/configuration.md` 2, the cookbook recipe "A PHP application with a public/ directory",
    `docs/mcp.md`.

## 0.1.0-alpha.108 (2026-10-21)

- **The MCP texts say that moving a site to another PHP version is a tool call** (the test host,
  2026-10-21: an agent read `php_versions`' "installing or removing a PHP version is root's" as covering
  the switch, and handed the user `agensio ctl site-update ... --php-version 8.5` to run as root, while
  `site_update` would have done it). The server instructions name PHP versions under `site_update`;
  `php_versions` says that moving a site to a version it lists is never root's or a terminal's work, and
  that only installing or removing one is; the `installing` field of its answer says the same; and
  `site_update`'s `php_version` says the call is the switch. `test_mcp_texts` holds all four.
- **An error-log entry is one line** (the alpha.107 upgrade on the test host). A message holding a
  program's output kept its line breaks, so the start's "php-fpm pools at start: ..." spread over lines
  with no time or prefix: a grep for the entry showed its first line ("created /var/lib/agensio/ag1/php")
  and not the pools written and removed, and `logs_query` read the rest as other entries. The writer
  now turns a message's line breaks into "; " (trailing ones dropped), for every entry, so no text
  inside one can start a line of its own either (fail2ban's `agensio-auth` filter reads the error log
  by line). A unit test failing before, `tests/provision.sh`'s start check holding the whole output to
  the entry's line.

## 0.1.0-alpha.107 (2026-10-21)

- **The packaged logrotate configuration numbers its rotations on every system** (`nodateext`). RHEL's,
  Fedora's and Rocky's `/etc/logrotate.conf` turn `dateext` on for every program, so agensio's rotated
  logs were named `access.log-20261021.gz` there. The log queries read only the numbered names, so
  `logs_query` and health's `recent_errors` saw only the current file and said "nothing older is kept".
  Debian and Ubuntu number them already. The unit test holds every block of the file to it.
- **What an application needs of its PHP is checked** (the fourth step of `docs/design-php-versions.md`).
  - **The table.** Each PHP preset carries its application's published requirements: PHP minimum,
    recommended and newest supported, required and recommended extensions. They were read 2026-10-21 from
    WordPress's, Drupal's, Laravel's and Grav's own pages, and each row keeps its link and date
    (`docs/configuration.md` 7b).
  - **Required is only what the application enforces**: `composer.json`'s `require`, or for WordPress its
    `version.php`. Cache back ends and an application's own run-time checks never count: Grav asks for
    redis and runs without it. So WordPress requires hash and json, and mysqli is recommended (a site on
    SQLite runs without it).
  - **The installed release's own declaration wins**: `composer.json`'s `require.php` and `ext-*` (Drupal's
    `core/composer.json` too), or WordPress's `$required_php_version`. Composer's constraints are read by
    a new parser, fuzzed by `fuzz_php_constraint`.
  - **Extensions** are those the version's php-fpm loads (`php-fpm -m`), named as it prints them; finding
    the package is the administrator's or the agent's.
  - **A site moving to another version** is refused when the version is outside the range or does not
    load a required extension; the new `ignore_requirements` (`--ignore-requirements`) goes ahead. A
    missing recommended extension, a version newer than the application supports, and an extension the
    old version loads and the new does not are warnings. A new site only gets warnings.
  - **`site_install`** judges the release after unpacking and takes it out again when the site's PHP
    cannot run it, unless `ignore_requirements`; `facts.php` says what the release declares.
  - **Health**: `php_extensions_missing` (an error for a required extension, info for a recommended one),
    `php_version_unsupported_by_app` (warning), `php_version_eol` (info past active support, a warning
    past security support, an error a year after).
  - **`php_versions`** says which presets each version fits; **`presets_list`** shows each preset's
    requirements.
  - **Tests**: unit tests (constraints, declarations, the judgement, the table, the preflight, health with
    a fake php-fpm) and `tests/provision.sh` (a refused move and its override, an install refused and taken
    out, then installed with the override). Security page row 46.
- **A site's PHP version switches without downtime, and a start puts the pools in step** (the third step
  of `docs/design-php-versions.md`, and its section 6.2 agreed today). Every reload that gives a site a
  new pool socket now runs one ordered switch off the workers: a preflight, the new pool up, agensio's
  switch, the old pool gone. This covers `site_update` with `php_version`, `site_create`, enabling or
  restoring a site, `reload`, and SIGHUP after a hand edit.
  - The preflight: the version installed; for a moving site, its php-fpm running and
    `process_control_timeout` in both versions' `php-fpm.conf`. A failed one changes nothing and gives
    root's line. On the control plane a missing timeout is a refusal that the new `cut_requests: true`
    (`--cut-requests`) overrides; on SIGHUP it is a warning.
  - The new pool: written beside the old one, tested by its own php-fpm, the version reloaded and the
    socket awaited (at most 30 s). A failure puts the files back, and the site never leaves its version.
  - The answer's `done` lists each phase with its time. Until now the site's PHP answered 502 between
    agensio's reload and php-fpm's.
  - A version without a systemd unit, or a host without systemd, is reloaded with SIGUSR2 to the master
    named by its own `php-fpm.conf`'s pid file, checked through `/proc` to be that version's binary. A
    stopped php-fpm is a note for a new pool: it is read when the master starts.
  - At a start as root, the helper first makes every version's pool directory match the configuration,
    reloads what changed and waits for the sockets, before the listeners accept requests. This covers an
    upgrade that renamed or changed pools, an edit before a restart, and a newer PHP for the sites that
    follow the newest. A start whose files match changes nothing.
  - One reload at a time: another is refused while one switches, and a SIGHUP runs after it.
  - New health finding `php_fpm_inactive` (error): a version whose service is down while it runs sites.
  - Unit tests (the switches, the preflight, the up phase and its put-back, the pid file); `tests/provision.sh`
    on two real masters: a switch and its way back under load with no failed request, the refusals, the
    start. `docs/configuration.md` 7b, the cookbook recipe, the MCP texts and `docs/mcp.md`, security
    page row 45.
- **A php-fpm pool per site, in the php-fpm of the site's PHP version** (the second step of
  `docs/design-php-versions.md`). Until now an account's sites shared one pool, so they had to agree on
  every pool key, the version included, and all pools went into one directory (`server.pools` or the
  newest found). Each site with a user now has its own pool, `agensio-<user>-<8 hex digits of the
  domain>`, with its own limits, version, `open_basedir`, `tmp/` and `sessions/`
  (`<state_dir>/<user>/php/<domain>/`), and a socket that carries the version
  (`agensio-<user>-<8 hex>-<version>.sock`). A site's version is its `php = { version }`, else the new
  `[server] php_version`, else the newest installed; `site_show` says which and why (`php.version`,
  `php.version_from`). `agensio pools`, and the provisioning helper after `site_create` and
  `site_update`, make every version's pool directory hold exactly its pools: each site's file written
  into its version's directory, every other file agensio generated removed (a site moved to another
  version included), each directory that changed tested by that version's own `php-fpm -t` as root and
  put back as it was when php-fpm refuses it, and only the versions that changed reloaded (the helper),
  or their reload lines printed (`agensio pools`). Health: `php_version_missing` (error: a version not
  installed, the site's PHP answers 502), `php_default_unpinned` (info: sites follow the newest PHP
  installed, so a newer one moves them), `pools_stale` across the versions naming each file, and
  `php_fpm_hard_reload` per version. `server.pools` (refused, naming `[php.runtimes]`) and `agensio pools
  --out` are gone; the trash takes a site's PHP state with it when its account serves other sites.
  Unit tests (names, sockets, the versions' order, placement across two versions, a move, a refused test
  put back, a missing version, health), `tests/pools.sh` and `tests/provision.sh` on a real php-fpm as
  root through `[php.runtimes]`; `docs/configuration.md` 7b and 11, a cookbook recipe (Run one site on
  another PHP version), the reference (`docs/keys.md`), security page row 44. **Every pool is renamed**:
  after the upgrade run `agensio pools` as root and reload php-fpm (the PHP sites answer 502 until then),
  and remove the old per-account `sessions/` under `<state_dir>/<user>/` (the account's `tmp/` stays: site
  tasks use it); PHP sessions start anew, so users logged in through them log in again.
- **`php_versions`: the PHP versions installed, and those the repositories can install** (the first step
  of PHP versions per site, `docs/design-php-versions.md`). agensio finds every installed php-fpm from the
  distributions' layouts (Debian and Ubuntu `/etc/php/X.Y/fpm`, Remi's `/etc/opt/remi/phpXY`, Alpine
  `/etc/phpXY`, Homebrew), or from root's new `[php.runtimes."X.Y"]` (`fpm`, `conf`, `pools`, `unit`, `cli`)
  for one it does not, and reads each one's facts from its own programs, off the workers: the exact
  version (`php-fpm -v`), the extensions its FPM side loads (`-m`), its opcache settings (`-i`), its
  service's state (`systemctl show`), and, through the provisioning helper as root, its configuration test
  and `process_control_timeout` (`-tt`), with `reload_cuts_requests` when a reload would cut requests in
  flight. Each carries its support status from PHP's release table (php.net, checked 2026-10-20), the
  agensio pools its directory holds and their sites. The versions the configured repositories offer come
  from `apt-cache policy` (read-only), each with root's install line; supported ones they do not, with
  where root gets them (Ondřej Surý's repository on Debian, the ondrej/php PPA on Ubuntu). Installing stays
  root's. MCP `php_versions` (viewer), `agensio ctl php`, `GET /v1/php`.
  Unit tests (discovery on described machines, the programs' output, the support table, apt-cache, the
  configuration table, the answer), an integration check through `ctl`; `docs/configuration.md` 7b, the
  reference (`docs/keys.md`), `docs/mcp.md`.

## 0.1.0-alpha.106 (2026-10-20)

- **`--hsts false` is told what replaces it; `hsts = "application"` is refused on a static site** (the
  alpha.104 and .105 reports). `agensio ctl` sends `--hsts`'s value as text, so `--hsts false` reached the
  lifetime parser and got "'false' is no lifetime", where the loader and MCP say that `false` is gone and
  what replaces it; the texts `"false"` and `"true"` now get the same answers as the booleans. And
  `"application"` on an `app = "static"` site, which has no application, silenced health's suggestion and
  showed `application` in `site_show` while nothing sent HSTS; it is refused there, at load and through
  the control plane, naming `"none"`. Unit tests failing before, an integration check through `ctl`;
  `docs/redirects.md` 4.2, the MCP text.
- **A lifetime after `"application"` keeps the application's lifetime for a later clearing** (the
  alpha.105 report, item 1). Where the application's field goes out (no `hsts` line, `"application"`)
  nothing watches it, and the control plane asked the application for `/` only on a change to `"none"` or
  `"application"`: so `"application"`, then `"1w"`, then `"none"` cleared for agensio's week, while
  browsers that had received the application's two years before the change hold them for two years (RFC
  6797 8.1). Any change of `hsts` with nothing of the application's seen since the start now asks it
  first, so the change that ends such a period counts its field. The integration check fails before
  (the clearing ended after a week) and passes; `docs/redirects.md` 4.5.

## 0.1.0-alpha.105 (2026-10-20)

- **A clearing waits for what browsers received** (the alpha.104 report, item 1; RFC 6797 8.1: a browser
  holds the field it received last over HTTPS, for its `max-age` from then). The date until which a
  managed site sends `max-age=0` counted the application's lifetime whenever its field had been seen,
  also where agensio's own lifetime had replaced it on every answer, so no browser ever received it: a
  site at `"2s"` whose application sent two years cleared for two years, `"none"` was refused that long
  and the certificate findings stayed errors. The application's lifetime now counts only for the time its
  field went out (no `hsts` line, `"application"`), from the change that ended it; a field browsers ignore
  (no valid `max-age`) counts for nothing. Unit tests failing before, an integration check through the
  report's case; `docs/redirects.md` 4.5.
## 0.1.0-alpha.104 (2026-10-20)

- **`hsts = "none"` is none on any answer; `hsts = "application"` leaves HSTS to the application;
  `hsts = false` is gone** (the alpha.103 report, item 1, and the owner's review of what each value
  means). `false` meant only "agensio adds none": an application's own field went out unchanged, so a
  site that said `false`, and whose `site_show` said `off`, could commit browsers to two years with
  every subdomain (Writebook on the test host). Now:
  - no `hsts` line: not decided, the application's own field goes out unchanged; health suggests HSTS,
    or says the application sends one; `site_show` says `undecided`;
  - `hsts = "application"` (`site_update` with `hsts: "application"`, `agensio ctl --hsts application`):
    the same on the wire, decided, which silences the suggestion; on a managed site it hands over at
    once, during a clearing too, and the answer's `hsts_note` says what the application sends, or that it
    sends none and browsers keep the site's old lifetime until its date;
  - `hsts = "none"` (`hsts: "none"`, `--no-hsts`, `--hsts none`): no HSTS on any answer, an
    application's own removed, for a site that must stay reachable over plain HTTP or whose application
    would add one unasked; on a managed site whose answers carry HSTS (agensio's, or the application's)
    it clears first, `max-age=0` replacing the application's field too, until the last lifetime has run
    out;
  - `hsts = false` is refused, at load and through the control plane, naming `"application"`, which is
    what it did, and `"none"`. A managed site that decided no before is read as `"application"`, so its
    next rendering writes that; on an upgrade its file, which still says `false`, is set aside until
    `agensio ctl site-update NAME --yes` (health's repair) writes it again.
  The application's field is no longer watched on every answer of a site with no line: health reads it
  from its own request for `/`, off the workers (a field sent on other pages only is not seen), so such
  a site costs nothing per answer; `"none"` costs one header-name compare per application header, as a
  lifetime always did to replace it. Health's `hsts_suggested`, `hsts_from_application` and
  `hsts_narrows_application` fixes name the two values. Unit tests failing before; integration checks
  for the removal (HTTP/1 and HTTP/2), the pass-through, the hand-over, the clearing of an application's
  field and the refusal of `false`; `docs/redirects.md` 4.2 and 4.5, `docs/configuration.md` 14,
  `docs/tls.md` 2.7 and 5, the cookbook, the MCP texts, `agensio ctl`'s help, the reference
  (`docs/keys.md`).

## 0.1.0-alpha.103 (2026-10-19)

- **`logs_query` and health's `recent_errors` read the rotated logs** (the alpha.101 report). They read
  only the current files, so after the nightly rotation (`daily`, `delaycompress`) a window reaching
  back before it held only the hours since, with `truncated: false` and nothing said: `since: "12h"` at
  08:13 gave lines from 00:51 on, and health's "errors in the last 24 hours" counted since midnight. A
  query now reads on into `FILE.1`, then `FILE.2.gz` and older (through zlib), newest first, until
  `since` or the line limit, up to 8 MB of text and 64 MB inflated per log, on a thread rather than
  worker 0; `files` lists every file read, each source its `rotated` ones, and `incomplete` says from
  when the lines go back and why when that is later than asked (nothing older kept, the read limit, no
  zlib in the build). `recent_errors` reads the `.1` (plain, on the worker). Unit test and integration
  check failing before; `docs/configuration.md` 8, `docs/mcp.md`, the MCP text of `logs_query`.

- **`site_show` shows `hsts`** (the alpha.101 and .102 reports: an agent could not see what a site
  commits browsers to before proposing a change). `site_show` and `agensio ctl site NAME` carry `hsts`:
  `state` (`on`, `clearing`, `cleared`, `off` for a decided no, `none`), the field sent with `max_age`
  and `subdomains`, on a managed site the `lifetime` as written, `since`, and `until` (a clearing's end)
  or `held_until` (a longer lifetime browsers may still hold), and `application`, the application's own
  when seen. The ramp of alpha.102 gets its integration check with it. Unit test failing before;
  `docs/redirects.md` 4.1, `docs/mcp.md`, the MCP text of `site_show`.
- **Health's fix for a managed file written with `hsts = true` names the lifetime** (the alpha.101 and
  .102 reports). Such a file is set aside (old forms are not read), and health's `site_file_held_back`
  said that a bare `agensio ctl site-update NAME --yes` renders it again, which the control plane then
  refused until the change named a lifetime. For such a file the fix is now `agensio ctl site-update
  NAME --hsts 1y --yes` (`site_update` with `hsts: "1y"`, the year `true` meant; `hsts: false` clears it
  instead), and `site_update`'s MCP text says so. Unit test failing before, an integration check
  through the whole repair; `docs/redirects.md` 4.1.
- **`false` on a site whose application sends its own HSTS hands over after a restart too** (the
  alpha.102 report). agensio knew an application's `Strict-Transport-Security` only from its answers
  since the start, so after every restart, upgrades included, `false` (`site_update`, `--no-hsts`) on a
  managed application site that sends HSTS began a clearing, and `max-age=0` replaced the application's
  own field on every answer, so each returning browser forgot an HSTS the application still meant; a
  second `false` was then refused although health's `hsts_narrows_application` named it as the fix.
  When nothing of the application's was seen since the start, the control plane now asks it for `/`
  through the site's own listener first, on a thread as health's probe does (the request path notes the
  field), and hands over when it sends one; an application seen only once a clearing has begun is handed
  over to by the next `false`, whatever the date. The integration check fails before (`hsts = 0`,
  `max-age=0` served) and passes; unit tests for the hand-over during a clearing and the probe;
  `docs/redirects.md` 4.5, `docs/configuration.md` 14, the MCP text.

## 0.1.0-alpha.102 (2026-10-19)

- **`includeSubDomains` in stages: health names the next one** (hstspreload.org's deployment advice:
  five minutes, a week, a month, then a year or more, each run for its whole lifetime, since a mistake
  binds every subdomain, on other servers too, for as long as the lifetime). A managed site's spec
  records since when its current lifetime has been sent (`hsts_since`; the same value given again, in
  any spelling, keeps the date), and health's `hsts_ramp` (info) names the next stage once a site with
  `subdomains` has sent its stage for the whole of it with no certificate finding, with the
  `site_update` and `agensio ctl` lines; the agent asks the user whether anything broke first. Turning
  `subdomains` on with more than five minutes says the stages in the answer's `hsts_note`. A site file
  from before has no date and gets the finding after its next change of `hsts`; a host-only lifetime
  has no finding (the texts advise a week first, then a year). Unit tests failing before;
  `docs/redirects.md` 4.4, `docs/configuration.md` 14, `docs/tls.md` 5, the cookbook, the MCP texts,
  `agensio ctl`'s help.
- **Turning HSTS off on a managed site clears it first** (RFC 6797 6.1.1 and 8.1: browsers keep a
  lifetime from the last answer that carried it, and an answer without the field changes nothing, so
  `hsts = false` left every visitor who had seen it enforcing it until their lifetime ran out, with no
  way left to end it). `false` (`site_update`, `--no-hsts`) on a site that sends a lifetime now renders
  `hsts = 0`, sent as `max-age=0`, which each returning browser takes as "forget this host", until the
  latest moment a browser may still hold what the site sent: the spec keeps it across changes
  (`hsts_held_until`, raised at each change of `hsts` to the change's time plus the lifetime sent until
  then, so a site that went from a year to a week still waits for the year). The answer's `hsts_note`,
  the file's comment and health's `hsts_clearing` name the date, `hsts_cleared` says when it has
  passed; a second `false` before it is refused naming it, after it writes `hsts = false`; a lifetime
  given meanwhile ends the clearing. The certificate findings stay errors until the date and are
  warnings after it. When the site's application sends its own HSTS (noted on its answers since the
  start, now on sites with `hsts` too), `false` hands over to it at once and says so; its lifetime
  counts for a later clearing. A hand-written `hsts = 0` is unchanged and unnamed by health. Unit tests
  failing before (an injected clock), an integration check through a five-second lifetime;
  `docs/redirects.md` 4.5, `docs/configuration.md` 14, `docs/tls.md` 2.7 and 5, the cookbook, the MCP
  texts, `agensio ctl`'s help.

## 0.1.0-alpha.101 (2026-10-19)

- **`hsts` is a lifetime; `hsts = true` is refused** (RFC 6797 11.2: the lifetime is the site's
  commitment, set willfully). `true` named none and meant a year, the commitment browsers keep for
  that year with no way for a user to click past a certificate error (12.1), chosen without anyone
  writing it. The site key is now the lifetime: seconds (`hsts = 604800`, the form applications
  publish) or a duration (`"300s"`, `"1w"`, `"1y"`, `"2y"`; at most ten years), `0` to make browsers
  forget it (6.1.1), `false` off and decided, or `{ max_age, subdomains }` for `includeSubDomains`;
  `true` is refused at load with the form to write. A managed site takes the same through
  `site_update`'s `hsts` (a string, seconds, `false`, or `{max_age, subdomains}`; `true` refused; at
  most two years, the longest a preload list asks) and `agensio ctl --hsts LIFETIME
  [--hsts-subdomains]`, rendered as written. Health's `hsts_suggested` fix names `"1y"`, `"1w"` first
  when unsure; `hsts_from_application`'s names the value that matches the application's, with a note
  when that is above the managed cap. RFC 6797 in `docs/rfc/`. Unit tests failing before, integration
  checks through `-t` and `agensio ctl`; `docs/redirects.md` 4, `docs/configuration.md` 14,
  `docs/tls.md` 2.7, the cookbook, the MCP texts, `agensio ctl`'s help.
- **A long lifetime where a single-page fallback answers is noted** (the review of 2026-10-14, D8's
  second part: `docs/headers.md` 3.5 and 7 promised it). On a site whose `try_files` falls back to a
  file agensio serves (an application's shell, `/index.html`), a `[[site.response_headers]]` rule
  giving a path there a day or more, or `immutable`, without `no-store` or `no-cache` reaches the
  shell's answer for a path that is no file (a mistyped or removed bundle), which browsers and CDNs
  then keep as HTML under the bundle's address; so does a location's `add_headers` where that location
  answers its own fallback. `-t`, the error log and health note it (`header_cache_over_fallback`),
  naming the fix: the directory's own location with `try_files = ["$uri", "=404"]`, as the cookbook's
  single-page application recipe has it. An ending rule counts only for the shell's ending, a
  fallback to an application (PHP) not at all. `path_check`'s preview notes it the same way. Unit
  test failing before, an integration check through `-t`; `docs/headers.md` 3.5 and 7,
  `docs/configuration.md` 14c, the cookbook, the MCP text.
- **`immutable` in a managed site's `rules.cache`** (the review of 2026-10-14, defect D8: `docs/headers.md`
  3.5 and 11.2 promised it, decided 2026-10-13 and never built). An entry takes `"immutable": true`,
  rendered as `public, max-age=N, immutable` (RFC 8246: while the lifetime lasts a browser's reload asks
  nothing; Firefox and Safari honour it over HTTPS), and `agensio ctl --cache PATH=SECONDS,immutable`.
  For a directory whose names change with their content; refused with `max_age` 0, the extension holding
  only while the answer is fresh (RFC 8246 2). An entry's other fields are refused, naming the nearest:
  `immutable` was dropped before, so the control API answered ok for a lifetime the file did not carry.
  The cookbook's advice to put `immutable` into root's additions file, wrong since managed sites take
  `response_headers` (alpha.94), now names `rules.cache` and `site_update`'s `response_headers`. RFC
  8246 in `docs/rfc/`. Unit tests failing before; `docs/configuration.md` 15, `docs/headers.md` 3.5,
  the cookbook, the MCP text of `rules.cache`, `agensio ctl`'s help.
- **A CORS preflight on a password-protected file is answered** (the review of the redirects, HSTS and
  response-header work, 2026-10-14, defect D7). A preflight, the `OPTIONS` with `Origin` and
  `Access-Control-Request-Method` a browser sends before another origin's page may call a path, never
  carries credentials (Fetch 3.3.5) and blocks the call on any status but `2xx` (4.8); agensio asked it
  for the password, so a page on another origin could not call a protected path at all. On a path
  agensio serves itself the preflight now gets the `OPTIONS` answer before the password: `204`,
  `Allow` and the site's `[[site.response_headers]]`, the same whether a file is there or not; the
  call that follows is asked as before. A plain `OPTIONS` and a preflight on an application's path
  (PHP, a proxied application, CGI) are still asked: an application that does not look at the method
  would answer an `OPTIONS` with the protected page (Apache's common `<LimitExcept OPTIONS>` recipe
  lets it through). The password suite's checks failing before; `docs/auth.md` 5.1 and 9,
  `docs/configuration.md` 19b.

## 0.1.0-alpha.100 (2026-10-18)

- **Content types: root's `[mime_types]` and a site's `mime_types`** (`docs/configuration.md` 6c; the
  review's gap 8, designed with the owner on 2026-10-18). The `Content-Type` of the files agensio
  serves came from a compiled table no one could change (CLAUDE.md said "overridable from config";
  it was not): a file without an ending (`/.well-known/apple-app-site-association`), a format the
  table does not know, or what an application's `.htaccess` sets with `AddType` and `AddEncoding`
  (TYPO3's `.js.gzip`) came out wrong. Now three layers, each adding and overriding entries, never
  replacing the table below (an nginx `types` block in a nested level does): a site's `mime_types`
  (its file, or `site_update` and `agensio ctl --mime-type`), root's `[mime_types]` in the main file,
  the built-in table. An entry is by ending (any case, the longest of a file's name first) or exact
  path, a type with at most a `charset`, and `encoding` (`gzip`, `br`) for a file stored compressed.
  Refused: a site giving an ending a type browsers run scripts in (HTML, XML, SVG, JavaScript) when
  its built-in type is not one (`txt` as `text/html` makes every upload a page; a compressed file is
  judged by its inner ending, so `js.gzip` is JavaScript), which root's table may do with a note
  (`mime_type_scriptable`); an encoding on a bare compressed or archive ending (`gz`, `zip`,
  `tar.gz`: the browser would unpack the download, Apache's `AddEncoding x-gzip .gz` trap); a
  `[mime_types]` in an included file. Resolved once per site at load and read at cache fill, so a hit
  pays nothing and a reload applies it; an application's answers keep their own type. `path_check`
  names the type and its layer (`content_type`, `content_encoding`, `content_type_from`),
  `site_show` lists the table, `-t --explain` prints both layers. Unit tests, integration checks
  over HTTP/1 and HTTP/2 and through `agensio ctl`, a cookbook recipe.
- **`.svgz` is served so browsers render it, and the SVG files agensio serves run no script** (the
  review of the redirects, HSTS and response-header work, 2026-10-14, defect D6). A `.svgz` is
  gzip-compressed SVG (SVG 1.1 1.2); agensio sent it as `image/svg+xml` with no `Content-Encoding`, as
  nginx's `mime.types` does, so browsers got gzip bytes they must not render (SVG 1.1 G.8) and the
  `.svgz` images of Nextcloud, Drupal and TYPO3 (whose `.htaccess` says `AddEncoding gzip svgz`) were
  broken; no rule could fix it, `Content-Encoding` being the representation's (RFC 9110 8.4). The type
  table gains an encoding column (`mime_info`), `gzip` for `svgz`: the line goes into the cache entry's
  block for HTTP/1, HTTP/2 and HTTP/3, the file's one representation, so no `Vary` and no
  pre-compressed twin (a second coding would be `gzip, br`); a client refusing gzip outright still
  gets it, as from Apache, there being no other form. Once it renders, a `.svgz` opened alone runs its
  scripts on the site's origin as a `.svg` does, and an `svg` ending rule does not reach it; so the
  security baseline of every site with `app` now sends `Content-Security-Policy: script-src 'none'`
  (a default) on the `.svg` and `.svgz` files agensio serves: in `<img>` an SVG never runs one, so pages
  look the same; an SVG opened alone or framed with `<object>` or `<iframe>` loses its scripts, which
  closes the stored-XSS path of an uploaded one (an upload filter that blocks `.svg` but not `.svgz`
  included). A site's own rule for the field decides instead. Integration checks over HTTP/1 and
  HTTP/2 (the coding, no `Vary`, the CSP on both, the body decoding to the SVG; a site whose rule
  names only `svg`) failing before; unit tests; `docs/headers.md` 3.3 and 4.1,
  `docs/configuration.md` 14c, the MCP text, `-t --explain`.
- **A tool without arguments says so when given one** (the alpha.99 report). MCP `health_check`
  with `{"verbose": true}` answered "unknown argument 'verbose' for health_check; its arguments are.
  Nothing was done.", a sentence that stops; it now ends "for health_check, which takes no arguments.
  Nothing was done.". Unit test failing before.
- **The cache guards of alpha.99 hold for `Vary`, a removed `Cache-Control`, `Expires` and every CDN
  field** (the alpha.99 report; `docs/headers.md` 2.4). With a rule's `set` of `Cache-Control: public,
  max-age=3600`, `CDN-Cache-Control`, `Surrogate-Control` and `Expires`:
  - an answer with `Vary: Cookie` (Django's session pages, which send no `Cache-Control`) or `Vary: *`
    went out `public`: an answer that varies on `Cookie` or `Authorization`, or is `Vary: *`, is now one
    user's like a cookie's (RFC 9110 12.5.5, RFC 9111 4.1), so it gets the lifetime as `private` and no
    rule's CDN fields or `Expires`;
  - a cookie's answer under `remove = ["Cache-Control"]` went out with none, which a cache may keep by
    heuristic (4.2.2): where the rules leave one user's answer without `Cache-Control`, by a `remove`
    as by a lifetime left out, it says `private`, as the alpha.99 entry promised;
  - a rule's `Expires` was sent over the application's restriction (over a bare `private` a date in 2099
    became the browser's lifetime), and a rule's `Surrogate-Control` over the application's
    `CDN-Cache-Control: no-store`, though Fastly and Varnish read `Surrogate-Control`, not
    `CDN-Cache-Control` (RFC 9213 2.2: a CDN reads the first field of its own list): a restriction in
    any of the application's CDN fields now holds for every CDN field a rule adds, and a rule's
    `Expires` gives way to any restriction in `Cache-Control` or a CDN field, as Akamai's own "honor
    origin" mode ignores `Expires` there.
  `path_check` says each. Checked against the RFCs and against what Varnish (its built-in rules),
  Fastly, Akamai and Cloudflare do; unit tests, `fuzz_response_headers` invariants (a rule's CDN field
  or `Expires` never over a restriction; `Vary` in what is one user's) with a seed, integration checks
  with PHP fixtures failing before; `docs/headers.md` 2.4, `docs/configuration.md` 14c, the MCP
  texts.
- **A directory asked for without its slash is redirected as every other redirect is** (the review
  of the redirects, HSTS and response-header work, 2026-10-14, defect D5). The static handler's 301
  wrote the decoded path as it was, so a directory `My Files` gave `Location: /My Files/` (no URL), `a#b`
  gave `/a#b/` (a fragment: the browser went to `/a`), a Greek name raw UTF-8, and a directory named
  `\evil.example` gave `/\evil.example/`, which browsers read as `//evil.example/`, another host (the
  class of Tomcat's CVE-2018-11784; the directory must exist under the root). The query was dropped
  (`/docs?page=2` to `/docs/`) and there was no lifetime, so Chromium kept the 301 for good and a
  directory later turned into a page kept redirecting. Now `redirect::directory_location` writes it
  with the rules' writer: the path encoded again (`/My%20Files/`, `/a%23b/`, `/%5Cevil.example/`), the
  query kept, relative, and `Cache-Control: max-age=86400`, the lifetime of agensio's other permanent
  redirects; status 301 as before. nginx, Apache, Caddy and h2o keep the query, nginx escapes there
  since 1.21.0 (the same bug), Caddy only non-ASCII bytes; none of them sends a lifetime. `path_check`
  names the Location (`redirect_location`) and the lifetime. Unit test, a `fuzz_redirect` invariant
  for every target (relative, never `//` or `/\`, decoding back to the path with its slash) and a
  seed, integration checks over the default lookup and `try_files`' `$uri/`, failing on alpha.99;
  `docs/configuration.md` 1, `docs/redirects.md` 1, the MCP text of `path_check`.

## 0.1.0-alpha.99 (2026-10-18)

- **Response-header rules refuse what can only break or mislead** (the review of the redirects,
  HSTS and response-header work, 2026-10-14, defects D1 to D3):
  - `remove = ["Location"]` (and `Refresh`) was accepted, and agensio's own redirects, a directory
    without its slash and every `[[site.redirect]]` answer, went out as a 301 with no target: refused
    in every verb, naming `[[site.redirect]]`.
  - `remove = ["Server"]` was accepted and did nothing, `Server: agensio` staying on every answer
    while `path_check` said "removed": refused, naming `[server] server_header = ""`. A remove of
    `Alt-Svc` or `Strict-Transport-Security` strips an application's copy only, and `path_check` now
    says so ("removed from an application's answer only; agensio's own ... stays").
  - `Access-Control-Allow-Origin: "null"` was accepted, also with `Access-Control-Allow-Credentials:
    true`: it is the origin of sandboxed frames, `data:` URLs and local files, which any page can
    claim, so any site could read the answers, with credentials a signed-in visitor's (MDN). Refused,
    naming a real origin or `*` without credentials.
  In a site file and through `site_update` and `path_check`'s preview alike (one parse). Unit tests
  failing on alpha.98; `docs/headers.md` 2.5 and 2.6, `docs/configuration.md` 14c, the MCP text of
  the `response_headers` field.
- **A response-header rule never makes an application's answer one a cache hands to another
  visitor** (the same review, D4; `docs/headers.md` 2.4). `set = { "Cache-Control" = "public,
  max-age=3600" }` over a PHP path replaced PHP's session answer (`no-store, no-cache,
  must-revalidate`), WordPress's signed-in pages and an answer setting a session cookie alike, so a
  CDN could keep a signed-in page or hand the cookie to the next visitor; nginx's `add_header`
  appends, so a configuration translated from nginx meant the application's value to stay. Now, on
  an application's answer (RFC 9111):
  - its `Cache-Control` saying `no-store`, `private` or `no-cache` (5.2.2.5, 5.2.2.7, 5.2.2.4) stands
    over a rule's `set` or `remove` whose value does not say them too (`no-store` says all three, so a
    stricter rule still replaces), and a rule's lifetime in `CDN-Cache-Control`, `Surrogate-Control` or
    `Edge-Control`, which a CDN follows in place of `Cache-Control` (RFC 9213 2.2), is left out over
    it; an application's own CDN field with such a restriction stands too;
  - an answer that sets a cookie (which does not stop a cache, 7.3) or answers a request with
    `Authorization` (3.5) gets a rule's `Cache-Control` lifetime as `private` with the browser's
    directives (`private, max-age=3600`), no rule's `Expires` or CDN lifetime, and `Cache-Control:
    private` where that leaves it none (a rule's `remove` of it included). A lifetime: `public`, `s-maxage` (else `max-age`) above 0,
    `stale-while-revalidate` or `stale-if-error` above 0 (RFC 5861, now in `docs/rfc/`).
  A `set` of a lifetime over an application site is noted at load (`header_cache_set`: use `default`,
  on public pages' paths), since a page the application marks with nothing is still kept; `path_check`
  says what gives way. The answer's fields are read once more before the upstream loop only where a
  rule decides a cache field: `bench/ab.sh -P -A` has a `proxy-cache` row for it, flat (0.996). Unit test of every case, a fuzz invariant (the application's
  restrictions are never lost; one user's answer gets no rule's lifetime), integration checks over
  HTTP/1 and HTTP/2 with PHP's session answer, a cookie and `Authorization`, failing on the commit
  before; `docs/headers.md` 2.4, 7 and 9, `docs/configuration.md` 14c, the MCP texts.
- **A field a proxy location hides gives way to a rule's `default`** (found reviewing D4). The upstream
  loop asked the response-header rules about each of the origin's fields before `proxy = { hide }`
  dropped it, so a hidden field counted as the application's copy and a `default` for it was not sent:
  with `hide = ["X-Frame-Options"]` and `default = { "X-Frame-Options" = "SAMEORIGIN" }` the answer
  carried neither, a page any site could frame. `hide` now runs first, so a hidden field is gone
  before the rules, the password guard's `Cache-Control` and the HSTS notes read it (a hidden HSTS was
  noted as the application's own). Integration check over HTTP/1 and HTTP/2 failing before;
  `docs/configuration.md` 12, `docs/headers.md` 2.3.
- **An unknown tool argument or site field is refused, naming the nearest** (the alpha.98 report).
  MCP `site_update` with `"bogus_field"`, a misspelt `"public_archive"` or the old
  `"archives_accepted"` answered ok and wrote nothing, so an agent told the user the change was made;
  `site_show` and `health_check` took any argument too. Every tool's schema is closed
  (`additionalProperties: false`), and the bridge refuses an argument the schema does not list
  ("unknown argument 'public_archive' (did you mean 'public_archives'?) ... Nothing was done."), with
  `user_confirmed` and `client` (the bridge's after the user's answer) and an agent's password `hash`
  refused for what they are, where they were dropped before. The control API's `site-create` and
  `site-update` answer 400 for a field they do not read (`control::site_request_fields`), so `agensio
  ctl` and any other client meet the same; the loader's "did you mean" is the one `nearest_name`.
  Unit tests failing on alpha.98 (the bridge driven over a pipe, `apply_request`); integration checks
  through MCP and the socket; the dialog check now expects an agent's `user_confirmed` refused;
  `docs/mcp.md`, `docs/configuration.md` 15.
- **The tar shorthands and the other compressions are archive endings** (the same report). On a static
  site `b.sql.tar.zst`, `b.sql.tbz2`, `b.sql.txz` and `b.sql.tzst` were served and named nowhere, and on
  a PHP site `site.tar.zst` was no archive. `archives_in_root` knows `.tbz`, `.tbz2`, `.txz`, `.tar.zst`,
  `.tzst`, `.tar.lz4`, `.tar.lzma`, `.tar.lz` and `.tlz` as archives, and takes them off, with `.lz4`,
  `.lzma` and `.lz`, before looking for a dump inside. Unit test failing on alpha.98.

## 0.1.0-alpha.98 (2026-10-17)

- **`public_archives`, and every found archive judged by what a request for it gets** (the alpha.97
  report's Grav probe, and the discussion after it). Health warned the same way about a dump anyone
  could download and about an application's own file the preset refused, and the one key to silence
  either, `archives_accepted`, meant "published on purpose", which the second is not. Two changes:
  - `archives_accepted` is renamed `public_archives` (the managed field, `agensio ctl site-update
    --public-archive PATH` and `--no-public-archives`), for files published for download on purpose; a
    file the application keeps in the tree that nobody downloads goes in the existing `refuse`, which
    answers 404 for it. No new key: `refuse` makes the claim true where a health-only key would silence
    the warning while the file stayed downloadable.
  - `archives_in_root` judges each file found (the first 50; any beyond, as served) by the decision
    `path_check` explains (`control::archive_exposure`): served to anyone, a warning ("anyone can
    download them"); refused by the site's own `refuse`, a managed site's `rules` or a location the
    owner wrote, nothing; refused only by the preset's defaults, or reached only from some addresses or
    with a password, information ("not served today: a change of preset or location would undo it").
    The fix tells the agent to ask the user what each file is and offers both keys with the path as
    served; never a backup or a dump of the site's data as public.
  A path in `public_archives` that the site's `refuse` answers 404 is named by `-t` and health
  (`public_archive_refused`). `docs/configuration.md` 1 (the table of what health says) and 4c, the
  reference row and `docs/keys.md`, the MCP texts of `health_check` and the field, and the cookbook
  recipe (now "Dumps and archives under a site's root: published, or kept private"). Unit tests for
  each kind of exposure, the contradiction and the rename; the integration checks' severities.

- **A dump inside an archive is a dump** (the alpha.97 report from the test host). On a static site
  phpMyAdmin's zipped export `db/export.sql.zip`, a `db/export.sql.7z` and a `db/backup.sql.tar.gz`
  were served and `archives_in_root` named none of them, taking them for downloads; on a PHP site
  `app.sqlite.gz` and `pg.dump.xz` matched no ending at all. A name that ends like a dump (`.sql`,
  `.sqlite`, `.sqlite3`, `.db`, `.dump`) once one archive or compression ending is taken off (`.zip`,
  `.7z`, `.rar`, `.tar` and its compressed forms, `.gz`, `.bz2`, `.xz`, `.zst`) is a dump on every
  site; any other archive on a static site stays a download. Unit test, failing on alpha.97; the MCP
  text of `health_check`, `docs/configuration.md` 1 and the cookbook recipe say it.
- **Data written as table definitions counts** (the same report). A lone `CREATE TABLE s AS SELECT
  'sk_live_abc' AS k;`, MySQL's `CREATE TABLE s SELECT ...`, PostgreSQL's `CREATE TABLE s AS VALUES
  (1, 'sk_live_abc');` and `CREATE VIEW v AS SELECT 'sk_live_abc' AS k;` were taken for a schema by
  their first two words and served on a static site unnamed. The scanner (`control/sql_scan.hpp`)
  now counts a `CREATE TABLE` (or `CREATE TEMPORARY TABLE`) holding the word `SELECT` or `VALUES`
  outside quotes and comments, and a `CREATE VIEW` whose body holds a `'...'` literal; a quoted
  `DEFAULT`, a generated column, a plain view and a partial index's `WHERE` stay definitions. Unit
  cases failing on alpha.97, a new seed for `fuzz_sql_scan` and ten minutes of it on every core;
  the MCP text of `health_check` and `docs/configuration.md` 4c.
- **An `archives_accepted` entry that can never match is refused or named** (the same report).
  `["/db/*.sql"]` loaded and accepted nothing, the dump still named; `["/db"]`, a directory, did the
  same, since only `/db/` covers what is below it. `*`, `?` and `[` are refused at load ("exact paths
  and directories only, no wildcards"), on a site file and through `site_update` alike, and the
  finding names an entry that is a directory on disk without its `/` ("'/db' is a directory: write
  '/db/'"). Unit tests failing on alpha.97; the reference row, `docs/keys.md`, the MCP field's text and
  `docs/configuration.md` 1.
- **`site_show` lists `archives_accepted`, and `null` clears it** (the same report). Neither MCP
  `site_show` nor `agensio ctl site NAME` carried the list, while `site_update` and
  `--archive-accepted` replace it whole, so an agent adding one path could not see the ones it would
  drop; and `site_update` with `"archives_accepted": null` answered ok and kept the list. The site's
  answer carries `archives_accepted`, and `null` clears it as `[]` does (as it does `response_headers`);
  `login_paths` takes `null` the same way. Unit tests failing on alpha.97; the MCP texts of
  `site_show` and of both fields, `docs/configuration.md` 1.
- **A path's value never starts with `-`** (the same report). `agensio -c -t` took `-t` for the
  configuration file (exit 1, "File could not be opened"), as `--out -x` wrote a file named `-x` and
  `mcp --socket -x` dialled one: the value check treated only `--` words as flags, while the top
  level's are `-c`, `-t`, `-v`. The value of `-c`, `--config`, `--out` and `--socket`, on every
  command, is no value when it starts with `-`: "WHO: FLAG needs a value", exit 2; a file so named is
  written `./-name`. Other values may still start with one (`--set k=-1`, a `--note`). Integration
  check, failing on alpha.97.
- **Grav's exposure probe is the application's own** (the same report). On the live Grav site health
  warned about `user/data/grav-security-probe.zip`, 32 bytes, which Grav's API plugin writes (with
  `.dat`, `.json` and `.txt` siblings) to check that `user/data/` is not public, and writes again when
  deleted: health had the owner delete it on 2026-10-16, and Grav's next update put it back. It was
  never served (the preset answers 404 there). On an `app = "grav"` site that path, up to 1 KB, is not
  counted (`kProbeFiles` in `control/commands.cpp`, by preset, path as served and size); the same name
  on another site, a larger file of that name and any other archive in `user/data/` still are. Unit
  test failing on alpha.97; the MCP text of `health_check` (never tell the user to delete it) and
  `docs/configuration.md` 4c.
- **A site change's next steps judge the jail as health does** (the same report). With the installed
  jail differing from the rendering in comment lines only (`installed_jail: comments`), `agensio ctl
  site-update ag4.example.com --set pm=ondemand` answered that the jail was "older than this change",
  with the re-render and reload line, for a change of the PHP process manager. alpha.96 taught health
  and `protection_show` the comment-blind comparison and missed this third reader. The step is now
  `control::protection_steps`, a pure function over the installed files that compares them as health
  does: a step only when the jail's (or the ruleset's) rules differ, a filter install line only when a
  filter's rules do, and the note that rendering replaces the file and an administrator's own lines go
  into `jail.d/agensio.local`. Unit test; the MCP text of `site_update`.

## 0.1.0-alpha.97 (2026-10-17)

- **A flag's value is never the next flag, nor empty** (the alpha.96 report from the test host).
  `agensio ctl protection --jail --out --nft` exited 0 and wrote the jail into a file named `--nft`,
  `ctl site-unit NAME --out --raw` one named `--raw`, `ctl logs --since --limit 3` took `--limit` as the
  duration, `--socket ""` fell back to the configured socket, and the commands said a missing value
  three ways (`agensio pools ... --out` with its whole 7 KB usage on stdout). One helper now reads every
  flag's value in `agensio ctl`, `protection`, `pools`, `mcp`, `passwd` and the top level: the last word,
  an empty word or one starting with `--` is no value, "WHO: FLAG needs a value" on one line of stderr,
  exit 2, nothing on stdout (a value that truly starts with `--` is written `./--name`); an unknown
  top-level argument prints the usage on stderr. Integration check, failing on alpha.96.
- **A `.sql` file is exempt from `archives_in_root` only when it defines tables** (the same report: a
  `db/fix.sql` of `UPDATE wp_users SET user_pass='$P$B...'` and `UPDATE wp_options SET
  option_value='sk_live_...'`, no `INSERT`, was taken for a schema by alpha.96's keyword rule). The
  rule is inverted: `control/sql_scan.hpp` splits the text into statements on `;` outside quotes and
  comments and judges each by its first two words; a file is exempt only when every statement is
  `CREATE TABLE`, `CREATE INDEX` (`UNIQUE`, `FULLTEXT`, `SPATIAL`), `CREATE VIEW`, `CREATE TEMPORARY
  TABLE`, `ALTER TABLE`, `DROP TABLE`, `DROP INDEX` or `DROP VIEW`. Anything else counts: `UPDATE`, `SET`,
  `GRANT`, `CREATE USER ... IDENTIFIED BY` (a password in DDL), `PRAGMA`, MySQL's executable `/*! ... */`
  comments (so a mysqldump without its rows counts), and a file that ends inside a quote. Comments are
  not read. The scanner is header-only, linear and has its fuzz target, `fuzz_sql_scan` (a comment
  appended changes nothing; a data statement after any text not ending in a quote or a comment is
  found; 45 minutes on one core and 15 on twenty-four, 356 M runs, clean). Unit test, failing on alpha.96; the MCP text of `health_check` and
  `docs/configuration.md` 4c say it.
- **`scripts/fuzz-all.sh` uses the whole machine.** It ran half the cores, so the twenty-one targets
  went in two waves of `-t` each, and a target alone (the hour after a parser change) on one core. Now
  it starts as many processes as the cores, or as the free memory holds at 600 MB each, runs every
  target at once when they fit, and shares the processes left over among the targets through
  libFuzzer's `-jobs` on one corpus each (`-w` sets them by hand): the campaign of twenty-one targets
  takes one `-t` (22 s for `-t 20`), and `fuzz_sql_scan` alone 1.2 M runs a second on 24 processes
  against 47 k on one. `-print_funcs=0` stops a symbolizer starting for every newly covered function,
  which with every target starting at once stalled six of them for half a minute; a crash's report is
  still symbolized. `docs/security-control-plane.md` says it with the procedure.
- **The jail finding names a hand edit, and where the administrator's own settings go** (the alpha.96
  report). With a `# test` line added by hand, health said the jail's comments were "an older build's
  text (an upgrade reworded them)", and its fix, rendering again, deleted the note. The comparison
  cannot tell an upgrade's wording from a note: `fail2ban_jail_stale` now says "only comment lines
  differ from this build's rendering (an upgrade reworded them, or comments were added by hand)", a
  stale jail's reasons include "edited by hand", and both fixes say that rendering replaces the file
  and that settings and notes of one's own go into `/etc/fail2ban/jail.d/agensio.local`, which
  fail2ban reads after it (jail.conf(5)) and agensio never writes; the filter finding likewise, with
  `filter.d/NAME.local`. The rendered jail's header says it too (the packaged copy rendered again):
  on an upgraded host health names the jail's comments once, as information. The MCP texts of
  `protection_show` and `health_check` tell the agent to ask about the user's own lines before giving
  root the render; `docs/fail2ban.md` and `docs/configuration.md` 18. Unit test, failing on alpha.96.
- **Dumps on static sites, the other dump formats, and `archives_accepted`** (the alpha.96 report:
  on a static site and one without `app`, a `db/dump.sql` with a password hash, a `.sql.gz` and a
  backup `.zip` were all downloadable and health said nothing, while a PHP site, which refuses
  `.sql`, got the finding). `archives_in_root` now searches static sites and sites without `app`
  for database dumps, and its message says they are served as they stand; archives there (`.zip`,
  `.tar.gz`, ...) are downloads offered on purpose and are not named. The dumps it knows grow from
  `.sql` and `.sql.gz` to `.sql.bz2`, `.sql.xz`, `.sql.zst`, `.sqlite`, `.sqlite3`, `.db` (not
  Windows' `Thumbs.db`) and pg_dump's `.dump`, on every site. The new site key `archives_accepted`
  records what the owner publishes on purpose, by its path as served (a directory ending in `/` for
  all below it; never `/` alone, at most 64): health counts those as accepted in the message instead
  of naming them, and nothing about serving changes. Every finding names its example with the path
  as served, the form the key takes. Managed: `site_update` `archives_accepted`, `agensio ctl
  site-update NAME --archive-accepted PATH` (repeatable, the list replaced) and
  `--no-archives-accepted`; the MCP texts tell the agent to set it only after the user confirmed the
  file is meant for anyone. `docs/configuration.md` 1 (dumps served as they stand) and 4c, the
  reference row and `docs/keys.md`, and a cookbook recipe (a dataset or a sample database offered for
  download). Unit tests (the three kinds of site, the new endings, the accepted paths, the key's
  refusals, the managed field) and an integration check (a managed static site's dump named, accepted
  through `site-update`, named again once cleared), failing on alpha.96.

## 0.1.0-alpha.96 (2026-10-16)

- **A flag without its value is a usage error** (the alpha.95 report from the test host). `agensio
  ctl` skipped a flag given last without its value, so `agensio ctl protection --jail --out "$F" &&
  fail2ban-client reload` with `F` unset printed the jail, exited 0, and the reload ran with the file
  never written; `--out ""` did the same. Now any `ctl` flag without its value exits 2 with "needs a
  value", and an empty `--out` exits 2 on `agensio ctl`, `agensio protection` and `agensio pools`
  (which wrote into the distro's pool directory in its place), nothing on stdout, nothing written.
  Integration check, failing on alpha.95.
- **Raw output is the text alone** (the same report). `agensio ctl site-unit NAME --raw > f` of a
  refused call (a WordPress site's 409, a site that does not exist) exited 1 with the server's JSON
  error in `f`. Now in every raw mode (`--raw` of `site-unit`, `site-service-logs` and
  `site-task-output`; `protection --nft`, `--jail`, `--unit`, `--filter NAME`) anything but the text
  goes to stderr and stdout stays empty. `docs/configuration.md` says it beside the command table, with
  the exit codes, and its `site-unit` row no longer suggests `--raw > /etc/systemd/system/...`;
  `tests/tasks.sh` expected that form as the unit's first root step, which alpha.95 replaced with
  `--out`. Units rendered before alpha.95 carry the old line in their header: render them again with
  `--out`. Integration check, failing on alpha.95.
- **An upgrade that rewords comments no longer calls the jail stale** (the same report). alpha.95 changed
  only comment lines of the jail (its install line, a disabled jail's steps), and on every upgraded
  host health reported `fail2ban_jail_stale`, "a site, a log or a login path was added since", with
  nothing added; `protection_show` gave the ruleset `file_current: false` for the same reason. The
  jail file, the filters and the ruleset file are now compared without their comment lines (a line
  whose first non-blank character is `#`, a comment to fail2ban, jail.conf(5), and to nft; every
  other line counts, a blank one included), with a third state, `comments`: `installed_jail`,
  `installed_filters.state` (and its `comments` list) and the ruleset's `firewall.file_state`, which
  replaces `file_current` (`same`, `comments`, `stale`). A jail whose comments alone are an older
  build's is still named, as information, with the true reason and the render line without a reload;
  a filter likewise (`fail2ban_filter_stale` as info, the install line alone). A stale jail's message
  now names an upgrade that changed a jail beside a site, a log or a login path added. Unit test, failing on
  alpha.95; the MCP texts of `protection_show` and `health_check`, `docs/fail2ban.md`,
  `docs/configuration.md` 18 and `tests/protection.sh` follow.
- **The lists of root's steps say how to run them** (the same report). alpha.95's note that every
  command root is given chains its steps with `&&` held for the one-line fixes (a finding's `fix`,
  `failure_jails` `needs`, the unit's header), not for the lists: `protection_show`'s
  `fail2ban.install`, `firewall.trial` and `firewall.keep` and `site_service_unit`'s `run_as_root` are
  steps one per item, and `protection_show`'s description said each ran only when the one before it
  worked, which holds only when they are run that way. The lists stay one step per item, to show and
  run one at a time; the MCP texts of `protection_show` and `site_service_unit` now tell the agent
  to give them in order, each only after the one before it succeeded, stopping at one that fails;
  `docs/configuration.md` 18, `docs/mcp.md`'s example and the security page's row 37 say the same.
  With `--out` a render that fails leaves the file as it was, so a step run after a failed one no
  longer damages anything.
- **`agensio pools --dry-run` says it would fix a mode** (the same report). A pool file of a loose
  mode (`0664`) was listed as "fixing the mode of" under `--dry-run`, which left it `0664`; now the
  dry run says "would fix the mode of" and the real run "fixed the mode of", beside "would write" and
  "wrote". Unit test (the dry run, then the run, of a `0664` pool file whose text is current), failing
  on alpha.95.
- **`archives_in_root` no longer counts the SQL an application ships** (the test host's health:
  `typo3/sysext/extbase/ext_tables.sql`, a TYPO3 extension's table definitions, named as a database
  dump). Not counted now: TYPO3's reserved `ext_tables.sql` and `ext_tables_static+adt.sql` in an
  extension's directory (beside its `ext_emconf.php` or `composer.json`; the same name elsewhere is
  still found), and an uncompressed `.sql` file of up to 64 KB with no data statement (no `INSERT`,
  `REPLACE` or `COPY ... FROM stdin`, any case), which defines tables and holds no rows. A larger file,
  a compressed one and anything else that may hold rows still counts. The MCP text of `health_check`
  and `docs/configuration.md` 4c say it. Unit test (`test_archives_in_root`), failing on alpha.95.

## 0.1.0-alpha.95 (2026-10-16)

- **Files root loads are written by agensio itself, whole and `0644`: `--out`** (the alpha.94 report
  from the test host; `docs/configuration.md` 18, security page row 37). The commands root was given
  wrote the fail2ban jail, the firewall ruleset, the firewall unit and the sites' application units
  with a shell's `>`. The file then took root's umask: on the test host, whose root shell had `0002`,
  all of them were `0664`, writable by root's group, and root loads or runs each of them. And the
  shell emptied the file before `agensio ctl` ran, so a failed render (the server stopped, the socket
  unreachable, a refused call) left an empty jail that the `; fail2ban-client reload` after it loaded,
  dropping every agensio jail without a word; a refused call (any answer but 200) even wrote the
  server's JSON error into the jail. Now `--out FILE` on `agensio ctl protection --jail`, `--nft`,
  `--unit` and `--filter NAME`, on `agensio protection` and on `agensio ctl site-unit NAME` writes the
  file through `write_file_atomic` (`file.cpp`): a hidden temporary file beside it, created with
  `O_EXCL | O_NOFOLLOW` and given its mode with `fchmod` whatever the umask, flushed to disk and
  renamed over the target (which also replaces a `0664` file with a `0644` one); on any failure the
  old file is untouched, nothing is left beside it, and the command exits non-zero. `agensio pools`
  writes its pool files the same way (before, the temporary file took the umask's mode until a
  `chmod`) and rewrites one of a loose mode even when its text is current, without calling that
  stale. Every command root is given chains its steps with `&&` (bash, dash and fish 3 or later), so a
  reload never follows a render that failed; stopping the firewall trial's timer keeps its `;`, since it
  fails harmlessly once the timer has fired. Changed: `protection_show` (`fail2ban.install`,
  `firewall.trial` and `keep`, `failure_jails` `needs`, every finding's fix), the answers of
  `site_create`/`site_update` that ask for a re-render, `site_service_unit`'s `run_as_root` and the
  unit's header, the jail's and the ruleset's header comments and their packaged copies, the MCP texts
  (`protection_show` and `site_service_unit` tell the agent never to rewrite them as a `>`), the
  `ctl` usage, `docs/configuration.md` 18, `docs/fail2ban.md`, the cookbook, the root suites. Health
  `root_file_writable` (warn, error when anyone may write; `control::root_file_findings`, a `stat`
  each) names the jail, the ruleset, the firewall unit, a site's application unit or a generated pool
  that its group or anyone may write, with the `chmod go-w` that fixes it.

## 0.1.0-alpha.94 (2026-10-14)

- **Health names what a live site's home page goes without: `response_headers_suggested`**
  (`docs/headers.md` 7; the test host's request's last part). For each live HTTPS site (TLS, an `app`,
  a real certificate served for a week, as for `hsts_suggested`) health asks the home page once, over
  loopback on its own thread (`control::header_probes`, `run_header_probes` over the probes'
  `fetch_heads`), and reports, as info, the fields of headers.md 4.1 its real answer lacks: a frame
  field (`X-Frame-Options`, or `frame-ancestors` in a CSP), a CSP (report-only counts),
  `Permissions-Policy`, `nosniff`; an application's own fields count (Uptime Kuma, Django send theirs),
  a redirect or an error is not judged, HSTS stays `hsts_suggested`'s (`judge_header_answer`). The fix
  sends the agent to offer them one at a time with `path_check`'s `response_headers_offer`. A site so
  asked needs no HSTS probe of its own: the same request notes an application's HSTS. The new site key
  `response_headers_offer_declined` records the fields the owner refused (the four names, any case,
  kept in their canonical spelling; HSTS is `hsts = false`'s); the finding and `path_check`'s offer leave
  them out, and it sends and removes nothing. Managed: the `site_update` field of the same name,
  `agensio ctl site-update --decline-response-header NAME` (the list replaced) and
  `--no-declined-response-headers`; `site_show` and `path_check` show the list. Reference row,
  `docs/keys.md`, the MCP texts (`health_check`, `path_check`, `site_update`), the cookbook.
- **Response headers on managed sites** (`docs/headers.md` 6, step 4 of its section 12; asked for by the
  test host: a managed WordPress site graded D on securityheaders.com, and neither `site_update`, its
  root additions file nor a hand edit could carry `[[site.response_headers]]`). `site_create` and
  `site_update` take `response_headers`, the rules as objects (`path`, `match`, `when`, `endings`, `set`,
  `default`, `remove`), sent whole (`[]` or `null` clears them), judged by the load's own parse and
  checks (`load_response_header_rules`, as `path_check`'s preview is) on the site's app, and
  `response_headers_baseline` (`false` off, `true` or `null` back to the default); the managed file
  carries them as `[[site.response_headers]]` tables (keys and values through `toml_string`, so a
  value's quotes and backslashes load back as written) and `response_headers_baseline = false`;
  `site_show` lists the written rules in the form `site_update` takes with the baseline's state; the
  change's answer carries `response_header_notes`. `agensio ctl site-update`: `--response-header "PATH
  set|default NAME=VALUE"`, `--response-header-remove "PATH NAME"`, `--response-headers-file F.json` (for
  `match`, `when`, `endings`), `--no-response-headers`, `--no-response-headers-baseline`,
  `--response-headers-baseline`; the flags of one command make the whole list, one prefix rule per path,
  as `--redirect` does. `path_check` on a page lists `response_headers_offer`: the fields of headers.md
  4.1 nothing the site decides sends there (a frame field, a CSP, `Permissions-Policy`, `nosniff` on an
  application's answer, HSTS on a TLS site without `hsts`), each with what it could break. The MCP
  texts carry section 6: what to offer one at a time and what each breaks, what other servers do
  differently (the most specific rule decides; `set` replaces; `default` for a CSP; lifetimes need
  `when = "success"`), preview with `path_check` before and confirm after; the server instructions'
  map names response headers under `site_create` and `site_update`. The reference rows name the
  managed fields; `docs/headers.md` is installed with the guides; the cookbook's header recipes show
  the managed way.
- **The security baseline: a site with `app` sends what cannot break a page, without a rule**
  (`docs/headers.md` 4, step 3 of its section 12; `docs/configuration.md` 14c). `Referrer-Policy:
  strict-origin-when-cross-origin` on every answer that has none (an application's own wins),
  `X-Content-Type-Options: nosniff` on the files and error pages agensio serves (never on an
  application's answer, where a script sent with the wrong type would stop working), `X-Powered-By`
  removed, and on `app = "static"` `Cache-Control: no-cache` on the `.html` and `.htm` files it serves,
  successful answers only, so a deploy shows at once. Built as rules at `/` marked as the baseline's
  (`HeaderRule::baseline`), resolved below every written rule at their path, its `endings` rule
  included, so a `[[site.response_headers]]` rule naming one of the fields decides; `nosniff` and
  `no-cache` are `default`s, so a location's `add_headers` copy stands (a cached directory's own
  lifetime), and `nosniff` is marked for agensio's own answers (`FieldDecision::own_only`), which the
  upstream loop leaves as the application sent them. The site key `response_headers_baseline` (first named
  `security_headers`, which did not say whether it covers requests or responses; renamed before the release; `false` turns it
  off, `true` gives a site without `app` the static site's); a site without `app`, the benchmark
  templates among them, gets none. Together with a site's rules it names at most 64 fields. `-t
  --explain` says it in a comment; `path_check` names it as each field's source (`(baseline
  wordpress)`, `nosniff` "on the files and error pages agensio serves", left out of an application's
  answer), and its preview keeps it under proposed rules. A managed static site's file now names `app
  = "static"`, which the renderer left out, so it gets the static baseline; an existing one gains the
  line at its next change. `fuzz_response_headers` models the baseline (its site is php, static or
  without app by the input's length; fifteen minutes on ten processes, 14.8 M runs, 3,066 edges, clean). The cookbook's "The security baseline a preset site gets";
  `bench/ab.sh -A` has the row `baseline` (a static site's cached page).

## 0.1.0-alpha.93 (2026-10-14)

- **`fuzz_response_headers`: the response header rules under libFuzzer** (`tests/fuzz/`, seeds in
  `tests/fuzz/regressions/response_headers/`). Rules and probes from the input load as `path_check`'s
  preview loads them (the parse, the checks and the resolution of a site file, endings included) and
  are applied as the writers and the upstream loop apply them, held to their invariants: no value a
  rule sends holds a byte outside printable ASCII and no rule sends a field the server owns; `set`
  leaves one copy, `remove` none, `default` adds one only into a gap, an undecided field passes in
  order; the password guard's cache fields and agensio's own block stand; HTTP/1's prebuilt lines are
  what the general path writes; the node's decisions agree with a scan of every rule. Twenty minutes
  in the campaign of 2026-10-14: 5.0 M runs, 2,905 edges, clean (`docs/security-control-plane.md`).
- **HTTP/2: a response head larger than one frame goes out as CONTINUATION frames** (RFC 9113 4.2,
  6.2, 6.10; `docs/design-http2.md` 6.1). The writer put any head in one HEADERS frame, so a block
  over the client's `SETTINGS_MAX_FRAME_SIZE` (16,384 bytes unless it asks for more) was a
  `FRAME_SIZE_ERROR` that closed the client's connection and every stream on it: an application's
  large head, and since alpha.89 a site's `[[site.response_headers]]`, whose 16 KB of values fit one
  answer. Found by the security pass over the response headers: 16 KB of rule fields arrived whole
  over HTTP/1 and not at all over HTTP/2. `Writer::close_headers` now writes HEADERS (with
  END_STREAM when due) and CONTINUATION frames, contiguous, within the client's frame size, the last
  with END_HEADERS; a head that fits is one frame as before, and only the rare large one pays a
  copy of its tail. The integration check failed on alpha.92 and passes; h2spec passes on both
  listeners; `fuzz_h2_conn`'s site gains response header rules and a head over one frame on `/dir`,
  under its frame-size checks. A/B against alpha.92 with the HTTP/2 rows, three rounds
  (`bench/results/ab-20261014-045459.md`): every row 0.93 to 1.02, the HTTP/2 rows 0.93 to 1.01.
- **A server with TLS read freed memory on its way out** (`src/server.hpp`). The certificate
  watch's timer (step T3, alpha.64) runs on worker 0's context but was declared before the workers,
  so it was destroyed after that context had freed its timer service: a heap use-after-free in
  `~Server` at every stop of a server serving TLS, after every request was answered and the
  listeners were closed, never on a request. It is the same fault the restart and trash timers had
  until 2026-10-09; the watch's timer now sits beside them, after `workers_`. Found by the sanitizer
  build in the security pass: the HTTP/3 attack suite counted the report as a failed row, while the
  integration suite never read its main server's stderr. It does now: SIGTERM must stop that server
  with exit 0 and no sanitizer report, a check that failed on the unfixed tree (`1 1`) and passes.
- **Four integration checks no longer depend on the timing of a pipe**: `agensio -t` or `ctl`
  piped into `grep -q` under `pipefail` failed when grep matched and exited while the binary, whose
  stderr is unbuffered, still had a line to write (SIGPIPE): the sanitizer build failed the two
  unreachable-upstream warnings this way, though `-t` printed both, and the pip_install dry run's
  check could have passed with the warning present. They match the captured text now, as the
  rendered-file checks do since 2026-10-07. And the unit tests of a build without OpenSSL pass
  again: since alpha.84 one check expected a TLS site among the canonical probes, which such a build
  leaves out on purpose (it has no TLS client to ask with).
- **The certificate watch can be seen at work: `certificate_watch` in status,
  `certificate_watch_stalled` in health** (`docs/tls.md` 3.3 and 5). The hourly check of the
  certificate and key files wrote to the error log only when it loaded a pair or could not, so
  nothing showed that it ran. `agensio ctl status` (MCP `server_status`) carries
  `certificate_watch`: its interval, the pairs it watches, its runs since the start, how long ago it
  last ran (null before the first run, an hour after the start) and when it runs next, the pairs
  loaded and failed since the start, and what the last run found (changed, loaded, unchanged,
  failed); null in a build without TLS. Health warns `certificate_watch_stalled` for the server when
  the watch has not run for two of its intervals, since a file another tool renews then waits for
  `cert-renew`. The MCP texts say where the certificates' state is: every site's at once in
  `sites_list`, the watch in `server_status` (the server instructions' map names both), what is wrong
  in `health_check`, whose `certificate_not_loaded` no longer says a reload loads the file (the hourly
  check or `cert_renew` does). No log line per run: a run that finds nothing is silent, as before.
  Nothing on the request path: the hourly timer counts its runs, on worker 0.

## 0.1.0-alpha.92 (2026-10-14)

- **`path_check` names every field a path's answer gets, and previews proposed rules**
  (`docs/headers.md` 7, configuration.md 14c; step 2c of headers.md 12). Its answer carries
  `response_headers`: each field the site decides (its `[[site.response_headers]]` rules and `hsts`)
  with its verb, value, the deciding rule (`path`, `match`, `when`, `endings`) and a line to tell the
  user (`cache-control: public, max-age=3600 (rule /embed, success only)`); for a file it serves the
  fields for its ending, for agensio's own 404 or redirect those of a non-success answer, for an
  application's answer those of a successful one and `response_headers_on_error` where other
  statuses get other fields. With proposed rules (the control API's `response_headers` query, MCP
  `path_check` `response_headers`, the rules as objects) it answers as if they replaced the site's,
  judged by the loader's own parse and checks (`load_response_header_rules`), with
  `response_header_notes`, and changes nothing. The MCP texts say what the fields mean and what other
  servers do differently. The integration checks (the embed page, a PHP answer, a 404, a preview, a
  refused proposal, MCP) failed on alpha.91. Control-plane code only: no A/B.

## 0.1.0-alpha.91 (2026-10-14)

- **Health knows an application's own HSTS before any visitor came** (the alpha.87/88 report's
  note; `docs/redirects.md` 4.2). The request path notes an application's HSTS only once an HTTPS
  answer has carried it, so after a start health suggested the site's own over it until the first
  visitor (a reload keeps the note: the store outlives generations). Health now asks each site where
  the suggestion could show (no `hsts` line, not `http = "serve"`, an application behind it, a real
  certificate served for a week, nothing noted yet) once for `/`, by its canonical name, on its own
  thread (`control::hsts_probes`, `run_hsts_probes`); the answer goes through the request path,
  which notes the field, and `hsts_from_application` follows. A site already noted is never asked
  again. The probes' requests, the canonical ones too, now go out in parallel, so health waits for
  the slowest site, not the sum. The integration check (a managed site whose application sends HSTS
  on `/`, health's first call) failed on alpha.90. Control-plane code only: no A/B.

## 0.1.0-alpha.90 (2026-10-14)

- **`endings` on `[[site.response_headers]]`: fields by kind of file** (`docs/headers.md` 2.1, 3.3,
  configuration.md 14c; step 2b of headers.md 12). `endings = ["svg"]` (any case, a leading dot
  allowed, `tar.gz` too) applies a rule only to the files agensio serves whose name ends so, read
  where the static handler answers with a file (after `try_files` and a directory's index, the name
  before a pre-compressed twin), never to an application's answer or an error page. At one path a
  rule whose endings the file has decides before one without, a longer path before both; an ending
  inside another counts for it (`gz` for `a.tar.gz`). Each node holds one pair of sets per ending its
  rules name; a request that served a file points at the pair for its ending. Refused at load: two
  rules at one path naming one field with endings that meet (the same, or one inside the other), an
  ending the site never serves itself (`php` where PHP runs it, one its preset answers 404 for); a
  CSP `set` with endings is no longer noted (it never meets the application's answer). The cookbook's
  Fields by kind of file (an SVG that runs no script, fonts for another origin). The integration
  checks (an SVG, an HTML file and a directory's index, a deeper path's rule winning, a PHP answer
  and a 404 untouched, HTTP/2, the load's refusals) failed on alpha.89; the unit test's brute-force
  reading now draws endings and served files too (400 rule sets). `bench/ab.sh HEAD -A -P -2`
  (`ab-20261014-000223.md`, a noisy run: the base's own rounds 2.00 to 2.26 on the 1 KB row):
  0.93 to 1.06 but for `proxy /slow` (1.139) and `headers` (1.078); the access rows again with three
  rounds (`ab-20261014-001005.md`): `headers` (an endings rule against the same field from a rule
  without one) 1.008, the rest 0.96 to 1.03.

## 0.1.0-alpha.89 (2026-10-14)

- **`[[site.response_headers]]`: fields a site sets, defaults or removes by path** (`docs/headers.md` 2,
  configuration.md 14c; step 2a of headers.md 12). `path`, `match`, `set` (replaces every copy, the
  application's and a location's `add_headers` too), `default` (only where the answer has none),
  `remove`, `when = "always" | "success"`. Per field the most specific rule naming it decides (the
  longest path, an exact rule before a prefix one), rules naming different fields all apply, and
  the order they are written in never matters; on an error a success-only rule gives way to the
  next rule naming the field. On every answer the site gives: files, PHP, CGI, a proxied
  application, agensio's own error pages, redirects, 401 and 403, over HTTP/1, HTTP/2 and HTTP/3.
  Resolved at load into one node per rule path (`core/response_rules.hpp`), found once per request
  behind a first-byte bitmap; an application's answer is decided in the upstream loop, agensio's own
  where each writer sends its extra fields (`core/response_fields.hpp`), a cached file over HTTP/1
  taking the node's lines as one prebuilt block. The guards stand: behind a password the rules leave
  `Cache-Control` and the CDN fields to it, and agensio's own `no-store` and `Retry-After` on its 401,
  403 and 503 are never replaced. Refused at load with the setting to use: the framing and
  representation fields, `Location`, HSTS in `set` or `default` (`hsts`), `Server`, `Alt-Svc`,
  `Set-Cookie` and the other fields of section 2.5; a value that is empty, over 4 KB, holds a control
  character or a `$`; a cache lifetime without `when = "success"`; a frame field other than `DENY` or
  `SAMEORIGIN`; a CORS origin list, `*` with credentials; a field twice at one path or in two verbs;
  more than 64 rules or names or 16 KB of values. Noted by `-t`, the error log and health: a CSP
  `set` on an application site, `X-XSS-Protection` other than `0`. `-t --explain` prints them. The
  cookbook's Security fields by path, and its cache recipe now a success-only rule. The integration
  checks (a PHP fixture whose own fields are replaced, kept or dropped, a deeper rule, a 404, a 403,
  HTTP/2 and HTTP/3, the load's refusals and notes) failed on alpha.88; the unit test reads 300
  random rule sets by brute force against the nodes. `bench/ab.sh HEAD -A -P -2`
  (`ab-20261013-231522.md`): the static, HTTP/2 and proxy rows 0.95 to 1.03, `proxy-hdr` (the
  upstream behind set, default and remove rules) 0.997; the new `headers` row against the same
  fields from a location's `add_headers`, three rounds (`ab-20261013-232830.md`): 0.969, the rules'
  prebuilt block cheaper than `add_headers`; `-3` three rounds (`ab-20261013-233320.md`): the h3
  rows 0.96 to 1.06, the 100 KB one the loopback-loss row.

## 0.1.0-alpha.88 (2026-10-14)

- **The COPR spec builds and installs on Fedora** (`packaging/rpm/agensio.spec`; COPR is not
  enabled yet, the release's `.rpm` comes from CPack and was not affected). Built from the alpha.87
  tree in `fedora:latest` (Fedora 44), it failed three ways: `%files` owned `/var/log/agensio`,
  `/var/lib/agensio` and `/var/www/html`, which nothing in `%install` made (since the spec was
  written); its own `%doc` list left the guides CMake installs (`tls.md`, `keys.md`, `redirects.md`,
  the cookbook, `LICENSE`) as files no package owned; and Fedora's rpm requires `user(agensio)` and
  `group(agensio)` for the owners in `%files`, which only a sysusers.d file provides. The spec now
  makes the directories, packs the documentation directory CMake fills, and installs
  `packaging/agensio.sysusers` as `/usr/lib/sysusers.d/agensio.conf`; `%pre` still makes the account
  where rpm reads no sysusers.d (EPEL 9). `tests/rpm.sh` (new; docker, the first run fetches the
  build dependencies) builds it from the working tree, installs it and checks the guides, the
  owners and `agensio -t`: it failed on the old spec and passes now. Packaging only: no A/B.

## 0.1.0-alpha.87 (2026-10-14)

- **Health says an application already sends HSTS instead of suggesting the site's over it** (the
  alpha.86 report; `docs/redirects.md` 4.2). Kanboard (`ENABLE_HSTS`) and Rails (`force_ssl`) send
  their own `Strict-Transport-Security`, and `hsts_suggested` advised `hsts = true`, which replaces
  the field and, for Rails' two years with `includeSubDomains`, with a weaker one that
  `hsts_narrows_application` then reported. On a site with no `hsts` line the application's field
  goes out as it is and is noted on the first HTTPS answer that carries it, once per generation of
  the site (`SiteFields::watch_application` and `application_noted`; until then one size
  comparison per response field, nothing on a site with `hsts` or without an upstream); health then
  gives `hsts_from_application` (info) in place of the suggestion: the value, that nothing is needed,
  `hsts = false` to record it, and, when the application's commits to more than a year for this
  host, the `hsts = { max_age, subdomains }` table that matches it and why `hsts = true` would weaken
  it. The integration check (a managed site with a month-old certificate and an application sending
  two years with `includeSubDomains`) failed on alpha.86's code. `bench/ab.sh HEAD -A -P`
  (`ab-20261013-220307.md`, two rounds): 0.975 to 1.032; again with three rounds
  (`ab-20261013-220852.md`): 0.975 to 1.015 but for the 20 ms proxy row at 1.064, whose base alone
  moved 6.50 to 6.99 us between the runs; that row and the other proxy rows with five rounds
  (`ab-20261013-221738.md`): 1.012 to 1.019, the rounds of both sides overlapping.

- **The redirects guide installed, and the `/index.php/` recipe** (`docs/redirects.md` 12.3, 13
  step 5). `docs/redirects.md` is built (alpha.75 to alpha.86), so it is installed with the other
  guides that point to its sections (health's fixes, `docs/tls.md`, configuration.md 14), and its
  status says what is not built yet. The cookbook's new recipe, Old addresses with /index.php/ in
  them (`docs/examples/php.md`), is Drupal's nginx `rewrite ^/index.php/(.*) /$1 permanent;` as one
  rule from `/index.php/` to `/`: a `from` ending in `/` covers only the paths below it, so
  `/index.php` itself, where forms post, runs as before (a unit check holds the matching to it).
  The MCP `redirects` text says the same for an agent migrating such a site. Documentation and
  texts only: no A/B.

## 0.1.0-alpha.86 (2026-10-14)

- **Health names what only requests show: a proxy that sends no scheme, an application's stronger
  HSTS** (`docs/redirects.md` 2.4, 4.1). `proxy_scheme_missing` (warn): a proxy in `trusted_proxies`
  whose requests carry no `X-Forwarded-Proto`, to a site whose plain HTTP redirects; agensio takes
  them as plain HTTP (never as HTTPS on a guess) and redirects them, so visitors who used HTTPS at
  the proxy loop. Noted on the redirect itself, each worker at most once a minute per site; health
  names it for an hour while the site still redirects and still trusts the proxy, and the error log
  once a minute, with the proxy's setting as the fix. `hsts_narrows_application` (warn): the
  application's `Strict-Transport-Security` commits browsers to more than the site's `hsts` (a
  longer `max-age`, `includeSubDomains`, `preload`; RFC 6797 6.1), which replaces it; noted on the
  first such answer of each generation of the site (one relaxed load per later answer carrying the
  field), named by health while it is still stronger than the site's, and by the error log;
  `hsts = false` lets the application's through. Both through one store
  (`core/site_notices.hpp`); a request that meets neither never reaches it. The MCP `health_check`
  text, `docs/mcp.md`, `docs/tls.md` and configuration.md 14 name them. The two integration checks
  failed on alpha.85. `bench/ab.sh HEAD -A -P` (`ab-20261013-204420.md`): every row 0.93 to 1.02 of
  alpha.85's CPU per request, the proxy rows 0.96 to 1.00.

## 0.1.0-alpha.85 (2026-10-13)

- **The load's redirect notes in the answer of the change that made them** (the alpha.83 report;
  `docs/redirects.md` 8). `site_create` and `site_update` answered `ok` with `warnings: []` for rules
  in a chain, which `-t`, health and `site_show` then noted; their answers now carry
  `redirect_notes` (`{code, text}`: `redirect_chain`, `redirect_soft_404`,
  `redirect_under_protection`, `redirect_skips_validation`), taken from the site as the reload just
  loaded it, with its protections, refuse patterns and ports, as `path_check`'s preview gives them.
  The MCP `redirects` text said the answer's warnings named a chain; it names `redirect_notes` now.
  The integration check failed on alpha.84. Control-plane code only: no A/B.

## 0.1.0-alpha.84 (2026-10-13)

- **Health: HSTS suggested once HTTPS has proven itself, certificate findings raised with it, and an
  application that loops against `canonical`** (`docs/redirects.md` 3.4, 4.2; `docs/tls.md` 5).
  `hsts_suggested` (info): a TLS site with no `hsts` line, not `http = "serve"`, whose real
  certificate (not the placeholder) has served for 7 days with no certificate finding open; the fix
  says what HSTS commits to. `hsts = false` is a decided no that silences it: a managed site renders
  it (`hsts_decided` in the spec line, set whenever `site_update` sends `hsts`), and `agensio ctl
  --no-hsts` sends it. With `hsts` on, `certificate_expiring` and `acme_renewal_failed` are errors
  and say why: a visitor can no longer click past an expired certificate.
  `app_redirects_elsewhere` (warn): for each site with `canonical`, health asks the site's own
  listener once for the canonical home page (`GET /`, Host and SNI the canonical name, three seconds
  per step) and reports an answer redirecting to another of the site's names, a loop with
  agensio's redirect back, with the application's setting to change (WordPress's `home` and
  `siteurl`, Laravel's `APP_URL`, Drupal's `$base_url`, Grav's `custom_base_url`, Django's and
  Wagtail's, Redmine's host name). The requests block, so health runs them on a thread of its own
  and answers when they are done (`Server::health_async`, `control/probe.*`), never on a worker that
  may have to answer them; a server with no such site answers as before. The MCP `health_check`
  text and `docs/mcp.md` name the three. The integration check for the loop failed on alpha.83.
  Control-plane code only: no A/B.

## 0.1.0-alpha.83 (2026-10-13)

- **Path redirects on a managed site, and `path_check` for them** (`docs/redirects.md` 5, 8,
  configuration.md 14b). `site_create` / `site_update` take `redirects`, the site's rules as
  objects (`from`, `to`, `status`, `match`, `remainder`, `query`, `cache`), the list sent whole
  (`[]` clears it), judged by the loader's own parse and checks before the file is written and by
  the reload after, which undoes a refused change; they are rendered as the file's
  `[[site.redirect]]` tables. `agensio ctl --redirect "FROM TO STATUS"`, `--redirect-exact`,
  `--gone FROM`, `--redirects-file rules.json` (a migration's list), `--no-redirects`; given together
  they replace the list. `path_check` names the rule that decides a path (`decision` redirect or
  gone, `redirect`, `redirect_location`, and `plain_http` the one hop from plain HTTP), after
  `refuse` and before the access rules as a request meets them; with proposed rules (`ctl
  path-check NAME PATH --redirect ...`, MCP `path_check` `redirects`) it answers as if they applied,
  checked as the loader would, and changes nothing (`preview: true`, the load's notes). `site_show`
  lists the rules in force and their notes. The MCP texts carry what other platforms do
  differently (the most specific rule decides, not the first; a status always given; a placeholder
  at the end of a target is a prefix rule; a status 200 line is a rewrite). Security page row 42.
  The integration checks (a managed site's rules through `site_create`, the `ctl` flags,
  `path-check` and a preview through `ctl` and MCP) failed on alpha.82. Control-plane code only:
  no A/B.

## 0.1.0-alpha.82 (2026-10-13)

- **Path redirects: `[[site.redirect]]`** (`docs/redirects.md` 5, configuration.md 14b). A rule
  sends a path or a section elsewhere: `from` (a normalised path, case-sensitive; an exact rule may
  name the query parameters it requires, in any order), `match` (`"prefix"`, whole segments, or
  `"exact"`), `to` (a path of the site or an http(s) URL), a required `status` (301, 302, 307, 308,
  or 410 with no target), `remainder` and `query` (`"keep"` or `"drop"`), `cache` (how long browsers
  keep a permanent one, a day by default). The most specific rule decides, never the order:
  exact rules are looked up in a hash table, prefix rules longest first behind a test of the path's
  first byte. Rules stand after `refuse` and before the access and password rules; from plain HTTP
  the scheme, the host (`canonical`) and a rule are one hop with the rule's status. agensio writes
  the Location byte by byte (`core/redirect.hpp`): a target of the site stays relative, the rest of
  the path and the query are encoded again, one `/` at the join, never `//` or `/\` at the start,
  an absolute one names exactly the host of `to`; a path that spelled a separator as `%2F` is not
  redirected by a prefix; certificate validation over plain HTTP is never redirected. The load
  refuses a rule under its own target or rules in a circle (each target followed through the
  site's rules, on the site's own names and ports), the same `from` twice, a rule `refuse` makes
  unreachable, a `to` with a user name, another scheme, `..`, a space or a control character,
  `cache` on a temporary status, more than 1,000 rules; it notes chains, a rule from `/` dropping
  the rest (a soft 404), a rule under an access or password rule, one over the validation paths
  (`-t`, the error log, health). A new fuzzer, `fuzz_redirect`, holds the Location to those
  promises and the index to a scan of every rule. Breaking: the string key `redirect =
  "https://host"` is refused, naming the rule to write (`from = "/"`); a site a rule from `/`
  answers whole needs no root. Managed sites get rules through `site_update` in the next release.
  The integration checks (the design's examples, the order against refuse and an access rule,
  case and encoded separators, one hop with `canonical`, a domain that moved, the load's
  refusals and a chain) failed on alpha.81. `bench/ab.sh HEAD -A -2` (`ab-20261013-171835.md`, two new rows: 1,000 exact
  rules on a path none names against the same site without rules, and a rule from `/` against the
  old key's 301): every row 0.96 to 1.05, alpha.81 against itself 0.98 to 1.07
  (`ab-20261013-164453.md`); the gate's rows again with three rounds (`ab-20261013-172448.md`):
  the miss 0.990, the hit 1.010 (with its `Cache-Control`, which the old answer did not carry).

## 0.1.0-alpha.81 (2026-10-13)

- **One name for a site: `canonical`** (`docs/redirects.md` 3, configuration.md 14). A site lists
  every name in one block and `canonical` names the one the others redirect to: a `308`, path and
  query kept, kept a day; over plain HTTP the scheme and the host in one hop, or with `hsts` the
  name's own HTTPS first so it learns HSTS too (4.3); over HTTPS, and on a site that serves plain
  HTTP, the scheme and the port the client used kept. It must be one of the site's exact names;
  only listed names redirect (a catch-all's names and IP addresses are answered as before), and
  certificate validation over plain HTTP is answered on every name. The base URL handed to Django
  and the tasks is the canonical one. Managed sites: `site_create` / `site_update` `canonical`
  (the domain or an alias, refused otherwise, checked again when the aliases change), `agensio
  ctl --canonical NAME` / `--no-canonical`, so the cookbook's canonical-host recipe is one site
  file instead of two, managed. A site without it, or without `http` redirects, still pays one
  flag test before routing. The integration checks (three hand-written sites and a managed one)
  failed on alpha.80, where the key did not load. `bench/ab.sh HEAD -A -2`
  (`ab-20261013-162519.md`): every row 0.96 to 1.05, within the same session's baseline of alpha.80
  against itself (`ab-20261013-161306.md`, 0.94 to 1.07).

## 0.1.0-alpha.80 (2026-10-13)

- **`site-update` says why it cannot help with a hand-written file set aside** (the alpha.78
  report's notes). It answered "no such site" for a site whose hand-written file did not load; it
  now answers 409 with the file and the loader's error, since only an edit by hand mends it. The
  site is found by the names its file claims, read as the loader reads a file set aside (its text
  scanned when it is not TOML), on that error path only. The texts that said a managed file set
  aside is written again "with no other field" now say what alpha.78 does: with any fields or none.
  The integration check (a hand-written file in a refused form) failed on alpha.79 with 404.
  Control-plane code only: no A/B.

## 0.1.0-alpha.79 (2026-10-13)

- **An application's own `http://` redirects go out as `https://`** (`docs/redirects.md` 2.5). An
  application that does not trust agensio as its proxy builds its redirects from what it sees,
  plain HTTP, so on an HTTPS site every such redirect sent the visitor through the plain port's
  `308` first. On a site whose `http` is `"redirect"`, a Location naming one of the site's names
  (no port, port 80 or the TLS port, as the Host the application was given) now goes out as
  `https://` on the site's TLS port, for proxied, PHP and CGI answers alike, after the proxy's own
  rewrite of a Location naming the origin; any other Location passes as sent. The integration
  checks (a PHP script and a proxied origin redirecting to `http://` plus the Host they were given)
  failed on alpha.78. `bench/ab.sh HEAD -A -2 -P` (`ab-20261013-155027.md`): every row 0.96 to
  1.04, the proxy rows 0.99 to 1.01; alpha.78 against itself (`ab-20261013-153721.md`) moved 0.95
  to 1.05.

## 0.1.0-alpha.78 (2026-10-13)

- **`site-update` repairs a managed file a newer version refuses.** When a release changes the form
  of the files the control plane writes (alpha.75's `hsts`, alpha.76's plain block), a managed file
  written before is set aside like any file that does not load, and `site-update` answered "no
  such site" for it, so root had to edit the file by hand before upgrading (the alpha.76 report's
  note). `site-update NAME` now also reaches a managed file the running configuration set aside,
  by its domain or an alias, and with no other field writes it again in this version's form from
  its first line, validates and reloads; health's `site_file_held_back` names `agensio ctl
  site-update NAME --yes` for such a file (not for one set aside for its certificate). No
  automatic migration: while agensio is in alpha a release may still change these forms. The
  integration check (a managed file with a body this version refuses, never loaded) failed on
  alpha.77 with 404.

## 0.1.0-alpha.77 (2026-10-13)

- **Over plain HTTP the certificate validation prefixes reached the site's applications.** alpha.76
  let `/.well-known/acme-challenge/` and `/.well-known/pki-validation/` past a site's redirect so
  a file there could be served, but the request then went through the site's whole routing: on
  the test host a missing path ran Kanboard's front controller, which redirected to its login and
  set a session cookie over plain HTTP, Drupal answered its own 404, a Node application was
  proxied and answered 200, and a `.php` file there would have run. Those requests now get one
  location of the site built at load: a regular file under the root, else `404`, with no index, no
  fallback, nothing run and the PHP endings and source backups refused; a proxied preset (rails,
  redmine, django, wagtail, node, proxy), whose root is a project directory, answers `404` to all
  of it. agensio's own ACME tokens are answered before any site as before, and over HTTPS the site
  is unchanged. `path_check` gives `plain_http` on an HTTPS site: what the same GET gets over plain
  HTTP. Reported from the alpha.76 test host; the integration checks (a managed WordPress site: a
  missing path, the directory and a `.php` file under the challenge prefix, and a proxied site in
  front of a dead origin, which answered 502) failed on alpha.76. `bench/ab.sh HEAD -A -2`
  (`ab-20261013-150429.md`): every row 0.93 to 1.03, within the same session's baseline of alpha.76
  against itself (`ab-20261013-145128.md`, 0.93 to 1.08).

## 0.1.0-alpha.76 (2026-10-13)

- **One block for HTTP and HTTPS: a site's `http` key** (`docs/redirects.md` 2, configuration.md
  14). A TLS site on port 443 now also listens on port 80 at the same addresses and answers plain
  HTTP itself with a `308` to the same name, path and query over HTTPS, with `Cache-Control:
  max-age=86400` (Chromium keeps a permanent redirect without a lifetime forever; a name only a
  catch-all took gets `no-store`). `http = "serve"` serves both schemes (refused with `hsts`),
  `"off"` opens no plain listener, and `http = { listen = [...] }` names the plain addresses of a
  TLS site on another port, whose redirect then names the TLS port (`mode = "serve"` serves
  them). Without TLS, `http = "redirect"` is for a proxy in front that holds the certificate:
  what a trusted proxy marks `X-Forwarded-Proto: https` is served, the rest redirected. Fixed
  with it: certificate validation is answered from the site's files before the redirect
  (`/.well-known/acme-challenge/`, `/.well-known/pki-validation/`), where the separate plain
  block had no root and redirected them, so certbot's webroot mode needed the HTTPS site already
  serving and a CA's file check failed; and a managed site whose TLS port is not 443 redirected
  to port 443. Breaking: `redirect = "https"` is refused, naming `http`; a plain `[[site]]` for
  the same names on port 80 now meets the TLS site's own port 80 and is refused as a name claimed
  twice (the message names `http = "off"`); managed files are rendered as one block, and one
  written before does not load (the new binary sets it aside, so `site-update` cannot reach it):
  delete its plain block before the upgrade, adding `http = "serve"` to the TLS block when that
  block served instead of redirecting, or `http = { listen = [...] }` when its address was not port
  80 beside 443; that is the new rendering. The `https://host` prefix of `redirect` stays until
  `[[site.redirect]]`; its port 80 comes with port 443 and goes straight to the prefix. Sites on
  one plain address now agree on `h2c` alone (a plain listener speaks nothing else). The
  integration check (a managed HTTPS site on port 8453 with its plain port on 8454: a challenge
  and a pki-validation file, a missing one, the redirect and its lifetime) failed on alpha.75
  with a 301 for all of them, to port 443. `bench/ab.sh HEAD -A -2` (`ab-20261013-141422.md`): the
  1 KB and request-path rows 0.94 to 1.01 (plain, TLS, h2c, h2, access, refuse, hsts, auth), the
  10 MB streams 1.00 and 1.05, within the run to run of the baseline of the same code
  (`ab-20261013-133912.md`).

## 0.1.0-alpha.75 (2026-10-13)

- **HSTS reached neither a managed site's PHP pages nor its error answers.** `hsts: true` on a
  managed site was rendered as a `/` location with `add_headers`, and a location's fields go only
  on that location's successful file answers: a WordPress page (the `.php` location), a file under
  `/wp-includes/` (a location of its own) and every 404 went without it, and an HSTS the
  application sent passed beside it. `hsts` is now a `[[site]]` key (`true`, `false`, or `{
  max_age, subdomains }`, `max_age` as seconds or a duration, at most ten years, 0 to make browsers
  forget it) sent on every answer the site gives over HTTPS, or that a trusted proxy marks https:
  files, PHP, CGI, proxied applications, error pages and redirects, over HTTP/1, HTTP/2 and HTTP/3,
  replacing the application's own; never over plain HTTP or h2c. The value is built at load; the
  request points at it once the site is known (`SiteFields`, the mechanism the coming
  `[[site.response_headers]]` reuses, `docs/headers.md`); the HTTP/1 head copies the line beside
  `alt-svc`, HTTP/2 inserts it once per connection by its static name and then sends one index
  byte, HTTP/3 sends the default value as QPACK's static entry, one byte. Breaking:
  `Strict-Transport-Security` in `add_headers` is refused, naming the key, and managed files are
  rendered with `hsts = true`; re-render a managed site with `agensio ctl site-update NAME --hsts`.
  The integration check (a managed WordPress site over TLS: its front page, login page, a static
  file, a 404 and a script sending its own `max-age=5`, over HTTP/1, HTTP/2 and HTTP/3, and its
  plain block) failed on alpha.74. `bench/ab.sh HEAD -A -2 -3 -r 3` (`ab-20261013-130052.md`, a new
  `hsts` row: a TLS site with the key against the same field through `add_headers` on the base):
  every row 0.98 to 1.04, the HTTP/2 and HTTP/3 rows of sites without hsts flat, the hsts row 1.010.

## 0.1.0-alpha.74 (2026-10-13)

- **A field with `_` in its name reached a proxied origin.** The client-address fix of alpha.73
  dropped `X-Real-IP`, `Client-IP` and the CDN fields under their dashed names, but Rack and
  Puma build their environment CGI-style, so `Client_IP` reached a Rails application as the
  `HTTP_CLIENT_IP` it checks against `X-Forwarded-For`: one request answered 500 on every page
  (`ActionDispatch::RemoteIp::IpSpoofAttackError`, seen on Writebook and Redmine), and with the
  check off `Client_IP` chose the address Rails saw; `X_Remote_User` passed beside the field
  `forward_user` writes, so a client let in by `skip_for` or on an open path could name a user.
  Every client field with `_` in its name is now dropped toward a proxied origin, from any peer,
  as FastCGI and CGI already did and nginx does by default (`underscores_in_headers off`).
  Reported from the alpha.73 test host; the unit test of the forwarded head failed before the
  change, and an integration check sends the fields through the proxy. `bench/ab.sh HEAD -P -r 3`
  (`ab-20261013-111454.md`): proxy `/json` 1.004, 100 KB 1.012, the static rows 0.95 to 0.99; the
  20 ms-origin row 1.090, a row that read 1.073 with the same code on both sides in the baseline run
  before the change (`ab-20261013-110321.md`).

## 0.1.0-alpha.73 (2026-10-13)

- **An explicit `status=5xx` showed every access-log line.** The logs query read a status by its
  first digit through `atoi`, so `5xx`, the documented default given explicitly (as an agent does
  through MCP `logs_query`), became "status 5 and above": 2xx and 3xx lines came back as if they
  were errors; any other value it did not know was misread too. A class (`5xx`, `4xx`, `3xx`,
  `2xx`, any case) now means that class and above, `all` everything, a status of at most three
  digits that status and above; anything else is refused with a 400 naming the forms
  (`control::status_filter`, the control handler). Reported from the alpha.72 test host; the
  unit test failed with the old parsing moved unchanged into the function, and an integration
  check reads the 4xx and 2xx lines the suite wrote through the socket.
- **A site names the proxies that speak for it** (`docs/redirects.md` 2.4, decided 2026-10-13).
  With several proxies in `[server] trusted_proxies` every site believed all of them, and a CDN's
  addresses are shared by all its customers, so a customer of one CDN could name the client and
  the scheme of a site behind another. `trusted_proxies` on a `[[site]]` narrows the server's list
  for that site (`[]` believes none, for a site visitors reach directly): a request from a proxy
  the server trusts and the site does not is the peer's own, its address the client of the access
  rules, the logs, fail2ban, `REMOTE_ADDR` and the origin's `X-Real-IP`, its scheme the
  connection's. Each entry must lie within the server's list, which only root widens. Both lists
  take the `[addresses]` sets (`@cdn_a`). `site_update` and `site_create` take `trusted_proxies`
  (`null` back to the server's list), `agensio ctl` `--trusted-proxy`, `--no-trusted-proxies` and
  `--trusted-proxies-default`; `site_show` and `sites_list` show it; health reports
  `site_trusts_every_proxy` when the server lists two or more sets and a site names none. A site
  without the key pays one test of a flag per request: `bench/ab.sh HEAD -A` (`ab-20261013-021721.md`)
  0.96 to 1.03 on every row, the access rows 0.99 to 1.03, within noise.
- **fail2ban could ban a trusted proxy for the whole host.** A proxy in `[server] trusted_proxies`
  reaches the access log under its own address when it sends a request without
  `X-Forwarded-For`, and the rendered jails counted it like any client, so ten posts to a login
  path through it banned the proxy in the host's firewall and cut off every visitor it carries,
  for every site behind it. On a host with trusted proxies every agensio jail now lists them, with
  loopback, in `ignoreip`. The line is plain: `%(default/ignoreip)s` or `%(known/ignoreip)s` in
  agensio's file stops fail2ban altogether where `[DEFAULT]` defines no `ignoreip`, the stock
  configuration (tried on 1.1.0). A jail's own line wins over `[DEFAULT]`'s, so on such a host an
  administrator's own addresses go into the jails they could trip, with `known/`, in a file read
  after agensio's (`docs/fail2ban.md` 4). A host without trusted proxies renders as before. Render
  the jail again after upgrading; health reports the installed one stale. The unit test of the
  renderer failed before the change; `tests/protection.sh` loads the file into fail2ban and reads
  the lists back.
- **`proxy = { headers = { ... } }` is now `request_headers`** (breaking): the fields agensio sends
  to the origin with the request, named for the way they go, beside the response fields of the
  coming `[[site.response_headers]]` (`docs/headers.md`). There is no alias: the old name is
  refused at load like any unknown key (`.proxy: unknown key 'headers'`, with the table's keys
  listed), so a main file that uses it does not start and a site file that uses it is set aside
  until renamed. Check before upgrading with the new binary's `agensio -t`. Also: a field error in
  `add_headers`, a proxy's request fields, `cgi.env` or `php.extra` named `add_headers` whichever
  table it was in; it now names the table written.
- **A client could choose the address a proxied application saw.** agensio passed a client's own
  `X-Real-IP`, `CF-Connecting-IP`, `True-Client-IP`, `Client-IP` and the like to the origin
  unchanged unless the site set the field itself, and an application behind agensio sees
  agensio's loopback address as its peer and believes such a field from there: Vaultwarden keys
  its login rate limits on `X-Real-IP`, Grafana and Rocket.Chat read it first, Umami and
  Plausible read the CDN fields before `X-Forwarded-For`, Rails reads `Client-IP`. Every proxied
  request now carries `X-Real-IP` with the client agensio believes (the address of its own logs
  and access rules, as 17 of the 25 applications' proxy guides reviewed ask), a client's own
  copy is never passed on, and the fields in which a CDN names the client pass only from a peer in
  `trusted_proxies`. `proxy = { request_headers = { "X-Real-IP" = "" } }` stops agensio's own, and
  `forwarded = "off"` sends none. Found by the review of applications' proxy configurations
  (`docs/redirects.md` 12.4); the unit test of the forwarded head failed before the fix, and two
  integration checks send the fields from a trusted and an untrusted address. `bench/ab.sh HEAD
  -P` (`ab-20261013-011921.md`): the proxy rows 1.012 (`/json`), 1.031 (100 KB) and 0.929 (a
  20 ms origin), within the spread of the baseline run before the change (`ab-20261013-010522.md`,
  `/json` 4.65 to 5.07 us on unchanged proxy code); the static rows flat. The origin parses one
  more field, about 30 bytes.

- **A trash restore could succeed with a log directory the server cannot enter.** When a restore
  has to create the directory of a log or a password users file again, the root helper gives it
  the server's group (`0750`), through which the server reaches the file after the privilege
  drop; the result of that `chown` was never checked, so a failure left the directory root's
  alone and the restore still answered ok. It is now checked (on the directory opened without
  following a symlink), and a failure ends the restore with the reason and puts back what it
  moved. Found through GCC's unused-result warning; root's `chown` does not fail in the test
  machine, so no test shows the old behaviour, and `tests/trash.sh` now checks the path itself
  (the users files' directory removed while the site is in the trash comes back root's, the
  server's group, `0750`).

## 0.1.0-alpha.72 (2026-10-12)

- Four new fuzz targets for parsers of client and administrator input that had none:
  `fuzz_refuse` (the `refuse` patterns and their index against normalised paths),
  `fuzz_fields` (`Range`, `If-Range`, `Accept-Encoding`, `X-Forwarded-For` and `-Proto` behind
  trusted proxies, CIDRs), `fuzz_auth_users` (password files, their dates, the Basic field) and
  `fuzz_log_line` (the three log formats `agensio ctl logs` reads back, moved for it from
  `control/commands.cpp` into `control/loglines.*`, behaviour unchanged). Each asserts what its
  parser promises, not only memory safety. All seventeen targets ran five minutes each under
  ASan and UBSan, with no finding but the undefined behaviour of the next entry
  (`docs/security-control-plane.md`, "Sanitizer and fuzz record"); the weekly job installs
  libxcrypt so `fuzz_auth_users` runs there too.
- **A fuzz run with undefined behaviour was reported clean.** UBSan in the fuzz builds printed
  its report and let the target go on, so libFuzzer exited 0 and `scripts/fuzz-all.sh` counted
  the run clean; the campaign above missed four reports from `fuzz_log_line` that way. Every fuzz
  target is now built with `-fno-sanitize-recover=undefined`, so undefined behaviour stops the
  run and keeps its input like a memory error, and the record is corrected.
- **`fuzz_h2_conn`, the HTTP/2 connection fuzzed with the server behind it.** The real
  connection over a socket pair, in front of the server's own dispatcher, handlers, cache and
  logs, driven by a script of requests, frames of any shape, raw bytes, reading stopped and
  resumed, windows replenished or not, and time moved by a fuzz-build hook (`fuzz_age`; the
  release code is byte-identical). It checks what the server sends against RFC 9113 and 7541
  and that the connection ends with its client. 49 M runs on twenty processes found five
  server bugs, each fixed in an entry below.
- **HTTP/2: `memcpy` from a null pointer when a connection began.** After ALPN the connection
  is handed no bytes read yet, as an empty view whose pointer may be null, and the constructor
  copied them with `memcpy`, which may not be given a null pointer even for nothing (undefined
  behaviour; harmless with glibc, flagged by UBSan). The copy now runs only when there are
  bytes. Shown first by `fuzz_h2_conn` (the input `preface-socket`).
- **HTTP/2: a closed stream could be queued again and go back to the pool still queued.** A
  stream closed while its bytes were in flight (cut by the idle check, reset) stays in the
  table until the write completes; a WINDOW_UPDATE for it or for the connection, a SETTINGS
  change of the initial window, or a body read completing put it back in the writer's queue.
  When the write completed it was reset into the pool while the queue still linked it. Seen
  with a client that stopped reading a large file and later sent a window update: after the
  stream's RST_STREAM the server sent a `200` head with nothing but `server` and `date` on it.
  By the code, the rest of the queue could be lost behind it, and with the pool full (or shed
  when idle) the queue held a freed stream. The writer now refuses a closed stream, a body read
  that completes on one releases it, and a fuzz build asserts that no queued stream is reset.
  Shown first by `fuzz_h2_conn` (the input `closed-stream-requeued`).
- **HTTP/2: a second GOAWAY could name a higher last stream id than the first.** When a client's
  misbehaviour passed the first threshold of its budget the server sent a GOAWAY naming the last
  stream it had taken; a HEADERS the client had already sent on a higher id was refused, but
  when the connection then closed on a protocol error its GOAWAY named that id. RFC 9113 6.8 forbids
  raising it: the client may already have retried those requests elsewhere. Every GOAWAY now
  names the lower of the highest stream opened and what an earlier GOAWAY named. Shown first by
  `fuzz_h2_conn` (the input `goaway-last-id-raised`).
- **HTTP/2: a request on a stream the server had reset while idle was served.** A PRIORITY frame
  making an idle stream depend on itself is answered with RST_STREAM (RFC 7540 5.3.1, which
  h2spec still checks), which closes that stream for the server (RFC 9113 5.1); a HEADERS the
  client then sent on it was answered as a new request. The id is now remembered with the other
  streams the server reset, and such a HEADERS is decoded, to keep the header table in step, and
  dropped. Shown first by `fuzz_h2_conn` (the input `headers-after-idle-reset`).
- **HTTP/2: an empty DATA frame could draw a WINDOW_UPDATE of zero.** When a DATA frame's bytes
  are taken (read by the handler, or dropped after the response) the server returns them to the
  client's windows, and once a window ran low it sent the update whatever the amount, so a frame
  of no bytes (an empty DATA with END_STREAM, as clients end an upload) drew an increment of
  zero: a stream error for the client, and on stream 0 a connection error (RFC 9113 6.9). A frame
  of no bytes now returns nothing. Shown first by `fuzz_h2_conn` (the input `window-update-zero`).
- **Listening on both `0.0.0.0:P` and `[::]:P` worked only with SO_REUSEPORT.** A `[::]` listener
  takes IPv4 too, so without SO_REUSEPORT (macOS, where agensio runs one shared acceptor, or
  `reuse_port = "off"`) the second bind failed and the server did not start (`cannot bind
  :::P: Address already in use`), though `-t` said OK. Next to an IPv4 listener on its port,
  `[::]` is now opened IPv6-only there, as nginx does; with SO_REUSEPORT nothing changes, the
  kernel already gave IPv4 connections to the IPv4 socket. That also confirmed the cookbook
  writers' suspicion: a site on `[::]:P` alone next to sites on `0.0.0.0:P` was never reached
  over IPv4, and `-t` and health now say so (`listen_ipv6_only`). Without SO_REUSEPORT a
  running socket's families cannot change: a reload adding `0.0.0.0:P` beside a `[::]:P` that
  was opened alone is refused with the reason, one removing it leaves `[::]:P` IPv6-only with a
  warning; a restart applies either. HTTP/3's UDP sockets bound both already. Shown first by
  `tests/integration.sh` (the start that failed, each family's site, the two reloads) and a unit
  check (the notice).
- **`agensio ctl logs --since` with a huge number, and a JSON access line with an absurd
  status, were undefined behaviour.** `since=99999999999999999999s` or `999999999999999w`
  overflowed a signed integer while the bound was computed, and a JSON line's `status` of 1e30
  or -1 was converted to `int` as it was. A relative time further back than a century now means
  from the beginning, and a status outside 0 to 999 is 0 (unknown). Shown first by unit checks
  (the bounds wrapped, the statuses came out as INT_MIN and -1) and by the three inputs, now
  under `tests/fuzz/regressions/log_line/`, that stopped `fuzz_log_line`.

## 0.1.0-alpha.71 (2026-10-11)

From the alpha.70 report:

- **A TLS handshake refused for its name was in no log and no counter.** On a listener without a
  catch-all, a client sending no SNI (a scanner probing port 443 by address) or a name no site has
  is refused during the handshake (`unrecognized_name`, so no certificate is shown); there is no
  request, so no access log line, and nothing counted it. `agensio ctl status` (MCP
  `server_status`) now reports `tls_handshakes_refused` with `tls_handshakes_refused_detail`: the
  addresses, most refused first, and the listeners, merged over the workers, kept as the connection
  ceiling's refusals are (a small sample per worker, nothing allocated per refusal). The handshake
  that succeeds is unchanged. Shown first by `tests/integration.sh` (two refused handshakes on a
  listener without a catch-all: not in status, now counted with 127.0.0.1).

- **`methods` on a proxy or CGI location was checked against the static handler's.** A proxy or CGI
  location passes every method an application may see (its default), but an explicit list there was
  held to the static handler's GET, HEAD and OPTIONS, so `methods = ["GET", "POST"]` was refused ("the
  proxy handler does not implement POST"). The list is now checked against what the location's handler
  serves. Shown first by unit checks (a proxy and a CGI location with POST: refused, now loaded).

- **A location with another handler's table loaded as a static location.** `proxy = { ... }`
  without `upstream` or `handler = "proxy"`, `fastcgi = { ... }` without `handler = "fastcgi"`, or a
  `cgi` table under another `handler`: the table did nothing, silently, and the location served the
  site's files where an application was meant, with `-t` saying OK. Such a location is now refused,
  naming what to add. On upgrade, a site file holding one is set aside (the other sites serve) and a
  main file holding one does not load: run the new binary's `agensio -t` first. Shown first by unit
  checks (the three cases loaded before).

- **A proxied application's redirect to the name agensio gave it as `Host` reached the browser
  unchanged.** With `proxy = { host = "app.internal" }` the origin is told it is `app.internal` and
  builds its redirects from that name, while only a `Location` naming the origin's address was
  rewritten to the site, so the client was sent to a name it cannot reach. A `Location` naming the
  configured `host` (either scheme, the whole name only) now points at the origin too and is
  rewritten; `redirects = "pass"` still turns rewriting off. nginx and Apache rewrite only the
  upstream's own URL unless told another name; agensio itself chose this one. Shown first by
  `tests/integration.sh` (the test origin's new `/host-redirect`, which builds its redirect from
  Host: `http://app.internal/json`, now the site's `/policy/json`).

- **A field the configuration sets toward the origin that agensio also writes went twice.**
  `proxy = { headers = { ... } }` was added after agensio's own `Host`, `X-Forwarded-For`,
  `X-Forwarded-Proto`, `X-Forwarded-Host` and `Forwarded` lines, which went anyway: the origin got
  two values for one field, and two `Host` fields, which RFC 9112 makes a 400. A field named in
  `headers` now replaces agensio's own line of that name. Shown first by `tests/integration.sh` (a
  location configuring `X-Forwarded-Proto`, `Host` and `Forwarded`: each twice, now once with the
  configured value).

- **`agensio ctl --help` named Rails where every application service applies.** `site-unit` read
  "the Puma unit of a Rails site", `site-service` "the Rails site's" service, `site-env-set` "(app =
  rails or proxy)", and the top-level help "Rails service", while units, services and environments
  cover redmine, django, wagtail and node too (Puma, Gunicorn, node), as the MCP texts already said.
  Help text only.

- **The agent was told it could add a redirect through a site's root additions, which it cannot.**
  The MCP server instructions and the `site_show` and `site_update` texts listed "a redirect" among
  what root additions cover, but a root additions file holds locations and no location key
  redirects, so an agent following them handed the user a file that could not do what it promised.
  The texts now say that a redirect of one path cannot be made yet, and give what can: a whole
  domain sent to another (`redirect = "https://new.example"`, path and query kept, 301) is a site
  file of its own that root writes, and a site's plain port to HTTPS is `site_update`'s
  `redirect_http`. `docs/mcp.md` the same. Shown first by a unit check holding the instructions to
  the reference table (no location key redirects: the instructions must say so).

- **`path_check` described a CGI request with path info as a missing script.** The CGI handler runs
  the longest leading part of the path that is a file and passes the rest as `PATH_INFO`
  (`/cgi-bin/env.cgi/extra` runs `env.cgi` with `/extra`); `path_check` (`agensio ctl path-check`,
  MCP `path_check`) took the whole path for the script and answered "404: no script". It now takes
  the script and its path info from the handler's own split (`core/script_split.hpp`), for FastCGI
  too, so the two cannot disagree. Shown first by unit checks (a CGI script with path info: 404,
  now "runs env.cgi with PATH_INFO /extra/path").

- **`strict_users` refused every HTTPS site `site-create` made.** For an HTTPS site with the plain
  port redirecting, `site-create` writes a second site on port 80 that only redirects (`redirect =
  "https"`, no root), with no `user`, and `[server] strict_users = true` refused any site without
  one, so the control plane could create no HTTPS site on such a host. A site that only redirects
  serves no file and runs no code (the dispatcher answers it before routing), so `strict_users`
  no longer asks it for a `user`; every other site still needs one. Shown first by a unit check (a
  redirect-only site under `strict_users`: refused, now loaded).

## 0.1.0-alpha.70 (2026-10-11)

- **A managed site's access log was never rotated, and a rotated site log lost the site's group.**
  `site-create` writes a site's log as `/var/log/agensio/sites/<domain>.log`, which the packaged
  logrotate rule (`/var/log/agensio/*.log`, `sites/*/*.log`) did not match, so it grew for ever; and
  the rule recreated a rotated file as `agensio:agensio`, so a site's account could no longer read
  its own log (`agensio:<site group>` `0640`). The sites' logs have a stanza of their own now,
  `sites/*.log` and `sites/*/*.log`, whose `create 0640` keeps each file's owner and group. The
  file is a configuration file in every package: an unedited one is replaced, an edited one is
  kept (dpkg asks, rpm writes `.rpmnew`, pacman `.pacnew`). Shown first by a unit test holding the
  packaged rule to the paths the server writes, and by logrotate itself on the packaged layout
  (before: the managed log not rotated, the other one recreated `agensio:agensio`; now both
  rotated, both still the site's group).

- **A CGI location without an `index` of its own ran the site's index file as a script.** Every
  location inherits the site's `index` unless it names one, so `/cgi-bin/` on a site with the
  default `index.html` asked the CGI handler to run `cgi-bin/index.html` (a 404 when missing; the
  interpreter fed an HTML file when present), while the documentation and `path_check` said
  `index.cgi`. A CGI location now defaults to `index = ["index.cgi"]`. Shown first by
  `tests/integration.sh` (a CGI location without `index`: 404, now `index.cgi`'s answer) and a unit
  check.

- **`/.well-known/` answered 404.** Dot-files and dot-directories are hidden by default, and the
  rule caught `/.well-known/` too, which is public by definition (RFC 8615): `security.txt`, app
  links, a webroot ACME client's challenge. The cookbook's way round it, a location with
  `hidden_files = true`, opened every dot path below it, and a managed site could not add one. A
  first segment that is exactly `.well-known` is now served like any directory; a dot segment
  below it (`/.well-known/.x`) and a `.well-known` further down (`/sub/.well-known/`) stay hidden.
  The two cookbook recipes no longer need the location. Shown first by `tests/integration.sh`
  (`/.well-known/security.txt` 404, now 200) and unit checks.

- **A request no site took was in no log, so fail2ban never saw a scanner probing by address.**
  On a listener without a catch-all site, a request for a name no site answers (the bare IP
  address, a scanner's guess) is answered `421`, and the access log was written only for a site:
  the line was dropped, and the `agensio-scan` jail counted only 404s anyway. Such a request is now
  written to `[log] access` (unless it is `"off"`), over HTTP/1, HTTP/2 and HTTP/3; the jails read
  that file even when every site has a log of its own; and `agensio-scan` counts a 421 as it counts
  a 404. The filter shipped under `/usr/share/agensio/fail2ban/` changed: health's
  `fail2ban_filter_stale` names an installed old copy with root's lines to reinstall it. Shown first
  by `tests/integration.sh` (a 421 over HTTP/1 and HTTP/2 on the strict listener: no line; now one
  each) and unit checks.

- **PHP requests could wait until `read_timeout` (504) on a generated `static` or `dynamic` pool
  with fewer children than the server has workers** (availability; the same failure as the
  `ondemand` one fixed in alpha.68). Each worker gets `children / workers` connections to the
  pool, at least one, and kept them: 4 workers before a pool of 2 children held 4 connections, a
  php-fpm child holding a kept connection takes no other, and a request on the connections no
  child took waited in the pool's backlog until agensio gave up. Such a pool now gets no kept
  connections (`keep_conn = false` unless set by hand); a pool with at least one child per worker
  keeps them. `keep_conn = true` set by hand where `max_connections` x workers exceeds the
  children is a warning from `-t`, the error log and health (`php_keep_conn_exceeds_children`).
  Measured with `bench/php/pool.sh` (now with `-w` workers, `-n` children and `-b` the burst; the
  two builds alternated, `bench/results/php-pool-20261011-161150.md`), a static pool of 2 children
  behind 4 workers: 16 requests of a 150 ms script over 8 connections gave 4 to 8 x 504 in 15 to
  20 s, now none in 1.2 s; a small script 2,100 to 3,500 req/s (most connections waiting), now
  85k. Shown first by `tests/pools.sh` (4 workers before a static and a dynamic pool of 2 children:
  4 and 8 x 504; now none) and unit checks.

## 0.1.0-alpha.69 (2026-10-11)

- **`scripts/release.sh` stops a release that would publish the wrong notes or skip a version**
  (the alpha.68 report: alpha.68 shipped a list of commit subjects as its notes, and alpha.67's
  were left under a heading never released). A version string with no tag of its own, set by a
  run that stopped before tagging, is suggested again rather than the next one, and skipping it
  needs a confirmation in a terminal; another version's section without a release date
  ("(unreleased)") stops the run until it is renamed or merged; and the draft the script inserts
  from the commit subjects carries a marker line, so a section still holding it is refused until
  the notes are written.

## 0.1.0-alpha.68 (2026-10-11)

0.1.0-alpha.67 was never published: its release stopped at a failing unit test, and its changes
ship here.

From the alpha.66 report:

- **PHP requests on a generated pool could wait until `read_timeout` (504) when several opened
  at once** (availability; seen in production on alpha.56, .65 and .66). A generated pool is
  `pm = ondemand` by default and agensio kept its FastCGI connections. php-fpm forks an ondemand
  child per edge-triggered event on the pool's socket, so connections arriving together can get
  one child between them (php bugs #69724 and #72935, open since 2015), and a child on a kept
  connection never accepts another: the rest waited in the socket's backlog until agensio gave
  up. Without keep-alive a child that finishes takes the next connection, so nothing waits
  longer than a request; nginx, h2o, Apache and Caddy all open a connection per request by
  default. An `ondemand` pool now gets `keep_conn = false`; `static` and `dynamic` keep it, as
  their children wait in accept(). A `keep_conn = true` set by hand on an `ondemand` pool is a
  warning from `-t`, the error log and health (`php_keep_conn_ondemand`). Measured with the new
  `bench/php/pool.sh` (the two builds alternated, 8 children, `bench/results/php-pool-20261011-103217.md`):
  120 requests of a 150 ms script over 30 connections gave 3 to 5 x 504 at 5.7 to 6.1 s, now none
  at 2.41 s; keep-alive off costs about 11 us of CPU per request (agensio 7.0 to 11.4, php-fpm 24.5
  to 31.4 on a script that only echoes, 142k to 87k req/s there; under 0.5 % of a request that
  runs an application), and cuts p99 from 1.75 ms to 0.21 to 0.31 ms. Shown first by
  `tests/pools.sh` (the burst on a cold ondemand pool: 5 x 504; now none) and unit checks. On the
  live host (the alpha.68 report) 120 requests at once to a Drupal site's pool took 2.23 s with no
  504, where alpha.66 waited 60 s and answered 4 x 504.

- **`site-create`'s refusal carried `detail` in two shapes**: a list when the site waited for a
  restart (a port the running server cannot bind), a string on every other refusal. It is one
  text everywhere now, the errors joined with `; `. Shown first by `tests/isolation.sh`.

Documentation and tooling:

- **`docs/third-party-bugs.md`**, the upstream bugs agensio works around: php-fpm's `ondemand`
  forking too few children (bugs #69724 and #72935, behind the change above) and a child on a kept
  connection killed after `request_terminate_timeout` (bug #78405, which generated pools do not
  set), each with how it showed, what agensio does and where, and what to change once it is fixed,
  and the procedure for checking them. A developer's document, not installed with the package.

- **`scripts/release.sh` adds the RPM changelog entry once**, so a run that stopped before its
  commit can run again (the alpha.67 runs left the entry twice).

## 0.1.0-alpha.66 (2026-10-11)

- **`agensio ctl validate` and health did not load certificates.** They say what the next reload
  would do with the files on disk, but ran only the loader and the hosting rules: a site file whose
  certificate and key do not load was named only after the reload set it aside, and `site-create`
  of a site waiting for a restart (a privileged port the running server cannot bind) answered
  "written and valid" for a key that is not a key, which the restart then set aside. Both now load
  each pair as the reload does, as the server's account: `held_back` lists such a file with
  `certificate: true` (also in the reload's answer, which gains `hosting_rule` too), whether its
  running version keeps serving, and the `site-create` above is refused with the loader's error and
  its file removed. A served site whose renewed files do not load stays one finding,
  `certificate_not_loaded`, which now says why ("the server loads it at its next hourly check" was
  said of a key it could not read). About 0.1 ms per certificate per call. Shown first by
  `tests/isolation.sh` (four checks: validate, health, the restart `site-create` and the renewal,
  each failing before).

- **A build without libxcrypt or without OpenSSL did not link.** The server always kept the
  password verification pool of `[[site.auth]]`, whose code is compiled only with both libraries,
  so any build without them (no OpenSSL, or no libxcrypt, for example a Mac without Homebrew's)
  stopped at the link with `auth::Verifier::~Verifier()` undefined, since 0.1.0-alpha.58. The pool exists
  only in a build with passwords now (`status` says `auth_verifications: 0` without), and the unit
  tests run in all three builds: two of them assumed TLS (a proxy to an `https://` origin, an
  install's checksum) and now check what a build without OpenSSL answers instead. The builds
  without OpenSSL and without libxcrypt are on the list of checks before a release.

From the alpha.65 report (correcting the alpha.64 report's second finding):

- **A start without the record of the site files served said nothing at the default log level.**
  Without the record (the first start, a lost state directory, the file deleted) load order
  decides a conflict between site files, so a contested name may go to another file than the one
  served before; the only line saying so was at level `info`, written whether a conflict was
  decided or not, and the alpha.64 notes claimed the error log says it. Now each conflict load order
  decided at a start is a warning naming the name, its address and the file that kept it
  (`no record of the site files served before (...): load order decided: a.test on 127.0.0.1:8080
  is claimed by two sites (0dup.toml and a.toml); ...; 0dup.toml keeps its place`), and `agensio -t`
  prints the same; with no such conflict the line stays at `info`. A `-t` run as an account that
  cannot read the record says that instead of "no record". Shown first by `tests/isolation.sh`
  (the record deleted and the server restarted: nothing at `warn`; now a line for `a.test` and one
  for `b.test`, in the error log and from `-t`) and unit checks.

## 0.1.0-alpha.65 (2026-10-11)

From the alpha.64 report:

- **`agensio -t` passed a site the start sets aside for its certificate.** `-t` only looked for
  the certificate and key files, while the start loads each pair: a key that is not a key, a key
  that is not the certificate's, or a key the account cannot read set the site's file aside at the
  start while `-t` said OK and `--strict` exited 0, so CI and the unit's `ExecStartPre` passed a
  configuration whose site would not be served. `-t` (also with `--explain`, and `agensio reload`
  before it signals) now loads each pair as the start does, through the same code, and a pair that
  does not load sets its file aside with the start's message: a warning, `--strict` fails, and for
  a site of the main file an error. An automatic certificate not issued yet is not loaded (the
  start writes a placeholder). `-t` reads the files as whoever runs it, as the start does; run as
  an account other than root while `server.user` names another, it cannot read a key only root
  reads, which the start reads as root, and says so (`note: ... not checked`) instead of setting
  the site aside. Shown first by `tests/isolation.sh` (the three keys: `-t` said OK for all five
  sites and `--strict` exited 0; now three files set aside and exit 1).

## 0.1.0-alpha.64 (2026-10-11)

From the alpha.63 report:

- **A restart could give a name to another file than the running server served** (security).
  On reload the file the server serves keeps a contested name; at start nothing was served yet,
  so the later file in load order yielded: a file added while running that sorted earlier took
  the name at the next boot (the report: a new `0dup.toml` served `a.test` without `a.toml`'s
  access rule), and a new broken file sorting earlier took a served site down. The server now
  keeps a record of the site files it serves, `<state_dir>/.server/served` (each file with a
  digest of the text its sites came from), rewritten after every start and reload; a start and
  `agensio -t` rank conflicts with it as a reload does with the running configuration. Without
  the record load order decides, as before, and the error log says so. Shown first by
  `tests/isolation.sh` (the report's two cases, a restart after the reload: `200` from the
  duplicate and `b.test` down; now `403` and `b.test` served, and `-t` predicting it) and unit
  checks.

- **Health named one hosting problem twice after the reload that took its site down**: once as
  the running server's (with "the version loaded before breaks it too") and once as what the next
  reload would do, the same rule without that history. The second is now left out when one text
  contains the other. Shown first by `tests/isolation.sh` (two findings for the file, now one).

Certificates (the certificate work, steps T1 to T4):

- **`docs/tls.md`, the administrator's guide to certificates.** Automatic certificates and your
  own files side by side, what the server does from the first order to renewal and failure,
  who must be able to read a key and the layouts that work, how a new certificate reaches the
  clients without a reload, every health finding with what to do, and troubleshooting. The
  cookbook gains [Certificates from certbot](docs/examples/basics.md#certificates-from-certbot):
  a wildcard over DNS-01 with a deploy hook, certbot's directories and key opened to the
  server's account, and an existing `--webroot` certbot renewing through agensio.

- **A renewed certificate is loaded by itself, and nothing can hold it back.** Nothing watched the
  certificate files: a renewal from certbot or another client waited for a reload, and the ACME
  manager's own renewals went through a reload, which a broken main file refused. The server now
  has a certificate refresh: the running configuration's certificates loaded again from their
  files, no configuration file read, a pair that does not load keeping the certificate served
  with its error for health. The ACME manager uses it after every order; an hourly watch (one stat
  per certificate and key file) runs it for the pairs whose files changed; and `agensio ctl
  cert-renew NAME` (MCP `cert_renew`) on a site with its own files runs it at once and answers what
  happened (loaded with the new date, unchanged, or why not, `409`), where it used to be refused.
  `certificate_not_loaded` says when the server loads a waiting file, or why it could not. Shown
  first by `tests/isolation.sh` (with the main file broken, `cert-renew` loads a site's new
  certificate, says `unchanged`, and refuses with why for a key it cannot read; a server whose
  watch runs every second, `AGENSIO_CERT_WATCH_SECONDS=1`, picks a renewed file up by itself) and
  `tests/acme.sh` (a renewal while the main file is broken is served).

- **Health judges the certificate served, not the file on disk.** It read the certificate files,
  so a renewal written but not loaded (no reload yet, or a key the server could not read) looked
  fine while the old, expiring certificate kept being served; and a failing automatic renewal said
  nothing until the certificate had expired. Health now reads each site's certificate from the
  server's memory: expiry and the placeholder are the served one's; `certificate_not_loaded` (a
  warning, an error under 7 days left) names a newer file on disk with why (a reload loads it, or
  the server could not load it, with the error); `acme_renewal_overdue` (an error) is an automatic
  certificate a day past its renewal point, a third of its lifetime left, with the CA's error from
  the last failed order, which the manager now keeps; `acme_renewal_failed` (a warning) is a
  failed order before that point. Shown first by `tests/isolation.sh` (a short-lived certificate
  served while a longer one waits on disk: health reported nothing; now the served one's expiry
  and the waiting one, cleared by a reload; a newer one whose key the server cannot read: named
  with why) and unit checks on described facts.

- **A key only root can read is named before it costs a renewal.** With `server.user` the start
  reads the certificates as root and every reload after that as that account, so a key only root
  can read (certbot's `0600` key in its `0700` directories) worked at boot and was never read again:
  every renewal waited for a restart, silently since step C3 kept the old certificate. `agensio
  -t`, the start and health (`tls_key_unreadable`) now check that the server's account can read
  each certificate and key, every directory on the way included, through its group and its
  supplementary groups (as `initgroups` gives them), and give root's `chgrp` and `chmod` lines; a
  reload that meets such a key says the same beside `the certificate loaded before keeps serving`.
  The loader no longer fails a site whose key it may not look at with `filesystem error: status:
  Permission denied`; the certificate step explains it. Shown first by `tests/pools.sh` (a root-only
  key under `server.user`: nothing said at `-t` or on reload before; now both name it with the fix,
  and the fix applied, the next reload loads it) and unit checks.

Site isolation, step C3:

- **A certificate one site's server cannot load no longer stops the others.** A certificate or
  key that did not load (a file the server's account cannot read, not PEM, a key that is not the
  certificate's, a broken renewal) refused the whole reload, every other site's change and every
  renewal with it, and at start kept the server from starting. Each pair is now loaded once per
  start or reload before the listeners are built: one that does not load sets its site's file
  aside like a file with an error, and a site that was serving keeps the certificate it loaded
  before (its listeners' new contexts take that material from memory, never from the files
  again), so the cookbook's case, a key only root can read after the privilege drop, keeps the
  site on its start-time certificate with a warning instead of blocking the host. Shown first
  by `tests/isolation.sh` (a start with a key that is not a key: the server did not start; a
  key made unreadable, and an edit to a broken pair, each with another site's change in the
  same reload: refused before, now the site keeps its certificate and the change applies).

## 0.1.0-alpha.63 (2026-10-11)

From the alpha.62 report:

- **At start a duplicate took over the name of a file set aside, without its rules.** A file
  claiming a name another file serves on the same address yields to it; but when that file had
  an error of its own at the next start, its sites were out before the conflict was looked at,
  so the duplicate served the name: other content, and none of the broken file's access rules,
  passwords or root additions (the report: `a.test` from 127.0.0.2 answered 200 "site dup"
  instead of 403). A file set aside for its own error now keeps a claim on its names: a file
  claiming one on the same address yields with it when it would have yielded to the file
  loaded (not served by the running server, later in load order), and the name answers 421
  there until the broken file loads; a site the server serves keeps its name, so a new broken
  file never takes one down. The names come from the file's `[[site]]` tables, or from its
  `server_name`, `listen` and `default` lines when it is not TOML at all. Shown first by
  `tests/isolation.sh` (a server started with the report's files: 200 from the duplicate before,
  421 now) and unit checks; the same suite now also covers `site-update` and `site-enable`
  refusing and undoing a change whose own file would be set aside, which the report could not
  provoke on the live host.

Site isolation, step C2:

- **A hosting rule one site breaks no longer stops the others** (design section 26, step C2). A
  site with its own account (`user`) whose root others can write into, whose credential file is
  readable by others or whose socket belongs to another account refused the whole start or
  reload, so one tenant's `chmod` kept every site down at the next boot and blocked every reload.
  Such a site's file is now set aside like a file with an error, and the other sites load. A site
  is served only by a version that passes every rule now: on reload an edit that breaks a rule
  keeps the version that runs, while a root opened to others while the site serves takes that
  site down until it is fixed (its running version breaks the rule too). Two accounts sharing a
  root, a log or a state directory set the newer file aside. The server's own account and the
  main file's sites still refuse it all. Health reports these as `hosting_rule` with the owner or
  mode to fix and what the site serves meanwhile; `validate`'s `held_back` marks them
  `hosting_rule`. The control plane's writers (`site-install`, `site-copy`, `site-task`) count a
  site set aside as a refused state, so they never answer ok to one. Shown first by
  `tests/isolation.sh` (four checks with a site of the test's own account, failing on the step
  before) and unit checks on a described machine.
- **A pool file was removed while its site's file was set aside.** `agensio pools` and the
  helper's `pools_apply` (run after every PHP site change) took the pool of an account whose site
  file did not load for stale, removed it and reloaded php-fpm, so a site still serving its last
  good version lost its PHP. While any site file is set aside no pool file is removed now.

## 0.1.0-alpha.62 (2026-10-10)

From the alpha.61 report:

- **A proxied redirect named the location's prefix twice.** A location without a URI part on
  its upstream (`path = "/app/"`, `upstream = "http://127.0.0.1:3000"`) passes the path
  untouched, so the origin's redirects already carry `/app/`; the rewrite of a `Location`
  pointing at the origin replaced the origin's root by the location's prefix and sent
  `/app/app/landing`. The origin's root is now the site's root there and only the scheme and
  host change, as nginx's `proxy_redirect default` does; with a URI part nothing changes. A
  location at `/`, every proxy preset's, was not affected. Plain-HTTP origins had it since D2;
  alpha.61's rewrite for `https://` origins brought it there too. Shown first by an integration
  check (`/whole/to-landing`, `/tlswhole/go/x`: `/whole/whole/landing` and
  `/tlswhole/tlswhole/landing` on alpha.61).
- **The note on a users file mixing hash methods came once per site and never reached the error
  log.** A domain's plain and TLS sites both read its users file, so `-t` and health named the
  file twice; and the error log took only the configuration notes that are warnings, so this one
  (information) was in no log at all, though alpha.61's entry said so. It is now one note per
  file naming the sites that read it, and every information note (this one, a site restricted
  as a whole) goes to the error log at level `info`, at start and at each reload. Shown first by
  `tests/auth.sh` (a plain and a TLS site on one file: `-t` 2, the error log at level `info` 0 on
  alpha.61; now 1 and 1) and a unit check.
- **`agensio ctl reload` now names the restart-only keys it kept.** A reload keeps the running
  value of a key that needs a restart; the error log, `validate` and health said which, the
  reload's own answer did not. It carries them now in `restart_needed`, and its message says
  they wait for a restart; the MCP `reload` tool tells the agent to pass that on.

- **One broken site file no longer stops every site.** The configuration loaded all or nothing:
  one mistake in any file under `sites.d/` (a misspelt key, a broken TOML line, a root additions
  file left group-writable) failed `agensio -t`, which the packaged unit runs before it starts,
  so after a reboot every site on the host stayed down; on a running server it refused every
  reload, another customer's changes and renewed certificates included. Each included site file
  now loads on its own (`docs/configuration.md` 12c, design section 26): a file that does not
  load is set aside with its error and the other sites are served; on reload a file whose sites
  were served keeps its last good version while the other files' changes apply; a site whose
  root additions file or `[[site.auth]]` users file does not load is set aside whole, never
  served without them. The main file stays all or nothing. `agensio -t` warns and exits 0,
  `agensio -t --strict` exits 1; health reports each file (`site_file_held_back`, an error,
  with the loader's message and what serves meanwhile), as do the error log, `status`
  (`site_files_held_back`), `validate` and the reload command's answer (`held_back`).
  `site-create`, `site-update` and `site-enable` refuse and undo a change whose own file would
  be set aside, as before for a refused reload. Shown first by `tests/isolation.sh` (eleven
  checks, all failing on alpha.61, where the server did not start).
- **Two sites claiming one name on one address are refused.** The loader accepted them and the
  first one answered, so the second file's site was silently never served (a cookbook finding);
  two catch-all sites on one address likewise. Now one of the two files is set aside and named:
  the one the running server serves keeps its place, at start the later file in load order
  yields; inside the main file the load fails.

## 0.1.0-alpha.61 (2026-10-10)

From the alpha.58 report:

- **A password could be asked over plain HTTP behind a proxy on the same host.** The rule that
  nobody is asked over plain HTTP except from this host judged the connection's peer: a tunnel
  or TLS terminator on the same host in `trusted_proxies` (cloudflared, HAProxy) is loopback, so
  every client it relayed was asked, a remote one's plain-HTTP request included, and the
  password crossed the network in clear. Behind a trusted proxy its report decides now: the
  request is https only with `X-Forwarded-Proto: https`, and local only when the client it names
  in `X-Forwarded-For` is this host. Shown first by `tests/auth.sh` (from 127.0.0.3, trusted, for
  203.0.113.9: plain, `X-Forwarded-Proto: http`, `https`, and a client 127.0.0.1 answered
  `401 401 401 401` on alpha.60, now `403 403 401 401`).
- **A client let in by `skip_for` could hand PHP any user name.** It is never asked, so nothing it
  sends as `Authorization` is verified, yet on a site that passes credentials (`credentials =
  "pass"`, the default where PHP runs) the field went on to PHP, which built `PHP_AUTH_USER` and
  `PHP_AUTH_PW` from it: an application that trusts `PHP_AUTH_USER` as the server's verified user
  took such a client as whoever it named. The field is now always removed for a `skip_for`
  client, whatever `credentials` says; a client that was asked and verified keeps it, and
  `PHP_AUTH_USER` with it (WordPress's loopback check). An application with its own HTTP Basic
  login below a `skip_for` rule gets no login from those clients: give its path `open = true`.
  Shown first by `tests/auth.sh` (a PHP site, `-u admin:x` from the `skip_for` address: PHP saw
  `PHP_AUTH_USER=admin PHP_AUTH_PW=x` and the header on alpha.60, now none of them).
- **Health took `[::1]` for a public address.** The warning that a rule asks for passwords over
  plain HTTP on a listener the network reaches (`auth_plain_http`) looked for `[::1]` while the
  loader stores IPv6 listen addresses unbracketed (`::1:18080`), so a site on the IPv6 loopback
  was warned about. Listeners are now judged by the parsed address (`loopback_listen`: 127.0.0.0/8,
  `::1`, `localhost`), shared with the host-protection renderer, and the warning is one of the
  access notices, so `agensio -t` and the error log say it too (the reference said `-t` warned;
  it did not). Addresses are printed as written, `[::1]:18080`.
- **A users file mixing hash methods told a guesser which names exist.** An unknown name is
  checked against the file's first usable entry so it takes a real user's time; a user hashed
  with another method or cost (sha512 or bcrypt cost 5 next to yescrypt) answers a wrong password
  faster or slower, and stands out. `agensio -t`, the error log and health now note such a file
  (`auth_users_mixed_methods`, information) with the users to hash again (`agensio passwd`,
  yescrypt); the control plane's own files are always yescrypt.
- Both shown first by the unit test `test_auth_notes` (alpha.60 warned about the `[::1]` site, said
  nothing at `-t` for a public one, and had no note for a mixed file).
- **The WordPress login page came unstyled below a protected `/wp-admin`.** WordPress concatenates
  the login page's styles and scripts (`script_concat_settings` on `login_init`) through
  `/wp-admin/load-styles.php` and `/wp-admin/load-scripts.php`, which were not among the paths the
  preset keeps open below a `/wp-admin` rule, so with an address rule, `rules.admin` or a password
  on `/wp-admin` the login page's stylesheet was refused or asked for a password. Both are open
  now, exactly (`/wp-admin/load-styles.php/x` stays restricted), for address rules and passwords
  alike from one list (`kWordPressOpenings`, where two copies were). They are WordPress core
  scripts every installation keeps public: no plugin, no database, no login, only core styles or
  scripts named in the query. Shown first by the unit tests and `tests/integration.sh` (below a
  restricted `/wp-admin`, `load-styles.php` and `load-scripts.php` answered 403 on alpha.60, now
  200, the path-info form 403).

Found while writing the cookbook (`docs/examples.md`), each shown first by a test that failed on
alpha.60:

- **Keys the reference said a reload applies kept their start values.** `[cache]`
  `revalidate_interval`, `precompressed`, `sendfile_min_size`, `stream_chunk_size`,
  `evict_fraction` and `max_open_files`, and `[server]` `sendfile_max_chunk` and `tcp_nodelay`,
  are read from the configuration the server started with (the static handler, the HTTP/1
  writer, the accept path, the shared file cache), so a reload changed nothing while the
  reference, `keys.md` and `config_reference` said "reload", and neither the reload's warning
  nor `validate` named them. They are restart keys now, so the hot path stays as it is; the
  reload's warning, `agensio ctl validate` and health's `restart_needed` name every restart-only
  key the file changed (`reload: cache.precompressed, tcp_nodelay changed on disk and take effect
  at a restart ...`, where it said "cache sizes" or nothing), and a unit test holds the
  reference's restart rows to that list. The control plane's role groups (`admins`, `operators`,
  `viewers`), documented as reload keys and looked up once at start, now apply on reload: the
  next connection to the socket is judged by them, and the socket's mode follows. Shown first by
  the unit test (of the restart-only keys changed one at a time, alpha.60 named ten not at all and
  two only as "cache sizes")
  and `tests/control.sh` (a viewer group added by a reload gave its member nothing, socket still
  0660; now a viewer, 0666).

- **A misspelt configuration key was ignored.** Only `[[site.auth]]`, `[[site.access]]` and the
  `http2` and `http3` tables refused a key they did not know; everywhere else (the top level,
  `[server]`, `[cache]`, `[log]`, `[control]`, `[[site]]`, locations and their `php`, `fastcgi`,
  `proxy`, `tls` and `cgi` tables) it loaded without a word, so `refsue = ["/vendor/"]` refused
  nothing, `max_body_sise` left the 1 MB limit and a misspelt `include` loaded no site file.
  Every table now refuses a key the reference table does not give it, naming the nearest one
  (`unknown key 'refsue' (did you mean 'refuse'?)`) and the table's keys; a top-level key found
  inside a table says to move it above the first `[table]` header, and a `[server]` in an
  included file is refused rather than ignored. The reference table is the one list: the loader,
  `docs/keys.md`, `agensio ctl reference` and the MCP tool `config_reference` read it. A reload
  with such a key is refused and the running configuration stays; a start fails with the message
  (the packaged unit runs `agensio -t` first). Found with it: the reference listed a location
  key `php` that the parser never read (a location's FastCGI table is `fastcgi`), and the sample
  `config/agensio.toml` had its `include` under `[cache]`, where it did nothing. Shown first by
  the unit test `test_unknown_keys`: of its nineteen misspellings alpha.60 loaded seventeen without
  a word and refused two only because a required key was then missing.

- **TLS to an origin checked no name unless `proxy.tls.server_name` was set.** Upstreams are IP
  addresses, and with an empty `server_name` agensio verified that a trusted CA had signed the
  origin's certificate but not whose it was, so any certificate a public CA issued, for any
  domain, passed (`keys.md` said the name defaulted to the origin's host). Without
  `server_name` the certificate must now name the upstream's address (an IP address entry), as
  nginx and Caddy check by default; most certificates name hosts, so such an origin answers
  `502` and the error line says to set `server_name` to the name the certificate carries.
- **Kept origin connections were shared across TLS policies.** They were pooled by
  `https://address:port` alone, so a connection a `verify = false` location had opened was lent
  to a location that verifies, whose check never ran. The pool key now carries the location's
  TLS policy (`verify`, `ca`, `server_name`), computed once at load.
- With the same cause, the key carrying the scheme: a redirect from an `https://` origin to its
  own address was never rewritten to the site, and `proxy.host = "upstream"` sent
  `Host: https://address:port`. Both use the origin's `address:port` now.
- Found while writing the cookbook; shown first by `tests/integration.sh` against a small HTTPS
  origin (`tests/tls-origin.py`, a certificate naming `*.wild.test` only): no `server_name`
  answered `200` on alpha.60, `502` now with the line naming the fix; `verify = false` then the
  system store on one client connection gave `200 200`, now `200 502`; `host = "upstream"` sent
  `https://127.0.0.1:9131` and the origin's redirect reached the browser as
  `https://127.0.0.1:9131/landing`, now `127.0.0.1:9131` and the site's own
  `http://127.0.0.1:8091/tlshost/landing`.

- **`agensio ctl site-update --cache` (or `--private`, `--entry-point`, `--front-controller`)
  given alone removed the site's other rules.** The server takes a site's `rules` whole, and
  `agensio ctl` read the current rules and sent them back only for `--restrict`, `--refuse`,
  `--restrict-admin` and the `--auth` flags; the four application-rule flags sent their own part
  alone, so adding a cached directory dropped the site's passwords, address rules, admin rule
  and refused paths without a word. Every rule flag of `site-update` now replaces its own part
  and keeps the rest; `--no-rules` still clears everything. The MCP tool was not affected (its
  description has the agent send the current rules with the change). Found while writing the
  cookbook; shown first by `tests/integration.sh` (`--cache` and `--private` after `--restrict`
  and `--refuse`: the site was left with `private` alone, each flag dropping even the one before it; now `cache private refuse restricted`)
  and `tests/auth.sh` (`--cache` after `--auth /`: the rule was gone and the site answered 200,
  now it asks, 401).

## 0.1.0-alpha.60 (2026-10-09)

**The configuration cookbook** (`docs/examples.md`): practical recipes for the jobs an
administrator does, one file per category under `docs/examples/` (basics, PHP applications,
applications behind the proxy, protection, hosting and the control plane, protocols and
capacity). Each recipe is a complete configuration with what a request meets, how to check it,
and the same change on a managed site through `agensio ctl` and the MCP tools. `tests/examples.sh`
(run by the integration suite) loads every recipe with `agensio -t`, checks every `agensio ctl`
line against the binary's help, every MCP name against the server and every link and anchor,
so a recipe that stops working fails the suite. The proxy examples of `docs/examples/*.toml` are
recipes now. CLAUDE.md's working agreement: a feature an administrator configures gets its recipe
in the same change.

## 0.1.0-alpha.59 (2026-10-09)

From the alpha.58 report:

- **An exact rule missed its script run with path info.** `match = "exact"` on `[[site.access]]`
  and `[[site.auth]]` (and the exact rules `rules.restricted`, `rules.auth` and `rules.admin`
  write, such as WordPress's `/wp-login.php` with `login: true`) compared the request path alone,
  but PHP runs `/wp-login.php/x` as `/wp-login.php` with `PATH_INFO = /x`, Drupal's
  `/update.php/selection` as `/update.php`, and a CGI location `/cgi-bin/report/2026` as `report`:
  the login page or the script answered past the rule. An exact rule now covers its path and
  every request agensio runs as that same script, and nothing else: the script is taken from
  the split the FastCGI and CGI handlers use themselves, now one copy in
  `core/script_split.hpp`, so the rules and the handlers cannot disagree (Caddy's CVE-2026-27590
  and CVE-2026-45135 came from two splits), and `/info.phpx`, `/info.php.bak/x`, a static path
  or a location with `path_info = false` stay outside the rule. In front of a proxied application
  agensio runs no script, so an exact rule there judges its path alone, and `-t`, the error log
  and health say so for a `.php` path (`exact_rule_proxied_script`, info: a prefix rule covers
  both forms). `path_check` names the script a path runs (`script`). nginx's `location =`,
  Caddy's exact `path` and HAProxy's `path` cover the path alone, the forms WordPress's own
  hardening page gives; the research is in `research_notes/Exact rules and path info/`. A site
  without exact rules pays a flag test (`SiteConfig::exact_rules`), and one with them no
  allocation: `bench/ab.sh 75fec4e -A -r 3` (`ab-20261009-144743.md`, the `access` row's site now
  with an exact rule, so its `/` asks the router which script a directory runs) 1.012 on
  `access`, 1.000 `access-all`, 0.994 `refuse`, 1.012 `auth`, the static rows 0.96 to 1.03,
  against 1.011 / 1.019 / 1.030 / 1.020 for the same code compared with itself
  (`ab-20261009-142357.md`). Shown first by `tests/auth.sh`
  (exact rules on CGI scripts: `/run/cache.cgi/extra` and `/run/report/2026` answered 200 on
  alpha.58, 401 now) and `tests/integration.sh` (exact access rules on PHP scripts: the path-info
  forms and the directory answered 201 and 200, 403 now).

## 0.1.0-alpha.58 (2026-10-09)

From the alpha.57 report:

- **A client that went away mid-response was logged with no address.** An HTTP/1 request whose
  client reset the connection before the answer was out, over plain HTTP and TLS alike, was
  written to the access log as `- - - [...] "GET /wp-includes/js/dist/editor.min.js ..."`: the
  address was asked of the socket when it was first needed, which for a request no access rule
  and no trusted proxy looked at was the log line, after the reset. So fail2ban could not
  attribute a client that pulled most of a large file and reset (the error log's `request line did
  not parse from -` the same). The address is now the one `accept(2)` returns with the
  connection, written by that call itself, so it is always known and the `getpeername` a logged
  connection cost is gone; the connection ceiling's refusal sample uses it too. HTTP/2 kept its
  address already, HTTP/3 has the datagram's. Shown first by `tests/integration.sh` (a client that
  reads 64 KB of a large file and resets, over plain HTTP, TLS and IPv6: `- - -` before, `127.0.0.1
  127.0.0.1 ::1` after).
- Item 2.2 of the security audit (alpha.57) is verified on the test VPS: a 3 MB cached file at
  300 KB/s with idle_timeout 2 was cut at 0.77 MB over TLS on alpha.56 and arrives whole on
  alpha.57; the audit's status table records it. Its automated reproduction test is still to write.

**Passwords: `[[site.auth]]`** (the security audit's second feature gap; docs/configuration.md
19b, design section 25, the research in `reports/Web server basic authentication.md`). A
password in front of a path, for a staging site, an admin area or a tool without a login of
its own:

- **Rules like the access rules:** checked before any location, after `refuse` and the access
  rules, on every internal redirect and on a directory's index, so no `.php` location,
  fallback or index steps around them (nginx's per-location `auth_basic` does not hold for a
  regex `.php` location, the trap hosting panels still ship). `open = true` frees a path below a
  protected one; `skip_for` lets addresses in without a password; WordPress keeps
  `admin-ajax.php` and the login page's own files open below a protected `/wp-admin`.
- **Strong hashes only,** through the system's libxcrypt: yescrypt, bcrypt, sha-crypt, scrypt.
  MD5 (`$apr1$`, htpasswd's old default), `{SHA}`, `{PLAIN}` and DES are refused at load with the
  command to use instead. The user file is htpasswd's format, so `htpasswd -B` files work, with
  two optional fields: `expires=YYYY-MM-DD` (refused from that day) and `note=` (whose login it
  is). Root's, not readable by others. `agensio passwd USER` writes a line without Apache's tools.
- **The slow hash is never paid per request, and never on a worker's loop.** nginx, Apache,
  Traefik and HAProxy hash the password for every request (nginx inside its worker: about 4 ms
  at bcrypt cost 5); Caddy remembers results with the plaintext password and failures in
  memory. Here a verified login is remembered per worker for five minutes as an HMAC of the
  user, the stored hash and the password (never the password; never a failure; a changed
  password or another area never matches; a reload keeps it), and a new one is verified on a
  small thread pool while the request waits; at most eight per worker at a time, 503 beyond.
  An unknown user is verified against a real entry, so timing does not tell who exists.
  Each connection also remembers its last verified `Authorization` value, so a browser's
  next requests on it cost one comparison. `status` counts the hashes run. Measured
  (`ab-20261008-171903.md`): a protected page with a logged-in client costs 1.072 of an open
  one, about 0.14 us; every other row of `ab-20261008-171002.md` is flat, so a site without
  `[[site.auth]]` pays nothing.
- **No password asked over plain HTTP** unless the rule says `plain_http = "allow"`: a request
  that is not on TLS, not from this host and not forwarded as https by a trusted proxy gets 403
  with a page that says to use https (nginx and Apache ask anyway).
- **The answers and what others see:** 401 with `realm`, `charset="UTF-8"` (RFC 7617) and
  `no-store`, one page for every kind of failure; PHP gets `REMOTE_USER` and `AUTH_TYPE`;
  `Authorization` reaches PHP (WordPress's loopback calls) and is stripped before any other
  application (`credentials` to choose); `forward_user` sends the verified name to a proxied
  one; the access log's user field is the verified user; each failed login is one `auth
  failed: client ...` line, the challenge none.
- **No protected answer is one a shared cache may keep** (`core/private_cache.hpp`): a file
  agensio serves carries `Cache-Control: private`; an answer of PHP, CGI or a proxied application
  loses `public`, `s-maxage` and `proxy-revalidate` and gains `private` (`public, max-age=3600`
  becomes `private, max-age=3600`, none becomes `private`), and the fields only CDNs act on
  (`CDN-Cache-Control` and its `*-Cache-Control` vendor forms, `Surrogate-Control`, `Edge-Control`)
  are dropped. A shared cache may reuse an answer to a request with a password when the answer
  says `public` or `s-maxage` (RFC 9111 3.5), a CDN follows its targeted field over
  `Cache-Control` (RFC 9213 2.2), and a client let in by `skip_for` sends no password at all: with
  a CDN in front, a protected WordPress page with a cache plugin could have been served to anyone.
  Shown first by `tests/auth.sh` (the protected answers came out `public, max-age=3600` with three
  CDN fields), five checks; RFC 9111 and 9213 added to `docs/rfc/`.
- **Built only with libxcrypt and OpenSSL** (a new dependency row); a build without them refuses
  a configuration with `[[site.auth]]` instead of leaving the paths open.
- **fail2ban counts failed passwords, not challenges** (`docs/fail2ban.md` 2c). The
  `agensio-auth` jail now reads the error log's `auth failed` lines (a wrong password, an unknown
  or locked user, malformed credentials; not an expired user's right password), as fail2ban's
  own `nginx-http-auth` and `apache-auth` read theirs. Until now it counted every 401 and 403 in
  the access logs, and a 401 is the challenge: every browser's first request to a protected path,
  one per directory on a site protected as a whole (RFC 7617 2.2, now in `docs/rfc/`), one per
  request for a client that does not send the password unasked; so a password-protected site
  would have banned the people who had its password (shown by the new checks of
  `tests/protection.sh`: twelve challenges and twelve right passwords of an expired user counted
  24 failures and banned the address). The 403s, which the access rules rely on, go to a new
  jail `agensio-denied` over the access logs, unchanged. The jail needs the error log in a file
  at `warn`, the package's defaults; otherwise it is rendered disabled with root's line. Health:
  `fail2ban_auth_challenges` (warn) while the old filter is installed on a host with a
  password-protected site, `fail2ban_auth_unseen` when nothing counts a site's failed passwords;
  `protection_show` answers `auth` (the sites, the log, whether a jail reads it). **Upgrading:**
  root installs the filters again and renders the jail (`fail2ban_filter_stale` gives the three
  lines).
- **A managed site's users through the control plane and MCP** (`docs/configuration.md` 19b):
  `agensio ctl site-auth-user-set NAME USER (--generate | --prompt) [--expires D] [--note T]
  [--lock | --unlock]`, `site-auth-user-delete`, `site-auth-users`, and the MCP tools
  `site_auth_user_set`, `site_auth_user_delete`, `site_auth_users`, admin only and audited by
  user name. The file is `<config dir>/auth/<site>.users`, root's, the server's group, `0640`,
  written by the root helper. A password never travels to the server: `--generate` makes one
  (`xxxx-xxxx-xxxx-xxxx`, 80 bits, nothing that looks alike) and answers it once, kept nowhere;
  `--prompt` asks on the terminal and sends only the hash; an agent can only generate (the API
  refuses a `password` field, the bridge drops a `hash`). The listing never shows a hash. A lock
  keeps the password for an unlock; a change to a file a rule reads reloads the server at once,
  and that file's last user is kept.
- **`rules.auth` on managed sites** (`docs/configuration.md` 15 and 19b, `docs/auth.md`): `site_update`
  with `{"path": "/", "realm", "skip_for", "plain_http"}` or `{"path", "open": true}`, rendered as
  `[[site.auth]]` reading the site's users file; `agensio ctl site-update NAME --auth PATH
  [--auth-exact | --auth-open] [--auth-realm T] [--auth-skip A] [--auth-plain-http]`, `--no-auth`.
  Refused until the site has a user, so a rule never meets a missing or empty file (which would
  make the next load refuse the whole configuration), and on `site-create`, so a deleted site's old
  file never comes into force unseen (`site-create` warns when one exists). `site_show` lists the
  rules with their users file and how many users can log in; `path_check` names the rule. Deleting
  a site with its files takes its users file into the trash and a restore brings it back.
- **`docs/auth.md`** (new, installed with the other administrator documents): the whole password
  feature in one place: the rule, the users file, how a request is decided, verification and its
  cost, what applications, caches and logs see, the managed tools, fail2ban, health, every edge
  case found so far with what happens in it, and configuration examples.
- **Health reads the users files the way the next load will**: `auth_users_unloadable` (an error:
  a file gone or broken under a running server, which keeps its users, but a reload is refused
  and a restart would not start), `auth_no_valid_user` (every user locked or expired: every login
  fails), `auth_users_expired`, `auth_plain_http` (passwords asked over plain HTTP on a listener
  the network reaches), `auth_users_orphan` (a users file no site owns).
- **Fixed: a use-after-free at every exit with the root helper running** (since F12b,
  2026-10-01). Two timers of the server (the trash expiry, the restart) were destroyed after the
  worker's `io_context` that had freed their service; the sanitizer build reported it, a release
  build read freed memory on the way out. They are declared after the workers now, and
  `tests/provision.sh` stops the server and fails on any sanitizer report in its stderr.
- `protection.cpp` compared the failure tier's application name with `"drupal"` by address
  (a `const char*`), right only because the compiler merges equal literals; it compares the text
  now, and the two compiler warnings are gone.

Tests: unit (the user file, the Authorization parser, verification, the cache key and cache,
the pool, the configuration and its refusals) and `tests/auth.sh` (16 checks against a
one-worker server: one verification for a login followed by fifty requests on one connection
and five new ones, every failure verified again, an unknown user verified too, the challenge,
expiry, UTF-8, `open`, `skip_for`, the bypass spellings, plain HTTP from another host, TLS,
`Cache-Control: private`, the access log's user, the failure lines, a request answered while
a slow verification runs, a reload keeping the cache, a changed password); `tests/protection.sh`
(real fail2ban and nftables: twelve challenges and twelve right passwords of an expired user
counted nothing, eleven wrong passwords banned the address through `agensio-auth` over the error
log, eleven 403s banned it through `agensio-denied`, the old filter warned about), 31 checks;
for the users tools, unit `test_auth_users`, eleven more checks in `tests/auth.sh` (the tools and
MCP without the helper: the file's mode, the generated and the typed password logging in where a
rule reads the file, a lock, a new password refusing the old one at once, the last user kept, no
password or hash in any log), four in `tests/provision.sh` (through the helper: `root:agensio
0640` in `root:agensio 0750`, a symlink in the file's place refused) and one in
`tests/control.sh` (admin only; its tool counts were stale since `access_check` and
`path_check`, now 16, 20 and 38); for `rules.auth`, unit `test_auth_managed` (the checks, the
rendering read back by the loader, the site detail, `path_check`, each health finding), ten more
checks in `tests/auth.sh` (37 in all) and two in `tests/trash.sh` (the listing of an entry's pieces now has `auth`).

## 0.1.0-alpha.57 (2026-10-08)

From the security audit of 2026-10-07 (docs/security-audit-2026-10-07.md), item 2.2:

- **A large cached file over HTTPS reached a slow client only if it arrived within one idle
  timeout** (availability). A cached body went out as one write and the idle clock moved only
  when all of it had gone, so with the defaults a cached file of up to 4 MB to a client slower
  than about 2.2 Mbit/s (a phone on a weak link) was cut at 15 s, on every HTTPS site; the
  same on plain HTTP for a large entry not sent with sendfile (`sendfile = false`). The rest
  of a body beyond the first write and one piece now goes out in pieces of
  `stream_chunk_size` (64 KB), each refreshing the idle clock, as files and HTTP/2 already
  did; the access log counts the bytes actually handed over. Small answers are written
  exactly as before. Fixed in code, not yet proven by a test: the suites, the sanitizer
  build and the A/B show the change breaks nothing; the reproduction test of the audit's
  section 5, item 2 is still to write, and must fail on alpha.56 and pass from alpha.57.

## 0.1.0-alpha.56 (2026-10-08)

From the security audit of 2026-10-07 (docs/security-audit-2026-10-07.md), item 2.1:

- **HTTP/2: the per-stream timeout check could stop a worker** (security). When the check
  reset a stream whose bytes the writer still held, or whose next chunk was still being read
  from its application, `close_stream` deferred the stream's release and left it in place;
  the check then met the same stream again on every pass, reset it again, and never returned
  to the event loop, so every site on that worker stopped. A stream already closed is now
  skipped. And a stream waiting for its application's next bytes is no longer cut by the
  client's idle clock: the upstream's `read_timeout` bounds it, as HTTP/1 always did, so a
  streamed answer from a FastCGI or proxied application that pauses longer than
  `idle_timeout` between two chunks arrives whole over HTTP/2 too. Verified with the unit and
  integration suites (h2spec on both listeners), the sanitizer build and the `-2` A/B, which show the
  change breaks nothing; none of them reaches the failing state, so the fix is not yet
  proven by a test: the reproduction test the audit describes (section 5, item 1) is still to
  write, and must fail on alpha.55 and pass from alpha.56.
- **The sanitizer build's server could crash in `malloc_trim`** (test builds only): the idle
  trim called glibc's `malloc_trim` while AddressSanitizer owned the allocator, and a
  `tests/reload.sh` run died with a SEGV there now and then. AddressSanitizer builds skip the
  trim; release builds are unchanged.

## 0.1.0-alpha.55 (2026-10-08)

From the alpha.54 report (TYPO3 13.4 configured live from its documentation with the new
`refuse` patterns and `path_check`: 57 patterns, eight files that were served now 404, the
frontend, backend, install tool and assets working), one gap:

- **A directory whose index the site refuses is answered as if it had none.** TYPO3's nginx
  configuration sends the existing directory `/typo3/` to `/index.php`; a managed site could
  not, because since alpha.54 a directory whose `index.php` is not an entry point answered 404,
  so the backend needed TYPO3 13's deprecated `typo3/index.php` listed as an entry point. A
  directory's index is now a file the site would answer by name: one it refuses (a `refuse`
  pattern, a `deny` location such as the rules' "no other PHP", a refused ending, a dotfile, a
  protected name's backup) is passed over as if missing, and `try_files` goes on to the front
  controller, or `=404`, or 403 without `try_files`. The refused file is still never served or
  run, and is 404 by name. nginx, Apache and Caddy choose an index by existence alone and leave
  the refusal to a later rule, which is why their documented configurations special-case such
  directories by hand; here it is one decision (`refused_request`, shared by the static handler
  and `path_check`), with nothing to configure. TYPO3 needs `entry_points` `/index.php` and
  `/typo3/install.php` only. Behaviour change: a directory holding a stray `index.php` on the
  drupal, laravel and grav presets is now answered by the application (its 404 page, unless it
  has a route there) instead of agensio's 404. Integration checks for every preset and the
  TYPO3 end-to-end test (now as TYPO3 13 documents it) failed first.
- **An access rule on a directory's index file now holds at the directory** (security, found
  while making the change above): with `[[site.access]] path = "/index.html", match = "exact"`,
  a client outside the rule was refused `/index.html` but served the same file at `/`, because
  the index was taken from the same location without asking the rules. An index that another access
  rule decides than the directory is now routed as a request for it by name, so that rule
  judges the client, as nginx's internal redirect to the index re-matches `location =
  /index.html`. When one rule covers both (a site restricted whole) the client has passed it
  already and the answer stays cached under the directory: the first form of this fix routed
  every such index again and cost the restricted-site A/B row 1.77x, caught by the gate. Sites
  without access rules take the same path as before. Integration check, failing first.

## 0.1.0-alpha.54 (2026-10-08)

From the alpha.53 report (a live host and a private instance: Drupal's script rule, the
WordPress refusals and openings, report mode, ports in X-Forwarded-For, the site_update notes
and rules.admin confirmed), three findings: two fixed, each reproduced by a test that failed
first, and the third answered by the way an application without a preset is configured
(below):

- **A directory's index.php was served as source where the preset refuses it by name**
  (security): `/sub/` answered `sub/index.php` as `application/octet-stream` while
  `/sub/index.php` was 404, on the drupal preset (new with alpha.53's script rule; a TYPO3
  tree on it served `typo3/index.php` at `/typo3/`) and, the suite found, on laravel and grav
  since their "only index.php runs" rule. The index lookup now asks the same question as a
  request by name (`refused_by_name`, one predicate for both): an index another location owns
  is routed there, one the location refuses gets its 404, never a file. Integration checks
  for every preset with a script rule, twice so the cached answer is held too; WordPress still
  runs a directory's index.php.
- **An X-Forwarded-For port out of range** (`198.51.100.7:99999`) was taken as the address. A
  port is 1 to 65535 now; any other is garbage and stops the walk, so the client is the
  proxy. Unit test and an integration check.

Applications without a preset of their own (finding 3: a TYPO3 site on the drupal preset) are
configured from their own documentation, on `app = "php"`; the server now gives the agent
what that needs (docs/configuration.md 6b, design section 24):

- **`refuse`**, on any site (`rules.refuse` on a managed one): gitignore-style path patterns
  answered 404 whichever location would serve them. `/vendor/` from the root, `composer.json`
  or `*.yaml` a name in any directory, `*` within one segment
  (`/typo3/sysext/*/Resources/Private/`), `**` any number of directories. No regex, no order,
  no exception, so nothing can be shadowed the way an nginx regex location is; checked before
  routing, on every internal redirect and on a directory's index file, case and trailing dots
  ignored. A bad pattern is refused with what to write instead, and one that would refuse
  the site's index, a `try_files` target or an entry point is refused when the configuration
  is checked. TYPO3 13.4's documented deny rules are 48 patterns and cost 2 to 92 ns per
  request on that site; a site without patterns pays nothing measurable (A/B row `refuse`).
  `agensio ctl site-update --refuse PATTERN` / `--no-refuse`.
- **`path_check`** (MCP, viewer; `agensio ctl path-check SITE PATH`): what a site does with one
  path and why, as the server decides it: refused (by which pattern or refusal by name), the
  file served, the script run, the application it goes to, with every step on the way.
- **The agent's instructions** say how: find the application's official web server
  configuration for the version in use, translate it into `entry_points`, `front_controller`,
  `private` and `refuse`, show it with its source, dry run, `path_check` the paths the
  documentation names, apply only with the user's agreement, check again.

## 0.1.0-alpha.53 (2026-10-07)

From the alpha.52 report (a live host and a private instance: the client-address fixes and the
access rules confirmed, twenty spellings of a restricted path refused, report mode and the
managed rules as documented), three findings, each reproduced by a test that failed first:

- **Report mode could hide the clients it exists to name.** Its lines shared the refusal
  limiter of one line a second per worker, so a refusal elsewhere in the same second, or a
  second client, left them unwritten. Report mode has a limiter of its own now: each rule and
  client is named once a minute (32 remembered per worker, at most 16 new lines a second, the
  rest counted), with the requests it made since its last line. The refusals held back are
  counted "since the last such line" (the line said "in the last second" about counts seconds
  old), and the count is written by the worker's one-second tick when no refusal follows; before,
  it waited for the next refusal, perhaps for ever. Three integration checks.
- **site_update said nothing of what -t notes about a site's access rules**: a dry run of a
  whole-site rule answered `warnings: null`. `site_create` and `site_update` (dry run and real)
  now answer the same notes as warnings: a site restricted as a whole, an entry that holds a
  trusted proxy or loopback, an IPv4-only list on an IPv6 listener, a single IPv6 address.
- **An X-Forwarded-For entry with a port** (`198.51.100.7:1234`, as some load balancers write
  it) was garbage, so the client became the proxy itself. `a.b.c.d:port` and `[v6]:port` (or
  `[v6]`) are the address alone now; a bad port still stops the walk. Unit test and an
  integration check.

The WordPress and Drupal presets after the access rules (design section 23), following each
application's own documents; an admin panel stays reachable from anywhere until its owner
restricts it. Each change was reproduced by a test that failed first:

- **Drupal runs PHP where Drupal's own `.htaccess` lets it** (security): a script directly in
  the web root, directly in `core/`, and `core/modules/statistics/statistics.php`. Any other
  `.php` (a module's, a theme's, a library's) ran before, as in most nginx recipes for Drupal;
  it is 404 now and never reaches php-fpm. `autoload.php` is refused by name, and the names
  its `FilesMatch` protects in any directory are refused too: `.sh` scripts, `composer.json`,
  `composer.lock`, `package.json`, `package-lock.json`, `yarn.lock`, `web.config` (the root's
  `package.json`, `yarn.lock` and a `deploy.sh` were served). `--explain` shows the rule as `#
  only a script directly in /`; `presets_list` says it. A module that documents a script of
  its own gets an exact location in the site's root additions.
- **WordPress refuses `wp-admin/includes/` and `wp-includes/theme-compat/`**, as WordPress's
  hardening guide does: library scripts that print errors with paths when run directly.
- **With `/wp-admin` restricted, the login page kept its look**: `/wp-admin/css/`,
  `/wp-admin/js/` and `/wp-admin/images/` stay open beside `admin-ajax.php` (wp-login.php
  loads its styles, scripts and logo from there; WooCommerce's password meter too). Those
  three directories run no script, so a `.php` planted there is 404, restricted or not.
- **`rules.admin`**: restricting an admin panel by address is one field on a managed WordPress
  or Drupal site, `{"allow": ["@office"]}` with optional `"login": true` (the login page too),
  `"languages": ["fr"]` (Drupal's URL prefixes: `/fr/admin` answers like `/admin`) and
  `"mode": "report"`, rendered from the preset's administration paths (WordPress `/wp-admin`,
  `/wp-login.php`; Drupal `/admin`, `update.php`, `core/install.php`, `core/authorize.php`,
  `core/rebuild.php`, `/user/login`), which `presets_list` lists as `admin_paths`. Never set
  by default; the MCP texts tell an agent to apply it only on request, after `access_check`
  with the user's own address, in report mode first. `agensio ctl site-update
  --restrict-admin ADDR,... [--admin-login] [--admin-language L] / --no-restrict-admin`.

## 0.1.0-alpha.52 (2026-10-07)

Three bugs in how agensio decides who the client is, found by the research behind the coming
access-by-address feature (`reports/Web server IP access control.md`). Each was reproduced by
a test that failed first; they matter today for the access log, PHP's `REMOTE_ADDR` and what
fail2ban bans, and would have decided the coming address rules.

- **Several `X-Forwarded-For` lines** (security): behind a trusted proxy only the first line
  was read. A proxy that adds a line of its own, as HAProxy's `option forwardfor` does, puts
  the client it saw on the last line, so the client's own first line chose the address agensio
  logged and handed to PHP. The lines are now one list (RFC 9110 5.3) read from the end of the
  last line; `X-Forwarded-Proto` counts the last value of its last line, so a client's earlier
  `https` no longer turns `HTTPS` on; a proxy location forwards a trusted chain whole, every
  line in order, where it kept only the last line (a field the client listed in `Connection`
  is still dropped). Unit test, and integration checks over HTTP/1, HTTP/2 and the proxy.
- **IPv4 clients of a `[::]` listener** were recorded as `::ffff:a.b.c.d` in the logs and in
  `REMOTE_ADDR`, and an IPv6 entry with zero leading bits (`::/8`) matched every IPv4 client.
  The address is unmapped once per connection over HTTP/1, HTTP/2 and HTTP/3 and in
  `X-Forwarded-For` entries; an entry written in mapped form means its IPv4 range; zone ids
  (`fe80::1%eth0`) are refused in address lists. Found with it: HTTP/1 filled the peer's text
  in two places, and when the access log filled it first a later forwarded step judged the
  peer from an unset address; one function sets text, port and address together now.
- **A reload that changes `trusted_proxies`** did not reach connections already open: each
  cached its verdict on its peer for its life, so a proxy taken off the list kept choosing the
  client address (HTTP/1, HTTP/2, HTTP/3), and with the list emptied an HTTP/1 connection kept
  the previous request's forwarded address. Three reload-suite checks, failing before.

From the alpha.51 report (a live host and a private instance; the alpha.51 fixes confirmed:
the reference's defaults, TLS 1.2 renegotiation refused, the JSON range answered `-32700
number out of range` with the bridge going on, the connection limits applied on reload over
HTTP/1 and HTTP/2, nothing active cut), two low findings, each reproduced by a test first:

- **A kept HTTP/1 connection kept its old idle deadline after a reload** that shortened
  `idle_timeout`. alpha.51 said a kept connection takes the timeouts at its next request; it
  took the value, but the timer armed before the reload (the 2 s shed tick arms it for the rest
  of the old limit) still fired at the old deadline: 15 s to 2 s, a request after the reload,
  closed 10.5 s later where HTTP/2 closed after 2 s. A shorter limit now re-arms the timer from
  that request (only at a reload boundary). Reload-suite check: 10.3 s before, under 3.5 s now.
- **`docs/mariadb.md` was not in the package**, so the administrator it is written for could
  not read it on the host. It is installed with the other guides now, and a unit test holds
  every guide in `docs/` to the install list (developer documents are named in the test). The
  package suite checks the installed file; it also tests the newest `.deb` in `build/` (an older
  one sorted first and was the one installed) and had two stale expectations, `/var/lib/agensio`
  0750 (0751 since site users traverse to their state directories) and the version `alpha.1`,
  which it now reads from the package.

**Access by client address** (`docs/configuration.md` 19, design section 22, the security
audit's first feature gap): a path, or a whole site, answered only to some client addresses,
everyone else getting `403`.

```toml
[addresses]
office = ["203.0.113.7", "2001:db8:5::/64"]

[[site.access]]
path = "/wp-admin"
allow = ["@office"]
```

- Checked on the normalised path after the site is found and before any location is chosen,
  so whichever location would serve the request (a `.php` suffix, a proxy, a `try_files`
  fallback) is covered: the trap where nginx's `allow` in `location /wp-admin/` is bypassed
  by `location ~ \.php$` cannot happen. A prefix covers whole segments in any capitalisation;
  the longest rule decides; `allow = ["any"]` reopens a path below; `match = "exact"`;
  `path = "/"` restricts a site. The other ways an origin may read the same path are judged
  too: a `;parameter` segment (Tomcat's `..;/`), a second decoding, the path after a script.
- Allow lists only; an empty list, an unknown key (a misspelt one would leave the path open), an
  unknown `@set`, a zone id and an unnormalised path are refused at load. At most 32 rules a
  site and 64 addresses a rule; longer lists are the firewall's.
- WordPress: with `/wp-admin` restricted (and not the whole site), the preset keeps
  `/wp-admin/admin-ajax.php` open for the public pages that call it.
- The refusal is a `403` with `Cache-Control: no-store` naming the address that was tested;
  the error log gets one `warn` line a second per worker naming the site, the rule and the
  client, with the count of lines not written; `mode = "report"` logs `access would refuse:`
  and serves everyone.
- Managed sites: `rules.restricted` through `site_update` (admin), `agensio ctl site-update
  --restrict PATH=ADDR,... / --restrict-exact / --no-restrict` (the other rules kept);
  `access-check SITE PATH ADDRESS` and the MCP tool `access_check` (viewer) say what the rules
  decide for one client; `site_show` lists the rules in force with where each comes from;
  `config_reference` shows root's address sets with their entries and the trusted proxies'
  ranges (it showed a count); an unknown `@set` in `site_update` is answered with the sets that
  exist. The MCP server's instructions, `site_create`, `site_update`, `logs_query` and the
  `new_site` prompt tell an agent when to offer a restriction, to check the user's own address
  first, and where refusals appear.
- `-t`, the error log and health warn about an entry that holds a trusted proxy, a loopback
  entry with no local proxy trusted, IPv4-only lists on IPv6 listeners, single IPv6 addresses,
  and a site restricted as a whole.
- Cost: a site without rules pays one test per request; a page no rule can cover, one bit
  test; the client's address is read only when a rule covers the path. `bench/ab.sh <ref> -A`
  adds the two rows for sites with rules.
- A server before this one ignores `[[site.access]]` without a word (the suite's sixteen
  checks all failed on it, PHP under a restricted path ran): after an upgrade, `agensio -t
  --explain` lists the rules.

The new `-t --explain` check captures the output before `grep -q`, the pipefail trap found in
alpha.51 (the writer of a long output dies of SIGPIPE when grep stops at its match).

## 0.1.0-alpha.51 (2026-10-07)

`docs/mariadb.md`: a short guide for the administrator who installs MariaDB on the same
Debian 13 VPS as agensio, from MariaDB's Knowledge Base and Debian's package notes: what the
package already secures (root over the unix socket, loopback only, no test database, and why
`mariadb-secure-installation` is not needed there), a hardening file, the few parameters worth
tuning with sizes for a shared VPS, a database and an account per site for WordPress and the
other PHP presets, everyday commands, nightly dumps and what to look at when something is
wrong. Documentation only; nothing in the server changed.

Security audit against the nginx comparison (`docs/security-audit-2026-10-07.md`): an outside
model's claims about what a fast server leaves out, checked against the code, with what was
found and what remains to verify live. Fixed from it, each with a test that failed first:

- **Reload applies the connection limits.** HTTP/1 and HTTP/2 connections took
  `idle_timeout`, `body_timeout` and `max_header_size` from the configuration the server
  booted with, so a reload changed none of them until a restart, although the key reference
  says "reload" (HTTP/3 already read the live configuration). They now come from the
  connection's generation: a connection accepted after a reload gets the new values, a kept
  connection takes the timeouts at its next request and the receive buffer's size at its next
  idle shed. `tests/reload.sh` reloads to `idle_timeout = 2` and times a new connection over
  HTTP/1 and HTTP/2: open after 9 s before, closed within 4 s now (20 checks).
- **The key reference stated wrong defaults** for the `php` and `proxy` tables: `max_fails`
  1 (the parser's is 3), `send_timeout` 60 (30), `queue_wait` 10 (5), the pool sizes 32 /
  256 / max_connections (PHP 16 / 64 / 8, proxy 256 / 1024 / 64), `priority_reserve` a count
  of connections (a share from 0 to 1), and `proxy.forwarded = append | replace | off |
  rfc7239` (the parser takes `x-forwarded | forwarded | both | off`, default `x-forwarded`).
  `docs/configuration.md` was right; the table that `agensio keys`, `config_reference` and
  `docs/keys.md` print was not. A unit test now holds every numeric default of both tables to
  a parsed configuration (15 mismatches before).
- **TLS 1.2 renegotiation**: the audit suspected client-initiated renegotiation was allowed;
  the test showed OpenSSL 3 refuses it by default, so nothing changed in the server. The
  integration suite keeps the check (checked against an `s_server` that allows it), so an
  option or library change cannot turn it back on.
- The HTTP/2 and HTTP/3 design notes said what the timers should do; they now say what the
  code does (the HTTP/3 handshake deadline and per-stream timers are not built; the HTTP/2
  head and drain checks run only while a stream is open), and that `h2-attacks.py` was never
  committed.
- **JSON numbers out of range** (found by `fuzz_json` in the audit's campaign): a literal
  whose exponent overflows a double (`1e999`) parsed to infinity and was written back as
  `inf`, which is not JSON, and writing a whole number above 2^63 converted it to `long long`
  out of range, which is undefined behaviour. The parser now refuses such a literal (RFC 8259
  section 6 lets a parser limit the range), and the writer checks the range before the integer
  form and writes `null` for infinity and NaN. The parser reads MCP messages, control replies,
  ACME answers, an archive's `package.json` and the root helper's requests. The input is
  `tests/fuzz/regressions/json/overflow-exponent`, and the unit tests now replay the JSON
  corpus with the fuzzer's round-trip rule (five failures before the fix).
- **The fuzzers checked their invariants for the first time.** The targets state them with
  `assert()`, and a Release or RelWithDebInfo fuzz build defines `NDEBUG`, so every recorded
  run until now tested memory safety only (the binaries contained no assertion). The fuzz
  targets are compiled with `-UNDEBUG` now.
- **The integration suite passes on a default build again.** Two sites that seven SNI,
  authority and status checks need were defined only when the binary had the HttpArena
  handler (off by default, so CI and the sanitizer build failed those checks since
  2026-09-24), and four checks piped `agensio ctl protection` into `grep -q`, which under
  pipefail fails whenever the writer is still writing when grep exits at its first match
  (the sanitizer build's `ctl` was killed by SIGPIPE in 50 of 50 tries). Both fixed in the
  suite; the server did nothing wrong. The sanitizer build now passes 588 checks with nothing
  on the server's stderr, the Release build 596.
- `scripts/fuzz-all.sh` runs every fuzzer for a set time on its checked-in corpus and prints
  one table (runs, coverage, corpus, verdict); `.github/workflows/fuzz.yml` runs it weekly
  with the sanitizer build through the unit and integration suites, and the before-tag list in
  `docs/security-control-plane.md` now names it instead of two fuzzers.

## 0.1.0-alpha.50 (2026-10-05)

From the alpha.49 report (security, medium): the failure jails reading the journal matched on
`SYSLOG_IDENTIFIER`, which is whatever a writer passes to `openlog()` or `logger -t`, so any
account on the host (another site's compromised plugin, a shell user) could have fed five
forged Drupal lines and had any address banned from the web ports for an hour, a visitor's or
Let's Encrypt's; the WordPress match was an `or` of the php-fpm unit and the plugin's identity,
and the 30-day `journal_seen` check trusted the same field. The match is now a group per site
account, `SYSLOG_IDENTIFIER=drupal _UID=<uid>` for Drupal and `_SYSTEMD_UNIT=<php-fpm unit>
_UID=<uid>` for WordPress (the uid a field journald sets from the sender's credentials; the
plugin's identity, which carries the client's Host header, is left to the filter), groups
joined with `+`; the helper's probe asks the journal with the same words. A site without an
account of its own, or whose account is not on the host, has no trusted field: the jail lists
it as not read (`unidentified` in `protection_show`), is disabled when no site has one, and
health's `fail2ban_failures_unseen` names it with the account as the fix, and `site_install`'s
next steps for such a site say so too. With a syslog daemon the files carry no uid, fail2ban's
usual position; `docs/fail2ban.md` says so.

fail2ban's own documentation is in the tree now, `docs/fail2ban-ref/` (the 1.1.0 manuals as
text, the shipped `jail.conf`, path and filter files, the nftables actions, the journal
backend's source, the project wiki's pages on regexes, best practice and troubleshooting, and
the WP fail2ban plugin's three filters), with a README mapping each to agensio's renderers and
the facts that bind them, the way `docs/rfc/` serves the protocol layers. Two of those facts
changed the rendering: fail2ban's systemd backend reads the system journal alone by default
(`journalflags` 4) and journald files the lines of an account with an ordinary uid under that
user's journal, so a failure jail over such an account is rendered `backend =
systemd[journalflags=1]` (a system account as agensio creates them needs nothing); and
fail2ban's `drupal-auth` filter pins no identity itself, so the `SYSLOG_IDENTIFIER=drupal` word
of the match is what selects Drupal's lines, the WP fail2ban filters requiring theirs in the
line (`_daemon = (?:wordpress|wp)`). `docs/fail2ban.md` gained a section on testing a filter
with `fail2ban-regex` and reading fail2ban's merged configuration.

## 0.1.0-alpha.49 (2026-10-04)

From the alpha.48 report: on a journald-only host the Drupal failure jail was rendered enabled
at once (fail2ban ships its filter and the journal is always there), so health stopped saying
that the Syslog module was still off. The helper's `host_protection` now asks the journal,
with fixed arguments, for one line under each journal-reading jail's identity
(`SYSLOG_IDENTIFIER=drupal`, `wordpress(<site>)`; not the php-fpm unit, whose own notices
would count) from the last 30 days; while there is none, `fail2ban_failures_unseen` stays,
saying that Drupal's Syslog module is not enabled or the WP fail2ban plugin not active yet,
with the application's step as the fix; `protection_show` reports `journal_seen` per jail.

The same report confirmed alpha.48's fix on the live host (no freeze with a vanished client
over TLS and plain, WebSocket and a 6 MB download, the worker in `epoll_wait`, every socket
`O_NONBLOCK`) and its watcher's capture of the third stall under alpha.47 shows the path the
fix changed: the only worker thread inside `write(2)` of one 16,406-byte TLS record under
`sk_stream_wait_memory`, the peer silent for 648 s with 128 KB queued, the accept queue
growing to 17.

## 0.1.0-alpha.48 (2026-10-04)

A stalled TLS client no longer stops the server (2026-10-04 live incident: a phone vanished
mid-WebSocket over TLS and every site on the host stopped answering for fifteen minutes,
until the kernel gave the dead connection up). Every accepted socket ran in blocking mode:
Asio 1.38 passes `MSG_DONTWAIT` to each of its own receive and send calls and so never sets
`O_NONBLOCK` on a stream socket on Linux (`needs_non_blocking` is false there), and Linux's
`accept(2)` does not inherit the listener's flag as BSD does. Asio's own operations never
noticed; OpenSSL's socket BIO (`write(2)`, no flags) and `sendfile(2)` do notice when the
send buffer is full, and slept in the worker's loop. Every
accepted socket, TCP and the control socket's, is now made non-blocking at accept, one
`ioctl` per connection; the integration suite holds a TLS WebSocket client that stops reading
against a plain request answered meanwhile and checks every socket's flags.

From the alpha.47 report on the live host: on a host where no syslog daemon writes files
(journald only, Debian 13's default; a left-over `auth.log` that nothing writes had passed
for a log) the failure jails read the journal, `backend = systemd` with a `journalmatch` on
Drupal's identity or on the php-fpm unit and the WP fail2ban plugin's identity per site
name, so neither application needs rsyslog and `agensio-drupal-auth` is enabled at once
there; `protection_show` reports `journal` and `journalmatch` per jail. The WordPress filter
files are taken from the plugin's release on wordpress.org rather than from the site's
directory, which the site's account can write (a planted filter bans whom it likes or
carries a regex that freezes fail2ban); reading the site's copies first is the alternative.
`docs/fail2ban.md` and `docs/configuration.md` 18 say which host gets which.

## 0.1.0-alpha.47 (2026-10-03)

From the alpha.46 report: the login jail's regex for a path routed through the query string
(`/?controller=AuthController&action=check`) still backtracked, with the cube of the line's
length, since the root's separator run met a trailing-slash quantifier and two lookaheads
scanned before the literal `?`; a 10 KB line of slashes cost minutes with fail2ban's lock
held, every jail standing still. The run is the whole path now with nothing after it, the
literal `?` comes first so a line without a query fails at once, the parameters are looked
for once after it, and path info after a `.php` script stops at a `?`; the root suite times
ten pathological lines, with and without a query, under five seconds. The rendered login
regex is a quarter of its size (the owner's objection): the separator grammar is the
filter's `sep` variable, referenced as `<sep>` from the shipped default and from every
host's jail parameter, which fail2ban substitutes, and a letter's two percent codes are one
hex class (`(?:c|\x25[46]3)`); coverage unchanged, proven by the same spelling and timing
checks. The failure tier (research into what fail2ban ships and the application communities
use): for a preset whose application logs its own failed logins, the jail file carries a jail
over that log with the filter fail2ban or the application ships, counting failures rather
than attempts: `agensio-wordpress-soft` and `-hard` over the auth log with the WP fail2ban
plugin's filters, `agensio-drupal-auth` over the system log with fail2ban's own filter; each
enabled only when its filter file and its log exist, else disabled with the user's steps
(the plugin from the WordPress admin panel and root's copy of its filters, Drupal's Syslog
module), which `site_install` puts in `next_steps` and health reports as
`fail2ban_failures_unseen`; agensio installs no plugin and changes no application, the
owner's rule. `docs/fail2ban.md` is the administrator's guide to all of it: how agensio uses
fail2ban, the two tiers, what each application type gets and what to add in the application
(the WP fail2ban plugin, Drupal's Syslog module and flood control, django-axes, Kanboard's
lockout), the local overrides and the limits; shipped with the package.

## 0.1.0-alpha.46 (2026-10-02)

From the alpha.45 report on the login jail's regex: its dot-segment grammar was ambiguous
and a 16 KB request line of `./` cost 2.3 s of fail2ban's time, so the branches are disjoint
now and such a line costs linear time (a timed check in the root suite); a letter is matched
under either case's percent code and slashes and dots encoded too, which closes nine more
spellings; `/index.php` is an optional prefix of a PHP preset's login path and never a login
by itself, path info is allowed only after a `.php` file and a `.format` suffix only on Rails
and Redmine paths, so Joomla's and Kanboard's ordinary form posts are not counted; and there
is one `agensio-login` jail per access log with the paths of the sites writing it
(`login_jails` in `protection_show`), so one application's paths are not counted on another
site's log. And, as the report suggested and the owner agreed: a separator spelled as a
percent escape in the path (`%2F`, `%5C`) is 404 on every location that resolves paths on
disk, Apache's `AllowEncodedSlashes Off`, so `/x%2F..%2Fwp-login.php` never reaches the
script; a proxied location hands the raw target to its origin undecoded, as nginx does
(docs/configuration.md 1, CLAUDE.md hardening item 2). The site key `encoded_slashes =
"allow"` (`site_update`, `--encoded-slashes`) restores the lookup for a PHP application
behind a front controller that encodes a slash inside a path segment and reads
`REQUEST_URI`, Apache's `NoDecode` in effect; nginx has no such switch.

## 0.1.0-alpha.45 (2026-10-02)
From the alpha.44 report: the installed fail2ban filters are compared with the text this
build ships (`installed_filters`, `fail2ban_filter_stale`, and the install line ahead of
every re-render when they differ), since an upgrade had changed `agensio-login` and the old
copy ran on; and `site_update` of a site whose certificate is issued no longer tells the
user to make the name resolve and open port 80. The login jail matches every spelling of a
login path (the report's eleven evasions: percent-encoding, repeated slashes, dot segments,
case, a trailing slash, `/index.php`, a `.format` suffix, query order): the renderer turns
each path into a regex of its spellings (`spelling_regex`, `%` written `\x25`), the filter
is case-insensitive, and the decision stayed fail2ban's, the owner's call, with nothing
added to the server.

## 0.1.0-alpha.44 (2026-10-02)
From the alpha.43 report on the live host: the access log escapes every byte from 0x7F up as
`\xHH` in the combined format (nginx's `ngx_http_log_escape`) and a JSON line writes a byte
that is not well-formed UTF-8 the same way, and `logs_query` escapes what it reads, so its
answer is valid text whatever a client sent (a TLS ClientHello to port 80 broke a 1.7 MB
answer); the WordPress preset's login paths include `/xmlrpc.php`; `login_paths` accepts a
path with the start of its query (`/?controller=AuthController&action=check` for Kanboard,
`/?_task=login` for Roundcube, `/ucp.php?mode=login` for phpBB), matched from the query's
start; `protection_show` lists only the file count of a jail that is not agensio's (a Samba
jail with 1,976 logs made an 86 KB answer); `logs_query` for a site that does not exist is a
404 rather than an empty answer. From the addendum: a site change that leaves the installed
jail file or the kept ruleset older than the sites (a login path added, a new public port)
puts root's re-render line into the answer's `next_steps`, where before only health said so.

## 0.1.0-alpha.43 (2026-10-02)

Host protection rendered, never applied (hardening step 2 of CLAUDE.md, item 6;
`docs/configuration.md` 18; design section 21). Per-address limits are the firewall's and
brute force fail2ban's, so agensio now ships both for its host and checks them: `agensio ctl
protection`, the MCP tool `protection_show` and the offline `agensio protection -c FILE`
render an nftables ruleset in a table of its own (`inet agensio`, over the public ports:
more than 30 new connections a second from one address dropped, the 201st connection held
refused, more than 50 QUIC handshakes a second dropped, IPv6 per /64; no policy, nothing
outside the table touched, so it cannot lock root out and coexists with a panel's rules) with
root's commit-confirmed commands (a trial that a `systemd-run` timer undoes in ten minutes,
then `agensio-firewall.service` for boot), and four fail2ban jails over the access logs
(`agensio-login` counts credentials posted to the login paths, ten in ten minutes bans an
hour; `agensio-auth` 401/403, `agensio-scan` 404, `agensio-post` any POST, the catch-all)
with four static filters. The login paths come from the presets (wordpress, drupal,
laravel, grav, redmine, django, wagtail) and from a new `[[site]]` key `login_paths`, which
`site_create`/`site_update` (`--login-path`) write for an application without a preset of
its own, after the agent asked the user. Health asks the root helper's new read-only
`host_protection` (fixed arguments: `nft -j list ruleset`, `systemctl show`, `fail2ban-client
status`) and reports `firewall_limits_missing` (a per-source limit in any table counts: a
panel's host is never nagged), `firewall_limits_trial`, `firewall_limits_unsaved`,
`firewall_quic_unlimited`, `fail2ban_missing`, `fail2ban_jail_stale` (a site added since the
jail was installed), `fail2ban_log_format`, `fail2ban_blind` and `protection_unchecked`, each
with root's commands; `[control] host_protection = "external"` makes them informational on a
host a panel protects, `"off"` skips the probe; nothing is reported for loopback-only
listeners. Packaged inactive under `/usr/share/agensio/firewall/`, `/usr/share/agensio/fail2ban/`
and `/usr/lib/systemd/system/agensio-firewall.service`; the unit test holds the shipped files
to the renderers. `tests/protection.sh` runs the real nft and fail2ban in the
`agensio-devbox:host` image. Security page row 37.

`logs_query` labels the server-wide access log honestly (the alpha.42 report: 292 lines of the
port-80 catch-all and the redirects carried the first site's name, so a reader took that site
for the one being scanned). Lines of the `[log] access` file, which every site without an
`access_log` of its own writes into, have the source `access`; a site's name appears only on a
file it alone writes; `sources` lists every file read with the sites writing into it; a query
for a site that shares the server-wide file answers `shared: true` with a note, its JSON
lines filtered to the site's host names, combined lines (no host in them) left as they are.

## 0.1.0-alpha.42 (2026-10-02)

A connection ceiling per worker (`server.max_connections`, hardening item 5 of CLAUDE.md,
`docs/configuration.md` 18): by default `(open-file limit - 2048) / workers`, at least 128,
so a worker can never run itself out of descriptors. A connection accepted above it is
refused at once, a plain client with a prebuilt 503 and `Retry-After: 2`, a TLS client by a
close before any handshake work; the error log says so once per worker per ten seconds,
`server_status` shows `max_connections` and `connections_refused`, health reports
`connections_refused` with the two fixes. Decided with it: per-address connection and rate
limits are the firewall's and fail2ban's job, not the server's; section 18 says where each
limit belongs. The refusals carry their context (the owner's question: an agent must be able
to tell an attack from a low ceiling from a bug): each worker keeps the addresses it refused
most, the listeners and the times, with no allocation on the refusal path; the log line says
how many connections the worker holds and how many have been idle for two seconds or more
(counted when a connection sheds its buffers, so the request path pays nothing), the
refusals since the last line and since start, the addresses and the listener; `server_status`
adds `connections_idle` and `workers_detail`; the health finding's fix follows from the
shape: one address behind most refusals (the firewall), workers full of idle connections
(slow or stuck clients), or load from many addresses (raise the limit).

## 0.1.0-alpha.41 (2026-10-02)

From the alpha.40 report (Kanboard secured through MCP alone, the rules verified end to
end): `site_show` labels the locations a managed site's rules render with `from: "rules"`
(they said nothing, like hand-written ones, beside `preset:<app>` and `root:<file>`), through
`control::rule_locations`, which the renderer now uses too; and `site_install` puts the
`.htaccess` rules advice first in its next steps, ahead of "open the site in a browser",
since the site is exposed until the rule runs.

## 0.1.0-alpha.40 (2026-10-02)

An application's own server guidelines through the control plane (the Kanboard proposal
against alpha.39, `docs/design-site-operations.md` section 19). A managed PHP or static
site carries `rules`: `private` paths answered 404 whatever exists, `entry_points` (the
only `.php` files that run; every other `.php` is 404, never served as source), `cache`
(directories served from disk with `Cache-Control: public, max-age=N`, nothing running
there, no source backup served) and a `front_controller` (one of the entry points, reached
by every missing path with its query string). The object is validated against the preset
(and again on every later change, so an `app` the rules no longer fit is refused until
`rules: {}`) and rendered into ordinary locations marked `# rules:` in the site file, so a
rule can only narrow what the preset serves and `--explain` shows the result; `handler =
"deny"` is the one new site-file value. `agensio ctl site-create` / `site-update` take
`--private`, `--entry-point`, `--cache PATH=SECONDS`, `--front-controller`, `--no-rules`;
MCP `site_create` / `site_update` take `rules`; `site_show` reports them.

`site-install` reads an archive's `.htaccess` files once, for whole-directory denials
(`Require all denied` / `Deny from all` outside `<Files>` blocks, `<IfVersion>` and
`<IfModule>` transparent, which is how Kanboard writes them), reports the directories as
`facts.htaccess_denied` and suggests the matching `private` rule in its next steps; the
server never applies it by itself and never reads `.htaccess` when serving.

The php preset refuses `.sqlite`, `.sqlite3`, `.db` (every PHP preset's root and shields,
through `kSourceBackups`) and `/web.config`: under alpha.39 Kanboard's `data/db.sqlite` was
downloadable. `deny_suffixes` accepts `"~"` (an editor's `name~` backup), the one ending
without a dot, which the presets already refused internally.

Tests: unit (every accepted and refused rule shape, render and load back, the router's
answers, the `.htaccess` parser), `tests/integration.sh` (a php site with rules on the
wire, the refusals, `site_show`), `tests/kanboard-install.sh` (Kanboard 1.2.54 through the
control plane in the `agensio-devbox:php` image: the bare preset runs `app/Core/Base.php`,
the rules stop it, login page, jsonrpc, healthcheck, cached assets, nice URLs, the database
private). Security page row 35. No request-path change.

Root additions to a managed site (`sites.d/<domain>.root.toml`, design section 20, the
owner's question about ISPConfig's nginx directives): a root-owned file beside the managed
one, `site = "<domain>"` on its first line and `[[location]]` tables with any location key,
merged into the site before its preset as hand-written locations, so root has the whole
location grammar on a site the tools manage while `site-update` keeps regenerating only its
own file. The loader refuses a symlink, a file not owned by the main configuration's owner
or writable by others, and a path the site file already has; a file whose site is disabled
or deleted is kept and ignored with a warning (`-t`, the error log, health
`root_additions_orphan`). `--explain` marks the locations `# from root:<file>`; `site-show`
and MCP `site_show` report `root_additions` (the file, present or not, what it added); the
trash moves the file with the site and restore brings it back; a plain `site-delete` sets
it aside as `.bak` beside the site file's `.bak` (still root's, `root_additions_set_aside` in
the answer, so no orphan is left behind); the MCP texts send an agent asked for what no field
covers to that file, never to the managed one. A reference row for the file's `site` key.

## 0.1.0-alpha.39 (2026-10-01)

Deleting a site with its files (F12b of `docs/design-site-operations.md`, the owner's
decisions of 2026-09-30):

- **`site_delete` with `files: true`** (`agensio ctl site-delete NAME --files`) moves
  everything of a site into root's trash, `<sites_root>/.trash/<domain>-<date>-<time>/`
  (0700): its directory, the account's state directory (or the site's virtualenv alone when
  another site shares the account), its access log with its rotations, its environment file
  with its secrets, and the site file's text in the entry's manifest. Everything moves by
  rename; nothing is copied or deleted. The account is kept. Refused while the site's
  service runs, with the `systemctl` lines for root. Without `files` the delete is what it
  was: the configuration alone.
- **`trash_list`, `site_restore`, `trash_delete`** (`agensio ctl trash`, `site-restore ENTRY`,
  `trash-delete ENTRY`). A restore puts every piece and the site file back, into an empty
  place only, and needs the account at the uid the files carry. `trash_list` shows each
  entry's size, expiry and whether its account is still in use.
- **`[control] trash_keep`**, 60 days by default: worker 0 removes expired entries every
  hour; `agensio ctl trash-expire` does it now; 0 keeps entries until `trash-delete`.
- A deleted site's access log is no longer recreated, empty, at every reload: the log
  registry now opens only the files the configuration names.
- A files-delete of a PHP site applies the php-fpm pools through the helper, so the
  account's pool file goes with the site.

## 0.1.0-alpha.38 (2026-09-28)

From the Node report against alpha.36 (Uptime Kuma 2.5.5 on an `app = "proxy"` site, where
nothing after `site_install` could run):

- **`app = "node"`**: every request goes to the application (WebSockets included), and
  agensio answers the project's manifests, `node_modules/`, `.env`, and databases and logs
  by their ending with a 404 itself. `entry` names the file `node` runs; `site_install`
  guesses it from `package.json`.
- **Two tasks, run as the site's account with npm's cache and configuration in its
  home.** `npm_ci` installs the dependencies exactly as `package-lock.json` pins them.
  `npm_run` runs one script of the project's `package.json` by name, such as Kuma's
  `download-dist`. `site_tasks_list` names `apt-get install -y nodejs npm` when the
  runtime is missing.
- **The unit** from `site_service_unit` runs root's `node` on the entry, with `HOST` and
  `PORT` from the upstream. A Node site's environment cannot set `HOST`, `PORT` or
  `NODE_ENV`, so it cannot move the application off loopback; `NPM_CONFIG_*` is refused
  on every site. Service status, logs, health and restart lines work as for Rails and
  Django.
- **An archive's facts**: its `package.json` name, scripts, lockfile and guessed entry,
  and the Node it asks for against the runtime's `node --version`. The next steps give the
  whole chain, never "open the browser" while nothing runs; for Uptime Kuma they add
  `DATA_DIR` in the account's home, `UPTIME_KUMA_DB_TYPE=sqlite`, and the warning that
  the first visitor becomes its admin. A Node archive on an `app = "proxy"` site is named
  in the warnings.
- `tests/kuma-install.sh` installs Uptime Kuma 2.5.5 with Debian's node and npm and checks
  its pages, socket.io's polling and its WebSocket upgrade through agensio over TLS.

## 0.1.0-alpha.37 (2026-09-28)

- presets_list and the reference: a headers-only location joins the preset's; Wagtail's static caching

## 0.1.0-alpha.36 (2026-09-28)

Found while fixing the alpha.35 report:

- **A site with `hsts` behind a proxy preset served its project directory from disk.** A
  managed site file carries HSTS as a hand-written `/` location with `add_headers`, and a
  hand-written location replaced the preset's location at the same path. For `rails`,
  `redmine`, `django` and `wagtail` that meant the application was never reached, and the
  project's files were answered from disk, source included (a `settings.py` came back
  200). `app = "proxy"` sites lost their application the same way, and a PHP preset lost
  its front controller (WordPress permalinks and Laravel routes answered 404). A
  hand-written location that sets only `add_headers` now joins the preset's location at
  its path. Site files on disk are read the new way at once; nothing needs rewriting.
  The alpha.35 site of the report had no `hsts` and was not affected.

From the alpha.35 report (Wagtail 8.0 installed and serving through MCP, end to end):

- **`/static/` caching follows the name.** A name that carries its content's hash
  (`base.85e6f9d19e42.css`, Django's `ManifestStaticFilesStorage`) is cached for a year and
  `immutable`; any other name for five minutes, then revalidated by `ETag`. Before, every
  file was pinned for a year, and a plain Django project's upgrade never reached browsers.
  A/B against alpha.35 flat (`ab-20260927-234745.md`, 0.979 to 1.006).
- **Secure cookies and a meaningful `check_deploy`.** `agensio_settings.py` makes the
  session and CSRF cookies https-only on a TLS site. It silences `security.W008` when the
  site redirects to https and `security.W004` when it has `hsts`, since agensio does both
  at the edge and Django's check cannot see it. `django_settings` run again replaces
  agensio's own earlier version of the file (kept as `.bak`), so an existing site gets
  this with one task.
- `check_deploy`'s summary names the checks: "4 warnings: security.W004, ...".
- `site_service_logs`' hint speaks of a Python traceback on a Django site.
- `site_env_set` of `DJANGO_SUPERUSER_PASSWORD` says only `createsuperuser` reads it and
  no restart is needed.
- The rendered unit names each `PATH` directory once.

## 0.1.0-alpha.35 (2026-09-28)

From the Django report against alpha.33 (Wagtail 8.0 on an `app = "proxy"` site, where
nothing after `site_create` could run):

- **`app = "django"` and `app = "wagtail"`**, with the site field `project` (the project's
  Python package, required, asked by `site_create`). agensio serves `/static/` and `/media/`
  from the project directory and sends the rest to Gunicorn. Uploads get `nosniff` and a
  script-blocking Content-Security-Policy, and Wagtail's `/media/documents/` is refused.
  The project's files are 404 at the edge.
- **Python tasks in a virtualenv of the site's own.** `venv_create`, `pip_install`,
  `startproject`, `pip_install_requirements`, `django_settings`, `migrate`,
  `collectstatic`, `createsuperuser` and `check_deploy`. `startproject` runs the preset's
  own command: `wagtail start` or `django-admin startproject`. Every row runs root's
  `python3` of `[control] runtimes` under the virtualenv's name, so the program stays
  root's and the packages are the site's. A Debian host without `python3-venv` is told so
  before `venv_create` runs, with the package command.
- **`pip_install` installs any packages, and the user confirms every run in person.** The
  value can only be package names with extras and versions, passed to pip after `--`. The
  MCP bridge asks in the client's own dialog (MCP elicitation) before it sends the task;
  an agent's `confirm` is not enough. A client that cannot show the dialog, or a decline,
  gets the `agensio ctl` command for the user to run in a terminal, where the warning is
  printed and `--yes` confirms. The control API refuses the task without either, and the
  audit log records which it was. `docs/mcp.md` shows how to limit the agent's SSH key to
  `agensio mcp`, which the confirmation depends on.
- **The production settings agensio writes.** `django_settings` writes a fixed
  `agensio_settings.py`: the project's own settings, then `DEBUG` off, the secret from
  `DJANGO_SECRET_KEY`, the host names and origins from the site, the forwarded https, the
  served paths, and a database from `DATABASE_URL`. It holds no secret.
- **The first admin's password never passes through the agent.** It is generated into the
  site's environment, revealed only on request, and the rendered Gunicorn unit unsets it.
- **The Gunicorn unit** from `site_service_unit`; `site_service_status`, `site_service_logs`,
  health and the restart lines cover Django sites as they do Rails sites.
- **Installs from an archive** of a Django project generate `DJANGO_SECRET_KEY`, list the
  tasks, and warn when the archive's package is not the site's `project`.
- `PIP_*`, `VIRTUAL_ENV`, `DJANGO_SETTINGS_MODULE` and `AGENSIO_*` are reserved in a site's
  environment. The MCP schema no longer advertises the Rails pattern for every `version`.
- A task's credential patterns follow the site's preset: a Redmine site running a Rails
  task now gets Redmine's.
- `tests/wagtail-install.sh` installs Wagtail 8.0 with real pip and Gunicorn behind agensio
  over TLS and logs into its admin.

- `site_env`'s hint follows the preset. A proxy site without an environment file is told
  how to set what its application reads and to generate a random secret, and that its
  unit loads the file with `EnvironmentFile=`. The hint no longer mentions Rails'
  `SECRET_KEY_BASE` or tasks the site does not have. The refusal for other presets now
  names `redmine` among the presets that have an environment.

## 0.1.0-alpha.34 (2026-09-27)

From the alpha.33 report (Redmine 7.0.1 installed and serving through MCP; the service
behind it was the blind spot, and task answers were too large for the MCP host):

- **The application service is visible.** `site_service_status` (viewer; `agensio ctl
  site-service NAME`) reads a Rails or Redmine site's `agensio-app-USER.service` through the
  root helper with `systemctl show` and fixed properties (loaded, active, failed, since
  when, pid, exit status, memory, restarts, enabled at boot), with a summary and next
  steps: `site_service_unit` when no unit is installed, `site_service_logs` and root's
  restart line when it failed. `site_service_logs` (admin, audited; `agensio ctl
  site-service-logs NAME [--lines N] [--since 3h]`) returns the unit's journal
  (`journalctl -u` with fixed options, 1 to 1000 lines, a bounded `since`). The unit
  comes from the site's account in the configuration on disk, never from the call.
  Starting and restarting it stays root's.
- **Health reports a service that does not run.** One `systemctl show` for every Rails
  site with its own account (helper op `app_check`, never waited for while a task holds
  the helper): `site_service_missing` (info), `site_service_down` and
  `site_service_failed` (warnings with the logs tool and the root line).
- **Task answers are short.** A task keeps up to 1 MB of its output (its first 256 KB and
  last 768 KB beyond that). The answer carries the last 4 KB on success, and the first
  4 KB and last 12 KB on a failure, with `truncated` and a summary where the output has
  one: the migrations applied, `Bundle complete!`, Redmine's default data, the number of
  files in `public/assets`. `site_task_output` (admin; `agensio ctl site-task-output NAME
  [--offset N] [--length N] [--raw]`) reads the whole output in 64 KB slices until the
  next task or a restart. The alpha.33 run's 68 KB answers overflowed the MCP host.
- **Restart lines where they apply.** After `bundle_install`, `db_migrate`, `db_prepare`,
  `plugins_migrate` or `assets_precompile` on a Rails site with its own account,
  `next_steps` carries `systemctl restart agensio-app-USER.service`. `site_env_set`'s step
  names the unit `site_service_unit` renders, not `docs/examples/puma.service`.
- **Smaller fixes from the same report.**
  - A Redmine site's next steps list only the steps still open on disk: `database.yml`,
    `Gemfile.local`, `vendor/bundle` and `public/assets` decide.
  - The body-limit line is gone for a site with its own `max_body_size`.
  - `Gemfile.local` says why Bundler warns about Puma twice.
  - `/Gemfile.local` is refused at the edge like `/Gemfile`.

## 0.1.0-alpha.33 (2026-09-27)

From "wall 1", Redmine 7.0.1 through MCP alone (its archive ships only
`config/database.yml.example`, keeps Puma in its test group, and its Gemfile picks the
database driver from `database.yml`):

- **`database_config`, a task with no program.** A new kind of task row writes one fixed
  file below the site's directory as the site's account, only when it is missing, never
  through a symlink: `database_config` writes `config/database.yml` (0600) from a template
  that takes the database from `DATABASE_URL` in the site's environment and the adapter
  from its scheme, so no password is kept in the tree and a Gemfile that reads it bundles
  the right driver. It needs `DATABASE_URL` set first (`site_env_set`) and says so.
- **`app = "redmine"`.** Built on `rails` (its tasks for an existing application, its
  refusals and credential files) plus `gemfile_local` (a fixed `Gemfile.local` adding
  Puma), `load_default_data` (a typed language parameter as `REDMINE_LANG`) and
  `plugins_migrate`; `site-install --version 7.0.1` fetches redmine.org's release archive.
  `tests/redmine-install.sh` installs Redmine 7.0.1 through `agensio ctl` alone and serves
  its login page over TLS from the rendered unit.
- **The agent is told before the wall.** `site_install`'s facts name `database_yml`,
  `database_yml_example` and `redmine`, and its next steps start with `DATABASE_URL` and
  `database_config` when the archive has no `database.yml`; a Redmine archive on a `rails`
  site gets a warning to switch it. `bundle_install` that exits 0 while the application
  says it found no database configuration answers 409 (the bundle has no driver), and a
  task that fails for the missing `database.yml` carries a hint to `database_config`.
- **`agensio ctl site-unit NAME` / MCP `site_service_unit`** renders the Puma unit of a
  Rails or Redmine site from its account, directory, loopback port, `[control] runtimes`
  (the Ruby its bundle was built with; the example unit hard-coded `/usr/bin`) and its
  environment file, with the root commands that install it; every value checked to be a
  plain path or name. Next steps point at it instead of `docs/examples/puma.service`.

From the alpha.32 report (all four alpha.32 changes confirmed on the live host):

- The exposed-orphan texts agree with their count, as the other ledger messages do: "KEY_B
  in it was readable by others ... brings that value back ... rotate it" for one name,
  the plural for several, in health's `site_env_orphan` and `site_delete`'s hint.

## 0.1.0-alpha.32 (2026-09-27)

From the alpha.31 report (the exposure ledger confirmed in every path the tester built):

- The fix of a leaked value's warning is a `site_env_set` call and no longer reads "as
  root: ..." (that steered an agent to hand the user a terminal for a tool call); the
  `chown`, `chmod` and `rm` fixes keep it.
- A deleted site's kept environment file whose values others could read and nobody
  rotated says so: health rates that `site_env_orphan` a warning naming them, and
  `site_delete`'s answer lists them under `exposed` with a hint to rotate them when the
  site comes back, instead of "keep it to bring the site back with the same secrets".
- `site_env_set` answers `still_exposed` (and a warning) with the values still as others
  could read them, so re-setting a value to itself or rotating one of two says so without
  a health call.
- Ledger entries of a name with neither a configured site nor a file are pruned by health,
  so `env/.exposed` does not grow for ever.

## 0.1.0-alpha.31 (2026-09-27)

From the alpha.30 report (both alpha.30 changes confirmed on the live host):

- **The warning to rotate a leaked secret no longer vanishes when the directory is
  closed.** With the environment directory open to others and a site's file readable,
  any task or `site_env` call on any other site closed the directory, health then rated
  the still-readable file as info ("nobody else could reach it") and the next call told the
  site "nothing to rotate". Now, in the same pass that closes the directory, every file in
  it that others could read is made 0600, named with "rotate what it holds" under
  `tightened` and in the error log, and recorded in a ledger beside the fingerprint key
  (`env/.exposed`: site, variable, the value's fingerprint, when; never a value). Health
  also records what it sees readable under an open directory, so closing it by hand keeps
  the fact. `site_env_unsafe` warns "X, Y were readable by others (seen ...) and have not
  changed since: rotate them" until every such value has changed or gone; a
  `site_env_set` that changes one drops its entry.

## 0.1.0-alpha.30 (2026-09-27)

From the alpha.29 report (all three alpha.29 changes confirmed on the live host):

- **Health rates a site's environment file by what could reach it.** A file others can
  read under a directory that is open to others too may have leaked: `site_env_unsafe`
  is now a warning for that site with the rotation advice, not info beside the
  directory's warning. Under a 0700 directory it stays info and says nobody else could
  reach it.
- **`site_delete` names the environment file only when there is one.** The helper tells
  the server which sites have a file (`env_check` answers `present`), asked while the site
  is still on disk and never waited for: the kept line and its `rm -f` appear when the
  file exists, say "if it has one" only when the helper was busy with a task, and are
  absent for a site without a file.

## 0.1.0-alpha.29 (2026-09-27)

From the alpha.28 report (every alpha.28 change confirmed on the live host):

- **Health sees the sites' environment files, not only their directory.** The server
  cannot look inside root's 0700 directory, so a 0666 file stopped a site's tasks while
  health said nothing. Health now asks the provisioning helper for a read-only pass
  (`env_check`: owner, mode, links, and what a task would meet inside) and names each file
  as `site_env_unsafe` for its site with the root line, a file the next task tightens as
  info, and a deleted site's file as `site_env_orphan` with its `rm -f`. The helper is
  never waited for: while a task holds it, health says `site_env_unchecked`.
- Unsetting a site's last variable removes its file, and the answer now says so under
  `done`.
- Rotation is advised when a file readable by others is tightened only if its directory
  was open to others too; under a 0700 directory the note says nothing could reach it.

## 0.1.0-alpha.28 (2026-09-27)

From the alpha.27 report (a second Writebook install on the live host) and what fixing it
turned up:

- **HTTP/1 wrote an answer that waited on its origin into another site's access log.** The
  line took the site the worker had routed last, so a proxied or PHP request logged under
  whichever site the same worker served meanwhile: one tenant's traffic in another
  tenant's file (reproduced with two sites and a 400 ms origin). HTTP/1 now keeps the
  request's own site, as HTTP/2 and HTTP/3 already did.
- **Every 413 is in its site's access log.** A body refused for its declared size was in
  no access log over HTTP/1, HTTP/2 or HTTP/3 (the listener's catch-all, when there was
  one, got it; alpha.27's "it was in the access log only" was wrong). **A chunked HTTP/1.1
  body past the limit now gets 413 and Connection: close** instead of a cut connection
  logged as 200, and HTTP/3 answers 413 mid-body as HTTP/2 did; the warning line says "at
  least N MB" for a body counted as it arrived.
- **`site_env` returns names, lengths and fingerprints; a value only on request.** The
  owner's decision after the report: returned values end up in the agent's context and
  transcript, so a value leaves the server only for the names in `reveal`
  (`agensio ctl site-env NAME --reveal KEY`, `?reveal=KEY` on the API), each such read
  audited as REVEALED. The fingerprint is 16 hex digits of HMAC-SHA256 under a key kept
  beside the files (`.fingerprint.key`), so the same value has the same fingerprint and a
  weak one cannot be looked up in a dictionary. `exists` says whether the site has a file.
- **An environment directory or file with a lax mode no longer stops every task silently.**
  The helper tightens a root-owned directory open to others (0700) and a root-owned file
  others could only read (0600), and says so under `tightened`; a file others could write,
  a second hard link or another owner is refused with the `chown`/`chmod` line under
  `run_as_root`; health reports `site_env_unsafe`.
- **The bridge's version note reaches hosts that show structured answers.** It leads the
  text and sits in `structuredContent.bridge` (Claude Code shows only the latter).
- **`site_install` asks the runtime's Ruby for its version** when the application pins one
  and says "they match" or which version differs, instead of "when that is another
  version".
- **`site_delete` of a Rails or proxy site names the environment file it keeps**, with the
  root line that removes it.
- The Rails refusals by ending apply in any case; `/storage/` is matched as written, as
  paths are (alpha.27's "in any case" was about the endings).

## 0.1.0-alpha.27 (2026-09-27)

- **P1: a browser's second cookie reached no application over HTTP/2 or HTTP/3.** A
  browser sends one `cookie` field per cookie there (RFC 9113 8.2.3), and request assembly
  counted every field after the first but never stored it: the proxy, FastCGI and CGI saw
  the first cookie alone. A sign-in that sets a second cookie (Rails 8's `session_token`,
  Django's `csrftoken`) "did nothing" with no error anywhere; curl, which sends one field,
  never showed it. The fields are now joined with `; ` into one, in the order received,
  and count against no field limit (16 KB decoded bounds them); the proxy also folds two
  `Cookie` lines from an HTTP/1.1 client into one (FastCGI already did). Found with
  Writebook from Firefox and Safari; reproduced against alpha.26 through the benchmark
  origin (`cookie: _writebook_session=S` alone reached it), and checked in the
  integration suite through the proxy over HTTP/2 and HTTP/1.1 and into PHP over HTTP/2
  and HTTP/3.

From Writebook (basecamp, v1.2.2), a real ONCE application installed from its GitHub
archive on a second Rails site (report against alpha.26):

- **A site's environment.** A Rails application without credentials reads
  `SECRET_KEY_BASE` from its environment (every ONCE application, every Kamal
  deployment), and nothing could give it one, so `db_prepare` stopped with "Missing
  secret_key_base". A site with `app = "rails"` or `"proxy"` now has one file for its
  variables, `env/<site>.env` beside the main configuration, root's `0600` in a
  root-owned `0700` directory, in systemd's `EnvironmentFile` syntax: the tasks get it
  after agensio's own variables and `docs/examples/puma.service` loads it. `agensio ctl
  site-env-set NAME --set K=V --unset K --generate K` and MCP `site_env_set` change it
  through the root helper (a generated value is 64 random bytes in hex; an existing one is
  kept, and `--unset K --generate K` rotates it); `site-env` and `site_env` show it to an
  admin, values included. Both are admin only and audited with names, never values. Names
  that agensio sets or that choose or load a program (`PATH`, `RAILS_ENV`, `GEM_*`,
  `BUNDLE_*` other than a gem source's credentials, `LD_*`, `RUBYOPT`, `GIT_*`, ...) are
  refused on the way in and on the way out; a file that is not root's `0600` stops the
  site's tasks with the reason.
- **An archive install of a Rails application is followed through.** `site_install`
  reports what it found (a Gemfile, Rails credentials, the Ruby `.ruby-version` pins),
  generates `SECRET_KEY_BASE` into the site's environment once when the archive came
  without credentials (never for one with them, whose own secret it would override), and
  its next steps are `bundle_install`, `db_prepare`, `assets_precompile` and Puma with the
  pinned Ruby named, instead of "open the site in a browser". A site update picks the
  Rails chain by what is on disk, and no longer suggests `rails_new` for a site that holds
  an application.
- **Known failures carry the fix.** A task that stops on Rails' missing
  `secret_key_base` answers with the `site_env_set` call that generates one; one that
  stops on "Your Ruby version is X, but your Gemfile specified Y" names `[control]
  runtimes`. `docs/configuration.md` 15 shows how root builds a pinned Ruby under `/opt`.
- **`[control] runtimes`, `task_limits` and `task_network` apply on reload.** The helper
  reads them from root's file for every task, as it already read the site from it; a new
  Ruby no longer costs every site a restart.
- **The request-body limit is said before the first upload meets it.** A new site's next
  steps and an install's state its limit (1 MB unless set) and the one call that raises
  it, and every 413 for a declared body above a site's limit writes a warning to the error
  log naming the site, the client, both sizes and the fix (it was in the access log only).
- **Rails refusals cover any layout.** Everything under `/storage/` (databases and Active
  Storage's files) and any path ending in `.sqlite3` (and its `-wal`, `-shm`, `-journal`),
  `.log`, `.key` or `.sql`, in any case, are 404 at the edge, never proxied: Writebook keeps
  its database in `storage/db/production.sqlite3`, which the exact list missed. Refused
  endings on a proxy or FastCGI location (`deny_suffixes`) are now enforced by the
  dispatcher, not only on static locations.
- Tests: unit (names, values, the file syntax both ways, the change request, the files and
  their modes, the task's environment, the hints, next steps by disk state, the reload
  keys, the 413 line, the endings), `tests/tasks.sh` (the root file, the task's
  environment, the audited read, rotation, refusals, an archive install generating the
  secret), `tests/control.sh` (a viewer and an operator get 403 on a site's environment),
  the integration suite (the same without the helper, the endings, the 413 line).

## 0.1.0-alpha.26 (2026-09-27)

From the first Rails site built through `site_task` on a live host (report against
alpha.25):

- **Rails tasks no longer depend on gems installed system-wide.** With `GEM_HOME` alone
  the system's gems stayed on the search path, so on a host where root had once run `gem
  install rails`, `gem_install_rails` installed the meta-gem only, answered ok, and
  `rails_new` failed with a bare LoadError on a missing `rails` command. Every Rails task
  now also sets `GEM_PATH` to the account's `<home>/gems`: the account sees its own gems
  and Ruby's default gems, never root's (verified with Debian's Ruby 3.3: the full tree
  installs, `rails new`, `db:prepare` and `assets:precompile` run through the default
  Bundler). An account made before this release keeps working for its application (the
  application's gems live in `vendor/bundle`); `gem_install_rails` run once more completes
  its gem directory. `docs/examples/puma.service` sets the same two variables.
- **A task that needs an earlier one's result is refused before it runs, dry run
  included**, naming the missing file and the task to run (`rails_new` needs the `rails`
  command; the bundle tasks need the application's `Gemfile`), and **a task that exits 0
  without what the next one needs answers 409**, never ok (`gem_install_rails` without the
  `rails` command).
- **`site_tasks_list` reports each task's interpreter** (the program, whether the rule
  accepts it, and the package command when it is missing, with every missing package
  listed once under `run_as_root`), so root installs `ruby-bundler` before the first task
  instead of after the third, **and the effective time limit**: the row's, capped by
  `[control] task_limits.timeout` (3600 was advertised where 1200 applied).
- **The paths scanners probe on a Rails site are refused by agensio itself**
  (`/config/master.key`, `/config/database.yml`, `/.env`, `/Gemfile.lock`, `/.git/`,
  `/.kamal/` and the rest, listed under `never_served` in `presets`), 404 with no round trip
  to Puma and no line in the application's log.
- **The bridge says when it and the server are different builds.** Every control answer
  carries `X-Agensio-Version`, and a tool result from a bridge whose version differs from
  the server's carries a note: reconnect the MCP server after an upgrade, or restart a
  server that was not. The report's `app` enum without `rails` came from a bridge started
  before the upgrade to alpha.25; the enum is generated from the preset table and always
  had it.
- Tests: unit (the environment, `check_needs` both ways, the listing's time limit and
  interpreter state, the Rails refusals, the note), `tests/tasks.sh` 29 checks (the fake
  `gem` can now leave no `rails` command behind), the integration suite (the listing, the
  version header), `tests/rails.sh` 16 checks (root installs Rails system-wide first; a
  credential path answered 404 without `x-request-id`).

## 0.1.0-alpha.25 (2026-09-27)

- **Unit tests: the missing-interpreter check no longer depends on the host.** The task
  test used `/bin` as the runtime directory and expected no `/bin/ruby` there; GitHub's
  Ubuntu runners ship Ruby and merge `/bin` into `/usr/bin`, so a root-owned `/bin/ruby`
  made the dry run succeed and failed the alpha.24 release job at its first step. The check
  now names a directory that exists nowhere and asserts the refusal names it; verified in
  a container with the same root-owned `/bin/ruby`. No change to the server.

## 0.1.0-alpha.24 (2026-09-27)

- **Site tasks (F13, `docs/design-site-operations.md` section 4)**: `agensio ctl site-task
  NAME TASK [--param KEY=VALUE]` and the MCP tool `site_task` run one named task of the
  site's preset as the site's account, in the site's directory; `site-tasks NAME` and
  `site_tasks_list` list them. A task is a row of `src/services/tasks.cpp` with a fixed
  argv and typed parameters, never a command line: no option can be given (`rails new -m
  URL` is not expressible), a parameter that does not match its pattern is refused naming
  it, and the argv the row builds is what runs, by `execve`, with an interpreter from
  `[control] runtimes` (root's file; the program, the file it resolves to and every
  directory above both must be root's and writable by root alone, outside `sites_root`,
  checked before every run). The environment is built (PATH, HOME, TMPDIR, LANG and the
  preset's variables), stdin is `/dev/null`, the umask 027, the limits `[control]
  task_limits` (`timeout` 1200 s then SIGTERM and SIGKILL to the process group,
  `processes` 512 as `RLIMIT_NPROC`) plus 4096 open files and no core; whatever the
  program leaves in its group is killed; the output comes back as its first 16 KB and last
  48 KB; one task per site; the preset's credential files are swept private and the
  configuration validated after every run; the audit log names the exact argv, the
  account and the outcome. `[control] task_network = false` refuses the tasks that
  download. Through the provisioning helper (`task_run`: the site's app, directory and
  user from the configuration on disk, the account's home `<state_dir>/<user>` created
  `0700` when missing), else as the server's own account. The first preset with tasks is
  **`app = "rails"`**: the proxy preset's routing, its credential files
  (`config/master.key`, `config/credentials/`, `config/database.yml`, `storage/`), and
  `gem_install_rails`, `rails_new`, `bundle_install`, `db_prepare`, `db_migrate`,
  `assets_precompile`, all with `RAILS_ENV=production` and the bundle in `vendor/bundle`
  without the development and test groups. `site_create` suggests `<sites_root>/<domain>/app`
  as its root; Puma is started by `docs/examples/puma.service` until agensio manages it
  (F14). Tests: unit (the table, every refusal, the exact argv and environment, the runner
  on real processes, the sweep), `tests/tasks.sh` (root devbox, fake interpreters, 24
  checks), `tests/rails.sh` (real Ruby and rubygems.org: Rails installed, a new application
  made, its databases and assets prepared, Puma as the site's account, the application
  served over TLS by agensio), integration checks; security page rows 26 and 27.
- **HTTP/1: a request whose handler takes longer than `idle_timeout` is no longer closed
  with an empty reply.** The idle timer counted from the last byte written and closed the
  connection while an upstream exchange or a control command was still working: a PHP
  script or a proxied request slower than 15 s (the default), a `site_install` download
  or a site task ended in an empty reply (found when `gem install rails` outlived the
  control connection). A connection whose handler has the request now waits for it; the
  handler's own timeouts bound it (the upstream's read timeout, the task's limit), and a
  request body the client does not send still ends it at `body_timeout`. HTTP/2 already
  worked this way. Integration check with a 1 s `idle_timeout` and a 2.5 s answer. The
  cost is one flag per request: `bench/ab.sh HEAD -P` (`ab-20260926-221141.md`, two
  rounds) has the static rows at 0.997 to 1.035 and the proxy rows at 0.98 to 1.014 of
  HEAD, within the noise band.
- **Credential directories no longer fail an install.** `site-install` made every path of
  the hosting rule's list `0600` and refused the install when one was a directory, so any
  archive carrying `.git` (or Laravel's `config/`, `storage/`) could not be installed. A
  credential directory now loses its group's read and write and everything for others
  (`secret_dir_mode`: 2750 becomes 2710, the server may pass through but never list),
  which is what the hosting rule asks; `site-copy` and the task sweep use the same rule.

- **A site that runs no PHP derives no php-fpm pool from its `user`** (live report,
  2026-09-26: a Rails site behind `app = "proxy"` with its own account was told
  `php_tmp_missing` at error severity and `pools_stale`, and `agensio pools` would have
  written `agensio-ag5.conf` for it and reloaded php-fpm). The loader derives a pool only
  when the site's `php` will serve a FastCGI handler: a PHP preset, or a hand-written
  location with `handler = "fastcgi"` and no socket of its own; pool keys in `php = { }`
  on any other site are refused naming the rule, and `settings` refuses the pool keys for
  a proxy or static site. Unit tests for the proxy and static cases, the hand-written
  FastCGI case and the refusal; `docs/configuration.md` 11.

## 0.1.0-alpha.23 (2026-09-25)

- **QPACK's dynamic table on the encoder side** (RFC 9204 sections 2.1, 4.3, 4.5;
  design 7.2's second step): our answers' `server`, `date` and `content-type` (and
  `alt-svc` once it exists) go through the peer's dynamic table, inserted once with a
  static name reference on the encoder stream and then one index byte each, the table at
  most 1 KB and at most what the peer announced (h2load, the arena's client, and browsers
  announce 4 KB; curl announces none and keeps getting literals). The encoder mirrors the
  peer's table, references entries inserted for the same section post-base (appendix
  B.2's section is reproduced byte for byte), never evicts an entry a pending section
  references (the insert is refused and the field goes as a literal), counts the sections
  that may block the peer against its `QPACK_BLOCKED_STREAMS`, and reads the peer's
  decoder stream (acknowledgements, cancellations, increments) on the connection; the
  inserts a section needs are enqueued ahead of it, so they travel in the same packet. Unit
  tests for the instruction and section bytes, the round trip through our decoder, the
  eviction rule and the blocked-streams limit; `fuzz_qpack` feeds the encoder's
  decoder-stream parser too. Measured under the arena load (`profile-encoder2.txt`):
  the bytes on the wire per answer a third of before (20 MB/s at 1.18M req/s where the
  static-only head moved 52), 0.56 us of server CPU per request against 0.54 before the
  step, 0.55 with the content-type memo (`profile-altsvc.txt`, 1.17 to 1.22M req/s,
  2.97 instructions per cycle, the static-table search gone from the profile); the first version scanned the table per field and a pending-section list per
  acknowledgement and close (0.64 us, the scans 8 % of the profile), so every field now
  remembers its entry and a section's references live in the stream that sent it, and
  nothing in the encoder scans per answer; the last of those scans, found in the profile
  after the arena run (`content-type`'s row of the static table searched per answer, the
  name by binary search and the value through the 99 rows, 3 % of the cycles), is
  remembered per value change as well. The h3 rows of the A/B on loopback, three rounds
  each (`ab-20260925-084739.md` before that last memo, `ab-20260925-085625.md` with it,
  base v0.1.0-alpha.22): 1.05 / 1.04 / 1.02 / 1.02 then 1.00 / 0.99 / 0.99 / 0.98 of
  the tag at one, ten and sixty-four streams and for the 100 KB file, so the dynamic
  head costs the server nothing per request and the client a third of the bytes; h1
  and h2 within noise throughout. The step is for the client and the path: an answer's
  head is a dozen bytes instead of fifty, which the arena's load generator decodes as
  index bytes. One worker on this box (`h3-20260925-085922.md`): 1.20M req/s at
  sixty-four streams (0.65 us), the 100 KB file 85.5k at 11.6 us, the 10 MB stream
  1.38 ms per response (nginx 1.95; 1.44 at the stability step); in the arena's harness
  `baseline-h3` 3.89 to 3.90M req/s at 2.1 cores, load-bound as before, and `static-h3`
  597 to 603k at 8.5 cores, within noise of the days before (610 to 622k).
- **`alt-svc`** (design 7.4): every HTTP/1 and HTTP/2 answer of a TLS listener that also
  speaks h3 carries `alt-svc: h3=":port"; ma=86400`, so browsers switch to HTTP/3 on
  their next connection; `http3 = { alt_svc = false }` removes it. Prebuilt per listener
  and kept off the hot paths: over HTTP/1 the line is a third buffer of the writer's
  fast path (the entry's block borrowed up to its last line, the line and the blank line
  in the tail), not an extra field that would send the answer down the general path;
  over HTTP/2 it is one index byte after the first answer of a connection through the
  HPACK encoder's memo (`hpack::Encoder::alt_svc`, a literal with a new name once, since
  the static table has no `alt-svc`), like `server` and `date`. The first version added
  it as an extra field at respond time and cost the ten-stream HTTP/2 row 9 % and the
  arena's `baseline-h2` 3 % (`ab-20260925-081753.md`); with the fast paths
  (`ab-20260925-084021.md`, base v0.1.0-alpha.22) the HTTP/1 rows are 1.00 to 1.03 and
  the HTTP/2 rows 0.96 to 1.00, the ten-stream row 1.00, so the field is free; in the
  arena's harness the same hour, `static-tls` 603k req/s against the tag's 606k and
  `baseline-h2` 11.86 to 11.99M against the tag's 12.29 to 12.42M as h2load counts
  them (load-bound, the server at 440 to 490 % either way): the field is one more
  index byte for the server and one more field for the load generator to decode per
  answer, which is where that row's 3 % goes; the arena's nginx entry sends the same
  `Alt-Svc` on its h2 and h3 port, so the entry keeps it.
- **The receive buffer on the h3 startup line**: the QUIC sockets ask for 4 MB receive
  and send buffers and Linux grants at most `net.core.rmem_max` / `wmem_max`, 208 KB on
  an untuned host; 256 connections opening at once on loopback then lose Initials to the
  full socket and their handshakes complete after the clients' probe timeouts, one to
  three seconds later (the 256-connection row of `h3-20260925-085922.md`, 326k req/s
  where the run before did 915k, its connect times p95 3.03 s, no failed request). The
  startup line and the error log now say what was granted and which sysctl to raise
  when it is less than asked; `docs/configuration.md` 17 has the command.
- **GOAWAY on reload** (design 6.9): an h3 listener that a reload removes, or whose site
  drops h3, tells its HTTP/3 connections GOAWAY and closes them with H3_NO_ERROR on their
  workers' loops, then closes its UDP sockets; a TLS listener that gains h3 in a reload
  opens its endpoints. The attack suite's `reload` row drives both directions with
  SIGHUP and an open connection.
- **`fuzz_quic_conn`**, the connection-level fuzzer of the design's 9.2: a fuzz-build hook
  puts a connection in the established state with application keys from one fixed
  secret, the harness seals the fuzzer's plaintext frame payloads with the same keys and
  steps a clock of its own through the timers, so streams, credit, acknowledgements,
  losses, probes, connection ids, key phases and the close meet arbitrary frames with
  real packet protection (`build-fuzz-quic`, a fuzz build with `-DAGENSIO_TLS=ON`). Its
  first two minutes found an ACK frame whose delay field overflowed the clock's
  arithmetic on its way to a duration; the delay is bounded before it becomes one.

- **Grav preset after Grav's user-folder-exposure guidance**
  (learn.getgrav.org/2/security/user-folder-exposure, the rules of its `nginx.conf` and
  `.htaccess`): `user/config/` and `user/env/` are never answered whatever the ending
  (they were refused by ending before), `user/accounts/` answers avatar images alone and
  `user/data/` public media, documents, fonts, css and js alone (svg out, a stored-XSS
  vector) through a new location option, `allow_suffixes`, the inverse of `deny_suffixes`
  (the endings served, everything else 404, directories and bare names included; a row of
  the reference, section 6); `images/` and `assets/` never serve scripts and a missing
  derivative reaches the front controller; `webserver-configs/` is refused whole; the
  system, vendor and user lists gain `.json` and the html spellings; the root's other
  markdown files (CONTRIBUTING, CODE_OF_CONDUCT, SECURITY) are 404; `.php2` joins the
  PHP spellings every preset refuses. Seventeen fixture files and seven checks in the
  integration suite; the presets catalogue and `site NAME` report `serves_only`.

## 0.1.0-alpha.22 (2026-09-25)

- **HTTP/3 over our own QUIC transport, the first slice** (phase I, `docs/design-http3.md`,
  accepted 2026-09-24): `src/quic/` (packets, frames, transport parameters, the keys and
  the AEAD over OpenSSL 3.5's QUIC TLS API and EVP, RFC 9002 loss detection and NewReno,
  streams with flow control, the packetiser that fills a worker-wide send batch, idle and
  close) and `src/http3/` (QPACK over the static table, the frames, the control and QPACK
  streams, request streams turned into `Stream`s through the same request assembler,
  dispatcher and pool as HTTP/2, answers as HEADERS and DATA frames with memory and file
  bodies, request bodies as the pull source with the bytes waiting in the QUIC stream's
  buffer until the handler takes them). `"h3"` in `protocols` opens QUIC on every TLS
  listener's port over UDP, on worker 0 in this slice; the UDP endpoint reads with
  `recvmmsg` after `async_wait` with GRO on and sends the wake-up's answers of every
  connection with one `sendmmsg`, consecutive datagrams to a peer folded into GSO
  messages. Measured first (`bench/udp/run.sh`, `bench/results/udp-20260924-140715.md`):
  the textbook one-datagram-per-completion Asio loop costs 1.45 to 1.60 us per datagram,
  batching the syscalls a tenth less, GRO in and GSO out 0.55 to 0.64 us, and Asio's own
  receive cannot see the GRO segment size, which decides the loop. Under the arena's
  `baseline-h3` load (the arena's own h2load over QUIC, 64 connections with 64 streams
  each, `bench/httparena/profile-h3.sh`): 1.22 to 1.25M req/s on one worker at 0.61 us of
  server CPU per request, about 3,100 cycles at 3.19 instructions per cycle, twenty-one
  answers per datagram, the kernel 4.2 % of the cycles and libcrypto 3.5 %; the devbox's
  nginx 1.26 with its http_v3 module does 402 to 433k req/s at 2.32 us on the same load
  serving a two-byte file with one worker. In the arena's own harness (`local.sh`, twelve
  workers pinned, one of them serving QUIC in this slice): `baseline-h3` 1.77 to 1.81M
  req/s and `static-h3` 98 to 108k on that one core, no failed request; the board's nginx
  entry does 4.85M and 361k on 31 and 50 cores. Three servers with one worker each on
  this box (`bench/h3/run.sh`, `h3-20260924-162836.md`): the 1 KB file at 64 connections
  and 64 streams agensio 0.90 us and 1.03M req/s, nginx 3.27 us and 305k, Caddy 26.6 us
  and 38k; at ten streams 1.05 / 2.70 / 26.8 us; the 100 KB file at ten streams 24.8 /
  31.0 / 121 us; the 10 MB stream is nginx's row (1.95 ms against our 2.72 ms per
  response: the file's 64 KB windows are read and copied per packet). `ab.sh
  v0.1.0-alpha.21 -2 -3` (`ab-20260924-162251.md`): every h1 and h2 row 0.92 to 1.01,
  the h3 rows 4.4 us at one stream per connection, 1.05 at ten, 0.88 at sixty-four,
  24.7 for the 100 KB file at ten. Open: two of 4.5 million requests stalled at 256
  connections with ten streams (the client saw a few of its own packets lost; the
  next step's loss injection on the receive side targets it). The profile's top item is the Huffman decoding of the
  request's literals (23 %): with the dynamic table at capacity 0 a client sends `:path`,
  `:authority` and `user-agent` as Huffman literals on every request where HPACK indexed
  them after the first, which is the QPACK step of the design's I3. Tests: the RFC 9001
  appendix A vectors (the client Initial opened, the server Initial and the ChaCha20
  packet sealed byte for byte), varints, ranges, frames, transport parameters, the
  deadline heap, the recovery's loss and RTT arithmetic, QPACK's static encoding and
  decoding; in the integration suite a curl over HTTP/3 through every static answer
  (bodies, the streamed 10 MB file, HEAD, 404, 405 with a body, 301, 304, 206, the
  pre-compressed twin, one connection for several requests, the access log's
  `HTTP/3.0`) when the binary and curl have it; the sanitizer suite, run over the same
  rows and under the QUIC load, caught the endpoint freeing a connection while it still
  walked that connection's own id list (every idle timeout; the release build survived
  it silently), fixed before the slice was measured again. Two more findings from the
  first rows: a response packet carried no acknowledgement of the request it answered
  (the delayed-ACK rule waited for a second packet or 25 ms), so at one stream per
  connection the client's stream could not close until an ACK-only packet followed and
  the row ran at 2,575 req/s over 64 connections; the pending acknowledgement now rides
  on any packet sent for another reason (RFC 9000 13.2.1) and the row does 212k, with
  the 100 KB row's failures partly with it. And the arena's harness resolves `localhost`
  to `::1`, which QUIC cannot fall back from the way TCP does: the endpoint on a `[::]`
  address is dual-stack like the acceptors, and the entry's TLS site listens there. Two
  more came from the 100 KB row at ten streams, whose bursts overflow the client's
  receive buffer, the loss loopback does have: a response whose last packet is lost is
  recovered only by a probe, and our probe was a one-byte PING behind a one-byte packet
  number, shorter than header protection can sample (RFC 9001 5.4.2), so the client
  could not unprotect it and never acknowledged; such packets are padded to the minimum
  now, and the tracing build (`-DAGENSIO_QUIC_TRACE=ON`) can lose every Nth datagram or
  one final packet on purpose (`AGENSIO_QUIC_DROP=N`, `AGENSIO_QUIC_DROP_TAIL=1`) to
  exercise loss detection, probes and retransmission on loopback; and a send batch that
  filled during a wake-up left the connections behind it without a send until their idle
  timeout, so it goes out when full and fills again. The arena entry subscribes
  `baseline-h3` and `static-h3`. Not in this slice (I1b to I4 of the design): streamed upstream bodies
  over h3, Retry, stateless reset, key update, path validation, path MTU discovery,
  0-RTT, ECN, `alt-svc`, the per-worker sockets.
- **HTTP/3 on every worker**: with `reuse_port` each worker opens its own UDP socket on the
  h3 listener's port and a classic BPF program attached to the group (six instructions,
  no privilege, `SO_ATTACH_REUSEPORT_CBPF`) delivers a packet to the socket whose index
  the first byte of its destination connection id names, which is the worker that issued
  the id; a client-chosen id falls back to the kernel's 4-tuple hash, so a connection
  never changes worker (design 6.1). Where the attach is refused the hash routes alone. The per-worker buffers are 1 MB in
  and 1 MB out. On the arena's rows in its harness (twelve workers pinned, twelve load
  threads): `baseline-h3` 3.86 to 3.89M req/s at 2.6 cores of server CPU (the load
  generator is the limit; one worker did 1.8M at one core), `static-h3` 541k at 8.3
  cores (one worker 98 to 108k), no failed request, 83 and 92 MiB resident; the board's
  nginx entry does 4.85M and 361k on 31 and 50 cores.
- **QPACK's dynamic table on the decoding side** (RFC 9204 sections 3, 4.3 to 4.5; design
  7.2's first step): the connection advertises a 4 KB table and 16 blocked streams, the
  client's encoder stream (set capacity, insert with a name reference, insert with a
  literal name, duplicate) fills the table, a field section's prefix names the insert
  count it needs and its base, a section ahead of the table waits and is decoded when
  the inserts arrive (a seventeenth waiting stream is QPACK_DECOMPRESSION_FAILED), and
  the decoder stream carries the section acknowledgements, stream cancellations and
  insert count increments the encoder needs. Dynamic entries keep the rules-once mark
  of HTTP/2's HPACK, so a request's field rules run once per entry. Trailers are
  decoded and discarded to keep the acknowledgements in step. The control streams' send
  buffers drop what is acknowledged in order, so a long connection's decoder stream
  stays small. Unit tests: RFC 9204 appendix B (B.1 to B.5) on the encoder stream, the
  blocked section, the decoder stream's bytes, the eviction, and the errors. Measured
  under the arena load (`profile-qpack.txt`): the Huffman share of the profile 21 % to
  7.9 %, 0.61 to 0.56 us of server CPU per request, a request's field section seven
  bytes with two dynamic references; A/B `ab-20260924-172435.md` h1 and h2 flat.
- **A stream whose id arrives after a higher one is a new stream, not a closed one**: the
  transport took a lower id for a stream it had already closed, so a client that opened
  its unidirectional streams 2, 10 and then 6 lost its QPACK encoder stream, and a
  request stream whose first packet landed after a later stream's did too (the likely
  cause of the two stalled requests in 4.5 million at 256 connections). Closed ids are
  now recorded (the last 64, as HTTP/2 keeps them) and only those are refused.
- **Larger datagrams and fewer packets per HTTP/3 request** (design 6.7): one path MTU
  probe after the handshake (a PING padded to 1,472 bytes over IPv4, 1,452 over IPv6, or
  what the client announces; acknowledged, every datagram is that size; lost, 1,200 stays;
  probed again when the client's address changes), so a 1 KB answer with its head is one
  datagram and the 10 MB stream costs 2.37 ms per response instead of 2.72 (nginx 1.95;
  `h3-20260924-174006.md`). And MAX_STREAMS no longer goes out in a datagram of its own
  after every closed stream: the trace of a client with one request at a time showed a
  31-byte packet per request that the client then acknowledged; the credit rides on the
  next packet sent for another reason and goes alone only when the peer's room is under
  a quarter of the limit. Measured with the transport step below in one A/B
  (`ab-20260924-181813.md`, every h1 row 0.99 to 1.01, the h2 rows 0.94 to 0.98): the h3
  rows against the first slice's 4.4 / 1.05 / 0.88 / 24.7 us are now 3.8 us at one
  stream per connection, 0.90 at ten, 0.80 at sixty-four and 21.7 to 22.0 for the 100 KB
  file at ten; one worker on this box (`h3-20260924-182224.md`): 1 KB at 64 connections
  and 64 streams 0.78 us and 1.08M req/s, at ten streams 0.90 us and 664k, at 256
  connections with ten 0.97 us and 546k (the row that stalled two requests in the first
  slice: none now), the 100 KB file 21.8 us and 46.0k (nginx 31.0 and 32.1k), the 10 MB
  stream 2.40 ms and 417 req/s (nginx 1.95 and 512), the one-stream row 3.78 us at 54.3k
  where nginx costs 7.57 us for 57.4k (the row is bound by h2load's per-request work,
  about a millisecond per connection in this shape: agensio, nginx and the previous
  build all sit at 52 to 57k; the same client with one connection does a request every
  148 us); in the arena's harness with twelve workers `baseline-h3` 3.85 to 3.88M req/s
  at 2.35 cores and `static-h3` 618 to 622k at 8.9 cores (541k before the datagram work).
- **The transport rows of HTTP/3's I1b** (RFC 9000 5.1, 8.1, 9, 10.3; RFC 9001 6; design
  6.3, 6.4, 6.9): address validation with Retry (`http3 = { retry = "auto" | "always" |
  "never" }`, the one HTTP/3 key: tokens sealed under a per-hour key from a per-process
  secret, bound to the client's address, the original connection id and the time, valid
  ten seconds; an Initial whose token does not open is answered with an INVALID_TOKEN
  close under the client's Initial keys and forgotten; "auto" sends Retry once a worker
  has 512 handshakes in progress and drops Initials at 1,024, "always" is for a host
  under a handshake flood, "never" for a benchmark); stateless resets for a packet whose
  id nobody knows (a server that restarted), the token of every id HMAC of the id under
  the process secret so nothing is stored and any worker can answer, the reset one byte
  shorter than the packet, none under 22 bytes, at most 1,000 per second per worker; four
  connection ids issued to the peer at the handshake and one more for each it retires
  (at most 64 per connection), the peer's own ids bounded at four; key update both ways
  (the peer's followed before its packet is acknowledged, ours at the AEAD's
  confidentiality limit; the previous keys kept three PTOs for reordered packets; a
  second update before the first is acknowledged is KEY_UPDATE_ERROR; the
  header-protection key never changes across updates, RFC 9001 6.1, which the first
  version got wrong); a client whose address changes (a NAT rebinding) keeps its
  connection: its new path is validated with PATH_CHALLENGE, sending to it is capped at
  three times what arrived on it until PATH_RESPONSE (the cap is a byte allowance, so
  the challenge goes out after a small packet), the congestion state starts over unless
  only the port changed, and the previous address is used again when the validation
  fails; the reset budget (RESET_STREAM and STOP_SENDING past `http2.max_concurrent_streams`
  in one second close with H3_EXCESSIVE_LOAD) and the glitch budget (100 credit updates
  that raise nothing). `tests/h3-attacks.py` on aioquic (now in the devbox image) drives
  thirteen rows of the design's threat table by hand over its own sockets: handshake,
  retry in both modes, invalid-token, key-update, key-update-twice, rebind, cid-retire,
  stateless-reset, forged-flood, rapid-reset, stream-flood, control-stream,
  handshake-flood (1,500 Initials in 1.1 s); the integration suite runs it where aioquic
  is installed and adds a curl through a `retry = "always"` instance. Unit tests for the
  tokens, the Retry packet and its tag, the stateless reset and the INVALID_TOKEN close.
  Two bugs the suite found before the step was measured: the header-protection key was
  re-derived at a key update (every packet after it failed to open), and the
  amplification check counted whole datagrams, so a client that had just changed its
  address could not be sent the PATH_CHALLENGE that validates it. No cost on the request
  path: the profile after the step 1.14 to 1.15M req/s on one worker at 0.58 us per
  request (`profile-transport.txt`).
- **HTTP/3 stability and the transport's remaining per-request costs** (2026-09-25).
  The path MTU search goes on upward (RFC 8899): after 1,472 bytes each acknowledged
  probe doubles the next, up to what the client announces, so loopback and jumbo-frame
  paths carry tens of KB per datagram (the trace: 1,472, 2,944, 5,888, 11,776, 23,552,
  47,104 bytes in five round trips) and a 1,500-byte path stops at 1,472; probes are
  outside the congestion window (their loss is the path's answer, not congestion) and
  a datagram larger than the window's room shrinks to it instead of waiting. Closed
  streams are a bitmap over the 64 indices below the highest opened (a bit test per new
  stream instead of a scan of 64 ids, 7.4 % of the profile). At shutdown every HTTP/3
  connection gets a GOAWAY naming the first request id it will not process and a close
  with H3_NO_ERROR, in the datagrams that go out before the workers' loops stop, so a
  client retries at once instead of waiting for its idle timeout. Stability tests: the
  loss proxy `tests/quic-lossy.py` (3 % of the datagrams dropped and 5 % delayed up to
  3 ms, both ways) sits between curl and the server in the integration suite, and the
  1 KB page and the 10 MB file arrive through it; six attack rows written as raw frames
  into aioquic's packets (101 credit updates that raise nothing, an acknowledgement of a
  packet never sent, a fifth connection id, retiring an unissued and the in-use id, data
  beyond a stream's window) and the shutdown row; the fuzzers `fuzz_quic_packet`,
  `fuzz_transport_params` and `fuzz_qpack` (20.6 M, 121 M and 11.7 M runs in two minutes
  each, no findings). Measured (`ab-20260925-013754.md` against the previous commit, h1
  and h2 rows 0.97 to 1.05): the h3 rows on loopback, where the search reaches 47 KB
  datagrams, 1.00 at one stream per connection, 0.83 at ten, 0.76 at sixty-four and 0.53
  for the 100 KB file at ten (21.2 to 11.2 us); one worker (`h3-20260925-014251.md`) 1.23M
  req/s at sixty-four streams (0.62 us), 1.09M at 256 connections with ten (0.87 us), the
  100 KB file 85k req/s at 11.7 us (nginx 32k at 31.0), and the 10 MB stream 1.44 ms per
  response against nginx's 1.95, the last row nginx held (2.72 ms in the first slice;
  the profile's datagrams there average 42 KB now); under the arena load 0.54 us per
  request (0.58 before, the closed-stream scan gone); the arena's rows, on a 1,500-byte
  path, within noise (`baseline-h3` 3.70 to 3.72M at 2.0 cores, `static-h3` 610 to
  614k). The tree as committed, with the interop fixes below, measured again
  (`ab-20260925-031102.md`, `h3-20260925-031559.md`, the interop matrix running on the
  same box): the h3 rows 1.00 / 0.84 / 0.80 / 0.55 of the previous commit, h1 and h2
  within noise. A finding for the next step: h2load, the arena's client, announces a 4 KB QPACK
  table (curl announces none), so the encoder-side dynamic head will shorten every answer
  it sends there. And the QUIC
  interop runner (`bench/quic-interop/`, design 9.2): agensio as a server implementation
  in a Debian trixie image with the runner's endpoint setup, the runner in its own image
  with tshark, `run.sh` driving both through the host's docker; the runner's `hq-interop`
  protocol (a `GET /path` line per stream, the file raw) and the `SSLKEYLOGFILE` export
  exist only in `-DAGENSIO_INTEROP=ON` builds, and `zerortt`, `ecn`, `v2` and
  `connectionmigration` exit 127 as unsupported. Its first finding, before any test
  case ran: the simulator's readiness probe is a packet with an unknown QUIC version
  expecting Version Negotiation, and the header parser read the rest of such a packet
  by version 1's rules (RFC 8999 5.1 makes everything after the ids opaque), so no
  Version Negotiation was ever sent; fixed, with a unit test. The harness runs inside a
  Docker-in-Docker daemon (the runner's compose file needs Engine 28.1 and the host has
  26.1) with the bridge netfilter hook off, because the daemon's iptables rules dropped
  every bridged frame whose IP destination lay on the other bridge, which is what the
  client's packets to the server through the simulator are. Two bugs the first matrix
  found: a request retransmitted after loss was refused as a stale stream when the
  client had opened more than 64 streams since (the closed-stream window is 1,024
  indices now; 24 of 2,000 requests of the multiplexing case), and the `[::]` socket set
  don't-fragment for IPv4 peers only, so on the simulator's 1,500-byte link the MTU
  probes went through as fragments, the search reached 11 KB datagrams, and a transfer
  crawled under fragment loss (DF is set for both families now, and a probe beyond the
  path fails at once). And a third from the multi-connection cases under 30 % loss and
  corruption: a probe timeout sent a bare PING, so a lost Handshake flight or a lost
  response was repaired only after the probe's acknowledgement declared the old packets
  lost, two or three round trips instead of one; a probe now carries the oldest
  unacknowledged data of its space again (RFC 9002 6.2.4), the original packet staying in
  the ring for its own acknowledgement. The matrix after the three fixes
  (`bench/results/interop-20260925-061102.md`): every supported case passes with quic-go
  (18 of 18) and ngtcp2 (17, plus one run of handshakeloss where the client restarted an
  attempt under the 30 % burst loss and the runner counted 51 handshakes for 50);
  `zerortt`, `ecn`, `v2` and `connectionmigration` exit 127 by choice. The results table
  is in the security page.
- **The code HTTP/2 and HTTP/3 share lifted into `src/http/`** first, as a pure refactor
  (design-http3 section 4): the Huffman code, the prefixed integers and the dynamic
  table with its rules-once marks (`field_codec`), the request assembler (`request_assembly`),
  the stream table and pool (`stream_pool`); HTTP/2 rebuilt on them, `ab.sh v0.1.0-alpha.21 -2`
  0.96 to 1.04 on every row (`ab-20260924-142634.md`), the suites unchanged. The table
  generator also emits QPACK's 99-entry static table.
- **The RFCs the protocol layers implement are in `docs/rfc/`** as text (HTTP semantics
  and HTTP/1.1, HTTP/2 and HPACK, QUIC with its TLS and recovery documents, HTTP/3 and
  QPACK, CUBIC, DPLPMTUD), with an index mapping each to the code; CLAUDE.md asks for the
  section to be read and cited.
- Benchmarks: `bench/h3/run.sh` (the HTTP/3 rows against nginx and Caddy with an h2load
  built with QUIC; `bench/docker/Dockerfile.devbox` now carries the devbox recipe with
  one under `/opt/nghttp2`), `bench/ab.sh -3` (four h3 rows; a base without h3 gets
  none), `bench/httparena/profile-h3.sh`, `bench/udp/`.

## 0.1.0-alpha.21 (2026-09-24)

- **HTTP/2 per-request cost, in three measured steps** on the arena's HTTP/2 baseline
  row (one worker, `h2load -c 64 -m 100`; the same load against h2o's arena entry on one
  thread in the same container does 2.60M req/s over TLS, `bench/httparena/profile-h2o.sh`):
  the clock read once per socket event instead of four times per request, released
  streams pooled up to the concurrency limit (a client with a hundred streams in flight
  constructed and freed a stream object with its two hundred header views per request),
  stream lookups and the writer's in-flight bookkeeping without scans, and the benchmark
  handler's continuation in the `std::function`'s own storage, 1.42M to 2.44M req/s over
  TLS; the Huffman decoder writing through a pointer, static-table fields viewed in place,
  one static-name search per encoded field and a remembered content-type index, the
  router's single-site shortcut, the normaliser's plain-target shortcut and the handler's
  HTTP/2 tail prebuilt, to 3.04M over TLS and 3.37M on h2c; and the write cycle built into
  one buffer, large payloads on plain sockets as scatter entries between its runs, so the
  answers of one read leave in one send instead of two, to 3.30M over TLS and 3.97M on h2c,
  1.27 times h2o on one core; and, once the pinned rows showed the pool's memory
  (647 MiB resident for 512 connections with a hundred streams each, h2o 65), requests
  decoded into the connection's scratch with each stream keeping an exact-size copy
  instead of a 16 KB reservation, to 3.48M and 441 MiB; and emit at respond: inside a
  read's frame loop a complete small answer goes into the cycle's buffer at once and its
  stream is closed and pooled, so a read of a hundred requests reuses one or two hot
  stream objects instead of holding a hundred cold ones until the write completes.
  Twelve workers pinned to six cores with their siblings: 2030 cycles per request
  against h2o's 3100 (instructions per cycle 3.20 against 2.74, cache misses per request
  6 against 24, 68 MiB resident against the pool's 441), one worker 3.60M req/s. On this
  box the pinned row is 12.0M against h2o's 12.4-12.9M with half of agensio's CPU idle:
  the twelve-thread load generator is the limit there. Then the request side: the field
  rules run once per dynamic-table entry (the decoder reports each field's origin and
  the entry carries a mark; a static pair skips the syntax rules; a literal is checked
  every time), the fields of interest are found by length first, and the benchmark
  handler builds only the head of the protocol in use: one worker 3.99M req/s, 1315
  cycles per request against h2o's 2054, twelve workers 1905 against 3210. In the
  arena's own harness, all rows: level with h2o on baseline-h2 (12.39M against 12.29M at
  776 % against 1001 % CPU) and on the HTTP/1 rows, ahead on json-tls (1.40) and
  static-h2 (3.22), 4.2 to 4.4 times nginx on the HTTP/2 baselines. The router and
  normaliser shortcuts and the continuation reach HTTP/1 as well. Details and the
  profiles in `docs/design-http2.md` 6.2.1, 6.4, 6.6 and 7.3 and
  `bench/results/httparena-lite-20260924-0147.md`.
- **Fixed: a control-socket request with a body leaked its connection.** The body-reading
  step of the control handler (mutations, uploads) captured itself strongly, a reference
  cycle that kept the connection, its receive buffer and the request's state alive for
  the life of the process, once per such request; LeakSanitizer found it at the end of
  the integration suite (84 connections, 15 MB). The step refers to itself weakly now and
  the read in flight keeps the chain alive.
- **Fixed: a build without OpenSSL did not compile** since `protocols` per site (the
  listener's ALPN field exists only with TLS).
- **HTTP/2 response heads through a dynamic table** (design 6.2.1): `server`, `date`,
  `content-type`, `vary`, `content-encoding` and whatever a handler's or an upstream's
  block repeats are inserted once per connection (date once per second) and cost one byte
  after; `content-length`, the validators and everything that changes per answer stay
  literal, `set-cookie` and the authorization fields are never indexed. A cache entry's
  block is now the tail of literals, still built once at insert. The table is at most 1 KB
  and never above the peer's SETTINGS_HEADER_TABLE_SIZE, shrinks with it and stops at
  zero; encoder and decoder share one table implementation, so both sides evict by the
  same code, and unit tests, a fuzz target and nghttp2's decoder hold them in step. The
  arena's HTTP/2 baseline answer went from a 48-byte HEADERS block to 8, and the row
  from 7.55M to 8.46M req/s pinned (h2o 11.06M, load-bound; agensio was at 3.26M before
  the write batching). With it, TLS
  write cycles that are coalesced before `SSL_write` are capped at 64 KB of body: once
  the write batching filled every cycle, 256 KB cycles copied and encrypted outside the
  cache and cost the arena's static-h2 row 9 %.
- **HTTP/2 answers of one read go out in one write.** The writer is held while the
  connection runs the frames of a read, so the answers to a hundred HEADERS frames leave
  in one cycle instead of one every two or three streams (the write completed inline and
  the next cycle started with whatever was ready), and a cycle of many small pieces is
  copied into one buffer, since asio hands the kernel at most 64 scatter entries per
  call. Measured on the arena's HTTP/2 baseline, one worker: sends per answer from one in
  2.4 to one in 57, 583k to 1.50M req/s on h2c and 516k to 1.61M over TLS; pinned to six
  cores plus siblings, 3.26M to 7.55M req/s at less CPU. The A/B against alpha.20 puts the
  ten-stream rows at 0.35 of the base CPU per request and every single-stream and HTTP/1
  row inside the noise band.
- **Fixed: a HEADERS frame on a stream the client had already ended was reset with
  PROTOCOL_ERROR** where RFC 9113 5.1 requires STREAM_CLOSED. Rarely visible before, since
  the answer had usually gone out inline and the frame then met a closed stream; with the
  answers of a read written after its frames, h2spec 5.1/6 caught it under the sanitizer
  build.
- **`protocols` per site**: a `[[site]]` may name its own list (`["h1"]` keeps a TLS port at
  HTTP/1.1 while another offers h2; `["h2c", "h1"]` accepts the preface on one plain
  listener), inherited from `[server]` otherwise; sites sharing an address must agree.
  `status` names each listener's own protocols.
- **`workers = 0` counts the CPUs the process may run on** (the affinity mask: a
  container's cpuset, a `taskset`) instead of every hardware thread, like nginx's
  `worker_processes auto`.
- **HttpArena benchmark handler** behind `-DAGENSIO_HTTPARENA=ON`: `handler = "httparena"`
  answers the arena's `/baseline11`, `/baseline2`, `/json/{count}?m=` and `/pipeline`
  in-process from a dataset given as `httparena = { dataset }`, as the arena's rules
  require of an infrastructure entry; a release build refuses the handler. The entry in
  `bench/httparena/` is one process with the four listeners and subscribes to every
  profile the infrastructure tier scores except the two HTTP/3 rows. The arena's validator
  passes 70 checks; in its harness on the bench box agensio is ahead of nginx on eight of
  the nine rows and level on the ninth, and ahead of or level with h2o on five of its six,
  behind only on the HTTP/2 baseline (`bench/results/httparena-lite-20260924-0147.md`).
- **Pre-compressed files are served**: a `name.br` or `name.gz` beside a cached file goes
  out with `Content-Encoding` and `Vary: Accept-Encoding` to a client whose
  `Accept-Encoding` takes it (q-values, `q=0` and `*` honoured, `br` on a tie), the file
  itself to any other; the twin is cached beside the file with its own ETag and
  Last-Modified, counts in the byte budget with it, is revalidated with it, and an older
  twin than its file is ignored as a build not redone. Conditional and Range requests work
  per representation on both protocols. `[cache] precompressed = false` turns it off.
  Motivated by HttpArena's static rows, where every request asks for `br` and nginx served
  the twins at a quarter of our bytes per response: in the arena's own harness on the
  bench box (`bench/results/httparena-lite-20260924-0147.md`, rerun section) static-h2 went
  from 304k to 955k req/s against nginx's 846k and static-tls from 269k to 687k against
  635k; the A/B against alpha.20 is flat on every HTTP/1 and HTTP/2 row.
- **Fixed: a heap use-after-free in the upstream streaming path** (FastCGI and proxy
  responses streamed to the client, `buffering = false` or past the temp-file cap): when a
  body ended short, the writer's inline completion closed the connection, dropped the body
  source and with it the last reference to the exchange while its own `pull` was still on
  the stack. Found by the sanitizer build under the integration suite; the exchange now
  holds itself alive for the length of the call.
- **HttpArena entry** (`bench/httparena/`): agensio packaged for the public HttpArena board
  (Dockerfile from the tag, the arena's port layout, `meta.json` subscribing to the pipelined,
  static-tls and static-h2 profiles) and a driver that runs the arena's own validator and lite
  benchmark on a developer machine inside Docker-in-Docker. First run against the nginx and
  h2o entries in `bench/results/httparena-lite-20260924-0147.md`: the validator passes, the
  pipelined row is level with nginx, and the static rows show the next step, pre-compressed
  `.br`/`.gz` siblings, since the arena asks for `br` on every static request.

## 0.1.0-alpha.20 (2026-09-24)

- **Fixed: a Grav site on the borrowed drupal preset served its backup** (2026-09-23,
  a live host): `logs/grav.log` was served and named the `backup/*.zip` next to it, which
  was served too, with the admin account and the signing salt inside. Three changes.
  **`app = "grav"`**, a preset from Grav's own nginx recipe: only `index.php` runs;
  `logs/`, `backup/`, `cache/`, `bin/`, `tests/` and `tmp/` are never answered, whatever
  they hold (the preset table gained whole-directory refusals, `never_served_directories`
  in the catalogue); `system/` and `vendor/` serve assets only; `user/` serves images,
  css, js and uploads while pages, accounts and configuration stay private (per-shield
  endings); the version fingerprints and composer files are 404; `site-install` fetches
  the `grav-admin` release; `site-create` detects Grav from `bin/grav` and
  `system/defines.php`. **`.log` and `.sql` are refused on every PHP preset's root and
  shields**, like `.inc` and editor backups (WordPress's `wp-content/debug.log` too).
  **`health` reports `preset_mismatch`**, a site whose files belong to another
  application than its `app` says, with the marker found and the `app` to set (the
  borrowed preset's refusals do not fit), and `site-create` warns the same way on a
  directory that already holds files; and **`archives_in_root`**, backup archives and
  database dumps under a served tree, the directories a preset never answers excepted.
  The integration suite serves a Grav fixture through both presets.
- **Fixed: `php_pool_resident` stayed silent for a pool left `static` on disk** after
  the configuration changed to `ondemand` (the same host: two such pools held 16 PHP
  processes and 681 MB). The finding now judges the pool file php-fpm runs and names a
  stale one as a warning with `agensio pools` plus a php-fpm reload as the fix; the root
  suite makes a file stale behind the configuration's back and checks both.
- HTTP/2 across a reload: a connection whose listener left the configuration, or that
  reached `max_requests_per_connection`, serves the stream in flight and only then sends
  its GOAWAY and closes, so no client has to read an answer behind a GOAWAY; a stream
  opened while the connection is leaving is refused (`REFUSED_STREAM`) so the client
  retries on a new connection. `tests/reload.sh` now drives both cases over HTTP/2 with an
  h2-library client: a connection that picks up the new generation at its next stream
  without a GOAWAY, and one on a removed listener that is served once more, told GOAWAY
  and closed.
- HTTP/2 performance pass (phase G, step G2): the four-worker comparison
  (`bench/results/h2-20260923-201044.md`: 1.59M req/s on h2c and 1.28M over TLS at ten
  streams per connection against nginx's 665k and 559k, every row ahead). **Idle
  connections cost less**, on both protocols: two seconds after its last request a
  connection sheds its buffers (the pooled HTTP/2 streams, the writer's buffers, and the
  receive buffer, whose pending read is cancelled and replaced by a readiness wait; the
  buffer comes back with the next bytes), the HPACK ring is made on a client's first
  insertion, at most four released streams stay pooled, and each worker trims the heap
  once a second after sheds or closes, since glibc keeps freed chunks mapped. Measured
  with 10,000 idle and 1,000 busy connections (`bench/h2/memory.sh`,
  `h2-memory-20260923-204605.md`): an idle HTTP/2 connection 19 KB (40 before; nginx 7.5,
  Caddy 35), an idle HTTP/1 connection 13 KB (25 before); busy, 90 MB against nginx's
  93 MB. The integration suite checks that a connection idle past the shed point still
  serves its next request on every protocol. Uploads through the WordPress and Drupal
  presets are exercised over HTTP/2 in the root suite.
- **Fixed: a heap read past the HTTP/2 receive buffer** after a connection error decided
  inside a frame handler (found by the sanitizer build under h2spec, which the release
  build survived by luck): the lingering close reset the buffer while the frame loop went
  on with its old position. The loop now stops the moment a close is decided. The
  integration harness keeps the server's stderr in `bench/tmp/server.err` so a sanitizer
  report is never discarded again.

## 0.1.0-alpha.19 (2026-09-23)

- **Generated pools default to `pm = "ondemand"`** with `pm.process_idle_timeout = 60s`
  (live host: every site with its own account kept 8 PHP processes resident around the
  clock, 150 to 200 MB per idle site). A child starts on the first request and exits after
  a quiet minute; `static` and `dynamic` stay available per site (`settings: {pm:
  "static"}`), and `static` is what a PHP benchmark should use. Existing pool files
  differ from the configuration until `agensio pools` rewrites them; `health` says so
  (`pools_stale`).
- **Kept upstream connections are closed after `idle_timeout`** (new option of `php = {}`
  and `proxy = {}`, default 30 s, 0 = never) from the pool's existing tick, so an
  `ondemand` child is not held open by an idle server and an origin with a short
  keep-alive timeout is never met dead.
- `health` `php_pool_resident`: every `static` or `dynamic` pool with the PHP processes
  it keeps and their memory (RSS and private, read from `/proc` on Linux), with the
  setting that frees it, so an agent asked why the machine is full has the number.

- **HTTP/2** (phase G, step G0; design in `docs/design-http2.md`): RFC 9113 with HPACK
  (RFC 7541) in agensio's own protocol layer, `src/http2/`, on every TLS listener through
  ALPN and, with `"h2c"` in the new `[server] protocols` key (`["h2", "h1"]` by default,
  Caddy's names; `"http/1.1"` accepted for `"h1"`), by prior knowledge on plain listeners. Every handler serves it: static files from the cache and disk, conditional
  and range answers, FastCGI, proxy, CGI, redirects, request bodies through DATA frames
  with windows that follow the site's body limit (uploads at the consumer's pace, not
  64 KB per round trip). The encoder uses static indexes and literals only, so a cache
  entry's headers are one HPACK block built at insert and copied per response; a
  worker's server and date pair is re-encoded once per second. Limits and defences
  built in from the first line: frame size, header list and compressed block sizes from
  `max_header_size`, CONTINUATION count, a glitch budget (PING, SETTINGS, empty frames,
  window-update dribbles, PRIORITY, frames on closed streams) with a graceful GOAWAY at
  three quarters, a reset counter that counts server-provoked resets too (Rapid Reset,
  MadeYouReset), no priority tree (RFC 9218 announced), stream and connection memory
  bounded by the windows and `max_header_size`. Every GOAWAY and RST_STREAM the server
  sends is an info line in the error log. `http2 = { max_concurrent_streams = 128 }`,
  `agensio ctl status` names each listener's protocols, requests log as `HTTP/2.0`,
  PHP sees `SERVER_PROTOCOL=HTTP/2.0`. HTTP/1.1 pays nothing: the hand-over sits behind
  the TLS handshake and the parser's 505 branch. Tests: RFC 7541's vectors and error
  cases, a Huffman table generated from the RFC text, `fuzz_hpack`, h2spec against both
  listeners (146 of 146 over TLS; on h2c the one case where an invalid preface is an
  HTTP/1 400), curl and an h2-library client in the integration run (the H2h coalescing
  check is live now), `bench/h2/run.sh` and `bench/ab.sh -2` (h2load). Measured, one
  worker on the Linux box: the HTTP/1 rows unchanged; HTTP/2 1 KB at 2.3 us plain and
  3.1 to 3.4 us TLS with one stream per connection, 1.6 to 1.8 and 2.0 to 2.1 us with ten
  (below HTTP/1); nginx 3.5 to 4.7 us on the same rows, Caddy 30 us. Large bodies over
  TLS: a DATA frame is exactly one record (16,375-byte payloads) and a file's frames are
  read with one preadv into a pre-framed chunk that is written as is, so the 10 MB stream
  costs 2017 us against nginx's 2771 and 100 KB at ten streams 20.5 against 28.4.

## 0.1.0-alpha.18 (2026-09-20)

- **Fixed, wordpress preset: backups of `wp-config.php` were served** (live report:
  `wp-config.php~`, `.bak`, `.save`, `.orig` and `.txt` answered 200 with the database
  password and the salts; the exact name was 404). Every name a preset never serves is
  now refused in every backup spelling within its directory, anchored on the name rather
  than on an ending: `name.bak`, `name~`, `name.txt`, `name-old`, `stem.bak`
  (`wp-config.bak`), `.name.swp`, `#name#`, in any case, whatever `hidden_files` says;
  `ads.txt` and the `/readme`, `/license` permalinks are untouched. `agensio -t
  --explain` and the presets catalogue state the rule; the MCP `presets_list` text too.
- **Fixed, every PHP preset: one shared refusal list.** WordPress's shields lacked `.inc`
  and the `~` backup form Drupal's had (live report: `x.inc`, `x.php~` under
  `wp-content/uploads` served as source). Every preset's root and shields now refuse
  `.inc` and editor backups (`.bak`, `.orig`, `.save`, `.swp`, `.swo`, `~`), and the
  root refuses the PHP spellings the `.php` suffix location does not take (`x.PHP`,
  `x.phtml` were served as source at a drupal or wordpress root; `x.php` still runs).
  The integration suite plants one table of spellings under every preset's shields and
  roots, and the backups of `wp-config.php`, `db.php` and `settings.php` in their
  directories, and asserts each is refused without a byte leaking.

## 0.1.0-alpha.17 (2026-09-20)

- MCP instructions: rule one, stated first: whatever a tool can do is done through the
  tool over the connection; a terminal command or a file edit is offered only when no tool
  covers the change (root's main file, a hand-written site file, root work handed back
  without the helper), with the reason and what follows. `config_reference`'s `via` is
  read as which tool does it.
- **Configuration reference for agents and administrators** (F11; live: the agent could
  not say how to change `workers`): one table of every key agensio reads, with type,
  default, meaning, whether a change applies on reload or needs a restart, who changes it
  (root in the main file, a site file, `site-create`, `settings`) and the section that
  explains it; `agensio keys [--markdown]`, `agensio ctl reference`, `GET
  /v1/config/reference` (with running values and the file they come from), MCP
  `config_reference`. `docs/keys.md` is generated from it and the integration suite
  fails when the file and the binary differ; the unit test fails when the parser reads a
  key the table lacks or a row names a section that does not exist. The bridge's
  instructions tell the agent to hand root's edits back as the exact line plus the
  reload or restart command, never claiming to have made them.

## 0.1.0-alpha.16 (2026-09-20)

- **Fixed: refused endings were matched case-sensitively and a trailing dot escaped
  them**, so `x.PHP`, `x.PhP` and `x.php.` under a shielded directory (Drupal's
  `files/`, WordPress's `uploads/`) were served as source (live report; nothing
  executed). The rule now ignores case and trailing dots on every shield and root, the
  PHP spellings gained `.pht`, `.phtm`, `.php3`, `.php4`, `.php6`, and the drupal preset
  refuses `~` backups too. Unit test of the rule and integration checks that plant every
  spelling under both presets and assert not a byte leaks.
- `health` `files_unreadable` picks its remedy from the example's defect: `chgrp` for a
  wrong group, `chmod -R g+r` for a right group without group read, both when both.

## 0.1.0-alpha.15 (2026-09-20)

- **Fixed, drupal preset: a missing file below `sites/default/files/` now reaches
  `index.php`** with its query string, so Drupal generates image-style derivatives
  (`?itok=`) and rebuilds aggregated css/js on first request; an existing file still
  serves statically, and PHP-like endings below `files/` stay refused (live report: a
  deleted derivative was a 404 from the server for ever, and every newly uploaded image
  would have been). The preset table's shield gained a fallback flag; `presets` lists
  the directory under `missing_reaches_front_controller`. The regression test deletes a
  derivative and an aggregate and asserts the front controller gets the URL.
- `site-create`: the log hand-over under `done` is now verified on disk (group and
  mode) and otherwise reported under `warnings` with the command; the server no longer
  logs "cannot chown" on every reload for a log that already has the right group, nor
  when the helper is the one handing it over (live report: a claimed step next to a
  warning that it failed).
- `health` `files_unreadable` names the owner and group instead of numeric ids.

## 0.1.0-alpha.14 (2026-09-20)

- **Fixed: uploaded files were unservable on every site with a site user** (live report:
  a WordPress video answered 404, no log line, no finding). PHP creates an upload in the
  pool's `tmp/`, which was `0700 user:user`, and `move_uploaded_file()` renames it into
  the document root; rename keeps the group, and a set-gid directory stamps only files
  created in it, so every upload arrived `0640 user:user`, unreadable by the server.
  `tmp/` is now `2750 user:<server group>`, like the document root, so an upload is born
  with the server's group. `agensio pools` (and the helper's pool apply) repairs an
  existing `tmp/` when run as root. **Existing uploads need one command per site**,
  e.g. `chgrp -R agensio /var/www/example.com/wp-content/uploads` (Drupal:
  `sites/default/files`); `health` now reports them as `files_unreadable` with that
  fix until it is done, sampling the preset's upload directory first. The root suite
  uploads through the php, wordpress and drupal presets and asserts the moved file's
  group and that it is served.
- **Fixed: the first POST after a php-fpm reload on a kept connection answered 502**
  (`closed_early`; a GET was retried on a fresh connection, a POST or an upload was not).
  A kept connection idle for longer than a pool tick (250 ms) is now checked with one
  non-blocking peek before a request is written to it, and a dead one is dropped for a
  fresh connection; a connection reused at once is not peeked, so the benchmark path pays
  nothing. Found by the new
  upload test in the root suite: the first upload after the pool was rewritten and
  php-fpm restarted failed exactly as the live report's upload did minutes after a
  settings change had reloaded php-fpm.
- `health`: `php_tmp_missing` / `php_tmp_not_owned` when a generated pool's private
  `tmp` or `sessions` directory is absent or not the user's: PHP then fails every upload
  and session silently, with nothing in the server's logs (live report). The root suite
  now uploads real files through a generated pool, in-memory and spilled bodies, and
  asserts `$_FILES` lands in the private tmp inside `open_basedir`, the moved file is
  byte-identical and the response after a large multipart body is complete; the docs say
  which directories the pool gives PHP.
- **Fixed: a request after a slow exchange could be parsed from stale bytes** (live
  report: one Firefox asset request logged as `GETGET /wp-admin/js/...` and answered
  405). The client-abort watch of a slow FastCGI or proxy exchange (E9) arms a read at
  the end of the request being served; the response then compacts the receive buffer,
  and when that read completed with the next request its bytes sat past the old offset
  while the count was added at the new one, so the parser saw the previous request's
  bytes first (a silent replay of a GET) and the new request's tail after. The read's
  landing offset is now tracked and its bytes moved to the buffer's end, with the
  invariant asserted in debug builds. Diagnostics: an unrecognised method token and a
  request line that does not parse are logged at warn level, hex-escaped. Tests: every
  split point of a request line on plain and TLS, 240 varied requests on one connection,
  two requests in one write, the exact trigger, a parser prefix test, the line in the
  fuzz corpus.

## 0.1.0-alpha.13 (2026-09-20)

- **Per-site limits through the control plane** (F10, live request: "raise the WordPress
  upload limit to 200 MB" could not be done without a terminal): `site-create` and
  `site-update` take `settings = {key: value}` (CLI `--set KEY=VALUE`, MCP `settings`)
  for `max_body_size` (now a site key too, driving the pool's `upload_max_filesize` and
  `post_max_size`; `[server] max_body_size` stays the default), `memory_limit`,
  `max_execution_time`, `max_input_time` (new pool key), `children`, `pm` and
  `max_requests`. Every value moves within the ceilings `[control] site_limits` sets
  (defaults 512MB, 512M, 300 s, 300 s, 32 children) and is refused above them naming the
  key, the value and the ceiling; every other ini name is refused as unknown, so
  `extra`, `open_basedir`, `sendmail_path` and the like stay in the file. `agensio ctl
  settings [NAME]`, `GET /v1/settings`, MCP `site_settings_list` publish the table with
  units, defaults, minimum, ceiling, cost and derivations, plus current values per site;
  `site NAME` reports each setting's value and source; the MCP `settings` schema is
  generated from the same table and a test asserts the three cannot drift. Answers list
  under `done` what was written and reloaded; `site-update` now applies the pool through
  the helper like `site-create` does.
- **A TLS connection serves only the names its certificate covers** (live report: with
  three sites and three certificates on one listener, a connection made with site B's
  certificate served site A's pages for `Host: A`). Host matching on a TLS connection is
  now bounded by the certificate presented at the handshake (CN, SAN DNS and IP entries,
  RFC 6125 wildcards): a Host outside it answers `421` with `Cache-Control: no-store`
  exactly like an unknown Host, a SAN or wildcard certificate covering several sites
  keeps them all reachable on one connection (the HTTP/2 coalescing case), a catch-all
  on TLS is bounded the same way, and a renewal or reload never changes what an open
  connection may serve. Plain listeners, unknown Hosts, missing Host and HTTP/1.0
  without Host are unchanged. Twelve integration checks, including the renewal-during-
  a-connection case; the HTTP/2 coalescing retry stays a written, skipped check.
- **Credential files are `0600` on every write path, and a writer validates before it
  answers** (live report: five ok answers produced a server `agensio -t` refused to start,
  because a `2750` site directory hands the server's group to every file, including the
  `wp-config.php` a `site-copy` had just written). The preset table now names each
  preset's `secrets` (`wp-config.php`; Drupal's `settings.php`, `settings.local.php`,
  `services.yml`), the hosting rule reads that list (Drupal was not covered before),
  `site-install` and `site-copy` create those files `0600` and report them under
  `secured`, check the rule on what they wrote, and compare the configuration's
  validation before and after: a new error answers `409` with `written: true` and the
  validator's message instead of ok. `presets` shows `secrets`.
- `health`: `php_fpm_hard_reload` when php-fpm.conf sets no `process_control_timeout`:
  the reload `site-create` and `agensio pools` trigger then kills PHP requests in flight
  on every site (live report: 502s on another site while a site was created); the fix
  is one line in php-fpm.conf, and `site-create`'s `done` entry says so.
- WordPress preset: the `wp-content` drop-ins `db.php`, `advanced-cache.php` and
  `object-cache.php` are answered 404 like `wp-config.php`; they run only inside
  WordPress's bootstrap and answered 500 when fetched directly (live report).

## 0.1.0-alpha.12 (2026-09-20)

- `site-copy NAME --from SUB --to SUB [--overwrite]` (MCP `site_copy`, `POST
  /v1/sites/NAME/copy`): one regular file of a site copied to another path of the same
  site as the site's account, for the drop-ins applications ship as templates
  (WordPress's `wp-content/db.php` from the SQLite plugin's `db.copy`, caching plugins'
  `advanced-cache.php`, Drupal's `settings.php`). Both paths take the install's walk
  (no `..`, no symlink on the way, no other account's directory); the destination's
  directory must exist; an existing destination needs `--overwrite` and its old size and
  mtime are reported; the new file gets the directory's pattern; written under a
  temporary name, so a refusal leaves nothing. Never across sites, never caller content,
  never a directory, no chmod or chown, and no option to relax any of that. With
  `site-create`, `site-install` and `--create-path` the WordPress-on-SQLite path now
  completes with zero terminal commands (the request that prompted it).

## 0.1.0-alpha.11 (2026-09-20)

- `site-install --path SUB --create-path` (MCP `create_path: true`): a plugin, theme or
  module goes into its own new directory below the site (`wp-content/plugins/NAME`,
  `web/modules/contrib/NAME`), created as the site's account with the parent's pattern,
  reached by a walk that refuses symlinks, `..` and another account's directories; a
  refusal removes what the call created; the answer lists `created`. `dry_run` now takes
  the same walk and reports `would_create` or the refusal instead of an unconditional ok
  (live report: the first plugin after a one-call site).
- WordPress preset: `readme.html` and `license.txt`, which name the installed version,
  are answered 404 like `wp-config.php` (from a live report: the first thing a
  vulnerability scanner reads).

## 0.1.0-alpha.10 (2026-09-20)

- **`site-install`** (F9): puts an application's files into a site's empty directory as
  the site's own account, from the preset's official archive (WordPress, Drupal;
  `--version`), any https URL, or an archive uploaded with the new `agensio ctl upload
  NAME [FILE]` (`uploads`, `uploads-delete`); MCP tools `site_install`, `uploads_list`,
  `upload_delete`. agensio's own extractor handles `.tar`, `.tar.gz` and `.zip` and
  refuses symlinks, hard links, devices, `..`, absolute paths, encrypted and zip64
  entries, bad checksums and oversize archives; the download is https only with every
  hop checked against a private-address fence; `--sha256` gates the whole thing; a
  refusal leaves the directory empty. Modes follow the target directory's own
  (`2750` gives `0640`/`2750`). `[control] install = false` turns downloads off and keeps
  uploads; `install_private` and `install_ca` are for internal mirrors and test beds;
  `upload_max` caps uploads (512 MB). The helper gained `app_install` (the child drops to
  the site's account before it reads a byte); without the helper the server installs as
  its own account into directories it owns. New dependency: zlib. Tests:
  `tests/install.sh` (root devbox, 22 checks), unit tests of the extractor and the fence,
  `fuzz_archive`, 17 integration checks.
- **Provisioning helper** (`[control] provision = true`, the default): a server started
  as root forks a small root helper before the privilege drop, and `site-create` then
  creates the account, lays out the directories, hands the site its log, writes the
  php-fpm pool and reloads php-fpm in one call, listing it under `done`; a change that
  needs a restart restarts the service after answering. The helper does exactly those
  five things, re-validates every argument, runs programs by absolute path without a
  shell, and refuses another site's directory, a symlink on the way, a system account.
  `docs/security-control-plane.md` states what a compromised server could and could not
  do through it; `provision = false` or a server not started as root keeps the previous
  behaviour of handing commands back.

## 0.1.0-alpha.9 (2026-09-20)

Sixth live report, all five items, on the way from a bare server to a working Drupal site.

- `site-create` and `site-update` report every prerequisite at once: `problems`, each
  with a `code` (`missing_account`, `missing_group`, `root_missing`, `root_unreadable`,
  `certificate_missing`) and its command, so one round of root work suffices.
- `dry_run: true` (`--dry-run` on the CLI) runs every check and returns the file that
  would be written, without writing or reloading.
- A site that adds a privileged port to a server that has dropped root answers
  `202 needs_restart`: the file is written and validated, `systemctl restart agensio`
  serves it. Before, the reload failed with what looked like a permission error.
- `next_steps` are separate commands: `agensio pools` exits 3 when it wrote files, and
  the `&&` that followed skipped the php-fpm reload exactly when it mattered.
- `site NAME` and `-t --explain` report a path answered 404 whatever exists on disk as
  handler `deny`, and a location lists the endings it `refuses`. Before, `settings.php`
  showed as `static`.
- `health` reports `log_not_readable_by_user` while a per-site log created by a reload
  is not owned by the site's group; a restart hands it over.
- The MCP `site_create` `app` options are asserted equal to what `presets_list` returns,
  so a new preset cannot ship unadvertised; the `app` description points at `presets_list`.

## 0.1.0-alpha.8 (2026-09-20)

- `presets`: `agensio ctl presets`, `GET /v1/presets` and the MCP tool `presets_list`
  describe every `app` value from the preset table (served root, which `.php` runs,
  refusals, directories that never run PHP, files never served).
- Every value that can reach a root command is validated first: account names must match
  `^[a-z_][a-z0-9_-]{0,31}$` and may not be a system account or a word for "none"; paths
  must be absolute and shell-safe. `user: "null"` is refused with the way to say "no
  account": `no_user: true` (JSON `null` still works; both together are refused). The MCP
  schema types `user` and `group`.

## 0.1.0-alpha.7 (2026-09-19)

- chore: update changelog for version 0.1.0-alpha.7
- feat!: strict host matching with 421, and SNI certificate selection per site
- fix: log sinks added by a reload, state directory access, 404 for refused paths, ctl help

**Breaking: strict host matching.** A site answers only the names in its `server_name`.
A request with any other Host, including the server's IP address, answers `421
Misdirected Request` unless the listener has a catch-all site (`server_name = ["*"]` or
`default = true`). Before, the first site on a listener silently served everything. If
your monitor checks the IP address, point it at the hostname or add a catch-all site.
The packaged default site on port 80 is a catch-all; port 443 has none unless you add one.

- TLS: each site on a listener gets its own certificate, selected by SNI (before, all
  sites shared the first site's certificate). A name no site lists is refused at the
  handshake; a client sending no name gets the catch-all's certificate or is refused.
- `status` names each listener's catch-all; `sites` marks catch-all sites; `site-create`
  warns when a listener has none.
- A log file added by a reload received nothing (per-worker buffers); fixed.
- `/var/lib/agensio` is 0751 so site users reach their own tmp/ and sessions/.
- Refused endings (`deny_suffixes`) answer 404 like hidden files.
- `agensio ctl --help`, and `--help` on every subcommand.

## 0.1.0-alpha.6 (2026-09-19)

- feat: implement PHP presets as data structure and enhance application routing

## 0.1.0-alpha.5 (2026-09-19)

- feat: enhance PHP presets for Laravel, Drupal, and WordPress
- Add A/B benchmark results and acceptance test for site creation
- docs: update installation instructions for Debian, Ubuntu, Fedora, and Arch

## 0.1.0-alpha.4 (2026-09-19)

- feat: enhance release workflow to upload RPM artifacts and add Fedora smoke tests

## 0.1.0-alpha.3 (2026-09-19)

- fix: update release workflow to use secrets for APT GPG key and enhance Arch package build process

## 0.1.0-alpha.2 (2026-09-19)

Packages and release automation; no change to the server itself.

- Debian package (`.deb`) and RPM built by CPack: binary in `/usr/sbin`, systemd unit,
  log rotation, `/etc/agensio` with a default site serving `/var/www/html`, the
  `agensio` service account and the `agensio-admin` group, start on first install when
  port 80 is free. Upgrades keep edited configuration files; purge keeps certificates
  and content. `tests/package.sh` exercises the whole cycle in a container.
- `packaging/rpm/agensio.spec` for COPR and `packaging/arch/PKGBUILD` for the AUR.
- GitHub Actions: `ci.yml` builds and tests on Ubuntu and macOS; `release.yml` builds
  both packages on every `v*` tag, checks the version against the tag, attaches the
  packages to the release and publishes a signed APT repository to GitHub Pages when the
  signing key secret is present.
- `scripts/release.sh` bumps the version everywhere, tags and pushes.
- `docs/install.md`: the package routes for Debian/Ubuntu, Fedora and Arch.

## 0.1.0-alpha.1 (2026-09-19)

First pre-alpha. Everything below is implemented and tested on Linux (Debian 13) and
macOS; Windows compiles but is not tested. Read `docs/install.md` before installing and
`README.md` for the known limitations.

### Serving
- Static files over HTTP/1.1 and HTTPS with an in-memory cache, sendfile, Range requests,
  conditional requests, per-site locations, `try_files`, path policies.
- PHP through FastCGI with presets for Laravel, Statamic (`laravel`), WordPress and plain
  PHP; per-site users with generated php-fpm pools and ownership rules checked by `-t`.
- Reverse proxy with WebSockets, upstream groups with passive health checks, TLS to the
  origin, header policy, CGI; presets and examples for Node, Rails, Rocket.Chat,
  ThingsBoard.
- Access log in combined or JSON format, error log, `SIGUSR1` reopen.

### Operating
- `agensio reload` (or `SIGHUP`): configuration switched between requests, nothing in
  flight interrupted, a bad file refused with the old configuration kept.
- `tls = "auto"`: built-in ACME client (HTTP-01) for Let's Encrypt or any RFC 8555 CA,
  renewal at a third of the lifetime left, the new certificate picked up through the
  reload path.
- `redirect = "https"` or `redirect = "https://www.example.com"` for HTTPS-only and
  canonical-host setups.
- Start as root, bind, then drop to `server.user`; per-site logs owned for the customer.

### Control plane
- `[control]`: a unix socket with peer-credential roles (admin, operator, viewer) and an
  audit log. Read commands: status, sites, site, validate, logs, health. Changes:
  reload, logs-reopen, site-create/update/disable/enable/delete, cert-renew, every one
  behind an explicit confirmation and a reason.
- `agensio ctl` for shells and panels.
- `agensio mcp`: a Model Context Protocol server on stdio for AI agent hosts, locally
  or over SSH, with the same tools gated by role; a guided site creation that asks for
  the decisions it needs and hands root work back as commands.
- Security review of the control plane in `docs/security-control-plane.md`.

### Performance
Single worker on Linux against nginx: about 1.5x less CPU per plain request, 1.3-1.6x
on TLS, proxying 13-46 % cheaper; numbers and method in `CLAUDE.md` and `bench/results/`.
