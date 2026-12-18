#!/usr/bin/env bash
# DokuWiki with its nice addresses, through the control plane alone (docs/design-rewrite.md, section 10
# and step 5: the first application of the rewrite rules, no database, groups placed in a query). As
# root in a devbox with php-fpm: a site with app = "php" and its own account gets DokuWiki's release
# (site-install, pinned by its checksum), whose facts name the directories its .htaccess files deny;
# site-update makes those private with the files its .htaccess.dist denies by name and sets the six
# rewrite rules of section 10 (one approval); conf/local.php turns on userewrite = 1. Then every form of
# address the wiki writes is asked for, and what DokuWiki reads (the page id of its JSINFO, an image's
# bytes) is compared with the script asked directly with the query Apache's [B] flag would build:
# the escaping differs (a space is %20 here, + there), the value PHP reads does not. A page is saved
# through the wiki's own form, posted to a nice address. Skipped without php-fpm or the network.
#   docker run --rm --init --user root --dns-option single-request-reopen --cpuset-cpus=0-3 \
#     -v "$PWD:$PWD" -w "$PWD" agensio-devbox:php tests/dokuwiki-install.sh build/agensio
# agensio-devbox:php is described in tests/kanboard-install.sh (DokuWiki needs no extension of it but gd,
# for the resized image).
set -uo pipefail
BIN=$(readlink -f "${1:-build/agensio}")
VERSION=${DOKUWIKI_VERSION:-2026-07-14d}
SHA256=${DOKUWIKI_SHA256:-7fcbffd115f53155525f243e591b492198df47c7244fc67a47cbe767e4a608b1}
[ "$(id -u)" = 0 ] || { echo "dokuwiki: needs root; skipped"; exit 0; }
FPM=$(ls /usr/sbin/php-fpm* 2>/dev/null | head -1)
[ -n "$FPM" ] || { echo "dokuwiki: no php-fpm; skipped"; exit 0; }
URL=https://download.dokuwiki.org/src/dokuwiki/dokuwiki-$VERSION.tgz
curl -4 -sSfI -o /dev/null --max-time 60 "$URL" || { echo "dokuwiki: download.dokuwiki.org unreachable; skipped"; exit 0; }
PHPV=$(basename "$FPM" | sed 's/php-fpm//'); POOLD=/etc/php/$PHPV/fpm/pool.d
T=$(mktemp -d /tmp/agensio-dokuwiki.XXXXXX); chmod 755 "$T"
pass=0; fail=0
check() { if [ "$3" = "$2" ]; then echo "ok   $1"; pass=$((pass+1)); else echo "FAIL $1: expected [$2] got [$3]"; fail=$((fail+1)); fi; }
cleanup() { [ -f "$T/agensio.pid" ] && kill "$(cat "$T/agensio.pid")" 2>/dev/null; pkill -f "php-fpm: master process ($T" 2>/dev/null; sleep 0.3; rm -f $POOLD/agensio-dw-*.conf; pkill -9 -u dw 2>/dev/null; userdel dw 2>/dev/null; rm -rf "$T"; }
trap cleanup EXIT
id -u agensio >/dev/null 2>&1 || useradd -r -M -s /usr/sbin/nologin agensio
mkdir -p $T/sites.d $T/logs $T/run $T/state $T/www $T/default $T/certs; chown agensio:agensio $T/sites.d $T/logs $T/state; chmod 751 $T/state
openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj /CN=dw.test -addext subjectAltName=DNS:dw.test -keyout $T/certs/key.pem -out $T/certs/cert.pem 2>/dev/null
chown agensio:agensio $T/certs/key.pem; chmod 640 $T/certs/key.pem; chmod 644 $T/certs/cert.pem
cat > $T/agensio.toml <<CFG
include = ["sites.d/*.toml"]
[server]
workers = 1
user = "agensio"
pid_file = "$T/agensio.pid"
state_dir = "$T/state"
pools_run = "$T/run"
[log]
access = "$T/logs/access.log"
error = "$T/logs/error.log"
level = "info"
[control]
socket = "$T/run/control.sock"
audit = "$T/logs/audit.log"
sites_root = "$T/www"
[[site]]
server_name = ["*"]
listen = ["127.0.0.1:18798"]
root = "$T/default"
CFG
"$BIN" -c $T/agensio.toml >> $T/server.out 2>&1 &
for _ in $(seq 1 50); do [ -S $T/run/control.sock ] && break; sleep 0.1; done; sleep 0.2
CS=$T/run/control.sock
source "$(dirname "$0")/approve-lib.sh"; gated_setup "$BIN" $T/agensio.toml $CS
ctl() { gated "$BIN" ctl "$@" --socket $CS; }
j() { python3 -c "import json,sys; d=json.load(open('$T/out')); print($1)"; }
APP=$T/www/dw.test/web
B=https://dw.test:18744
H="--resolve dw.test:18744:127.0.0.1 -k"
get() { curl -sS $H -o "$T/body" -w '%{http_code}' "$B$1"; }  # the status; the body in $T/body
# The page DokuWiki answers with, as it read the request: the id in its JSINFO, and the status.
page_id() { curl -sS $H -o $T/page.html -w '%{http_code} ' "$B$1"; python3 -c 'import json,re,sys; m=re.search(r"JSINFO\s*=\s*(\{.*?\});", open(sys.argv[1], encoding="utf-8", errors="replace").read()); print(json.loads(m.group(1))["id"] if m else "no-JSINFO")' $T/page.html; }

ctl site-create --domain dw.test --app php --root $APP --user dw --cert $T/certs/cert.pem --key $T/certs/key.pem --listen-plain 127.0.0.1:18781 --listen-tls 127.0.0.1:18744 --yes --reason live > $T/out
check "site-create: app = php with its own account and a generated php-fpm pool" "True dw yes" "$(j 'd["ok"]') $(stat -c %U $APP) $([ -f $POOLD/agensio-dw-*.conf ] && echo yes)"
printf '[global]\npid = %s/fpm.pid\nerror_log = %s/fpm.log\ninclude = %s/agensio-dw-*.conf\n' $T $T $POOLD > $T/fpm.conf
$FPM -y $T/fpm.conf -D
for _ in $(seq 1 50); do [ -S $T/run/agensio-dw-*.sock ] && break; sleep 0.1; done
check "the pool listens on the site's socket as dw" "dw" "$(stat -c %U $T/run/agensio-dw-*.sock)"
ctl site-install dw.test --url "$URL" --sha256 $SHA256 --yes --reason live > $T/out
check "site-install of DokuWiki $VERSION, its checksum pinned: unpacked as dw; the facts name the directories its .htaccess files deny" "True bin,conf,data,inc,vendor dw" "$(j 'd["ok"]') $(j '",".join(sorted(d["facts"]["htaccess_denied"]))') $(stat -c %U $APP/doku.php 2>/dev/null)"
check "without rules the root is DokuWiki's index.php, a redirect to doku.php, and a nice address is no page of the wiki" "302 doku.php?id=start no" "$(curl -sS $H -o /dev/null -w '%{http_code} %{redirect_url}' $B/ | sed 's#https://dw.test:18744/##') $(page_id /wiki:syntax | grep -q ' wiki:syntax$' && echo yes || echo no)"

# DokuWiki's own rules: the directories its .htaccess files deny and the files .htaccess.dist denies by
# name are private; the rewrite rules are section 10's, the .htaccess.dist's in the order of 5.5.
cat > $T/rewrites.json <<'RULES'
[
  {"from": "/", "match": "exact", "to": "/doku.php"},
  {"from": "/index.php", "match": "exact", "to": "/doku.php"},
  {"from": "^/_media/(.*)$", "match": "regex", "to": "/lib/exe/fetch.php?media=$1"},
  {"from": "^/_detail/(.*)$", "match": "regex", "to": "/lib/exe/detail.php?media=$1"},
  {"from": "^/_export/([^/]+)/(.*)$", "match": "regex", "to": "/doku.php?do=export_$1&id=$2"},
  {"from": "^/(.*)$", "match": "regex", "when": "no_file", "to": "/doku.php?id=$1"}
]
RULES
"$BIN" ctl site-update dw.test --rewrites-file $T/rewrites.json --yes --reason live --socket $CS < /dev/null > $T/out
check "the rewrite rules wait for a person's code, the reason saying what they do" "True yes" "$(j 'd["pending"]') $(j '"yes" if "its rewrite rules" in " ".join(d["needs_approval"]) else d["needs_approval"]')"
python3 "$(dirname "$0")/approve-code.py" $CS $T/agensio.toml "$BIN" "$(j 'd["id"]')" > /dev/null
ctl site-update dw.test --private /bin/ --private /conf/ --private /data/ --private /inc/ --private /vendor/ --private /README --private /VERSION --private /COPYING --rewrites-file $T/rewrites.json --yes --reason live > $T/out
check "site-update with DokuWiki's private paths and its rewrite rules (the same list again: no approval): ok, no note; the site file has six rewrite tables" "True none 6" "$(j 'd["ok"]') $(j '" ".join(n["code"] for n in d.get("rewrite_notes", [])) or "none"') $(grep -c '^\[\[site.rewrite\]\]' $T/sites.d/dw.test.toml)"
printf "<?php\n\$conf['userewrite'] = 1;\n\$conf['title'] = 'agensio';\n" > $T/local.php
ctl site-file-write dw.test conf/local.php $T/local.php --yes --reason live > /dev/null
printf '====== Start ======\n\nSee [[wiki:syntax]] and {{wiki:dokuwiki-128.png?32}}.\n' > $T/start.txt
ctl site-file-write dw.test data/pages/start.txt $T/start.txt --yes --reason live > /dev/null
check "conf/local.php and the start page written as dw through the control plane" "dw dw" "$(stat -c %U $APP/conf/local.php 2>/dev/null) $(stat -c %U $APP/data/pages/start.txt 2>/dev/null)"
sleep 2.1  # files written in the last second or two are served uncached (file_settled)

check "the first answer to / is the start page, no redirect; /index.php is the same page" "200 - 200 start 200 start" "$(curl -sS $H -o /dev/null -w '%{http_code} %{redirect_url}' $B/ | sed 's/ $/ -/') $(page_id /) $(page_id /index.php)"
# What DokuWiki reads with its default settings: a namespace written with a colon (wiki:syntax), a slash
# read as part of the name (wiki/syntax is the page wiki_syntax, with Apache too; useslash = 1 reads it
# as the colon).
check "a page by its nice address: DokuWiki reads the id it reads from doku.php?id= (Apache's [B] form), for a namespace, a slash, a space, a plus and UTF-8" \
  "$(page_id '/doku.php?id=wiki%3Asyntax') | $(page_id '/doku.php?id=wiki%2Fsyntax') | $(page_id '/doku.php?id=a+b') | $(page_id '/doku.php?id=a%2Bb') | $(page_id '/doku.php?id=%C3%A9t%C3%A9')" \
  "$(page_id /wiki:syntax) | $(page_id /wiki/syntax) | $(page_id '/a%20b') | $(page_id '/a+b') | $(page_id '/%C3%A9t%C3%A9')"
check "the request's own query follows the rule's: /wiki:syntax?do=edit is the editor" "200 yes" "$(get '/wiki:syntax?do=edit') $(grep -q 'dw__editform' $T/body && echo yes || echo no)"
# The addresses the start page writes (default settings: a namespace's colon kept in the address): the
# link to a page, the image resized with the token DokuWiki signs it with, and the image's page.
get / > /dev/null
python3 - $T/body > $T/links <<'LINKS'
import html.parser, sys
class L(html.parser.HTMLParser):
    def __init__(self):
        super().__init__(); self.page = self.img = self.detail = "-"
    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("title") == "wiki:syntax": self.page = a.get("href", "-")
        if tag == "a" and "_detail/" in (a.get("href") or ""): self.detail = a["href"]
        if tag == "img" and "dokuwiki-128.png" in (a.get("src") or ""): self.img = a["src"]
l = L(); l.feed(open(sys.argv[1], encoding="utf-8").read())
print(l.page, l.img, l.detail)
LINKS
read -r LPAGE LIMG LDETAIL < $T/links
check "the page writes its addresses in the nice form, not the scripts'" "/wiki:syntax /_media/wiki:dokuwiki-128.png /_detail/wiki:dokuwiki-128.png" "${LPAGE%%\?*} ${LIMG%%\?*} ${LDETAIL%%\?*}"
check "the link the page wrote is the page" "200 wiki:syntax" "$(page_id "$LPAGE")"
check "/_media/: the image's bytes as fetch.php sends them; the resized one the page wrote, the bytes fetch.php gives for the same query asked directly" "200 image/png yes 200 image/png yes" \
  "$(curl -sS $H -o $T/img -w '%{http_code} %{content_type}' $B/_media/wiki:dokuwiki-128.png) $(cmp -s $T/img $APP/data/media/wiki/dokuwiki-128.png && echo yes || echo no) $(curl -sS $H -o $T/small -w '%{http_code} %{content_type}' "$B$LIMG") $(curl -sS $H -o $T/small2 "$B/lib/exe/fetch.php?media=wiki:dokuwiki-128.png&${LIMG#*\?}"; cmp -s $T/small $T/small2 && ! cmp -s $T/small $T/img && echo yes || echo no)"
check "/_detail/: the image's page, as the page links it" "200 yes" "$(get "$LDETAIL") $(grep -q 'dokuwiki-128.png' $T/body && grep -q '<img' $T/body && echo yes || echo no)"
check "/_export/raw/: the page's source, byte for byte" "200 yes" "$(curl -sS $H -o $T/raw -w '%{http_code}' $B/_export/raw/wiki:syntax) $(cmp -s $T/raw $APP/data/pages/wiki/syntax.txt && echo yes || echo no)"
check "a file that is there is the file, no rule asked; a script that is there runs" "200 yes 200" "$(get /lib/tpl/dokuwiki/images/logo.png) $(cmp -s $T/body $APP/lib/tpl/dokuwiki/images/logo.png && echo yes || echo no) $(curl -sS $H -o /dev/null -w '%{http_code}' $B/lib/exe/css.php)"
check "DokuWiki's private files are 404, the rules never asked for them" "404 404 404 404 404 404 404 404 404" "$(for p in /data/pages/start.txt /conf/local.php /conf/dokuwiki.php /inc/init.php /bin/indexer.php /vendor/autoload.php /README /VERSION /.htaccess.dist; do curl -sS $H -o /dev/null -w '%{http_code} ' $B$p; done | sed 's/ $//')"
check "a directory without an index goes to the rules (section 5.4), where Apache's !-d stops them: a page of the wiki" "lib_images_toolbar" "$(page_id /lib/images/toolbar/ | cut -d' ' -f2)"

# A page saved through the wiki's own form: the editor of a page not there yet, then its form posted to
# the form's own address, a nice one, with the session's cookie and token.
curl -sS $H -c $T/jar -b $T/jar -o $T/edit.html "$B/newpage?do=edit"
python3 - $T/edit.html $T/form > $T/action <<'PY'
import html.parser, sys, urllib.parse
class F(html.parser.HTMLParser):
    def __init__(self):
        super().__init__(); self.inside = False; self.action = ""; self.fields = {}
    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form" and a.get("id") == "dw__editform": self.inside = True; self.action = a.get("action", "")
        elif self.inside and tag == "input" and a.get("type") == "hidden" and a.get("name"): self.fields[a["name"]] = a.get("value") or ""
    def handle_endtag(self, tag):
        if tag == "form": self.inside = False
f = F(); f.feed(open(sys.argv[1], encoding="utf-8").read())
f.fields.update({"wikitext": "Saved through a nice address.\n", "summary": "suite", "do[save]": "1"})
open(sys.argv[2], "w").write(urllib.parse.urlencode(f.fields))
print(f.action)
PY
ACTION=$(cat $T/action)
check "the editor's form posts to the page's nice address" "/newpage?do=edit" "$ACTION"
check "the save, posted there, reaches doku.php with its body: DokuWiki writes the page as dw and redirects to it; the page shows the text" "302 $B/newpage dw yes" \
  "$(curl -sS $H -c $T/jar -b $T/jar -o /dev/null -w '%{http_code} %{redirect_url}' --data @$T/form "$B$ACTION") $(stat -c %U $APP/data/pages/newpage.txt 2>/dev/null) $(get /newpage > /dev/null; grep -q 'Saved through a nice address.' $T/body && echo yes || echo no)"

ctl path-check dw.test /wiki:syntax | sed -n '/^{/,$p' > $T/out
check "path-check names the no_file rule, the lookup that came to it, the script and its query" "^/(.*)\$ /doku.php id=wiki%3Asyntax yes" "$(j 'd["rewrite_no_file"]["from"] + " " + d["rewrite_no_file"]["path"] + " " + d["rewrite_no_file"]["query"] + " " + ("yes" if d["rewrite_no_file"].get("lookup") else "no")')"
ctl path-check dw.test /_media/wiki:dokuwiki-128.png | sed -n '/^{/,$p' > $T/out
check "path-check names the always rule of /_media/" "/lib/exe/fetch.php media=wiki%3Adokuwiki-128.png" "$(j 'd["rewrite"]["path"] + " " + d["rewrite"]["query"]')"
check "health has nothing to say about the site but notes" "" "$(ctl health | python3 -c 'import json,sys; d=json.load(sys.stdin); print(" ".join(f["code"] + ":" + f.get("message", "")[:80] for f in d["findings"] if f.get("site") == "dw.test" and f["severity"] != "info"))')"

echo "dokuwiki: $pass passed, $fail failed"
if [ "$fail" != 0 ]; then echo "--- error.log"; tail -20 $T/logs/error.log; echo "--- fpm"; tail -20 $T/fpm.log 2>/dev/null; fi
[ "$fail" = 0 ]
