#!/usr/bin/env bash
# The tests that start a server of their own, on ports and in folders of their own, side by side: half as many
# at once as the machine has cores. What a test holds is in its own head. Each is one row here, by its exit code;
# its output is in bench/tmp/own-server/NAME.log and is printed when it fails, and how long each took is in
# bench/tmp/own-server/times. tests/integration.sh runs this beside its own rows.
# usage: tests/own-server.sh BINARY [NAME ...]   (every test without a name)
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
BIN="${1:-build/agensio}"; [ $# = 0 ] || shift; ONLY="$*"
export OUT=bench/tmp/own-server; rm -rf "$OUT"; mkdir -p "$OUT"
[ -f bench/www/big.bin ] || bench/gen-www.sh > /dev/null
[ -f bench/certs/cert.pem ] || bench/certs/gen-cert.sh > /dev/null

run() {  # NAME ROW COMMAND...
  local name=$1 row=$2; shift 2
  [ -z "$ONLY" ] || case " $ONLY " in *" $name "*) ;; *) return ;; esac
  printf '%s' "$row" > "$OUT/$name.row"
  printf '%s\0' "$name $*" >> "$OUT/commands"
}
has() { python3 -c "import $1" 2> /dev/null; }
printf '[server]\nprotocols = ["h2", "h1", "h3"]\n[[site]]\nlisten = ["127.0.0.1:1"]\nroot = "%s/bench/www"\ntls = { cert = "%s/bench/certs/cert.pem", key = "%s/bench/certs/key.pem" }\n' "$PWD" "$PWD" "$PWD" > "$OUT/h3.toml"

# The longest first, so that none of them starts last.
if [ "$(uname -s)" = Linux ]; then
  if has h2; then
    run timeouts "audit 2.1/2.2/2.3: stalled writers, slow cached TLS, HTTP/2 connections fed bytes of frames past the idle timeout, and trailers on a stream cut meanwhile (M23)" \
      python3 tests/timeout-regressions.py "$BIN" --rows h2-stalled,h1-sendfile,cached-tls,h2-idle,h2-header-block,h2-stalled-silent,h2-stalled-chatty,h2-goaway-stalled,h2-trailers-after-cut
    run h2-streamed-bodies "HTTP/2 answers pulled from a source: compressed in pieces over h2c and TLS each decodes to what was sent, ten streamed answers on one connection with a WINDOW_UPDATE in every pause each whole, a client leaving an event stream (reset, closed, HTTP/1, HTTP/1 while the origin is quiet) gives back the slot and the origin's connection, an HTTP/1 stream quiet past idle_timeout goes on, a client leaving a CGI answer whose script runs on leaves the server up, a stream its origin or script leaves quiet past read_timeout is cut with an error-log line naming the key over HTTP/1 and HTTP/2; over HTTP/3 streamed answers whole with their length, a quiet event stream kept past the idle timeout, a client reading nothing holding the server's memory flat, the client's STOP_SENDING or close giving the slot back, the cut reset with H3_REQUEST_CANCELLED and logged, answers compressed in pieces decoding to what was sent; twelve streamed answers reset together leave the connection's later answers whole, also after the idle shed, 300,000 WINDOW_UPDATE frames with a hundred answers quiet leave the server's memory flat, a hundred quiet answers on one connection each deliver and none is reset (ninety over HTTP/3), and the answers that stay end whole after others are reset" \
      python3 tests/h2-streamed-bodies.py "$BIN"
    run answer-at-once "an application's answer that is there at the server's first read is handled as one that comes later: a 101 makes its tunnel, over HTTP and TLS, an answer that agrees to no tunnel makes none and the next request meets the site's rules, an event stream quiet past idle_timeout goes on, a client that leaves a quiet one (HTTP/1.1, HTTP/2) frees its place at the application (tests/answer-at-once.py)" \
      python3 tests/answer-at-once.py "$BIN" --rows tunnel,tunnel-tls,refused,quiet,left-h1,left-h2
    run abandoned-requests "abandoned requests: one access-log line each over HTTP/1.1, HTTP/2 and HTTP/3, 499 before the answer, 408 for a body that stops, the bytes that left" \
      python3 tests/abandoned-requests.py "$BIN"
    run timeouts-tunnel "a tunnel whose client or application takes its bytes slowly stays open past proxy.send_timeout, and one that takes nothing ends after it, tunnel_timeout set or not" \
      python3 tests/timeout-regressions.py "$BIN" --rows tunnel-slow,tunnel-stalled
    run timeouts-slow "a download that starts fast and goes on slowly is whole, over HTTP/1.1 and HTTP/2: its bytes arrive, whatever the server's own writes wait for" \
      python3 tests/timeout-regressions.py "$BIN" --rows fast-then-slow
    run timeouts-held "an HTTP/2 stream whose window the client holds closed ends after idle_timeout, though the client goes on with another" \
      python3 tests/timeout-regressions.py "$BIN" --rows h2-window-held
    run timeouts-last "the last answer before max_requests_per_connection's GOAWAY reaches a client that takes it slowly and sends on meanwhile" \
      python3 tests/timeout-regressions.py "$BIN" --rows last-request
    if command -v php-fpm8.4 php-fpm8.3 php-fpm > /dev/null; then
      run timeouts-php "a script silent past idle_timeout: its answer, streamed or whole, reaches a client that takes 2.5 s to read on, over HTTP/1.1 and HTTP/2" \
        python3 tests/timeout-regressions.py "$BIN" --rows fastcgi,quiet-then-burst,slow-then-whole
    else echo "skip the timeouts with a script (php-fpm not installed)"; fi
    if has aioquic && "$BIN" -t -c "$OUT/h3.toml" > /dev/null 2>&1; then
      run h3-attacks "h3 attack suite, retry auto" \
        python3 tests/h3-attacks.py "$BIN" --retry auto
      run h3-attacks-retry "h3 attack suite, retry always" \
        python3 tests/h3-attacks.py "$BIN" --retry always --rows retry,invalid-token,handshake-flood
      run answer-at-once-h3 "the same for a client that leaves a quiet stream over HTTP/3" \
        python3 tests/answer-at-once.py "$BIN" --rows left-h3
      run h3-body-timeout "h3 body_timeout: uploads that stop, buffered or streamed to the origin, answered 408 and logged so, their connection's other requests answered; slow ones and slow applications not cut" \
        python3 tests/h3-body-timeout.py "$BIN"
      run h3-body-credit "h3 unread request bodies give the connection's credit back: refused (403, 413) and cancelled uploads, small forms, then a 512 KB upload on the same connection; and its streams: 140 forms with a wrong password, an application down, forms cancelled while their password is verified" \
        python3 tests/h3-body-credit.py "$BIN"
      run h3-content-length "h3 content-length against the DATA frames: more or fewer bytes than declared reset with H3_MESSAGE_ERROR and nothing of them parsed by the origin, buffered or streamed, nor of one found so, or cancelled, while its password is verified; the declared length in two frames, and a body without one, answered" \
        python3 tests/h3-content-length.py "$BIN"
      run h3-unknown-frames "h3 frames of an unknown type (RFC 9114 9, 7.2.8), empty to 20,000 bytes, in front of a request, among and behind its DATA frames, around trailers and on the control stream: passed over, the request answered and none of their bytes at the application (CVE-2026-95101); the two Cloudflare's quiche sends first; HTTP/2's PRIORITY, PING, WINDOW_UPDATE and CONTINUATION refused with H3_FRAME_UNEXPECTED (tests/h3-unknown-frames.py)" \
        python3 tests/h3-unknown-frames.py "$BIN"
      run h3-field-sections "h3 field sections: trailers after the answer, right behind the body, or waiting for the encoder stream while the answer is made, decoded and acknowledged; a Stream Cancellation for each request read no further, none for one read whole; the connection serves on" \
        python3 tests/h3-field-sections.py "$BIN"
      run h3-moved-client "an HTTP/3 client that moves to another address: once it has answered there, the address rules, both logs, a proxied application and a script go by the new one, X-Forwarded-For is believed when that is a trusted proxy, and back again; a request on its way over the move keeps the address it began with; one from an address nobody answers at is judged and logged as the first (CVE-2026-40460), and the server goes back to the client within seconds (RFC 9000 9.3.2), or at once when the client answers at its own address, which is asked too (9.3.3); a move whose first packets are lost is one all the same (tests/h3-moved-client.py)" \
        python3 tests/h3-moved-client.py "$BIN"
      run h3-quick-reloads "HTTP/3 taken from a listener by one reload and given back by the next while its workers are busy: each worker still gets the packets that name it; two listeners of one port, one within the other, without SO_REUSEPORT; no other program can open the server's UDP port, at the start and after each reload; a connection a password's verification keeps past its socket uses nothing of it (tests/h3-quick-reloads.py)" \
        python3 tests/h3-quick-reloads.py "$BIN"
      run trailers "trailers over HTTP/1.1, HTTP/2 and HTTP/3: valid ones read, nothing accepted behind them, and a request with a pseudo-header, a bad name or value or no name among them refused and never whole at the application" \
        python3 tests/trailers.py "$BIN"
      run verified-user "who a proxied application is told has logged in (request_headers with \$remote_user): the name of the password rule's user where one was asked, and no such field on an open path, one no rule covers, and for a client let in by skip_for, however a visitor writes it, over HTTP/1.1, HTTP/2 and HTTP/3 (tests/verified-user.py; Caddy's CVE-2026-30851)" \
        python3 tests/verified-user.py "$BIN"
      run connection-fields "what belongs to one connection (Connection and every field it names, on one line or two, Keep-Alive, Proxy-Connection, TE, Trailer, Upgrade; RFC 9110 7.6.1) does not cross the proxy: an application's answer, whole and streamed, over HTTP/1.1, HTTP/2 and HTTP/3, a visitor's request; Upgrade stays in a 101, whose tunnel works, and a 426 (tests/connection-fields.py)" \
        python3 tests/connection-fields.py "$BIN"
      run upload-over-limit "uploads that pass max_body_size on their way to the application (HTTP/1.1, HTTP/2 and HTTP/3; proxied and FastCGI; behind a download, and while a password is verified): 413 to the client and in the access log, no whole body at the application, no error line, no member marked down (tests/upload-over-limit.py)" \
        python3 tests/upload-over-limit.py "$BIN"
      run other-servers-flaws "the requests behind Apache's and nginx's vulnerabilities of 2026-12-09 (CVE-2026-141404, 138782, 58577, 130807, 141128, 137663): DATA on a closed stream after the client's GOAWAY, a long :method behind another field, requests and their resets in one write, broken TLS records under requests at work, key updates under a waiting answer, bodies behind the answer that did not want them; the server lives and answers the requests beside and after them" \
        python3 tests/other-servers-flaws.py "$BIN"
      run h2o-flaws "the requests and applications behind h2o's vulnerabilities of 2026-12-08: an application's head, chunk line or trailers without an end, its error in the middle of an upload, WebSockets and uploads to one that is not there, Expect without a body, targets without a slash, 3 MB heads on 512 KB stacks, names of 15,000 bytes, a location's header settings beside its site's, HTTP/3 datagrams: the server lives, each is answered as its RFC says, and every connection to the application is given back" \
        python3 tests/h2o-flaws.py "$BIN"
      run flaws-2026-11 "the requests behind nginx's, Apache's and Caddy's vulnerabilities of November 2026: an alias folder with try_files (CVE-2026-125283), HTTP/2 windows at their limits (CVE-2026-123007), TLS 1.3 uploads that stop anywhere (CVE-2026-118899), HTTP/2 and HTTP/3 at the ceiling of connections and descriptors (CVE-2026-123633, 121810), no Host (CVE-2026-106023), addresses read twice (GHSA-f278-mgc7-46j3, 69hv-5jfc-mvmv, 25cw-38mq-q7m6): the server lives, each is answered right, and what is closed stays closed" \
        python3 tests/flaws-2026-11.py "$BIN"
      run flaws-2026-10 "the requests behind h2o's, nginx's and Apache's vulnerabilities of October 2026: compressed twins of files with long names (GHSA-8628-6j2f-ppm9), HTTP/2 cache digests (CVE-2026-149023), an application whose certificate is for another name over TLS 1.2 and 1.3 (CVE-2026-149008), long fields in the access log's three formats (CVE-2026-55368), CONNECT over every protocol with bytes behind it (CVE-2026-55367, GHSA-vp77-fwxc-6qjj, RFC 9931 8), fields made of long variables (CVE-2026-93479), streams reset around their 502 (GHSA-vg7p-vv4q-4272), scripts that name a transfer coding or a wrong length (CVE-2026-63718), host names of up to 60,000 bytes (CVE-2026-63292), a password taken out on every path a rewrite leads along (CVE-2026-47360), the handler behind each rewrite (CVE-2026-42356), eight kinds of answer mixed on one HTTP/2 connection (CVE-2026-57941): the server lives, each is answered right and nothing is kept" \
        python3 tests/flaws-2026-10.py "$BIN"
      run flaws-2026-05 "the requests behind the vulnerabilities nginx, Apache, Caddy and h2o published from May to June 2026: nested groups in rewrite rules at the bound to the byte, names that only look like .php, an answer's fields joined with a site's rules, a Location of any shape, paths at the system's limit with a stack of 256 KB a thread, odd names in TLS, an answer's first line cut anywhere, texts that spell a variable; eight rows, over HTTP/1.1, HTTP/2 and HTTP/3 (tests/flaws-2026-05.py)" \
        python3 tests/flaws-2026-05.py "$BIN"
      run flaws-2026-04 "the requests behind the vulnerabilities nginx, Apache, HAProxy, Caddy and h2o published from January to the first days of May 2026: streams reset before they are taken up (CVE-2026-23918), bodies of another length than declared over HTTP/2 and HTTP/3 (CVE-2026-33555), odd reasons in a status line (CVE-2026-33523), plain text before a TLS answer (CVE-2026-1642), a site of 150 names in any capitals (CVE-2026-27588), script names whose small letters are longer (CVE-2026-27590), escapes in a rule's path (CVE-2026-27587), certificate and password files that are broken (CVE-2026-27586), patterns in an address (CVE-2026-27585), odd Authorization fields (CVE-2026-33007), QUIC frames of any content (CVE-2025-61684): eleven rows (tests/flaws-2026-04.py)" \
        python3 tests/flaws-2026-04.py "$BIN"
      run flaws-2025 "the requests behind the vulnerabilities Apache, nginx, h2o, HAProxy and lighttpd published from July 2024 to December 2025: a TLS or QUIC session of one site taken up at another and requests in early data (CVE-2025-23048, 2025-23419, 2024-45397), an application's fields that end early or name a file (CVE-2024-42516, 2024-38476), a query for a script's command line (CVE-2025-58098), rewrite results that begin with what the visitor wrote (CVE-2024-38474, 38475, 39573), a script's address in other encodings (CVE-2024-38473, 40725), TLS begun inside a connection (CVE-2025-49812), numbers in JSON (CVE-2025-11230), HTTP/2 windows that let nothing out (CVE-2024-45506), one connection of 24,000 requests (CVE-2025-53020), trailers (CVE-2025-12642), HTTP/3 requests cancelled (CVE-2024-45403): twelve rows (tests/flaws-2025.py)" \
        python3 tests/flaws-2025.py "$BIN"
      run flaws-2026-07 "the requests behind HAProxy's, nginx's, Caddy's, h2o's and Apache's vulnerabilities of June and July 2026: the HTTP/2 bomb over HTTP/2 and HTTP/3 (CVE-2026-49975), FastCGI records of every length (CVE-2026-55203), QUIC tokens cut and changed (CVE-2026-26081), QUIC frames cut at every place (CVE-2026-26080), a field table without room (CVE-2026-55204), what patterns catch (CVE-2026-42533, 60005), seven applications each asked its own (GHSA-6365-7ppr-5r92), addresses that spell variables and hidden names in capitals (CVE-2026-77281), fields larger than a stack (CVE-2026-55213), groups with odd names (CVE-2026-44631): the server lives, and each is answered right or refused" \
        python3 tests/flaws-2026-07.py "$BIN"
      run held-answers "pages of an application that visitors ask for and do not take (384 of 1 MB, over HTTP/2 and HTTP/3): a worker holds 64 MB of them in memory and the others in files without a name, each page is its own visitor's over every protocol and compressed, with visitors who take some, reset and leave among them, a CGI script is given none of the files, and none is left behind; one let out byte by byte is given up after idle_timeout (tests/held-answers.py)" \
        python3 tests/held-answers.py "$BIN"
      run no-descriptor "files asked for while the server may open none (its open-file limit lowered below what it holds), over HTTP/1.1, HTTP/2 and HTTP/3: 503 with Retry-After and no-store in place of a 404, a folder's 403, the next step of try_files or a no_file rule; a cached file still served; one line in the error log; everything as before once the limit is raised" \
        python3 tests/no-descriptor.py "$BIN"
    else echo "skip the HTTP/3 tests (this binary has no HTTP/3, or python3 no aioquic)"; fi
    run h2-after-reset "HTTP/2 DATA in flight after the server's answer and reset: five uploads refused at their HEADERS (413), five refused by an address rule (403) and five without a length refused when they cross the limit (413) on one connection, in 16 KB and 1 KB frames, each with one answer, one RST_STREAM(NO_ERROR) and nothing for the frames that follow, no GOAWAY, the connection served after; 128 small bodies refused unread leave the connection's window whole and an upload after them is answered, an upload's trailers after its reset are decoded and discarded and the next request uses the field they indexed" \
      python3 tests/h2-after-reset.py "$BIN"
    run h2-goaway "HTTP/2 streams after the connection's end: a burst at the request cap gets the GOAWAY (NO_ERROR, naming the cap's stream) before the slow answer and no reset, requests sent one after the other get it after the last answer, streams past the cap and after the glitch budget's GOAWAY or the client's own are ignored (2,000 streams, their bodies' credit given back, their header blocks decoded, their RST_STREAM and WINDOW_UPDATE frames dropped), one GOAWAY and no reset, the answers in flight whole; 78 KB of window updates behind a write the client does not take close the connection at once with an info line; a stop of the server tells each connection, at rest or waiting for an answer, over TLS and h2c" \
      python3 tests/h2-goaway.py "$BIN"
    run pseudo-header-bytes "pseudo-header bytes: a space, a control character or a line break in :method, :path or :authority, a '#' in :path or a backslash before its query, an :authority that is not a host and a port, and a control character in any field's value, is a stream error over h2c, HTTP/2 and HTTP/3 with a line in both logs, and nothing of it reaches the origin" \
      python3 tests/pseudo-header-bytes.py "$BIN"
    run refused-request-log "refused before routing: the access-log line has the right client behind a trusted proxy and goes to the log of the site the request names, over HTTP/1.1, HTTP/2 and HTTP/3" \
      python3 tests/refused-request-log.py "$BIN"
    run upload-cut "uploads cut while they go to the application (over max_body_size, reset by the client, the client gone; request_buffering = false and PHP with its defaults), 160 of them, leave the server up and each connection's place given back (tests/upload-cut.py)" \
      python3 tests/upload-cut.py "$BIN"
  else echo "skip the HTTP/2 and HTTP/3 tests (python3-h2 not installed)"; fi
  run path-spellings "no spelling of an address gets past a password or an address rule: the addresses of GHSA-88g7-23pf-hgq3 and GHSA-78xx-29qj-496p, a '..;' that Tomcat takes for a folder up, 300,000 random ones over alias, rewrite rules and an upstream with a path and without, read as four kinds of application read them; ';jsessionid=1' goes on working (tests/path-spellings.py)" \
    python3 tests/path-spellings.py "$BIN"
  run upgrade-protocols "a visitor's Upgrade to a protocol that carries HTTP requests (h2c, h2, HTTP/2.0, TLS/1.2, alone, in a list or on a line of its own) is not passed on to an application and answered as an ordinary request, one to websocket, tcp, SPDY/3.1 or tailscale-control-protocol makes its tunnel, and what comes in one write behind an Upgrade that was not agreed to meets the site's rules (tests/upgrade-protocols.py)" \
    python3 tests/upgrade-protocols.py "$BIN"
  run tls-renegotiation "an application on TLS 1.2 that asks for a new handshake while the visitor writes: a WebSocket's bytes go on both ways, an upload arrives whole (tests/tls-renegotiation.py)" \
    python3 tests/tls-renegotiation.py "$BIN"
  run leftover-bytes "what an application sends beyond its answer (a wrong length, a body behind a HEAD's answer, an empty line) or as it closes is nobody's answer, on a kept connection over TCP, TLS and FastCGI and in the shared pool, and a request that moves to a list's next application is answered (tests/leftover-bytes.py)" \
    python3 tests/leftover-bytes.py "$BIN"
  run cgi-start-fails "CGI scripts whose process the system refuses to start (no more processes, no free descriptor): each a 502 that gives its place back, so the scripts answer as soon as they may start again, and those that waited behind slow ones get theirs at once" \
    python3 tests/cgi-start-fails.py "$BIN"
  run long-queue "a thousand requests waiting for one place, at a proxied application and at a CGI script, none of which can be started (no free descriptor): each is a 502 and the server lives, its threads on stacks of 512 KB" \
    python3 tests/long-queue.py "$BIN"
  run next-request "HTTP/1.1 requests right behind an upload that is answered before it is read (a redirect, a password, an address rule, a 405) or read whole, with a length, in chunks and with trailers: each answered once and in order, also one cut in two, 400 in one write, one with Connection: close, and those of Python's http.client; over HTTP and TLS (tests/next-request.py)" \
    python3 tests/next-request.py "$BIN"
  run last-answer "the last answer of an HTTP/1.1 connection reaches a client that sends on: a 413, declared or on its way, a 405 whose body passes the limit after it, a 431, 400 and 501, the last of max_requests_per_connection, over plain HTTP and TLS, and 60 curl uploads each; what comes behind it is no request; the connection closed at once for a client that is done, after 5 s without a byte, after 30 s in all (tests/last-answer.py)" \
    python3 tests/last-answer.py "$BIN"
  run tls-small-records "a request body (drained, or read by a script) and an origin's answer (buffered, streamed) of 200,000 one-byte TLS records arrive whole, a tunnel to a TLS origin ended by tunnel_timeout, a client leaving a TLS origin's slow answer, a request head and a tunnel's bytes in one-byte records, bytes behind a GOAWAY, 1 GB through a plain tunnel each way and a flood of TLS key updates leave the server up (tests/tls-small-records.py)" \
    python3 tests/tls-small-records.py "$BIN"
  run site-files "the site's files: every operation as the site's account below its tree, each change approved with a code, a stale file refused, a secret handed out once, the history" \
    python3 tests/site-files.py "$BIN"
  run control-spellings "a change that takes a protection out of a site waits for a person's code whatever the site is called by, its domain or its alias, in capitals or not, while the site is served and while it is set aside; and five files that hold secrets, asked for in some twenty spellings of their paths, are not read, shown by a dry run or changed without one (tests/control-spellings.py)" \
    python3 tests/control-spellings.py "$BIN"
else echo "skip the tests that need Linux"; fi
run start-signals "a reload (SIGHUP) and a log rotation (SIGUSR1) asked for the moment the pid file names the server: it lives, and does both when its start is done (tests/start-signals.py)" \
  python3 tests/start-signals.py "$BIN"
run stop-under-work "a busy server reloaded and stopped at random moments, and stopped with control commands at work: nothing used after it was given back (seen on the sanitizer build), exit code 0, the pid file gone, a cut upload's file gone after the next start (tests/stop-under-work.py)" \
  python3 tests/stop-under-work.py "$BIN"
run acme-wait "automatic certificates: a stop ends an order's waits at once, and how long they are is the CA's to say (tests/acme-wait.sh)" \
  tests/acme-wait.sh "$BIN"
run isolation "isolation: a site file that does not load is set aside, the other sites serve (tests/isolation.sh)" \
  tests/isolation.sh "$BIN"
run shared-pool "shared pool: four workers hold one connection to an origin they ask seldom (tests/shared-pool.sh)" \
  tests/shared-pool.sh "$BIN"
run tunnel-timeout "a tunnel write that does not finish within proxy.send_timeout (2 s) ends the tunnel, toward the client (origin bytes for a client that stopped reading: the origin sees its connection end) and toward the origin (a client's bytes for an origin that never reads), each said in the error log; a quiet tunnel, nothing waiting, still carries bytes after 5 s; tunnel_timeout (2 s) still ends a quiet one (tests/tunnel-timeout.sh)" \
  tests/tunnel-timeout.sh "$BIN"
run proxy-streaming "proxy answers: every size in every framing, streamed and buffered, over each protocol (tests/proxy-streaming.sh)" \
  tests/proxy-streaming.sh "$BIN"
run rewrite "rewrite rules: what each handler is told, the protections on both paths, the limits, every protocol, a reload (tests/rewrite.sh)" \
  tests/rewrite.sh "$BIN"
run acme-retry "automatic certificates: what an order does when the CA refuses it (tests/acme-retry.sh)" \
  tests/acme-retry.sh "$BIN"
run examples "cookbook: every recipe of docs/examples.md loads and names what exists (tests/examples.sh)" \
  tests/examples.sh "$BIN"

one() {  # "NAME COMMAND...": runs it and says how it went
  # shellcheck disable=SC2086  # the line is its words
  set -- $1; local name=$1 rc said; shift
  "$@" > "$OUT/$name.log" 2>&1 < /dev/null; rc=$?
  echo "$SECONDS $name" >> "$OUT/times"
  if [ $rc = 0 ]; then said="ok   $(cat "$OUT/$name.row")"; else said="FAIL $(cat "$OUT/$name.row"): exit $rc
$(grep FAIL "$OUT/$name.log" || tail -n 25 "$OUT/$name.log")"; fi
  printf '%s\n' "$said"; return $((rc != 0))
}
export -f one
cores=$(nproc 2> /dev/null || sysctl -n hw.ncpu 2> /dev/null || echo 2)
xargs -0 -n 1 -P $((cores > 3 ? cores / 2 : 1)) bash -c 'one "$0"' < "$OUT/commands"
