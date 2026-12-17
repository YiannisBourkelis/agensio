#!/usr/bin/env python3
"""What bench/rewrite/run.sh needs that a shell does badly: each server's configuration with
PrestaShop's rewrite rules (docs/design-rewrite.md 10) in that server's own form, the CPU time and
the memory of a process tree, and the report.

  tool.py config SERVER DIR PORT SITES plain|rules|own the configuration, on standard output (own, agensio
                                                       only: every site's rules a text of its own)
  tool.py cpu PID                                      CPU seconds of PID and its descendants
  tool.py pss PID                                      their memory in KB (Pss: shared pages counted once)
  tool.py report ROWS MEMORY                           the tables, in Markdown
  tool.py requests PORT PATH COUNT                     COUNT requests on one kept connection; prints how many were answered
  tool.py latency PORT STOP_FILE CONNECTIONS            requests until STOP_FILE exists: answered, failed, the longest wait in ms

The rules in each server's form. The set of paths taken is the same everywhere; how many rules
say it is not, because the servers differ in what a replacement may name:
  agensio   ten rules as the design writes them: the whole stem a group, each digit a group, the
            ending a group; the eighth image rule names ten groups (${10}).
  nginx     ten rules in the form of PrestaShop's own nginx file: each digit a group, the suffix a
            group, the stem written again from the digits. A replacement names $1 to $9 only, so
            the ending is a named group ($ext).
  Apache    mod_rewrite names $1 to $9 only: seven image rules as agensio's, and the eighth once
            for each ending (five rules), fourteen in all.
  lighttpd  the same fourteen (its replacements name $1 to $9).
  Caddy     ten named path_regexp matchers, each with its rewrite, in a route block so that the
            order written is the order asked.
"""
import os
import sys

ENDINGS = "jpe?g|png|webp|avif"


def agensio_rules():
    """(pattern, replacement) as docs/design-rewrite.md 10 writes them."""
    rules = []
    for n in range(1, 9):
        dirs = "".join(f"${i}/" for i in range(2, n + 2))
        ending = f"${n + 2}" if n + 2 < 10 else f"${{{n + 2}}}"
        rules.append((r"^/(" + r"(\d)" * n + r"(?:-[\w-]*)?)/.+\.(" + ENDINGS + r")$", f"/img/p/{dirs}$1.{ending}"))
    rules.append((r"^/c/([\w.-]+)/.+\.(" + ENDINGS + r")$", "/img/c/$1.$2"))
    rules.append((r"^/api(?:/(.*))?$", "/webservice/dispatcher.php?url=$1"))
    return rules


def nine_reference_rules():
    """The same paths for a server whose replacement names $1 to $9: the eighth image rule once an ending."""
    rules = []
    for n in range(1, 8):
        dirs = "".join(f"${i}/" for i in range(2, n + 2))
        rules.append((r"^/(" + r"(\d)" * n + r"(?:-[\w-]*)?)/.+\.(" + ENDINGS + r")$", f"/img/p/{dirs}$1.${n + 2}"))
    dirs = "".join(f"${i}/" for i in range(2, 10))
    for ending in ("jpg", "jpeg", "png", "webp", "avif"):
        rules.append((r"^/(" + r"(\d)" * 8 + r"(?:-[\w-]*)?)/.+\." + ending + r"$", f"/img/p/{dirs}$1.{ending}"))
    rules.append((r"^/c/([\w.-]+)/.+\.(" + ENDINGS + r")$", "/img/c/$1.$2"))
    rules.append((r"^/api(?:/(.*))?$", "/webservice/dispatcher.php?url=$1"))
    return rules


def nginx_rules():
    rules = []
    for n in range(1, 9):
        dirs = "".join(f"${i}/" for i in range(1, n + 1))
        stem = "".join(f"${i}" for i in range(1, n + 2))
        rules.append((r"^/" + r"(\d)" * n + r"(-[\w-]*)?/.+\.(?<ext>" + ENDINGS + r")$", f"/img/p/{dirs}{stem}.$ext"))
    rules.append((r"^/c/([\w.-]+)/.+\.(?<ext>" + ENDINGS + r")$", "/img/c/$1.$ext"))
    rules.append((r"^/api(?:/(.*))?$", "/webservice/dispatcher.php?url=$1"))
    return rules


def names(sites):
    return [f"shop{i}.test" for i in range(1, sites + 1)]


def agensio(d, port, sites, rules, own=False):
    # own: every site's last rule names a webservice of its own (/api-7), so no two sites write the
    # same rules and none shares a compiled set with another (agensio compiles a list once for all
    # the sites that write it the same).
    out = f'[server]\nworkers = 1\n[log]\naccess = "off"\nerror = "{d}/run/agensio-error.log"\n'
    for i, name in enumerate(names(sites)):
        listed = f'"{name}", "*"' if i == 0 else f'"{name}"'
        out += f'\n[[site]]\nserver_name = [{listed}]\nlisten = ["127.0.0.1:{port}"]\nroot = "{d}/www"\n'
        if rules:
            for pattern, to in agensio_rules():
                if own:
                    pattern = pattern.replace("^/api(", f"^/api-{i + 1}(")
                out += f"\n[[site.rewrite]]\nmatch = \"regex\"\nfrom = '{pattern}'\nto = \"{to}\"\n"
    return out


def nginx(d, port, sites, rules, jit):
    run = f"{d}/run"
    out = f"daemon off;\nworker_processes 1;\npid {run}/nginx.pid;\nerror_log {run}/nginx-error.log;\n"
    if jit:
        out += "pcre_jit on;\n"
    out += "events { worker_connections 4096; multi_accept on; }\nhttp {\n"
    out += "  access_log off; sendfile on; tcp_nopush on; keepalive_requests 1000000;\n"
    out += "  open_file_cache max=1000 inactive=60s; open_file_cache_valid 60s; open_file_cache_errors on;\n"
    out += f"  client_body_temp_path {run}/nginx-body; proxy_temp_path {run}/nginx-proxy; fastcgi_temp_path {run}/nginx-fcgi;\n"
    out += f"  uwsgi_temp_path {run}/nginx-uwsgi; scgi_temp_path {run}/nginx-scgi;\n"
    out += "  types { text/html html; image/jpeg jpg; }\n  server_names_hash_max_size 4096; server_names_hash_bucket_size 64;\n"
    for i, name in enumerate(names(sites)):
        out += f"  server {{\n    listen 127.0.0.1:{port}{' default_server backlog=4096' if i == 0 else ''};\n    server_name {name};\n    root {d}/www;\n"
        if rules:
            for pattern, to in nginx_rules():
                out += f"    rewrite '{pattern}' {to} last;\n"
        out += "  }\n"
    return out + "}\n"


def apache(d, port, sites, rules):
    run = f"{d}/run/apache"
    out = f'ServerRoot "/usr/lib/apache2"\nServerName 127.0.0.1\nDefaultRuntimeDir "{run}"\nPidFile "{run}/httpd.pid"\nMutex file:{run} default\n'
    out += f"Listen 127.0.0.1:{port} http\n"
    for module in ("mpm_event", "authz_core", "mime", "rewrite"):
        out += f"LoadModule {module}_module modules/mod_{module}.so\n"
    out += "ServerLimit 1\nStartServers 1\nThreadLimit 64\nThreadsPerChild 64\nMaxRequestWorkers 64\nMaxConnectionsPerChild 0\n"
    out += "KeepAlive On\nMaxKeepAliveRequests 0\nKeepAliveTimeout 65\nEnableSendfile On\n"
    out += f'ErrorLog "{d}/run/apache-error.log"\nLogLevel warn\nTypesConfig /etc/mime.types\n'
    out += f'<Directory "{d}/www">\n  Require all granted\n  AllowOverride None\n  Options None\n</Directory>\n'
    for name in names(sites):
        out += f'<VirtualHost 127.0.0.1:{port}>\n  ServerName {name}\n  DocumentRoot "{d}/www"\n'
        if rules:
            out += "  RewriteEngine On\n"
            for pattern, to in nine_reference_rules():
                out += f'  RewriteRule "{pattern}" "{to}" [PT,L{",QSA" if "?" in to else ""}]\n'
        out += "</VirtualHost>\n"
    return out


def lighttpd(d, port, sites, rules):
    out = f'server.document-root = "{d}/www"\nserver.bind = "127.0.0.1"\nserver.port = {port}\n'
    out += f'server.pid-file = "{d}/run/lighttpd.pid"\nserver.errorlog = "{d}/run/lighttpd-error.log"\n'
    out += 'server.max-keep-alive-requests = 65535\nserver.max-connections = 4096\nserver.modules = ( "mod_rewrite" )\n'
    out += 'mimetype.assign = ( ".html" => "text/html", ".jpg" => "image/jpeg" )\n'
    table = "url.rewrite-once = (\n" + "".join(f'  "{pattern}" => "{to}",\n' for pattern, to in nine_reference_rules()) + ")\n"
    if not rules:
        return out
    if sites == 1:
        return out + table
    for name in names(sites):
        out += f'$HTTP["host"] == "{name}" {{\n{table}}}\n'
    return out


def caddy(d, port, sites, rules):
    out = "{\n  admin off\n  auto_https off\n}\n"
    for i, name in enumerate(names(sites)):
        address = f"http://:{port}" if sites == 1 else f"http://{name}:{port}"
        out += f"{address} {{\n  bind 127.0.0.1\n  root * {d}/www\n"
        if rules:
            lines = ""
            for k, (pattern, to) in enumerate(agensio_rules()):
                matcher = f"r{k}"
                out += f"  @{matcher} path_regexp {matcher} {pattern}\n"
                target = to
                for group in range(10, 0, -1):
                    target = target.replace(f"${{{group}}}", f"{{re.{matcher}.{group}}}").replace(f"${group}", f"{{re.{matcher}.{group}}}")
                lines += f"    rewrite @{matcher} {target}\n"
            out += "  route {\n" + lines + "    file_server\n  }\n"
        else:
            out += "  file_server\n"
        out += "}\n"
    return out


def tree(pid):
    """PID and its live descendants."""
    children = {}
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            fields = open(f"/proc/{entry}/stat").read().rsplit(")", 1)[1].split()
        except OSError:
            continue
        children.setdefault(int(fields[1]), []).append(int(entry))
    found, todo = [], [pid]
    while todo:
        p = todo.pop()
        found.append(p)
        todo += children.get(p, [])
    return found


def cpu(pid):
    """User and system time of the tree, and of the children its processes have waited for."""
    ticks = 0
    for p in tree(pid):
        try:
            fields = open(f"/proc/{p}/stat").read().rsplit(")", 1)[1].split()
        except OSError:
            continue
        ticks += sum(int(fields[i]) for i in (11, 12, 13, 14))  # utime, stime, cutime, cstime
    return ticks / os.sysconf("SC_CLK_TCK")


def pss(pid):
    kb = 0
    for p in tree(pid):
        try:
            for line in open(f"/proc/{p}/smaps_rollup"):
                if line.startswith("Pss:"):
                    kb += int(line.split()[1])
        except OSError:
            continue
    return kb


def latency(port, stop_file, connections):
    """A request every two milliseconds on each of some kept connections until STOP_FILE exists:
    how many were answered, how many failed, and the longest wait for an answer in milliseconds."""
    import socket
    import threading
    import time
    request = b"GET /sub/index.html HTTP/1.1\r\nHost: shop1.test\r\n\r\n"
    totals = []

    def one():
        answered = failed = 0
        worst = 0.0
        sock = socket.create_connection(("127.0.0.1", port), timeout=30)
        while not os.path.exists(stop_file):
            began = time.perf_counter()
            try:
                sock.sendall(request)
                data = b""
                while b"\r\n\r\n" not in data:
                    piece = sock.recv(65536)
                    if not piece:
                        raise OSError("closed")
                    data += piece
                head, body = data.split(b"\r\n\r\n", 1)
                length = 0
                for line in head.split(b"\r\n")[1:]:
                    name, _, value = line.partition(b":")
                    if name.strip().lower() == b"content-length":
                        length = int(value)
                while len(body) < length:
                    piece = sock.recv(65536)
                    if not piece:
                        raise OSError("closed")
                    body += piece
                if not head.startswith(b"HTTP/1.1 200"):
                    failed += 1
                answered += 1
                worst = max(worst, time.perf_counter() - began)
                if b"connection: close" in head.lower():  # the per-connection request cap: a new connection, no failure
                    sock.close()
                    sock = socket.create_connection(("127.0.0.1", port), timeout=30)
            except OSError:
                failed += 1
                sock.close()
                sock = socket.create_connection(("127.0.0.1", port), timeout=30)
            time.sleep(0.002)
        totals.append((answered, failed, worst))

    threads = [threading.Thread(target=one) for _ in range(connections)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    print(sum(t[0] for t in totals), sum(t[1] for t in totals), f"{1000 * max(t[2] for t in totals):.1f}")


def requests(port, path, count):
    """COUNT requests for PATH, one after the other on one kept connection: prints how many answered 200 or 404."""
    import socket
    sock = socket.create_connection(("127.0.0.1", port), timeout=30)
    request = f"GET {path} HTTP/1.1\r\nHost: shop1.test\r\n\r\n".encode()
    answered = 0
    for _ in range(count):
        sock.sendall(request)
        data = b""
        while b"\r\n\r\n" not in data:
            data += sock.recv(65536)
        head, body = data.split(b"\r\n\r\n", 1)
        length = 0
        for line in head.split(b"\r\n")[1:]:
            name, _, value = line.partition(b":")
            if name.strip().lower() == b"content-length":
                length = int(value)
        while len(body) < length:
            body += sock.recv(65536)
        answered += head.startswith(b"HTTP/1.1 200") or head.startswith(b"HTTP/1.1 404")
    print(answered)


def report(rows_path, memory_path):
    rows = {}
    for line in open(rows_path):
        server, _, label, requests, rps, us = line.split()
        rows.setdefault(server, {}).setdefault(label, []).append((float(us), float(rps)))
    memory = {}
    for line in open(memory_path):
        server, variant, kb = line.split()
        memory.setdefault(server, {})[variant] = int(kb)

    def mean(values):
        return sum(values) / len(values)

    out = "| server | no rules: us/req | a path no rule takes | an image a rule rewrites | req/s (none / miss / hit) | each round, us/req |\n|---|---|---|---|---|---|\n"
    for server, labels in rows.items():
        if not all(k in labels for k in ("none", "miss", "hit")):
            out += f"| {server} | did not answer every row | | | | |\n"
            continue
        us = {k: mean([v[0] for v in labels[k]]) for k in labels}
        rps = {k: mean([v[1] for v in labels[k]]) for k in labels}
        rounds = "; ".join("/".join(f"{labels[k][r][0]:.2f}" for k in ("none", "miss", "hit")) for r in range(len(labels["none"])))
        out += (f"| {server} | {us['none']:.2f} | {us['miss']:.2f} ({us['miss'] - us['none']:+.2f}, {100 * (us['miss'] / us['none'] - 1):+.1f} %) | "
                f"{us['hit']:.2f} ({us['hit'] - us['none']:+.2f}, {100 * (us['hit'] / us['none'] - 1):+.1f} %) | "
                f"{rps['none'] / 1000:.0f}k / {rps['miss'] / 1000:.0f}k / {rps['hit'] / 1000:.0f}k | {rounds} |\n")
    out += "\n| server | 1,000 sites without rules, MB | 1,000 sites with the rules, MB | the rules, KB a site |\n|---|---|---|---|\n"
    for server, m in memory.items():
        if "plain" in m and "rules" in m:
            out += f"| {server} | {m['plain'] / 1024:.1f} | {m['rules'] / 1024:.1f} | {(m['rules'] - m['plain']) / 1000:.1f} |\n"
        else:
            out += f"| {server} | {m.get('plain', 0) / 1024:.1f} | did not start | |\n"
        if "plain" in m and "own" in m:
            out += f"| {server}, every site's rules a text of its own | {m['plain'] / 1024:.1f} | {m['own'] / 1024:.1f} | {(m['own'] - m['plain']) / 1000:.1f} |\n"
    sys.stdout.write(out)


if __name__ == "__main__":
    what = sys.argv[1]
    if what == "config":
        server, d, port, sites, rules = sys.argv[2], sys.argv[3], int(sys.argv[4]), int(sys.argv[5]), sys.argv[6] in ("rules", "own")
        text = {"agensio": lambda: agensio(d, port, sites, rules, sys.argv[6] == "own"), "nginx": lambda: nginx(d, port, sites, rules, False),
                "nginx-jit": lambda: nginx(d, port, sites, rules, True), "apache": lambda: apache(d, port, sites, rules),
                "lighttpd": lambda: lighttpd(d, port, sites, rules), "caddy": lambda: caddy(d, port, sites, rules)}[server]()
        sys.stdout.write(text)
    elif what == "cpu":
        print(f"{cpu(int(sys.argv[2])):.3f}")
    elif what == "pss":
        print(pss(int(sys.argv[2])))
    elif what == "latency":
        latency(int(sys.argv[2]), sys.argv[3], int(sys.argv[4]))
    elif what == "requests":
        requests(int(sys.argv[2]), sys.argv[3], int(sys.argv[4]))
    elif what == "report":
        report(sys.argv[2], sys.argv[3])
